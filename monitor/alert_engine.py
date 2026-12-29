from collections import OrderedDict, deque
from datetime import datetime, timedelta, timezone
import html
import math
import re
import sys
import threading
import time
from typing import Callable, Dict, List, Optional, Set, Tuple

import requests
from requests.adapters import HTTPAdapter

from monitor.ai_provider import AIProvider, PROMPT_VERSION
from monitor.config import MonitorConfig
from monitor.i18n import is_english
from monitor.metrics import MonitorMetrics
from monitor.parser import sanitize_sensitive_data
from monitor.storage import MonitorStorage

TELEGRAM_MAX_LEN = 4096
TELEGRAM_MAX_429_RETRIES = 2
TELEGRAM_MAX_RETRY_AFTER_SECONDS = 30.0
ANTI_LOOP_SERVICES = {
    "csctrackeria",
    "csctrackerai",
    "csctrackeraicore",
    "aiprocessor",
    "csctrackermonitor",
}


def extract_telegram_retry_after(resp) -> float:
    """Extract Retry-After delay (seconds) from a Telegram HTTP 429 response."""
    retry_val = None
    try:
        body = resp.json()
        if isinstance(body, dict):
            params = body.get("parameters")
            if isinstance(params, dict) and params.get("retry_after") is not None:
                retry_val = float(params["retry_after"])
    except Exception:
        pass
    if retry_val is None:
        try:
            hdr = (resp.headers or {}).get("Retry-After")
            if hdr is not None:
                retry_val = float(str(hdr).strip())
        except Exception:
            pass
    if retry_val is None or retry_val <= 0:
        return 1.0
    return min(TELEGRAM_MAX_RETRY_AFTER_SECONDS, max(1.0, retry_val))


def _stderr(msg: str) -> None:
    try:
        sys.stderr.write(f"[AlertEngine] {msg}\n")
    except Exception:
        pass


def _normalize_service_id(name: Optional[str]) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def _safe_positive_int(val, default: int) -> int:
    try:
        parsed = int(val)
        return parsed if parsed > 0 else default
    except (TypeError, ValueError):
        return default


def _safe_non_negative_int(val, default: int) -> int:
    try:
        parsed = int(val)
        return parsed if parsed >= 0 else default
    except (TypeError, ValueError):
        return default


def truncate_escaped_html(text: str, max_len: int) -> str:
    if max_len <= 0:
        return ""
    if len(text) <= max_len:
        return text
    if max_len <= 3:
        return "." * max_len
    cut = text[: max_len - 3]
    amp_idx = cut.rfind("&")
    if amp_idx != -1 and ";" not in cut[amp_idx:]:
        cut = cut[:amp_idx]
    return cut + "..."


class AlertEngine:
    """Evaluates alert thresholds/rules, performs DLP + AI triage and sends Telegram alerts."""

    def __init__(
        self,
        config: MonitorConfig,
        storage: MonitorStorage,
        ai_provider: AIProvider,
        metrics: Optional[MonitorMetrics] = None,
        async_dispatch: bool = True,
        seen_max_size: int = 4096,
        get_recent_anomalies: Optional[Callable[[], List[dict]]] = None,
    ):
        self.config = config
        self.storage = storage
        self.ai_provider = ai_provider
        self.metrics = metrics
        self.async_dispatch = async_dispatch
        self.seen_max_size = max(1, seen_max_size)
        self._get_recent_anomalies = get_recent_anomalies

        self._lock = threading.Lock()
        self._seen_fingerprints: OrderedDict[Tuple[str, str, str, str], float] = OrderedDict()
        self._known_fingerprints: Set[Tuple[str, str, str, str]] = set()
        self._occurrences: Dict[Tuple[str, str, str, str], deque] = {}
        self._cooldown_until: Dict[Tuple[str, str, str, str], float] = {}
        self._ai_summaries: Dict[Tuple[str, str, str, str], Tuple[str, str]] = {}
        self._service_sent_mono: Dict[Tuple[str, str], deque] = {}
        self._global_sent_mono: deque = deque()
        self._storm_notice_until: Dict[Tuple[str, str], float] = {}
        self._noise_sent_mono: deque = deque()
        self._dispatch_semaphore = threading.Semaphore(6)
        self._session = requests.Session()
        adapter = HTTPAdapter(pool_connections=4, pool_maxsize=10)
        self._session.mount("https://", adapter)
        self._session.mount("http://", adapter)
        self.hydrate_seen_fingerprints()

    def close(self) -> None:
        try:
            self._session.close()
        except Exception:
            pass

    def set_recent_anomalies_provider(
        self, provider: Optional[Callable[[], List[dict]]]
    ) -> None:
        self._get_recent_anomalies = provider

    def _resolve_prompt_version(self) -> str:
        ver = getattr(self.ai_provider, "prompt_version", None)
        return ver.strip() if isinstance(ver, str) and ver.strip() else PROMPT_VERSION

    @staticmethod
    def _parse_iso_utc(raw: Optional[str]) -> Optional[datetime]:
        if not raw or not isinstance(raw, str):
            return None
        cleaned = raw.strip()
        if not cleaned:
            return None
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(cleaned)
        except ValueError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    def _build_operational_context_header(
        self,
        host: str,
        app_name: str,
        service_name: str,
        fingerprint: str,
        now_utc: Optional[datetime] = None,
    ) -> str:
        ts = now_utc or datetime.now(timezone.utc)
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        else:
            ts = ts.astimezone(timezone.utc)

        ctx: dict = {}
        if hasattr(self.storage, "get_operational_context"):
            try:
                ctx = self.storage.get_operational_context(
                    host_name=host,
                    app_name=app_name,
                    service_name=service_name,
                    fingerprint=fingerprint,
                    now_utc=ts,
                )
            except Exception as exc:
                _stderr(f"Falha ao montar contexto operacional: {exc}")

        first_seen = ctx.get("first_seen") or ts.strftime("%Y-%m-%dT%H:%M:%SZ")
        win_24h = int(ctx.get("window_count_24h", 0) or 0)
        total_cnt = int(ctx.get("total_count", 0) or 0)
        restarts_15m = int(ctx.get("restarts_15m", 0) or 0)
        co_errors = ctx.get("co_occurring_errors") or []

        co_anomalies: List[str] = []
        if callable(self._get_recent_anomalies):
            try:
                anoms = self._get_recent_anomalies() or []
            except Exception:
                anoms = []
            win_delta = timedelta(minutes=2)
            for item in anoms:
                if not isinstance(item, dict):
                    continue
                if str(item.get("host_name") or "").strip().lower() != host.lower():
                    continue
                if str(item.get("fingerprint") or "").strip() == fingerprint:
                    continue
                a_ts = self._parse_iso_utc(item.get("ts"))
                if a_ts is None or abs(ts - a_ts) > win_delta:
                    continue
                a_svc = str(item.get("service_name") or item.get("app_name") or "").strip()
                a_type = str(item.get("type") or "").strip()
                a_lvl = str(item.get("level") or "").strip()
                if a_svc and a_type:
                    co_anomalies.append(f"{a_svc}/{a_type} [{a_lvl}]")
                if len(co_anomalies) >= 3:
                    break

        en = is_english(self.config.language)
        if en:
            lines = [
                f"Context: host={host} | svc={service_name} | first_seen={first_seen} "
                f"| count_24h={win_24h} | count_total={total_cnt} | restarts_15m={restarts_15m}"
            ]
        else:
            lines = [
                f"Contexto: host={host} | svc={service_name} | first_seen={first_seen} "
                f"| count_24h={win_24h} | count_total={total_cnt} | restarts_15m={restarts_15m}"
            ]

        if co_errors:
            err_parts = []
            for err in co_errors[:4]:
                e_svc = str(err.get("service_name") or err.get("app_name") or "").strip()
                e_lvl = str(err.get("level") or "ERROR").strip()
                e_head = sanitize_sensitive_data(str(err.get("sample_head") or "")).strip()[:55]
                err_parts.append(
                    f"{e_svc}[{e_lvl}]: {e_head}" if e_head else f"{e_svc}[{e_lvl}]"
                )
            lbl = "Co-occurring host errors (±2m)" if en else "Erros simultâneos no host (±2m)"
            lines.append(f"{lbl}: " + "; ".join(err_parts))
        if co_anomalies:
            lbl = "Co-occurring host anomalies (±2m)" if en else "Anomalias simultâneas no host (±2m)"
            lines.append(f"{lbl}: " + "; ".join(co_anomalies))
        if not co_errors and not co_anomalies:
            lbl = "Host correlation (±2m)" if en else "Correlação no host (±2m)"
            none_txt = "none" if en else "nenhuma"
            lines.append(f"{lbl}: {none_txt}")

        return "\n".join(lines)

    def _invoke_triage_error(
        self,
        app_name: str,
        level: str,
        sanitized_body: str,
        context_header: str,
        reason: str,
    ) -> Optional[str]:
        try:
            return self.ai_provider.triage_error(
                app_name,
                level,
                sanitized_body,
                context_header=context_header,
                reason=reason,
            )
        except TypeError:
            return self.ai_provider.triage_error(app_name, level, sanitized_body)

    def _invoke_analyze_anomaly(
        self,
        app_name: str,
        service_name: str,
        anomaly_type: str,
        sanitized_body: str,
        level: str,
        context_header: str,
    ) -> Optional[str]:
        try:
            return self.ai_provider.analyze_anomaly(
                app_name,
                service_name,
                anomaly_type,
                sanitized_body,
                level=level,
                context_header=context_header,
            )
        except TypeError:
            return self.ai_provider.analyze_anomaly(
                app_name, service_name, anomaly_type, sanitized_body
            )

    @property
    def telegram_enabled(self) -> bool:
        return bool(self.config.telegram_token and self.config.telegram_chat_id)

    @property
    def noise_telegram_enabled(self) -> bool:
        return bool(self.config.telegram_token and self.config.telegram_noise_chat_id)

    def hydrate_seen_fingerprints(self) -> int:
        if not hasattr(self.storage, "get_all_seen_fingerprints"):
            return 0
        seen = self.storage.get_all_seen_fingerprints()
        with self._lock:
            self._known_fingerprints.update(seen)
            return len(self._known_fingerprints)

    @staticmethod
    def is_ai_allowed_for_app(app_name: str, service_name: str = "") -> bool:
        return (
            _normalize_service_id(app_name) not in ANTI_LOOP_SERVICES
            and _normalize_service_id(service_name) not in ANTI_LOOP_SERVICES
        )

    def _touch_seen(self, key: Tuple[str, str, str, str], now_mono: float) -> None:
        self._seen_fingerprints[key] = now_mono
        self._seen_fingerprints.move_to_end(key)
        while len(self._seen_fingerprints) > self.seen_max_size:
            evicted, _ = self._seen_fingerprints.popitem(last=False)
            self._occurrences.pop(evicted, None)
            self._cooldown_until.pop(evicted, None)
            self._ai_summaries.pop(evicted, None)

    def _evaluate_alert(
        self,
        app_name: str,
        fingerprint: str,
        level: str,
        now_mono: Optional[float] = None,
        now_utc: Optional[datetime] = None,
        service_name: str = "",
        host_name: str = "",
        immediate_critical: bool = False,
    ) -> Tuple[str, str, int]:
        if not fingerprint:
            return "none", "empty_fingerprint", 0

        host = (host_name or self.config.host_name or "VPS").strip()
        svc = (service_name or app_name).strip()
        mono = time.monotonic() if now_mono is None else now_mono
        rule = self.storage.get_effective_rule(
            app_name, fingerprint, now_utc=now_utc, service_name=svc, host_name=host
        )
        key = (host, app_name, svc, fingerprint)
        norm_level = (level or "ERROR").upper()

        with self._lock:
            is_first_seen = key not in self._known_fingerprints
            self._known_fingerprints.add(key)
            self._touch_seen(key, mono)

            if rule is not None:
                action = rule["action"]
                if action == "ignore":
                    return "none", "ignored_by_rule", 0
                if action == "snooze":
                    return "none", "snoozed_by_rule", 0

            has_threshold_rule = rule is not None and rule["action"] == "threshold"
            eff_threshold = (
                _safe_positive_int(rule.get("threshold"), self.config.error_threshold)
                if has_threshold_rule
                else self.config.error_threshold
            )
            eff_window = (
                _safe_positive_int(
                    rule.get("window_minutes"), self.config.error_window_minutes
                )
                if has_threshold_rule
                else self.config.error_window_minutes
            )
            eff_cooldown = (
                _safe_non_negative_int(
                    rule.get("cooldown_minutes"), self.config.error_cooldown_minutes
                )
                if has_threshold_rule
                else self.config.error_cooldown_minutes
            )

            if norm_level == "CRITICAL":
                if mono < self._cooldown_until.get(key, 0.0):
                    return "none", "critical_cooldown", 0
                crit_threshold = (
                    1
                    if immediate_critical
                    else max(1, math.ceil(eff_threshold * self.config.critical_threshold_ratio))
                )
                crit_cooldown = (
                    _safe_non_negative_int(
                        rule.get("cooldown_minutes"), self.config.critical_cooldown_minutes
                    )
                    if has_threshold_rule
                    else self.config.critical_cooldown_minutes
                )
                if crit_threshold <= 1:
                    self._cooldown_until[key] = mono + crit_cooldown * 60.0
                    self._occurrences.pop(key, None)
                    return "main", "critical_immediate", 1

                dq = self._occurrences.setdefault(key, deque())
                dq.append(mono)
                cutoff = mono - eff_window * 60.0
                while dq and dq[0] < cutoff:
                    dq.popleft()
                if len(dq) >= crit_threshold:
                    count = len(dq)
                    dq.clear()
                    self._cooldown_until[key] = mono + crit_cooldown * 60.0
                    return "main", "critical_threshold", count
                if is_first_seen and self.noise_telegram_enabled:
                    return "noise", "first_seen_noise", 1
                return "none", "critical_below_threshold", len(dq)

            if mono < self._cooldown_until.get(key, 0.0):
                return "none", "error_cooldown", 0

            dq = self._occurrences.setdefault(key, deque())
            dq.append(mono)
            cutoff = mono - eff_window * 60.0
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= eff_threshold:
                count = len(dq)
                dq.clear()
                self._cooldown_until[key] = mono + eff_cooldown * 60.0
                reason = "rule_threshold" if has_threshold_rule else "error_threshold"
                return "main", reason, count
            if is_first_seen and self.noise_telegram_enabled:
                return "noise", "first_seen_noise", 1
            return "none", "below_threshold", len(dq)

    def should_alert(
        self,
        app_name: str,
        fingerprint: str,
        level: str,
        now_mono: Optional[float] = None,
        now_utc: Optional[datetime] = None,
        service_name: str = "",
        host_name: str = "",
        immediate_critical: bool = False,
    ) -> Tuple[bool, str, int]:
        route, reason, count = self._evaluate_alert(
            app_name=app_name,
            fingerprint=fingerprint,
            level=level,
            now_mono=now_mono,
            now_utc=now_utc,
            service_name=service_name,
            host_name=host_name,
            immediate_critical=immediate_critical,
        )
        return route == "main", reason, count

    def _consume_main_rate_limit(
        self, host: str, svc: str, mono: float
    ) -> Tuple[bool, str, bool, int, int]:
        svc_limit = self.config.service_rate_limit
        svc_win = self.config.service_rate_window_minutes
        glob_limit = self.config.global_rate_limit
        glob_win = self.config.global_rate_window_minutes

        with self._lock:
            svc_key = (host, svc)
            svc_dq = self._service_sent_mono.setdefault(svc_key, deque())
            svc_cutoff = mono - svc_win * 60.0
            while svc_dq and svc_dq[0] < svc_cutoff:
                svc_dq.popleft()

            glob_cutoff = mono - glob_win * 60.0
            while self._global_sent_mono and self._global_sent_mono[0] < glob_cutoff:
                self._global_sent_mono.popleft()

            if svc_limit > 0 and len(svc_dq) >= svc_limit:
                send_notice = mono >= self._storm_notice_until.get(svc_key, 0.0)
                if send_notice:
                    self._storm_notice_until[svc_key] = mono + svc_win * 60.0
                return False, "service", send_notice, svc_win, svc_limit

            if glob_limit > 0 and len(self._global_sent_mono) >= glob_limit:
                glob_key = ("*", "__global__")
                send_notice = mono >= self._storm_notice_until.get(glob_key, 0.0)
                if send_notice:
                    self._storm_notice_until[glob_key] = mono + glob_win * 60.0
                return False, "global", send_notice, glob_win, glob_limit

            svc_dq.append(mono)
            self._global_sent_mono.append(mono)
            return True, "", False, 0, 0

    def _consume_noise_rate_limit(self, mono: float) -> bool:
        limit = self.config.noise_rate_limit_per_minute
        with self._lock:
            cutoff = mono - 60.0
            while self._noise_sent_mono and self._noise_sent_mono[0] < cutoff:
                self._noise_sent_mono.popleft()
            if len(self._noise_sent_mono) >= limit:
                return False
            self._noise_sent_mono.append(mono)
            return True

    def format_telegram_message(
        self,
        app_name: str,
        container_name: str,
        fingerprint: str,
        level: str,
        body: str,
        ai_summary: Optional[str] = None,
        reason: str = "",
        count: int = 1,
        service_name: str = "",
        host_name: str = "",
    ) -> str:
        host = (host_name or self.config.host_name or "VPS").strip()
        svc = (service_name or app_name).strip()
        safe_app = html.escape(app_name, quote=False)
        safe_svc = html.escape(svc, quote=False)
        safe_host = html.escape(host, quote=False)
        safe_container = html.escape(container_name, quote=False)
        safe_level = html.escape((level or "ERROR").upper(), quote=False)
        safe_fp = html.escape(fingerprint, quote=False)

        en = is_english(self.config.language)
        prefix = ""
        if reason == "first_seen_noise":
            prefix = "🆕 <b>[1st Occurrence]</b> " if en else "🆕 <b>[1º Registro]</b> "
        elif reason == "storm_suppressed":
            prefix = "⛈️ <b>[Storm]</b> " if en else "⛈️ <b>[Tempestade]</b> "
        emoji = "🚨" if safe_level == "CRITICAL" else "⚠️"
        in_word = "in" if en else "em"
        header_lines = [f"{prefix}{emoji} <b>{safe_level}</b> {in_word} <code>{safe_app}</code>"]
        header_lines.append(f"🖥️ Host: <code>{safe_host}</code>")
        if svc and svc != app_name:
            svc_lbl = "Service" if en else "Serviço"
            header_lines.append(f"🧩 {svc_lbl}: <code>{safe_svc}</code>")
        if container_name and container_name not in {app_name, svc}:
            header_lines.append(f"🐳 Container: <code>{safe_container}</code>")
        if count > 1 or reason in {
            "error_threshold",
            "critical_threshold",
            "known_threshold",
            "rule_threshold",
        }:
            rec_line = (
                f"🔁 Recurrence: {count}x in window"
                if en
                else f"🔁 Recorrência: {count}x na janela"
            )
            header_lines.append(rec_line)

        header = "\n".join(header_lines)
        footer = f"🔖 {safe_fp} | svc:{safe_svc} | host:{safe_host}"

        ai_section = ""
        if ai_summary:
            clean_ai = html.escape(
                sanitize_sensitive_data(ai_summary.strip()), quote=False
            )
            clean_ai = truncate_escaped_html(clean_ai, 900)
            ai_title = "AI Triage" if en else "Triagem IA"
            ai_section = f"\n\n🤖 <b>{ai_title}:</b>\n{clean_ai}"

        fixed_template = f"{header}\n\n<pre></pre>{ai_section}\n\n{footer}"
        body_budget = TELEGRAM_MAX_LEN - len(fixed_template)
        escaped_body = html.escape(sanitize_sensitive_data(body or ""), quote=False)
        truncated_body = truncate_escaped_html(escaped_body, max(0, body_budget))

        message = f"{header}\n\n<pre>{truncated_body}</pre>{ai_section}\n\n{footer}"
        if len(message) > TELEGRAM_MAX_LEN:
            overflow = len(message) - TELEGRAM_MAX_LEN
            truncated_body = truncate_escaped_html(
                truncated_body, max(0, len(truncated_body) - overflow)
            )
            message = f"{header}\n\n<pre>{truncated_body}</pre>{ai_section}\n\n{footer}"
        return message

    def _send_telegram(self, text: str, chat_id: Optional[str] = None) -> bool:
        target_chat_id = (chat_id or self.config.telegram_chat_id or "").strip()
        if not self.config.telegram_token or not target_chat_id:
            return False
        url = f"https://api.telegram.org/bot{self.config.telegram_token}/sendMessage"
        payload = {
            "chat_id": target_chat_id,
            "text": text,
            "parse_mode": "HTML",
        }
        max_attempts = 1 + TELEGRAM_MAX_429_RETRIES
        for attempt in range(1, max_attempts + 1):
            try:
                resp = self._session.post(url, json=payload, timeout=10)
                if resp.status_code == 429:
                    if attempt < max_attempts:
                        delay = extract_telegram_retry_after(resp)
                        _stderr(
                            f"Telegram retornou HTTP 429; aguardando {delay:.1f}s "
                            f"(tentativa {attempt}/{max_attempts})"
                        )
                        time.sleep(delay)
                        continue
                    _stderr(
                        f"Telegram retornou HTTP 429 após {max_attempts} tentativas: "
                        f"{str(getattr(resp, 'text', ''))[:200]}"
                    )
                    if self.metrics is not None:
                        self.metrics.record_telegram_error("send_alert", "http_429")
                        self.metrics.record_alert_dropped("telegram_error")
                    return False
                if resp.status_code >= 400:
                    _stderr(
                        f"Telegram retornou HTTP {resp.status_code}: "
                        f"{str(getattr(resp, 'text', ''))[:200]}"
                    )
                    if self.metrics is not None:
                        err_reason = "http_5xx" if resp.status_code >= 500 else "http_4xx"
                        self.metrics.record_telegram_error("send_alert", err_reason)
                        self.metrics.record_alert_dropped("telegram_error")
                    return False
                return True
            except Exception as exc:
                _stderr(f"Falha ao enviar alerta para o Telegram: {exc}")
                if self.metrics is not None:
                    self.metrics.record_telegram_error("send_alert", "exception")
                    self.metrics.record_alert_dropped("telegram_error")
                return False
        return False

    def _dispatch(
        self,
        app_name: str,
        service_name: str,
        container_name: str,
        fingerprint: str,
        level: str,
        sanitized_body: str,
        reason: str,
        count: int,
        host_name: str = "",
        target_chat_id: Optional[str] = None,
        allow_ai: bool = True,
        now_utc: Optional[datetime] = None,
    ) -> None:
        host = (host_name or self.config.host_name or "VPS").strip()
        key = (host, app_name, service_name, fingerprint)
        prompt_version = self._resolve_prompt_version()
        with self._lock:
            cached = self._ai_summaries.get(key)
        ai_summary = (
            cached[0] if cached is not None and cached[1] == prompt_version else None
        )
        if ai_summary is None:
            ai_summary = self.storage.get_error_ai_summary(
                fingerprint,
                app_name,
                service_name=service_name,
                host_name=host,
                expected_prompt_version=prompt_version,
            )
            if ai_summary:
                with self._lock:
                    self._ai_summaries[key] = (ai_summary, prompt_version)
        if ai_summary is None and allow_ai and self.is_ai_allowed_for_app(app_name, service_name):
            context_header = self._build_operational_context_header(
                host=host,
                app_name=app_name,
                service_name=service_name,
                fingerprint=fingerprint,
                now_utc=now_utc,
            )
            ai_summary = self._invoke_triage_error(
                app_name=app_name,
                level=level,
                sanitized_body=sanitized_body,
                context_header=context_header,
                reason=reason,
            )
            if ai_summary:
                ai_summary = sanitize_sensitive_data(ai_summary)
                with self._lock:
                    self._ai_summaries[key] = (ai_summary, prompt_version)
                self.storage.update_error_ai_summary(
                    fingerprint,
                    app_name,
                    ai_summary,
                    service_name=service_name,
                    host_name=host,
                    prompt_version=prompt_version,
                )

        msg = self.format_telegram_message(
            app_name=app_name,
            container_name=container_name,
            fingerprint=fingerprint,
            level=level,
            body=sanitized_body,
            ai_summary=ai_summary,
            reason=reason,
            count=count,
            service_name=service_name,
            host_name=host,
        )
        if self._send_telegram(msg, chat_id=target_chat_id) and self.metrics is not None:
            self.metrics.record_alert(app_name, level, reason, service=service_name, host=host)

    def _submit_dispatch(self, thread_name: str, fn) -> bool:
        if not self.async_dispatch:
            fn()
            return True
        if not self._dispatch_semaphore.acquire(blocking=False):
            _stderr(f"Fila de envio cheia; alerta descartado ({thread_name})")
            if self.metrics is not None:
                self.metrics.record_alert_dropped("queue_full")
            return False

        def _worker():
            try:
                fn()
            except Exception as exc:
                _stderr(f"Erro no worker de alerta ({thread_name}): {exc}")
            finally:
                self._dispatch_semaphore.release()

        try:
            threading.Thread(
                target=_worker,
                daemon=True,
                name=thread_name,
            ).start()
            return True
        except Exception as exc:
            self._dispatch_semaphore.release()
            _stderr(f"Falha ao iniciar thread de alerta ({thread_name}): {exc}")
            if self.metrics is not None:
                self.metrics.record_alert_dropped("thread_error")
            return False

    def handle_alert(
        self,
        app_name: str,
        container_name: str,
        fingerprint: str,
        level: str,
        raw_message: str,
        now_mono: Optional[float] = None,
        now_utc: Optional[datetime] = None,
        service_name: str = "",
        host_name: str = "",
        immediate_critical: bool = False,
    ) -> bool:
        if not self.telegram_enabled and not self.noise_telegram_enabled:
            return False

        host = (host_name or self.config.host_name or "VPS").strip()
        svc = (service_name or app_name).strip()
        mono = time.monotonic() if now_mono is None else now_mono
        route, reason, count = self._evaluate_alert(
            app_name=app_name,
            fingerprint=fingerprint,
            level=level,
            now_mono=mono,
            now_utc=now_utc,
            service_name=svc,
            host_name=host,
            immediate_critical=immediate_critical,
        )
        if route == "none":
            return False

        sanitized_body = sanitize_sensitive_data(raw_message)
        ts_utc = now_utc or datetime.now(timezone.utc)

        if route == "noise":
            if not self.noise_telegram_enabled or not self._consume_noise_rate_limit(mono):
                return False
            return self._submit_dispatch(
                f"noise-{fingerprint}",
                lambda: self._dispatch(
                    app_name=app_name,
                    service_name=svc,
                    container_name=container_name,
                    fingerprint=fingerprint,
                    level=level,
                    sanitized_body=sanitized_body,
                    reason="first_seen_noise",
                    count=count,
                    host_name=host,
                    target_chat_id=self.config.telegram_noise_chat_id,
                    allow_ai=self.config.noise_ai_enabled,
                    now_utc=ts_utc,
                ),
            )

        # route == "main"
        allowed, storm_scope, send_storm_notice, win_min, limit_val = (
            self._consume_main_rate_limit(host, svc, mono)
        )
        if allowed:
            if not self.telegram_enabled:
                return False
            return self._submit_dispatch(
                f"alert-{fingerprint}",
                lambda: self._dispatch(
                    app_name=app_name,
                    service_name=svc,
                    container_name=container_name,
                    fingerprint=fingerprint,
                    level=level,
                    sanitized_body=sanitized_body,
                    reason=reason,
                    count=count,
                    host_name=host,
                    target_chat_id=self.config.telegram_chat_id,
                    allow_ai=True,
                    now_utc=ts_utc,
                ),
            )

        dispatched = False
        if send_storm_notice and self.telegram_enabled:
            en = is_english(self.config.language)
            safe_host = html.escape(host, quote=False)
            safe_svc = html.escape(svc, quote=False)
            if en:
                scope_desc = (
                    f"service <code>{safe_svc}</code> (Host: <code>{safe_host}</code>)"
                    if storm_scope == "service"
                    else "main channel (global)"
                )
                noise_hint = (
                    " Excess alerts were routed to the muted group."
                    if self.noise_telegram_enabled
                    else " Excess events remain recorded in SQLite (/errors) and Prometheus."
                )
                storm_text = (
                    f"⛈️ <b>ALERT STORM</b>\n"
                    f"Limit of <b>{limit_val} alerts in {win_min}m</b> reached for {scope_desc}.\n"
                    f"Individual alerts temporarily suppressed in this group.{noise_hint}"
                )
            else:
                scope_desc = (
                    f"serviço <code>{safe_svc}</code> (Host: <code>{safe_host}</code>)"
                    if storm_scope == "service"
                    else "canal principal (global)"
                )
                noise_hint = (
                    " Os excedentes foram redirecionados para o grupo silenciado."
                    if self.noise_telegram_enabled
                    else " Os excedentes permanecem registrados no SQLite (/erros) e Prometheus."
                )
                storm_text = (
                    f"⛈️ <b>TEMPESTADE DE ALERTAS</b>\n"
                    f"Limite de <b>{limit_val} alertas em {win_min}m</b> atingido para {scope_desc}.\n"
                    f"Alertas individuais suprimidos temporariamente neste grupo.{noise_hint}"
                )
            self._submit_dispatch(
                f"storm-{svc[:12]}",
                lambda: (
                    self._send_telegram(storm_text, chat_id=self.config.telegram_chat_id)
                    and self.metrics is not None
                    and self.metrics.record_alert(
                        app_name, "WARNING", f"storm_{storm_scope}", service=svc, host=host
                    )
                ),
            )
            dispatched = True

        if self.noise_telegram_enabled and self._consume_noise_rate_limit(mono):
            if self._submit_dispatch(
                f"noise-storm-{fingerprint}",
                lambda: self._dispatch(
                    app_name=app_name,
                    service_name=svc,
                    container_name=container_name,
                    fingerprint=fingerprint,
                    level=level,
                    sanitized_body=sanitized_body,
                    reason="storm_suppressed",
                    count=count,
                    host_name=host,
                    target_chat_id=self.config.telegram_noise_chat_id,
                    allow_ai=self.config.noise_ai_enabled,
                    now_utc=ts_utc,
                ),
            ):
                dispatched = True

        return dispatched

    def format_anomaly_telegram_message(
        self,
        app_name: str,
        service_name: str,
        anomaly_type: str,
        title: str,
        body: str,
        fingerprint: str,
        ai_summary: Optional[str] = None,
        container_name: str = "",
        host_name: str = "",
    ) -> str:
        host = (host_name or self.config.host_name or "VPS").strip()
        svc = (service_name or app_name).strip()
        safe_app = html.escape(app_name, quote=False)
        safe_svc = html.escape(svc, quote=False)
        safe_host = html.escape(host, quote=False)
        safe_title = html.escape(title, quote=False)
        safe_fp = html.escape(fingerprint, quote=False)

        en = is_english(self.config.language)
        in_word = "in" if en else "em"
        header_lines = [f"<b>{safe_title}</b> {in_word} <code>{safe_app}</code>"]
        header_lines.append(f"🖥️ Host: <code>{safe_host}</code>")
        if svc and svc != app_name:
            svc_lbl = "Service" if en else "Serviço"
            header_lines.append(f"🧩 {svc_lbl}: <code>{safe_svc}</code>")
        if container_name and container_name not in {app_name, svc}:
            header_lines.append(f"🐳 Container: <code>{html.escape(container_name, quote=False)}</code>")

        header = "\n".join(header_lines)
        footer = f"🔖 {safe_fp} | svc:{safe_svc} | host:{safe_host}"

        ai_section = ""
        if ai_summary:
            clean_ai = html.escape(
                sanitize_sensitive_data(ai_summary.strip()), quote=False
            )
            clean_ai = truncate_escaped_html(clean_ai, 900)
            ai_title = "AI Triage" if en else "Triagem IA"
            ai_section = f"\n\n🤖 <b>{ai_title}:</b>\n{clean_ai}"

        fixed_template = f"{header}\n\n<pre></pre>{ai_section}\n\n{footer}"
        body_budget = TELEGRAM_MAX_LEN - len(fixed_template)
        escaped_body = html.escape(sanitize_sensitive_data(body or ""), quote=False)
        truncated_body = truncate_escaped_html(escaped_body, max(0, body_budget))

        message = f"{header}\n\n<pre>{truncated_body}</pre>{ai_section}\n\n{footer}"
        if len(message) > TELEGRAM_MAX_LEN:
            overflow = len(message) - TELEGRAM_MAX_LEN
            truncated_body = truncate_escaped_html(
                truncated_body, max(0, len(truncated_body) - overflow)
            )
            message = f"{header}\n\n<pre>{truncated_body}</pre>{ai_section}\n\n{footer}"
        return message

    def _dispatch_anomaly(
        self,
        app_name: str,
        service_name: str,
        container_name: str,
        anomaly_type: str,
        title: str,
        fingerprint: str,
        level: str,
        sanitized_body: str,
        host_name: str = "",
        target_chat_id: Optional[str] = None,
        allow_ai: bool = True,
        now_utc: Optional[datetime] = None,
    ) -> None:
        host = (host_name or self.config.host_name or "VPS").strip()
        key = (host, app_name, service_name, fingerprint)
        prompt_version = self._resolve_prompt_version()
        with self._lock:
            cached = self._ai_summaries.get(key)
        ai_summary = (
            cached[0] if cached is not None and cached[1] == prompt_version else None
        )
        if ai_summary is None:
            ai_summary = self.storage.get_error_ai_summary(
                fingerprint,
                app_name,
                service_name=service_name,
                host_name=host,
                expected_prompt_version=prompt_version,
            )
            if ai_summary:
                with self._lock:
                    self._ai_summaries[key] = (ai_summary, prompt_version)
        if ai_summary is None and allow_ai and self.is_ai_allowed_for_app(app_name, service_name):
            context_header = self._build_operational_context_header(
                host=host,
                app_name=app_name,
                service_name=service_name,
                fingerprint=fingerprint,
                now_utc=now_utc,
            )
            ai_summary = self._invoke_analyze_anomaly(
                app_name=app_name,
                service_name=service_name,
                anomaly_type=anomaly_type,
                sanitized_body=sanitized_body,
                level=level,
                context_header=context_header,
            )
            if ai_summary:
                ai_summary = sanitize_sensitive_data(ai_summary)
                with self._lock:
                    self._ai_summaries[key] = (ai_summary, prompt_version)
                self.storage.update_error_ai_summary(
                    fingerprint,
                    app_name,
                    ai_summary,
                    service_name=service_name,
                    host_name=host,
                    prompt_version=prompt_version,
                )

        msg = self.format_anomaly_telegram_message(
            app_name=app_name,
            service_name=service_name,
            anomaly_type=anomaly_type,
            title=title,
            body=sanitized_body,
            fingerprint=fingerprint,
            ai_summary=ai_summary,
            container_name=container_name,
            host_name=host,
        )
        if self._send_telegram(msg, chat_id=target_chat_id) and self.metrics is not None:
            self.metrics.record_alert(
                app_name, level, f"anomaly_{anomaly_type}", service=service_name, host=host
            )

    def handle_anomaly_alert(
        self,
        app_name: str,
        service_name: str,
        anomaly_type: str,
        title: str,
        fingerprint: str,
        summary_text: str,
        level: str = "WARNING",
        container_name: str = "",
        now_mono: Optional[float] = None,
        now_utc: Optional[datetime] = None,
        host_name: str = "",
    ) -> bool:
        host = (host_name or self.config.host_name or "VPS").strip()
        svc = (service_name or app_name).strip()
        ts_utc = now_utc or datetime.now(timezone.utc)
        sanitized_body = sanitize_sensitive_data(summary_text)
        self.storage.record_error(
            fingerprint=fingerprint,
            app_name=app_name,
            level=level,
            ts=ts_utc,
            sample=sanitized_body,
            service_name=svc,
            host_name=host,
        )

        if (not self.telegram_enabled and not self.noise_telegram_enabled) or not fingerprint:
            return False

        norm_level = (level or "WARNING").upper()
        is_noise_route = norm_level == "WARNING" and self.noise_telegram_enabled
        if is_noise_route:
            target_chat_id = self.config.telegram_noise_chat_id
            allow_ai = self.config.noise_ai_enabled
        else:
            if not self.telegram_enabled:
                return False
            target_chat_id = self.config.telegram_chat_id
            allow_ai = True

        mono = time.monotonic() if now_mono is None else now_mono
        rule = self.storage.get_effective_rule(
            app_name, fingerprint, now_utc=ts_utc, service_name=svc, host_name=host
        )
        key = (host, app_name, svc, fingerprint)
        with self._lock:
            if rule is not None and rule["action"] in {"ignore", "snooze"}:
                return False
            cooldown_min = self.config.anomaly_cooldown_minutes
            if rule is not None and rule["action"] == "threshold":
                cooldown_min = _safe_non_negative_int(
                    rule.get("cooldown_minutes"), cooldown_min
                )
            self._touch_seen(key, mono)
            if mono < self._cooldown_until.get(key, 0.0):
                return False
            self._cooldown_until[key] = mono + cooldown_min * 60.0

        if is_noise_route and not self._consume_noise_rate_limit(mono):
            return False

        return self._submit_dispatch(
            f"anom-{fingerprint}",
            lambda: self._dispatch_anomaly(
                app_name=app_name,
                service_name=svc,
                container_name=container_name,
                anomaly_type=anomaly_type,
                title=title,
                fingerprint=fingerprint,
                level=level,
                sanitized_body=sanitized_body,
                host_name=host,
                target_chat_id=target_chat_id,
                allow_ai=allow_ai,
                now_utc=ts_utc,
            ),
        )
