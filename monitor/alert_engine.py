from collections import OrderedDict, deque
from datetime import datetime
import html
import re
import sys
import threading
import time
from typing import Dict, Optional, Tuple

import requests

from monitor.ai_provider import AIProvider
from monitor.config import MonitorConfig
from monitor.metrics import MonitorMetrics
from monitor.parser import sanitize_sensitive_data
from monitor.storage import MonitorStorage

TELEGRAM_MAX_LEN = 4096
ANTI_LOOP_SERVICES = {
    "csctrackeria",
    "csctrackerai",
    "csctrackeraicore",
    "aiprocessor",
    "csctrackermonitor",
}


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
    ):
        self.config = config
        self.storage = storage
        self.ai_provider = ai_provider
        self.metrics = metrics
        self.async_dispatch = async_dispatch
        self.seen_max_size = max(1, seen_max_size)

        self._lock = threading.Lock()
        self._seen_fingerprints: OrderedDict[Tuple[str, str, str, str], float] = OrderedDict()
        self._occurrences: Dict[Tuple[str, str, str, str], deque] = {}
        self._cooldown_until: Dict[Tuple[str, str, str, str], float] = {}
        self._ai_summaries: Dict[Tuple[str, str, str, str], str] = {}
        self._dispatch_semaphore = threading.Semaphore(4)

    @property
    def telegram_enabled(self) -> bool:
        return bool(self.config.telegram_token and self.config.telegram_chat_id)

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

    def should_alert(
        self,
        app_name: str,
        fingerprint: str,
        level: str,
        now_mono: Optional[float] = None,
        now_utc: Optional[datetime] = None,
        service_name: str = "",
        host_name: str = "",
    ) -> Tuple[bool, str, int]:
        if not fingerprint:
            return False, "empty_fingerprint", 0

        host = (host_name or self.config.host_name or "VPS").strip()
        svc = (service_name or app_name).strip()
        mono = time.monotonic() if now_mono is None else now_mono
        rule = self.storage.get_effective_rule(
            app_name, fingerprint, now_utc=now_utc, service_name=svc, host_name=host
        )
        key = (host, app_name, svc, fingerprint)
        norm_level = (level or "ERROR").upper()

        with self._lock:
            if rule is not None:
                action = rule["action"]
                if action == "ignore":
                    return False, "ignored_by_rule", 0
                if action == "snooze":
                    return False, "snoozed_by_rule", 0
                if action == "threshold":
                    self._touch_seen(key, mono)
                    if mono < self._cooldown_until.get(key, 0.0):
                        return False, "rule_cooldown", 0
                    threshold = _safe_positive_int(
                        rule.get("threshold"), self.config.known_threshold
                    )
                    window_min = _safe_positive_int(
                        rule.get("window_minutes"), self.config.known_window_minutes
                    )
                    cooldown_min = _safe_non_negative_int(
                        rule.get("cooldown_minutes"), self.config.known_cooldown_minutes
                    )
                    dq = self._occurrences.setdefault(key, deque())
                    dq.append(mono)
                    cutoff = mono - window_min * 60.0
                    while dq and dq[0] < cutoff:
                        dq.popleft()
                    if len(dq) >= threshold:
                        count = len(dq)
                        dq.clear()
                        self._cooldown_until[key] = mono + cooldown_min * 60.0
                        return True, "rule_threshold", count
                    return False, "rule_below_threshold", len(dq)

            if norm_level == "CRITICAL":
                self._touch_seen(key, mono)
                if mono < self._cooldown_until.get(key, 0.0):
                    return False, "critical_cooldown", 0
                self._cooldown_until[key] = (
                    mono + self.config.critical_cooldown_minutes * 60.0
                )
                self._occurrences.pop(key, None)
                return True, "critical_immediate", 1

            if key not in self._seen_fingerprints:
                self._touch_seen(key, mono)
                self._cooldown_until[key] = (
                    mono + self.config.unknown_cooldown_minutes * 60.0
                )
                return True, "first_seen_error", 1

            self._touch_seen(key, mono)
            if mono < self._cooldown_until.get(key, 0.0):
                return False, "known_cooldown", 0

            dq = self._occurrences.setdefault(key, deque())
            dq.append(mono)
            cutoff = mono - self.config.known_window_minutes * 60.0
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= self.config.known_threshold:
                count = len(dq)
                dq.clear()
                self._cooldown_until[key] = (
                    mono + self.config.known_cooldown_minutes * 60.0
                )
                return True, "known_threshold", count
            return False, "known_below_threshold", len(dq)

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

        emoji = "🚨" if safe_level == "CRITICAL" else "⚠️"
        header_lines = [f"{emoji} <b>{safe_level}</b> em <code>{safe_app}</code>"]
        header_lines.append(f"🖥️ Host: <code>{safe_host}</code>")
        if svc and svc != app_name:
            header_lines.append(f"🧩 Serviço: <code>{safe_svc}</code>")
        if container_name and container_name not in {app_name, svc}:
            header_lines.append(f"🐳 Container: <code>{safe_container}</code>")
        if count > 1 or reason in {"known_threshold", "rule_threshold"}:
            header_lines.append(f"🔁 Recorrência: {count}x na janela")

        header = "\n".join(header_lines)
        footer = f"🔖 {safe_fp} | svc:{safe_svc} | host:{safe_host}"

        ai_section = ""
        if ai_summary:
            clean_ai = html.escape(
                sanitize_sensitive_data(ai_summary.strip()), quote=False
            )
            clean_ai = truncate_escaped_html(clean_ai, 900)
            ai_section = f"\n\n🤖 <b>Triagem IA:</b>\n{clean_ai}"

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

    def _send_telegram(self, text: str) -> bool:
        if not self.telegram_enabled:
            return False
        url = f"https://api.telegram.org/bot{self.config.telegram_token}/sendMessage"
        try:
            resp = requests.post(
                url,
                json={
                    "chat_id": self.config.telegram_chat_id,
                    "text": text,
                    "parse_mode": "HTML",
                },
                timeout=10,
            )
            if resp.status_code >= 400:
                _stderr(f"Telegram retornou HTTP {resp.status_code}: {resp.text[:200]}")
                return False
            return True
        except Exception as exc:
            _stderr(f"Falha ao enviar alerta para o Telegram: {exc}")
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
    ) -> None:
        host = (host_name or self.config.host_name or "VPS").strip()
        key = (host, app_name, service_name, fingerprint)
        with self._lock:
            ai_summary = self._ai_summaries.get(key)
        if ai_summary is None:
            ai_summary = self.storage.get_error_ai_summary(
                fingerprint, app_name, service_name=service_name, host_name=host
            )
            if ai_summary:
                with self._lock:
                    self._ai_summaries[key] = ai_summary
        if ai_summary is None and self.is_ai_allowed_for_app(app_name, service_name):
            ai_summary = self.ai_provider.triage_error(app_name, level, sanitized_body)
            if ai_summary:
                ai_summary = sanitize_sensitive_data(ai_summary)
                with self._lock:
                    self._ai_summaries[key] = ai_summary
                self.storage.update_error_ai_summary(
                    fingerprint, app_name, ai_summary, service_name=service_name, host_name=host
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
        if self._send_telegram(msg) and self.metrics is not None:
            self.metrics.record_alert(app_name, level, reason, service=service_name, host=host)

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
    ) -> bool:
        if not self.telegram_enabled:
            return False

        host = (host_name or self.config.host_name or "VPS").strip()
        svc = (service_name or app_name).strip()
        should_send, reason, count = self.should_alert(
            app_name=app_name,
            fingerprint=fingerprint,
            level=level,
            now_mono=now_mono,
            now_utc=now_utc,
            service_name=svc,
            host_name=host,
        )
        if not should_send:
            return False

        sanitized_body = sanitize_sensitive_data(raw_message)
        if not self.async_dispatch:
            self._dispatch(
                app_name=app_name,
                service_name=svc,
                container_name=container_name,
                fingerprint=fingerprint,
                level=level,
                sanitized_body=sanitized_body,
                reason=reason,
                count=count,
                host_name=host,
            )
            return True

        if not self._dispatch_semaphore.acquire(blocking=False):
            _stderr(f"Fila de envio cheia; alerta descartado ({fingerprint})")
            return False

        def _worker():
            try:
                self._dispatch(
                    app_name=app_name,
                    service_name=svc,
                    container_name=container_name,
                    fingerprint=fingerprint,
                    level=level,
                    sanitized_body=sanitized_body,
                    reason=reason,
                    count=count,
                    host_name=host,
                )
            except Exception as exc:
                _stderr(f"Erro no worker de alerta ({fingerprint}): {exc}")
            finally:
                self._dispatch_semaphore.release()

        try:
            threading.Thread(
                target=_worker,
                daemon=True,
                name=f"alert-{fingerprint}",
            ).start()
            return True
        except Exception as exc:
            self._dispatch_semaphore.release()
            _stderr(f"Falha ao iniciar thread de alerta ({fingerprint}): {exc}")
            return False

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

        header_lines = [f"<b>{safe_title}</b> em <code>{safe_app}</code>"]
        header_lines.append(f"🖥️ Host: <code>{safe_host}</code>")
        if svc and svc != app_name:
            header_lines.append(f"🧩 Serviço: <code>{safe_svc}</code>")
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
            ai_section = f"\n\n🤖 <b>Triagem IA:</b>\n{clean_ai}"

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
    ) -> None:
        host = (host_name or self.config.host_name or "VPS").strip()
        key = (host, app_name, service_name, fingerprint)
        with self._lock:
            ai_summary = self._ai_summaries.get(key)
        if ai_summary is None:
            ai_summary = self.storage.get_error_ai_summary(
                fingerprint, app_name, service_name=service_name, host_name=host
            )
            if ai_summary:
                with self._lock:
                    self._ai_summaries[key] = ai_summary
        if ai_summary is None and self.is_ai_allowed_for_app(app_name, service_name):
            ai_summary = self.ai_provider.analyze_anomaly(
                app_name, service_name, anomaly_type, sanitized_body
            )
            if ai_summary:
                ai_summary = sanitize_sensitive_data(ai_summary)
                with self._lock:
                    self._ai_summaries[key] = ai_summary
                self.storage.update_error_ai_summary(
                    fingerprint, app_name, ai_summary, service_name=service_name, host_name=host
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
        if self._send_telegram(msg) and self.metrics is not None:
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

        if not self.telegram_enabled or not fingerprint:
            return False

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

        if not self.async_dispatch:
            self._dispatch_anomaly(
                app_name=app_name,
                service_name=svc,
                container_name=container_name,
                anomaly_type=anomaly_type,
                title=title,
                fingerprint=fingerprint,
                level=level,
                sanitized_body=sanitized_body,
                host_name=host,
            )
            return True

        if not self._dispatch_semaphore.acquire(blocking=False):
            _stderr(f"Fila de envio cheia; anomalia descartada ({fingerprint})")
            return False

        def _worker():
            try:
                self._dispatch_anomaly(
                    app_name=app_name,
                    service_name=svc,
                    container_name=container_name,
                    anomaly_type=anomaly_type,
                    title=title,
                    fingerprint=fingerprint,
                    level=level,
                    sanitized_body=sanitized_body,
                    host_name=host,
                )
            except Exception as exc:
                _stderr(f"Erro no worker de anomalia ({fingerprint}): {exc}")
            finally:
                self._dispatch_semaphore.release()

        try:
            threading.Thread(
                target=_worker,
                daemon=True,
                name=f"anom-{fingerprint}",
            ).start()
            return True
        except Exception as exc:
            self._dispatch_semaphore.release()
            _stderr(f"Falha ao iniciar thread de anomalia ({fingerprint}): {exc}")
            return False
