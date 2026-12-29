import html
import math
import re
import sys
import threading
from typing import Callable, Optional, Tuple

import requests

from monitor.ai_provider import AIProvider
from monitor.alert_engine import (
    TELEGRAM_MAX_429_RETRIES,
    TELEGRAM_MAX_LEN,
    extract_telegram_retry_after,
    truncate_escaped_html,
)
from monitor.config import MonitorConfig
from monitor.i18n import is_english
from monitor.metrics import MonitorMetrics
from monitor.storage import MonitorStorage

_FP_RE = re.compile(r"\bfp:([0-9a-fA-F]{6,32})\b")
_SVC_RE = re.compile(r"\bsvc:([^\s|]+)")
_HOST_RE = re.compile(r"\bhost:([^\s|]+)")


def _stderr(msg: str) -> None:
    try:
        sys.stderr.write(f"[TelegramBot] {msg}\n")
    except Exception:
        pass


def extract_alert_metadata(reply_text: Optional[str]) -> Optional[Tuple[str, str]]:
    if not reply_text:
        return None
    fp_match = _FP_RE.search(reply_text)
    svc_match = _SVC_RE.search(reply_text)
    if not fp_match or not svc_match:
        return None
    return f"fp:{fp_match.group(1)}", svc_match.group(1).strip()


def extract_alert_host(reply_text: Optional[str]) -> str:
    if not reply_text:
        return ""
    host_match = _HOST_RE.search(reply_text)
    return host_match.group(1).strip() if host_match else ""


class TelegramBot:
    """Single Telegram polling listener for alert replies, commands, and NL queries."""

    def __init__(
        self,
        config: MonitorConfig,
        storage: MonitorStorage,
        ai_provider: AIProvider,
        get_monitored_count: Optional[Callable[[], int]] = None,
        get_recent_anomalies: Optional[Callable[[], list]] = None,
        get_hosts_status: Optional[Callable[[], list]] = None,
        metrics: Optional[MonitorMetrics] = None,
    ):
        self.config = config
        self.storage = storage
        self.ai_provider = ai_provider
        self.get_monitored_count = get_monitored_count or (lambda: 0)
        self.get_recent_anomalies = get_recent_anomalies or (lambda: [])
        self.get_hosts_status = get_hosts_status or (lambda: [])
        self.metrics = metrics

        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._offset: Optional[int] = None
        self._poll_session = requests.Session()
        self._reply_session = requests.Session()

    @property
    def enabled(self) -> bool:
        return bool(
            self.config.telegram_token
            and (self.config.telegram_chat_id or self.config.telegram_noise_chat_id)
        )

    def start(self) -> None:
        if not self.enabled or self._thread is not None:
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._poll_loop,
            daemon=True,
            name="telegram-bot-poller",
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
        for sess in (self._poll_session, self._reply_session):
            try:
                sess.close()
            except Exception:
                pass

    def _is_authorized(self, message: dict) -> bool:
        chat = message.get("chat") or {}
        chat_id = str(chat.get("id", "")).strip()
        allowed_chats = {
            c.strip()
            for c in (self.config.telegram_chat_id, self.config.telegram_noise_chat_id)
            if c and c.strip()
        }
        if not chat_id or chat_id not in allowed_chats:
            return False
        if self.config.telegram_allowed_user_ids:
            sender = message.get("from") or {}
            sender_id = str(sender.get("id", ""))
            if sender_id not in self.config.telegram_allowed_user_ids:
                return False
        return True

    def _poll_loop(self) -> None:
        url = f"https://api.telegram.org/bot{self.config.telegram_token}/getUpdates"
        while not self._stop_event.is_set():
            params = {"timeout": 20, "allowed_updates": ["message"]}
            if self._offset is not None:
                params["offset"] = self._offset
            try:
                resp = self._poll_session.get(url, params=params, timeout=25)
                if resp.status_code == 429:
                    delay = extract_telegram_retry_after(resp)
                    _stderr(f"getUpdates retornou HTTP 429; aguardando {delay:.1f}s")
                    if self.metrics is not None:
                        self.metrics.record_telegram_error("get_updates", "http_429")
                    self._stop_event.wait(delay)
                    continue
                if resp.status_code != 200:
                    _stderr(f"getUpdates retornou HTTP {resp.status_code}")
                    if self.metrics is not None:
                        err_reason = "http_5xx" if resp.status_code >= 500 else "http_4xx"
                        self.metrics.record_telegram_error("get_updates", err_reason)
                    self._stop_event.wait(3.0)
                    continue
                payload = resp.json()
                for update in payload.get("result", []):
                    uid = update.get("update_id")
                    if isinstance(uid, int):
                        self._offset = uid + 1
                    msg = update.get("message")
                    if isinstance(msg, dict):
                        self.handle_incoming_message(msg)
            except Exception as exc:
                if not self._stop_event.is_set():
                    _stderr(f"Erro no polling Telegram: {exc}")
                    if self.metrics is not None:
                        self.metrics.record_telegram_error("get_updates", "exception")
                    self._stop_event.wait(3.0)

    def handle_incoming_message(self, message: dict) -> Optional[str]:
        reply = self.process_message(message)
        if reply:
            chat_id = (message.get("chat") or {}).get("id")
            msg_id = message.get("message_id")
            if chat_id is not None:
                self._send_reply(str(chat_id), reply, reply_to_message_id=msg_id)
        return reply

    def process_message(self, message: dict) -> Optional[str]:
        if not self._is_authorized(message):
            return None

        text = str(message.get("text") or "").strip()
        if not text:
            return None

        reply_to = message.get("reply_to_message")
        if isinstance(reply_to, dict):
            meta = extract_alert_metadata(reply_to.get("text"))
            if meta is not None:
                fp, app_name = meta
                alert_raw = str(reply_to.get("text") or "")
                return self._handle_alert_reply(
                    alert_text=alert_raw,
                    user_reply=text,
                    fingerprint=fp,
                    app_name=app_name,
                    host_name=extract_alert_host(alert_raw),
                )

        if text.startswith("/"):
            return self._handle_command(text)

        if not self.config.telegram_nl_enabled:
            return None

        snapshot = self.storage.build_nl_context_snapshot(hours=24)
        answer = self.ai_provider.answer_stats_question(text, snapshot)
        if not answer:
            if is_english(self.config.language):
                return "Could not reach AI right now. Use /status, /errors or /slow."
            return "Não consegui consultar a IA no momento. Use /status, /erros ou /lentos."
        return html.escape(answer, quote=False)

    def _handle_alert_reply(
        self,
        alert_text: str,
        user_reply: str,
        fingerprint: str,
        app_name: str,
        host_name: str = "",
    ) -> str:
        en = is_english(self.config.language)
        parsed = self.ai_provider.parse_rule_command(alert_text, user_reply)
        if parsed is None:
            if en:
                return (
                    "Could not interpret the command to create/remove a rule. "
                    "Try something like: 'ignore this error', 'snooze for 7 days', "
                    "'alert on 10x in 10 min' or 'resume alerts'."
                )
            return (
                "Não consegui interpretar o comando para criar/remover a regra. "
                "Tente algo como: 'ignora esse erro', 'silencia por 7 dias', "
                "'avisa se der 10x em 10 min' ou 'volta a avisar'."
            )

        action = parsed["action"]
        scope = parsed["scope"]
        target_fp = "*" if parsed.get("apply_to_all_errors") else fingerprint
        if scope == "host_service" and not host_name:
            scope = "service"

        if scope == "global":
            target_svc = "global"
            target_host = "*"
        elif scope == "service":
            target_svc = app_name
            target_host = "*"
        else:
            target_svc = app_name
            target_host = host_name

        scope_label = (
            f"{target_host} / {target_svc}"
            if scope == "host_service"
            else target_svc
        )

        if action == "remove":
            deleted = self.storage.delete_rule(
                scope, target_svc, target_fp, host_name=target_host
            )
            if deleted:
                if en:
                    return (
                        f"✅ Rule removed for <code>{html.escape(target_fp)}</code> "
                        f"({html.escape(scope_label)})."
                    )
                return (
                    f"✅ Regra removida para <code>{html.escape(target_fp)}</code> "
                    f"({html.escape(scope_label)})."
                )
            if en:
                return (
                    f"ℹ️ No active rule found for <code>{html.escape(target_fp)}</code> "
                    f"({html.escape(scope_label)})."
                )
            return (
                f"ℹ️ Nenhuma regra ativa encontrada para <code>{html.escape(target_fp)}</code> "
                f"({html.escape(scope_label)})."
            )

        self.storage.upsert_rule(
            scope=scope,
            service_name=target_svc,
            fingerprint=target_fp,
            action=action,
            threshold=parsed.get("threshold"),
            window_minutes=parsed.get("window_minutes"),
            cooldown_minutes=parsed.get("cooldown_minutes"),
            expires_at=parsed.get("expires_at"),
            reason=parsed.get("reason"),
            host_name=target_host,
        )

        extra = ""
        if action == "snooze" and parsed.get("expires_at"):
            until_word = "until" if en else "até"
            extra = f" {until_word} {parsed['expires_at']}"
        elif action == "threshold":
            in_word = "in" if en else "em"
            extra = f" ({parsed['threshold']}x {in_word} {parsed['window_minutes']}m, cooldown {parsed['cooldown_minutes']}m)"

        if en:
            return (
                f"✅ Rule <b>{html.escape(action)}</b> applied on "
                f"<code>{html.escape(scope_label)}</code> for "
                f"<code>{html.escape(target_fp)}</code>{html.escape(extra)}."
            )
        return (
            f"✅ Regra <b>{html.escape(action)}</b> aplicada em "
            f"<code>{html.escape(scope_label)}</code> para "
            f"<code>{html.escape(target_fp)}</code>{html.escape(extra)}."
        )

    def _handle_threshold_command(self, arg: Optional[str]) -> str:
        en = is_english(self.config.language)
        if not arg:
            eff_global = self.storage.get_effective_rule("global", "*")
            err_th = (
                int(eff_global["threshold"])
                if eff_global and eff_global.get("action") == "threshold" and eff_global.get("threshold")
                else self.config.error_threshold
            )
            err_win = (
                int(eff_global["window_minutes"])
                if eff_global and eff_global.get("action") == "threshold" and eff_global.get("window_minutes")
                else self.config.error_window_minutes
            )
            err_cd = (
                int(eff_global["cooldown_minutes"])
                if eff_global and eff_global.get("action") == "threshold" and eff_global.get("cooldown_minutes") is not None
                else self.config.error_cooldown_minutes
            )
            crit_th = max(1, math.ceil(err_th * self.config.critical_threshold_ratio))
            if en:
                lines = [
                    "🎚️ <b>Current Thresholds</b>",
                    f"• <b>Global ERROR:</b> {err_th}x in {err_win}m (cooldown {err_cd}m)",
                    f"• <b>CRITICAL ({int(self.config.critical_threshold_ratio * 100)}%):</b> {crit_th}x in {err_win}m (cooldown {self.config.critical_cooldown_minutes}m)",
                    f"• <b>Anti-storm:</b> service={self.config.service_rate_limit}/{self.config.service_rate_window_minutes}m | global={self.config.global_rate_limit}/{self.config.global_rate_window_minutes}m",
                ]
            else:
                lines = [
                    "🎚️ <b>Thresholds Atuais</b>",
                    f"• <b>Global ERROR:</b> {err_th}x em {err_win}m (cooldown {err_cd}m)",
                    f"• <b>CRITICAL ({int(self.config.critical_threshold_ratio * 100)}%):</b> {crit_th}x em {err_win}m (cooldown {self.config.critical_cooldown_minutes}m)",
                    f"• <b>Anti-tempestade:</b> serviço={self.config.service_rate_limit}/{self.config.service_rate_window_minutes}m | global={self.config.global_rate_limit}/{self.config.global_rate_window_minutes}m",
                ]
            th_rules = [
                r for r in self.storage.list_active_rules() if r.get("action") == "threshold"
            ]
            if th_rules:
                lines.append("\n<b>Active overrides:</b>" if en else "\n<b>Overrides ativos:</b>")
                for r in th_rules[:10]:
                    all_lbl = "[all errors]" if en else "[todos os erros]"
                    fp_lbl = all_lbl if r["fingerprint"] == "*" else r["fingerprint"]
                    lines.append(
                        f"• <code>{html.escape(r['service_name'])}</code> "
                        f"<code>{html.escape(fp_lbl)}</code>: "
                        f"{r['threshold']}x/{r['window_minutes']}m (cd {r['cooldown_minutes']}m)"
                    )
            if en:
                lines.append(
                    "\nUsage: <code>/threshold [global|&lt;service&gt; [fp:...]] &lt;qty&gt; &lt;window_min&gt; [cooldown_min]</code>"
                    "\nReset: <code>/threshold reset global|&lt;service&gt; [fp:...]</code>"
                )
            else:
                lines.append(
                    "\nUso: <code>/threshold [global|&lt;serviço&gt; [fp:...]] &lt;qtd&gt; &lt;janela_min&gt; [cooldown_min]</code>"
                    "\nReset: <code>/threshold reset global|&lt;serviço&gt; [fp:...]</code>"
                )
            return "\n".join(lines)

        tokens = arg.split()
        if tokens[0].lower() == "reset":
            if len(tokens) < 2:
                return (
                    "Usage: <code>/threshold reset global|&lt;service&gt; [fp:...]</code>"
                    if en
                    else "Uso: <code>/threshold reset global|&lt;serviço&gt; [fp:...]</code>"
                )
            target = tokens[1]
            fp_arg = tokens[2] if len(tokens) >= 3 else "*"
            if target.lower() == "global":
                deleted = self.storage.delete_rule("global", "global", fp_arg)
                label = "global"
            else:
                deleted = self.storage.delete_rule("service", target, fp_arg)
                label = target
            if deleted:
                return (
                    f"✅ Threshold removed for <code>{html.escape(label)}</code> (<code>{html.escape(fp_arg)}</code>)."
                    if en
                    else f"✅ Threshold removido para <code>{html.escape(label)}</code> (<code>{html.escape(fp_arg)}</code>)."
                )
            return (
                f"ℹ️ No threshold found for <code>{html.escape(label)}</code> (<code>{html.escape(fp_arg)}</code>)."
                if en
                else f"ℹ️ Nenhum threshold encontrado para <code>{html.escape(label)}</code> (<code>{html.escape(fp_arg)}</code>)."
            )

        if len(tokens) < 3:
            if en:
                return (
                    "Invalid format. Use:\n"
                    "• <code>/threshold global &lt;qty&gt; &lt;window_min&gt; [cooldown_min]</code>\n"
                    "• <code>/threshold &lt;service&gt; &lt;qty&gt; &lt;window_min&gt; [cooldown_min]</code>\n"
                    "• <code>/threshold &lt;service&gt; &lt;fp:...&gt; &lt;qty&gt; &lt;window_min&gt; [cooldown_min]</code>"
                )
            return (
                "Formato inválido. Use:\n"
                "• <code>/threshold global &lt;qtd&gt; &lt;janela_min&gt; [cooldown_min]</code>\n"
                "• <code>/threshold &lt;serviço&gt; &lt;qtd&gt; &lt;janela_min&gt; [cooldown_min]</code>\n"
                "• <code>/threshold &lt;serviço&gt; &lt;fp:...&gt; &lt;qtd&gt; &lt;janela_min&gt; [cooldown_min]</code>"
            )

        target = tokens[0]
        idx = 1
        fp_arg = "*"
        if len(tokens) >= 4 and (tokens[1].startswith("fp:") or tokens[1] == "*"):
            fp_arg = tokens[1]
            idx = 2

        rest = tokens[idx:]
        if len(rest) < 2:
            return (
                "Provide <code>&lt;qty&gt; &lt;window_min&gt;</code> (and optionally <code>[cooldown_min]</code>)."
                if en
                else "Informe <code>&lt;qtd&gt; &lt;janela_min&gt;</code> (e opcionalmente <code>[cooldown_min]</code>)."
            )
        try:
            qty = int(rest[0])
            win_min = int(rest[1])
            cd_min = int(rest[2]) if len(rest) >= 3 else self.config.error_cooldown_minutes
        except ValueError:
            return (
                "Invalid numeric values in <code>/threshold</code>."
                if en
                else "Valores numéricos inválidos em <code>/threshold</code>."
            )

        if qty < 1 or win_min < 1 or cd_min < 0:
            return (
                "Use qty >= 1, window >= 1 and cooldown >= 0."
                if en
                else "Use qtd >= 1, janela >= 1 e cooldown >= 0."
            )

        if target.lower() == "global":
            scope = "global"
            svc_name = "global"
        else:
            scope = "service"
            svc_name = target

        self.storage.upsert_rule(
            scope=scope,
            service_name=svc_name,
            fingerprint=fp_arg,
            action="threshold",
            threshold=qty,
            window_minutes=win_min,
            cooldown_minutes=cd_min,
            reason="Updated via /threshold" if en else "Ajustado via /threshold",
        )
        crit_calc = max(1, math.ceil(qty * self.config.critical_threshold_ratio))
        if en:
            return (
                f"✅ Threshold updated on <code>{html.escape(svc_name)}</code> "
                f"(<code>{html.escape(fp_arg)}</code>): <b>{qty}x in {win_min}m</b> "
                f"(cooldown {cd_min}m | CRITICAL={crit_calc}x)."
            )
        return (
            f"✅ Threshold atualizado em <code>{html.escape(svc_name)}</code> "
            f"(<code>{html.escape(fp_arg)}</code>): <b>{qty}x em {win_min}m</b> "
            f"(cooldown {cd_min}m | CRITICAL={crit_calc}x)."
        )

    def _handle_command(self, text: str) -> str:
        en = is_english(self.config.language)
        parts = text.split(None, 1)
        cmd = parts[0].split("@", 1)[0].lower()
        arg = parts[1].strip() if len(parts) > 1 else None

        if cmd in {"/ajuda", "/help", "/start"}:
            if en:
                return (
                    "<b>CscTrackerMonitor — Commands</b>\n"
                    "• <code>/status</code> — last 24h summary\n"
                    "• <code>/errors [app]</code> (<code>/erros</code>) — top errors grouped by fingerprint\n"
                    "• <code>/slow [app]</code> (<code>/lentos</code>) — slowest HTTP endpoints\n"
                    "• <code>/http [app]</code> — HTTP status (2xx/4xx/5xx) and error endpoints\n"
                    "• <code>/anomalies [app]</code> (<code>/anomalias</code>) — recent behavioral anomalies\n"
                    "• <code>/rules</code> (<code>/regras</code>) — active suppression/threshold rules\n"
                    "• <code>/threshold</code> — inspect or adjust global/service/fp thresholds\n"
                    "• <b>Reply</b> to any alert — create or remove a rule via natural language\n"
                    "• Free-text question in group — answers from SQLite summary + AI"
                )
            return (
                "<b>CscTrackerMonitor — Comandos</b>\n"
                "• <code>/status</code> — resumo das últimas 24h\n"
                "• <code>/erros [app]</code> — top erros agrupados por fingerprint\n"
                "• <code>/lentos [app]</code> — endpoints HTTP com maior latência\n"
                "• <code>/http [app]</code> — status HTTP (2xx/4xx/5xx) e endpoints com erro\n"
                "• <code>/anomalias [app]</code> — anomalias comportamentais recentes\n"
                "• <code>/regras</code> — regras ativas de supressão/threshold\n"
                "• <code>/threshold</code> — consulta ou ajusta threshold global/serviço/fp\n"
                "• <b>Reply</b> em um alerta — cria ou remove regra via linguagem natural\n"
                "• Pergunta livre no grupo — responde usando resumo do SQLite + IA"
            )

        if cmd == "/threshold":
            return self._handle_threshold_command(arg)

        if cmd == "/status":
            hosts = self.get_hosts_status() or []
            multi_host = len(hosts) > 1
            summary = self.storage.get_status_summary(hours=24)
            rules = self.storage.list_active_rules()
            levels = summary["levels"]
            if en:
                lines = [
                    "📊 <b>Status (last 24h)</b>",
                    f"🐳 Monitored containers: <b>{self.get_monitored_count()}</b> | Active rules: <b>{len(rules)}</b>",
                    f"📝 Logs: ERROR={levels.get('ERROR', 0)} | CRITICAL={levels.get('CRITICAL', 0)} | WARN={levels.get('WARNING', 0)} | INFO={levels.get('INFO', 0)}",
                ]
            else:
                lines = [
                    "📊 <b>Status (últimas 24h)</b>",
                    f"🐳 Containers monitorados: <b>{self.get_monitored_count()}</b> | Regras ativas: <b>{len(rules)}</b>",
                    f"📝 Logs: ERROR={levels.get('ERROR', 0)} | CRITICAL={levels.get('CRITICAL', 0)} | WARN={levels.get('WARNING', 0)} | INFO={levels.get('INFO', 0)}",
                ]
            if hosts:
                hosts_txt = ", ".join(
                    f"{h['host_name']}={'UP' if h['online'] else 'DOWN'}({h['monitored_containers']})"
                    for h in hosts
                )
                lines.append(f"🖥️ Hosts: <code>{html.escape(hosts_txt)}</code>")
            http_sum = summary.get("http_status") or {}
            if http_sum.get("total_requests", 0) > 0:
                cls = http_sum.get("classes") or {}
                lines.append(
                    f"🌐 HTTP ({http_sum['total_requests']} reqs): "
                    f"2xx={cls.get('2xx', 0)} | 3xx={cls.get('3xx', 0)} | "
                    f"4xx={cls.get('4xx', 0)} | 5xx={cls.get('5xx', 0)}"
                )
            if summary["top_apps"]:
                lines.append("\n<b>Top Apps / Services:</b>" if en else "\n<b>Top Apps / Serviços:</b>")
                err_word = "errors" if en else "erros"
                for app_row in summary["top_apps"][:5]:
                    svc = app_row.get("service_name") or ""
                    label = (
                        f"{app_row['app_name']} ({svc})"
                        if svc and svc != app_row["app_name"]
                        else app_row["app_name"]
                    )
                    h_row = app_row.get("host_name") or ""
                    if multi_host and h_row:
                        label = f"[{h_row}] {label}"
                    lines.append(
                        f"• <code>{html.escape(label)}</code>: "
                        f"{app_row['errors']} {err_word} / {app_row['total']} logs"
                    )
            if summary["docker_events"]:
                ev_str = ", ".join(
                    f"{e['event_type']}={e['total']}" for e in summary["docker_events"]
                )
                ev_title = "Docker Events" if en else "Eventos Docker"
                lines.append(f"\n⚙️ {ev_title}: <code>{html.escape(ev_str)}</code>")
            return "\n".join(lines)

        if cmd in {"/erros", "/errors"}:
            multi_host = len(self.get_hosts_status() or []) > 1
            rows = self.storage.get_top_errors(hours=24, match_any=arg, limit=8)
            if not rows:
                if en:
                    suffix = f" for <code>{html.escape(arg)}</code>" if arg else ""
                    return f"✅ No errors recorded in the last 24h{suffix}."
                suffix = f" para <code>{html.escape(arg)}</code>" if arg else ""
                return f"✅ Nenhum erro registrado nas últimas 24h{suffix}."
            lines = ["🚨 <b>Top Errors (last 24h)</b>" if en else "🚨 <b>Top Erros (últimas 24h)</b>"]
            for row in rows:
                sample = (row["last_sample"] or "").splitlines()[0][:90]
                svc = row.get("service_name") or ""
                label = (
                    f"{row['app_name']} ({svc})"
                    if svc and svc != row["app_name"]
                    else row["app_name"]
                )
                h_row = row.get("host_name") or ""
                if multi_host and h_row:
                    label = f"[{h_row}] {label}"
                lines.append(
                    f"• <b>{row['count']}x</b> [{html.escape(row['level'])}] "
                    f"<code>{html.escape(label)}</code> "
                    f"<code>{html.escape(row['fingerprint'])}</code>\n"
                    f"  <i>{html.escape(sample)}</i>"
                )
            return "\n".join(lines)

        if cmd in {"/lentos", "/slow"}:
            multi_host = len(self.get_hosts_status() or []) > 1
            rows = self.storage.get_slowest_endpoints(hours=24, match_any=arg, limit=8)
            if not rows:
                if en:
                    suffix = f" for <code>{html.escape(arg)}</code>" if arg else ""
                    return f"ℹ️ No HTTP metrics in the last 24h{suffix}."
                suffix = f" para <code>{html.escape(arg)}</code>" if arg else ""
                return f"ℹ️ Sem métricas HTTP nas últimas 24h{suffix}."
            lines = [
                "🐢 <b>Slowest Endpoints (last 24h)</b>"
                if en
                else "🐢 <b>Endpoints Mais Lentos (últimas 24h)</b>"
            ]
            for row in rows:
                svc = row.get("service_name") or ""
                label = (
                    f"{row['app_name']} ({svc})"
                    if svc and svc != row["app_name"]
                    else row["app_name"]
                )
                h_row = row.get("host_name") or ""
                if multi_host and h_row:
                    label = f"[{h_row}] {label}"
                lines.append(
                    f"• <code>{html.escape(label)}</code> "
                    f"<b>{html.escape(row['method'])} {html.escape(row['path'])}</b>\n"
                    f"  avg=<code>{row['avg_seconds']:.3f}s</code> | "
                    f"max=<code>{row['max_seconds']:.3f}s</code> | "
                    f"reqs={row['total_requests']} | 5xx={row['err_5xx']} | 4xx={row.get('err_4xx', 0)}"
                )
            return "\n".join(lines)

        if cmd in {"/regras", "/rules"}:
            rules = self.storage.list_active_rules()
            if not rules:
                return "ℹ️ No active rules at the moment." if en else "ℹ️ Nenhuma regra ativa no momento."
            lines = ["🛡️ <b>Active Rules</b>" if en else "🛡️ <b>Regras Ativas</b>"]
            for r in rules[:15]:
                detail = ""
                if r["action"] == "snooze" and r.get("expires_at"):
                    until_word = "until" if en else "até"
                    detail = f" {until_word} {r['expires_at']}"
                elif r["action"] == "threshold":
                    detail = f" ({r['threshold']}x/{r['window_minutes']}m)"
                r_host = r.get("host_name") or "*"
                target_label = (
                    f"[{r_host}] {r['service_name']}"
                    if r.get("scope") == "host_service" and r_host not in {"*", ""}
                    else r["service_name"]
                )
                all_fp_lbl = "[all:*]" if en else "[todos:*]"
                r_fp = all_fp_lbl if r["fingerprint"] == "*" else r["fingerprint"]
                lines.append(
                    f"• <b>{html.escape(r['action'])}</b> "
                    f"<code>{html.escape(target_label)}</code> "
                    f"<code>{html.escape(r_fp)}</code>{html.escape(detail)}"
                )
            return "\n".join(lines)

        if cmd in {"/anomalias", "/anomalies"}:
            multi_host = len(self.get_hosts_status() or []) > 1
            anomalies = self.get_recent_anomalies() or []
            if arg:
                needle = arg.strip().lower()
                anomalies = [
                    a
                    for a in anomalies
                    if str(a.get("app_name", "")).lower() == needle
                    or str(a.get("service_name", "")).lower() == needle
                    or str(a.get("host_name", "")).lower() == needle
                ]
            if not anomalies:
                if en:
                    suffix = f" for <code>{html.escape(arg)}</code>" if arg else ""
                    return f"✅ No anomalies detected since last boot{suffix}."
                suffix = f" para <code>{html.escape(arg)}</code>" if arg else ""
                return f"✅ Nenhuma anomalia detectada desde o último boot{suffix}."
            lines = ["📈 <b>Recent Anomalies</b>" if en else "📈 <b>Anomalias Recentes</b>"]
            for a in anomalies[:10]:
                app_n = str(a.get("app_name") or "")
                svc_n = str(a.get("service_name") or "")
                h_n = str(a.get("host_name") or "")
                label = f"{app_n} ({svc_n})" if svc_n and svc_n != app_n else app_n
                if multi_host and h_n:
                    label = f"[{h_n}] {label}"
                lines.append(
                    f"• <b>[{html.escape(str(a.get('type', '')))}]</b> "
                    f"<code>{html.escape(label)}</code> "
                    f"<code>{html.escape(str(a.get('fingerprint', '')))}</code>\n"
                    f"  <i>{html.escape(str(a.get('summary', ''))[:140])}</i>"
                )
            return "\n".join(lines)

        if cmd == "/http":
            multi_host = len(self.get_hosts_status() or []) > 1
            http_sum = self.storage.get_http_status_summary(hours=24, match_any=arg)
            total_reqs = http_sum.get("total_requests", 0)
            if total_reqs == 0:
                if en:
                    suffix = f" for <code>{html.escape(arg)}</code>" if arg else ""
                    return f"ℹ️ No HTTP metrics in the last 24h{suffix}."
                suffix = f" para <code>{html.escape(arg)}</code>" if arg else ""
                return f"ℹ️ Sem métricas HTTP nas últimas 24h{suffix}."
            cls = http_sum.get("classes") or {}
            codes = http_sum.get("codes") or {}
            header_suffix = f" ({html.escape(arg)})" if arg else ""
            if en:
                lines = [
                    f"🌐 <b>HTTP Status (last 24h){header_suffix}</b>",
                    f"Total: <b>{total_reqs}</b> | 2xx={cls.get('2xx', 0)} | "
                    f"3xx={cls.get('3xx', 0)} | 4xx={cls.get('4xx', 0)} | 5xx={cls.get('5xx', 0)}",
                ]
            else:
                lines = [
                    f"🌐 <b>Status HTTP (últimas 24h){header_suffix}</b>",
                    f"Total: <b>{total_reqs}</b> | 2xx={cls.get('2xx', 0)} | "
                    f"3xx={cls.get('3xx', 0)} | 4xx={cls.get('4xx', 0)} | 5xx={cls.get('5xx', 0)}",
                ]
            if codes:
                top_codes = ", ".join(
                    f"{k}: {v}" for k, v in list(codes.items())[:8]
                )
                codes_lbl = "Codes" if en else "Códigos"
                lines.append(f"{codes_lbl}: <code>{html.escape(top_codes)}</code>")
            err_eps = self.storage.get_http_error_endpoints(
                hours=24, match_any=arg, limit=8
            )
            if err_eps:
                lines.append(
                    "\n<b>Top Endpoints with Errors (4xx/5xx):</b>"
                    if en
                    else "\n<b>Top Endpoints com Erros (4xx/5xx):</b>"
                )
                for ep in err_eps:
                    svc = ep.get("service_name") or ""
                    label = (
                        f"{ep['app_name']} ({svc})"
                        if svc and svc != ep["app_name"]
                        else ep["app_name"]
                    )
                    h_ep = ep.get("host_name") or ""
                    if multi_host and h_ep:
                        label = f"[{h_ep}] {label}"
                    ep_codes = ", ".join(
                        f"{k}:{v}" for k, v in list((ep.get("codes") or {}).items())[:4]
                    )
                    codes_note = f" [{html.escape(ep_codes)}]" if ep_codes else ""
                    lines.append(
                        f"• <code>{html.escape(label)}</code> "
                        f"<b>{html.escape(ep['method'])} {html.escape(ep['path'])}</b>\n"
                        f"  5xx={ep['err_5xx']} | 4xx={ep['err_4xx']} | "
                        f"reqs={ep['total_requests']} | avg=<code>{ep['avg_seconds']:.3f}s</code>{codes_note}"
                    )
            else:
                lines.append(
                    "\n✅ No endpoints with 4xx/5xx errors in the last 24h."
                    if en
                    else "\n✅ Nenhum endpoint com erro 4xx/5xx nas últimas 24h."
                )
            return "\n".join(lines)

        if en:
            return "Unknown command. Use /help to see available commands."
        return "Comando não reconhecido. Use /ajuda para ver os comandos disponíveis."

    def _send_reply(
        self, chat_id: str, text: str, reply_to_message_id: Optional[int] = None
    ) -> None:
        safe_text = truncate_escaped_html(text, TELEGRAM_MAX_LEN)
        payload = {
            "chat_id": chat_id,
            "text": safe_text,
            "parse_mode": "HTML",
        }
        if reply_to_message_id is not None:
            payload["reply_to_message_id"] = reply_to_message_id
        url = f"https://api.telegram.org/bot{self.config.telegram_token}/sendMessage"
        max_attempts = 1 + TELEGRAM_MAX_429_RETRIES
        for attempt in range(1, max_attempts + 1):
            try:
                resp = self._reply_session.post(url, json=payload, timeout=10)
                if resp.status_code == 429:
                    if attempt < max_attempts:
                        delay = extract_telegram_retry_after(resp)
                        _stderr(
                            f"Resposta Telegram retornou HTTP 429; aguardando {delay:.1f}s "
                            f"(tentativa {attempt}/{max_attempts})"
                        )
                        if self._stop_event.wait(delay):
                            return
                        continue
                    _stderr(
                        f"Erro ao responder Telegram HTTP 429 após {max_attempts} tentativas"
                    )
                    if self.metrics is not None:
                        self.metrics.record_telegram_error("send_reply", "http_429")
                    return
                if resp.status_code >= 400:
                    _stderr(f"Erro ao responder Telegram HTTP {resp.status_code}")
                    if self.metrics is not None:
                        err_reason = "http_5xx" if resp.status_code >= 500 else "http_4xx"
                        self.metrics.record_telegram_error("send_reply", err_reason)
                return
            except Exception as exc:
                _stderr(f"Falha ao enviar resposta Telegram: {exc}")
                if self.metrics is not None:
                    self.metrics.record_telegram_error("send_reply", "exception")
                return
