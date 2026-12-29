from abc import ABC, abstractmethod
from datetime import datetime, timezone
import json
import re
import sys
from typing import Any, List, Optional, Tuple

import requests

from monitor.config import MonitorConfig
from monitor.i18n import is_english, normalize_language

PROMPT_VERSION = "v2"
CRITICAL_ANOMALY_TYPES = frozenset(
    {
        "http_5xx_spike",
        "http_volume_drop_severe",
        "http_volume_drop_severe_correlated",
        "crash_loop",
    }
)

_PY_FRAME_RE = re.compile(r'^\s*File\s+"([^"]+)",\s+line\s+\d+')
_JAVA_FRAME_RE = re.compile(r"^\s*at\s+(?:[\w.$@-]+/+)?([\w.$<>]+)\(")
_JAVA_CAUSED_BY_RE = re.compile(r"^\s*Caused by:\s*")
_JAVA_OMITTED_RE = re.compile(r"^\s*\.\.\.\s*\d+\s+(?:more|common frames omitted)\b")
_PY_EXC_CHAIN_RE = re.compile(
    r"^\s*(?:During handling of the above exception|The above exception was the direct cause)"
)
_PY_NOISE_PATH_MARKERS = (
    "site-packages",
    "dist-packages",
    "/usr/lib/python",
    "/usr/local/lib/python",
    "<frozen",
    "importlib",
    "/flask/",
    "/werkzeug/",
    "/jinja2/",
    "/click/",
    "/waitress/",
    "/gunicorn/",
    "/uvicorn/",
    "/starlette/",
    "/fastapi/",
    "/sqlalchemy/",
    "/urllib3/",
    "/requests/",
    "/httpx/",
    "/aiohttp/",
    "/django/",
    "/celery/",
    "/kombu/",
    "/asyncio/",
    "/concurrent/futures/",
    "/threading.py",
)
_PY_APP_PATH_MARKERS = (
    "/app/",
    "/src/",
    "/workspace/",
    "\\app\\",
    "\\src\\",
)
_JAVA_NOISE_PREFIXES = (
    "java.",
    "javax.",
    "jakarta.",
    "sun.",
    "com.sun.",
    "jdk.",
    "org.springframework.",
    "org.apache.",
    "org.hibernate.",
    "org.eclipse.",
    "org.jboss.",
    "io.netty.",
    "io.undertow.",
    "reactor.",
    "com.fasterxml.",
    "org.slf4j.",
    "ch.qos.logback.",
    "com.zaxxer.hikari.",
    "org.postgresql.",
    "com.mysql.",
    "net.bytebuddy.",
    "org.aspectj.",
    "kotlin.",
    "kotlinx.",
    "scala.",
)
_JAVA_APP_PREFIXES = ("com.csctracker.",)

_RULE_PROMPT_TEMPLATE = (
    "Você interpreta comandos de operador para regras de monitoramento de logs.\n"
    "DATA_ATUAL = {now_iso}\n"
    "Analise o alerta original e a resposta do usuário e retorne APENAS um JSON válido com:\n"
    '{{\n'
    '  "action": "ignore | threshold | snooze | remove",\n'
    '  "scope": "host_service | service | global",\n'
    '  "apply_to_all_errors": false,\n'
    '  "threshold": <int opcional >= 1 para action=threshold>,\n'
    '  "window_minutes": <int opcional >= 1 para action=threshold, padrão 1>,\n'
    '  "cooldown_minutes": <int opcional >= 0 para action=threshold, padrão 30>,\n'
    '  "expires_at": "<ISO-8601 UTC com Z obrigatório para action=snooze>",\n'
    '  "reason": "<motivo curto em português>"\n'
    "}}\n"
    "Use scope='host_service' por padrão para aplicar apenas no host e serviço do alerta; "
    "use scope='service' se o usuário pedir em todos os hosts para esse serviço; "
    "use scope='global' apenas se o usuário pedir explicitamente para todos os serviços. "
    "Mantenha apply_to_all_errors=false por padrão (apenas o fingerprint do alerta); "
    "use apply_to_all_errors=true apenas se o usuário pedir para TODOS os erros do serviço ou globais."
)

_TRIAGE_PROMPT = (
    "Você é um engenheiro SRE analisando um erro ou evento Docker em produção.\n"
    "Responda em português (PT-BR), em texto simples (sem Markdown), de forma ultra-enxuta (máximo ~180 tokens).\n"
    "Regras obrigatórias:\n"
    "- Baseie-se estritamente nos fatos literais do log/stacktrace e do cabeçalho operacional abaixo.\n"
    "- PROIBIDO inventar ou supor causas externas (mudança em API externa, queda de provedor, rede ou banco fora do ar) sem evidência literal no log ou na correlação simultânea do host.\n"
    "- Se o log mostrar apenas o sintoma sem provar a origem, declare a causa como incerta.\n"
    "- Não repita o stacktrace.\n"
    "Responda EXATAMENTE em 3 linhas curtas neste formato:\n"
    "O que é: <fato literal + arquivo/linha se presente>\n"
    "Causa: <causa confirmada no log/correlação, ou incerta sem evidência literal>\n"
    "Próximo passo: <1 verificação objetiva>"
)

_NL_QUERY_PROMPT = (
    "Você é o assistente de observabilidade do CscTrackerMonitor. "
    "Responda à pergunta do operador em português (PT-BR), de forma objetiva e curta, "
    "baseando-se exclusivamente nos dados reais do resumo abaixo. "
    "Se não houver dados suficientes no resumo, informe claramente. "
    "Use texto simples sem sintaxe Markdown (não use **, * ou #); para listas use hífen (-)."
)

_ANOMALY_PROMPT = (
    "Você é um engenheiro SRE analisando uma anomalia comportamental em produção.\n"
    "Responda em português (PT-BR), em texto simples (sem Markdown), de forma ultra-enxuta (máximo ~180 tokens).\n"
    "Regras obrigatórias:\n"
    "- Baseie-se estritamente nos dados da anomalia e no cabeçalho operacional abaixo.\n"
    "- PROIBIDO inventar causas externas ou não comprovadas sem evidência literal nos dados ou na correlação simultânea do host.\n"
    "- Se os dados mostrarem apenas o desvio sem comprovar a causa raiz, declare a causa como incerta.\n"
    "Responda EXATAMENTE em 3 linhas curtas neste formato:\n"
    "O que é: <desvio literal observado e magnitude>\n"
    "Causa: <causa confirmada pelos dados/correlação no host, ou incerta sem evidência>\n"
    "Próximo passo: <1 verificação objetiva>"
)

_RULE_PROMPT_TEMPLATE_EN = (
    "You parse operator replies into log monitoring alert rules.\n"
    "CURRENT_DATE = {now_iso}\n"
    "Analyze the original alert and the user reply and return ONLY valid JSON with:\n"
    '{{\n'
    '  "action": "ignore | threshold | snooze | remove",\n'
    '  "scope": "host_service | service | global",\n'
    '  "apply_to_all_errors": false,\n'
    '  "threshold": <optional int >= 1 for action=threshold>,\n'
    '  "window_minutes": <optional int >= 1 for action=threshold, default 1>,\n'
    '  "cooldown_minutes": <optional int >= 0 for action=threshold, default 30>,\n'
    '  "expires_at": "<ISO-8601 UTC with Z required for action=snooze>",\n'
    '  "reason": "<short reason in English>"\n'
    "}}\n"
    "Use scope='host_service' by default to apply only to the alert's host and service; "
    "use scope='service' if the user asks across all hosts for that service; "
    "use scope='global' only if the user explicitly asks for all services. "
    "Keep apply_to_all_errors=false by default (only the alert fingerprint); "
    "use apply_to_all_errors=true only if the user asks for ALL errors of the service or globally."
)

_TRIAGE_PROMPT_EN = (
    "You are an SRE engineer analyzing a production error or Docker event.\n"
    "Reply in English, in plain text (no Markdown), ultra-concisely (max ~180 tokens).\n"
    "Mandatory rules:\n"
    "- Rely strictly on the literal facts in the log/stacktrace and operational header below.\n"
    "- NEVER invent or guess external causes (external API changes, provider outage, network or DB down) without literal evidence in the log or simultaneous host correlation.\n"
    "- If the log only shows the symptom without proving the origin, state that the cause is uncertain.\n"
    "- Do not repeat the stacktrace.\n"
    "Reply in EXACTLY 3 short lines in this format:\n"
    "What: <literal fact + file/line if present>\n"
    "Cause: <cause confirmed in log/correlation, or uncertain without literal evidence>\n"
    "Next step: <1 objective check>"
)

_NL_QUERY_PROMPT_EN = (
    "You are the observability assistant for CscTrackerMonitor. "
    "Answer the operator's question in English, concisely and objectively, "
    "relying exclusively on the real summary data below. "
    "If there is not enough data in the summary, state that clearly. "
    "Use plain text without Markdown syntax (do not use **, * or #); use a hyphen (-) for lists."
)

_ANOMALY_PROMPT_EN = (
    "You are an SRE engineer analyzing a behavioral anomaly in production.\n"
    "Reply in English, in plain text (no Markdown), ultra-concisely (max ~180 tokens).\n"
    "Mandatory rules:\n"
    "- Rely strictly on the anomaly metrics and operational header below.\n"
    "- NEVER invent unproven or external causes without literal evidence in the metrics or simultaneous host correlation.\n"
    "- If the metrics only show the deviation without proving the root cause, state that the cause is uncertain.\n"
    "Reply in EXACTLY 3 short lines in this format:\n"
    "What: <literal observed deviation and magnitude>\n"
    "Cause: <cause confirmed by metrics/host correlation, or uncertain without evidence>\n"
    "Next step: <1 objective check>"
)


def _is_python_app_frame(file_path: str) -> bool:
    low = (file_path or "").strip().lower().replace("\\", "/")
    if not low:
        return False
    if any(marker in low for marker in _PY_NOISE_PATH_MARKERS):
        return False
    if any(marker.replace("\\", "/") in low for marker in _PY_APP_PATH_MARKERS):
        return True
    return True


def _is_java_app_frame(symbol: str) -> bool:
    sym = (symbol or "").strip()
    if not sym:
        return False
    if any(sym.startswith(prefix) for prefix in _JAVA_APP_PREFIXES):
        return True
    return not any(sym.startswith(prefix) for prefix in _JAVA_NOISE_PREFIXES)


def _truncate_preserving_tail(text: str, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    if max_chars <= 40:
        return text[:max_chars]
    tail_budget = min(400, max_chars // 3)
    head_budget = max_chars - tail_budget - 9
    return f"{text[:head_budget].rstrip()}\n[...]\n{text[-tail_budget:].lstrip()}"


def prune_stacktrace_for_ai(
    text: str,
    max_app_frames: int = 5,
    max_chars: int = 1800,
) -> str:
    """Prune framework frames while keeping exception, final message and last 3-5 app frames."""
    raw = str(text or "").strip()
    if not raw:
        return ""

    lines = [ln.rstrip() for ln in raw.splitlines() if ln.strip()]
    if not lines:
        return ""

    has_py = any(_PY_FRAME_RE.match(ln) for ln in lines) or any(
        "Traceback (most recent call last):" in ln for ln in lines
    )
    has_java = any(_JAVA_FRAME_RE.match(ln) for ln in lines)

    if not has_py and not has_java:
        return _truncate_preserving_tail("\n".join(lines), max_chars)

    max_frames = max(3, int(max_app_frames))

    if has_py:
        header_lines: List[str] = []
        all_frames: List[Tuple[bool, List[str]]] = []
        tail_lines: List[str] = []
        in_trace = False
        idx = 0
        while idx < len(lines):
            ln = lines[idx]
            if "Traceback (most recent call last):" in ln:
                in_trace = True
                idx += 1
                continue
            m = _PY_FRAME_RE.match(ln)
            if m:
                in_trace = True
                block = [ln.strip()]
                if idx + 1 < len(lines):
                    nxt = lines[idx + 1]
                    if (
                        nxt[:1].isspace()
                        and not _PY_FRAME_RE.match(nxt)
                        and not _PY_EXC_CHAIN_RE.match(nxt)
                        and "Traceback (most recent call last):" not in nxt
                    ):
                        block.append("  " + nxt.strip())
                        idx += 1
                all_frames.append((_is_python_app_frame(m.group(1)), block))
                idx += 1
                continue
            if not in_trace:
                if len(header_lines) < 2:
                    header_lines.append(ln.strip())
            elif not _PY_EXC_CHAIN_RE.match(ln):
                tail_lines.append(ln.strip())
            idx += 1

        app_frames = [blk for is_app, blk in all_frames if is_app]
        chosen = app_frames[-max_frames:] if app_frames else [blk for _, blk in all_frames[-4:]]
        out: List[str] = []
        out.extend(header_lines)
        for blk in chosen:
            out.extend(blk)
        if tail_lines:
            # Keep the final exception + message (up to last 3 non-frame tail lines)
            for tln in tail_lines[-3:]:
                if tln not in out:
                    out.append(tln)
        return _truncate_preserving_tail("\n".join(out), max_chars)

    # Java / JVM stacktrace: keep outer exception header, every Caused by header,
    # and up to max_frames application frames prioritizing the deepest cause.
    sections: List[Tuple[str, List[Tuple[bool, str]]]] = []
    pre_header: List[str] = []
    cur_header: Optional[str] = None
    cur_frames: List[Tuple[bool, str]] = []

    for ln in lines:
        if _JAVA_OMITTED_RE.match(ln):
            continue
        m = _JAVA_FRAME_RE.match(ln)
        if m:
            if cur_header is None:
                cur_header = pre_header.pop() if pre_header else ""
            cur_frames.append((_is_java_app_frame(m.group(1)), ln.strip()))
            continue
        if _JAVA_CAUSED_BY_RE.match(ln):
            if cur_header is not None or cur_frames:
                sections.append((cur_header or "", cur_frames))
            cur_header = ln.strip()
            cur_frames = []
            continue
        if cur_header is None and not cur_frames:
            if len(pre_header) < 2:
                pre_header.append(ln.strip())
        elif not cur_frames:
            cur_header = f"{cur_header}\n{ln.strip()}" if cur_header else ln.strip()
        else:
            sections.append((cur_header or "", cur_frames))
            cur_header = ln.strip()
            cur_frames = []

    if cur_header is not None or cur_frames:
        sections.append((cur_header or "", cur_frames))

    # Allocate app frames budget prioritizing deepest cause first
    remaining = max_frames
    chosen_by_sec: List[List[str]] = [[] for _ in sections]
    has_any_app = any(
        is_app for _, frames in sections for is_app, _ in frames
    )
    for sec_idx in range(len(sections) - 1, -1, -1):
        if remaining <= 0:
            break
        _, frames = sections[sec_idx]
        if has_any_app:
            picked = [fln for is_app, fln in frames if is_app][:remaining]
        else:
            picked = [fln for _, fln in frames][: min(3, remaining)]
        chosen_by_sec[sec_idx] = picked
        remaining -= len(picked)

    out_java: List[str] = list(pre_header)
    for (hdr, _), picked in zip(sections, chosen_by_sec):
        if hdr:
            out_java.append(hdr)
        out_java.extend(picked)
    return _truncate_preserving_tail("\n".join(out_java), max_chars)


def resolve_ai_routing(
    *,
    level: str = "ERROR",
    reason: str = "",
    anomaly_type: str = "",
) -> Tuple[str, str]:
    """Return (model, thinking_level) according to severity-based paid routing."""
    norm_level = (level or "").strip().upper()
    norm_reason = (reason or "").strip().lower()
    norm_anom = (anomaly_type or "").strip().lower()

    if norm_anom:
        if norm_anom in CRITICAL_ANOMALY_TYPES or norm_level == "CRITICAL":
            return "flash", "low"
        return "lite", "minimal"

    if norm_level == "CRITICAL" and norm_reason != "first_seen_noise":
        return "flash", "low"
    return "lite", "minimal"


def _stderr(msg: str) -> None:
    try:
        sys.stderr.write(f"[AIProvider] {msg}\n")
    except Exception:
        pass


def _parse_iso_utc(value: Any) -> Optional[str]:
    if not value or not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _strip_json_fences(raw: str) -> str:
    cleaned = raw.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    return cleaned.strip()


def validate_rule_payload(data: Any) -> Optional[dict]:
    if isinstance(data, str):
        try:
            data = json.loads(_strip_json_fences(data))
        except Exception:
            return None
    if not isinstance(data, dict):
        return None

    action = str(data.get("action") or "").strip().lower()
    if action not in {"ignore", "threshold", "snooze", "remove"}:
        return None

    scope = str(data.get("scope") or "host_service").strip().lower()
    if scope not in {"host_service", "service", "global"}:
        scope = "host_service"

    threshold = None
    window_minutes = None
    cooldown_minutes = None
    expires_at = None

    if action == "snooze":
        expires_at = _parse_iso_utc(data.get("expires_at"))
        if not expires_at:
            return None
    elif data.get("expires_at"):
        expires_at = _parse_iso_utc(data.get("expires_at"))

    if action == "threshold":
        try:
            threshold = int(data.get("threshold"))
        except (TypeError, ValueError):
            return None
        if threshold < 1:
            return None
        try:
            window_minutes = int(data.get("window_minutes") or 1)
        except (TypeError, ValueError):
            window_minutes = 1
        window_minutes = max(1, window_minutes)
        try:
            raw_cd = data.get("cooldown_minutes")
            cooldown_minutes = int(30 if raw_cd is None else raw_cd)
        except (TypeError, ValueError):
            cooldown_minutes = 30
        cooldown_minutes = max(0, cooldown_minutes)

    reason_raw = data.get("reason")
    reason = str(reason_raw).strip()[:200] if reason_raw else ""

    return {
        "action": action,
        "scope": scope,
        "apply_to_all_errors": bool(data.get("apply_to_all_errors", False)),
        "threshold": threshold,
        "window_minutes": window_minutes,
        "cooldown_minutes": cooldown_minutes,
        "expires_at": expires_at,
        "reason": reason,
    }


class AIProvider(ABC):
    prompt_version: str = PROMPT_VERSION

    @abstractmethod
    def triage_error(
        self,
        app_name: str,
        level: str,
        sanitized_text: str,
        context_header: str = "",
        reason: str = "",
    ) -> Optional[str]:
        """Return short diagnosis for an error alert or None on failure."""

    @abstractmethod
    def parse_rule_command(self, alert_text: str, user_reply: str) -> Optional[dict]:
        """Parse natural language reply into a validated rule dictionary."""

    @abstractmethod
    def answer_stats_question(self, question: str, stats_snapshot: str) -> Optional[str]:
        """Answer a natural language query using the SQLite snapshot."""

    @abstractmethod
    def analyze_anomaly(
        self,
        app_name: str,
        service_name: str,
        anomaly_type: str,
        summary_text: str,
        level: str = "WARNING",
        context_header: str = "",
    ) -> Optional[str]:
        """Return short diagnosis for a behavioral anomaly or None on failure."""


class NullAIProvider(AIProvider):
    def triage_error(
        self,
        app_name: str,
        level: str,
        sanitized_text: str,
        context_header: str = "",
        reason: str = "",
    ) -> Optional[str]:
        return None

    def parse_rule_command(self, alert_text: str, user_reply: str) -> Optional[dict]:
        return None

    def answer_stats_question(self, question: str, stats_snapshot: str) -> Optional[str]:
        return None

    def analyze_anomaly(
        self,
        app_name: str,
        service_name: str,
        anomaly_type: str,
        summary_text: str,
        level: str = "WARNING",
        context_header: str = "",
    ) -> Optional[str]:
        return None


class CscTrackerAIProvider(AIProvider):
    """Default AI provider integrating with CscTrackerIA (/analyze)."""

    prompt_version: str = PROMPT_VERSION

    def __init__(
        self,
        url: str,
        auth_token: str = "",
        timeout_seconds: float = 8.0,
        language: str = "pt-BR",
    ):
        self.url = url.strip()
        self.auth_token = auth_token.strip()
        self.timeout_seconds = max(0.5, timeout_seconds)
        self.language = normalize_language(language)
        self._session = requests.Session()

    def close(self) -> None:
        try:
            self._session.close()
        except Exception:
            pass

    def _call_analyze(
        self,
        prompt: str,
        input_text: str,
        return_json: bool,
        task: str,
        model: str = "lite",
        thinking_level: str = "minimal",
    ) -> Any:
        if not self.url:
            return None
        headers = {"Content-Type": "application/json"}
        if self.auth_token:
            headers["Authorization"] = f"Bearer {self.auth_token}"
        payload = {
            "prompt": prompt,
            "input_text": input_text[:4800],
            "model": model,
            "thinking_level": thinking_level,
            "return_json": return_json,
            "task": task,
        }
        try:
            resp = self._session.post(
                self.url,
                json=payload,
                headers=headers,
                timeout=self.timeout_seconds,
            )
            if resp.status_code != 200:
                _stderr(f"CscTrackerIA retornou HTTP {resp.status_code} ({task})")
                return None
            body = resp.json()
            if isinstance(body, dict):
                return body.get("response")
        except Exception as exc:
            _stderr(f"Erro ao chamar IA ({task}): {exc}")
        return None

    def triage_error(
        self,
        app_name: str,
        level: str,
        sanitized_text: str,
        context_header: str = "",
        reason: str = "",
    ) -> Optional[str]:
        en = is_english(self.language)
        model, thinking_level = resolve_ai_routing(level=level, reason=reason)
        pruned = prune_stacktrace_for_ai(sanitized_text)
        parts = [
            f"App: {app_name} | Level: {level}"
            if en
            else f"App: {app_name} | Nível: {level}"
        ]
        if context_header and context_header.strip():
            parts.append(context_header.strip())
        parts.append(pruned)
        raw = self._call_analyze(
            prompt=_TRIAGE_PROMPT_EN if en else _TRIAGE_PROMPT,
            input_text="\n".join(parts)[:2400],
            return_json=False,
            task="Log error triage" if en else "Triagem de erros de logs",
            model=model,
            thinking_level=thinking_level,
        )
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
        if isinstance(raw, dict):
            return json.dumps(raw, ensure_ascii=False)
        return None

    def parse_rule_command(self, alert_text: str, user_reply: str) -> Optional[dict]:
        en = is_english(self.language)
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        template = _RULE_PROMPT_TEMPLATE_EN if en else _RULE_PROMPT_TEMPLATE
        prompt = template.format(now_iso=now_iso)
        input_text = (
            f"ORIGINAL ALERT:\n{alert_text[:1500]}\n\nOPERATOR COMMAND:\n{user_reply[:500]}"
            if en
            else f"ALERTA ORIGINAL:\n{alert_text[:1500]}\n\nCOMANDO DO OPERADOR:\n{user_reply[:500]}"
        )
        raw = self._call_analyze(
            prompt=prompt,
            input_text=input_text,
            return_json=True,
            task="Log alert rule parsing" if en else "Interpretação de regras de alerta de logs",
            model="lite",
            thinking_level="minimal",
        )
        return validate_rule_payload(raw)

    def answer_stats_question(self, question: str, stats_snapshot: str) -> Optional[str]:
        en = is_english(self.language)
        input_text = (
            f"SQLITE SUMMARY:\n{stats_snapshot[:4000]}\n\nQUESTION:\n{question[:500]}"
            if en
            else f"RESUMO SQLITE:\n{stats_snapshot[:4000]}\n\nPERGUNTA:\n{question[:500]}"
        )
        raw = self._call_analyze(
            prompt=_NL_QUERY_PROMPT_EN if en else _NL_QUERY_PROMPT,
            input_text=input_text,
            return_json=False,
            task="Log monitoring chat" if en else "Chat de monitoramento de logs",
            model="lite",
            thinking_level="minimal",
        )
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
        return None

    def analyze_anomaly(
        self,
        app_name: str,
        service_name: str,
        anomaly_type: str,
        summary_text: str,
        level: str = "WARNING",
        context_header: str = "",
    ) -> Optional[str]:
        en = is_english(self.language)
        svc = (service_name or app_name).strip()
        model, thinking_level = resolve_ai_routing(
            level=level, anomaly_type=anomaly_type
        )
        parts = [
            f"App: {app_name} | Service: {svc} | Type: {anomaly_type} | Level: {level}"
            if en
            else f"App: {app_name} | Serviço: {svc} | Tipo: {anomaly_type} | Nível: {level}"
        ]
        if context_header and context_header.strip():
            parts.append(context_header.strip())
        parts.append(summary_text[:1500])
        raw = self._call_analyze(
            prompt=_ANOMALY_PROMPT_EN if en else _ANOMALY_PROMPT,
            input_text="\n".join(parts)[:2400],
            return_json=False,
            task="Log anomaly analysis" if en else "Análise de anomalias de logs",
            model=model,
            thinking_level=thinking_level,
        )
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
        if isinstance(raw, dict):
            return json.dumps(raw, ensure_ascii=False)
        return None


def build_ai_provider(config: MonitorConfig) -> AIProvider:
    if not config.ai_enabled or config.ai_provider in {"none", "disabled", "off"}:
        return NullAIProvider()
    if config.ai_provider == "csctracker":
        return CscTrackerAIProvider(
            url=config.ai_url,
            auth_token=config.ai_auth_token,
            timeout_seconds=config.ai_timeout_seconds,
            language=config.language,
        )
    _stderr(f"AI_PROVIDER desconhecido '{config.ai_provider}', usando NullAIProvider")
    return NullAIProvider()
