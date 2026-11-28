from abc import ABC, abstractmethod
from datetime import datetime, timezone
import json
import re
import sys
from typing import Any, Optional

import requests

from monitor.config import MonitorConfig
from monitor.i18n import is_english, normalize_language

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
    "Você é um engenheiro SRE analisando um erro ou evento Docker em produção. "
    "Responda em português (PT-BR), de forma direta e enxuta (no máximo 3 frases curtas), "
    "indicando a causa provável e a ação recomendada sem repetir o stacktrace."
)

_NL_QUERY_PROMPT = (
    "Você é o assistente de observabilidade do CscTrackerMonitor. "
    "Responda à pergunta do operador em português (PT-BR), de forma objetiva e curta, "
    "baseando-se exclusivamente nos dados reais do resumo abaixo. "
    "Se não houver dados suficientes no resumo, informe claramente. "
    "Use texto simples sem sintaxe Markdown (não use **, * ou #); para listas use hífen (-)."
)

_ANOMALY_PROMPT = (
    "Você é um engenheiro SRE analisando uma anomalia comportamental em produção. "
    "Responda em português (PT-BR), de forma direta e enxuta (no máximo 3 frases curtas), "
    "indicando a causa provável do desvio em relação ao baseline e a ação recomendada."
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
    "You are an SRE engineer analyzing a production error or Docker event. "
    "Reply in English, directly and concisely (at most 3 short sentences), "
    "stating the probable root cause and recommended action without repeating the stacktrace."
)

_NL_QUERY_PROMPT_EN = (
    "You are the observability assistant for CscTrackerMonitor. "
    "Answer the operator's question in English, concisely and objectively, "
    "relying exclusively on the real summary data below. "
    "If there is not enough data in the summary, state that clearly. "
    "Use plain text without Markdown syntax (do not use **, * or #); use a hyphen (-) for lists."
)

_ANOMALY_PROMPT_EN = (
    "You are an SRE engineer analyzing a behavioral anomaly in production. "
    "Reply in English, directly and concisely (at most 3 short sentences), "
    "stating the probable cause of the deviation from the baseline and the recommended action."
)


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
    @abstractmethod
    def triage_error(self, app_name: str, level: str, sanitized_text: str) -> Optional[str]:
        """Return short diagnosis for an error alert or None on failure."""

    @abstractmethod
    def parse_rule_command(self, alert_text: str, user_reply: str) -> Optional[dict]:
        """Parse natural language reply into a validated rule dictionary."""

    @abstractmethod
    def answer_stats_question(self, question: str, stats_snapshot: str) -> Optional[str]:
        """Answer a natural language query using the SQLite snapshot."""

    @abstractmethod
    def analyze_anomaly(
        self, app_name: str, service_name: str, anomaly_type: str, summary_text: str
    ) -> Optional[str]:
        """Return short diagnosis for a behavioral anomaly or None on failure."""


class NullAIProvider(AIProvider):
    def triage_error(self, app_name: str, level: str, sanitized_text: str) -> Optional[str]:
        return None

    def parse_rule_command(self, alert_text: str, user_reply: str) -> Optional[dict]:
        return None

    def answer_stats_question(self, question: str, stats_snapshot: str) -> Optional[str]:
        return None

    def analyze_anomaly(
        self, app_name: str, service_name: str, anomaly_type: str, summary_text: str
    ) -> Optional[str]:
        return None


class CscTrackerAIProvider(AIProvider):
    """Default AI provider integrating with CscTrackerIA (/analyze)."""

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

    def _call_analyze(
        self, prompt: str, input_text: str, return_json: bool, task: str
    ) -> Any:
        if not self.url:
            return None
        headers = {"Content-Type": "application/json"}
        if self.auth_token:
            headers["Authorization"] = f"Bearer {self.auth_token}"
        payload = {
            "prompt": prompt,
            "input_text": input_text[:4800],
            "model": "lite",
            "thinking_level": "minimal",
            "return_json": return_json,
            "task": task,
        }
        try:
            resp = requests.post(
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

    def triage_error(self, app_name: str, level: str, sanitized_text: str) -> Optional[str]:
        en = is_english(self.language)
        raw = self._call_analyze(
            prompt=_TRIAGE_PROMPT_EN if en else _TRIAGE_PROMPT,
            input_text=(
                f"App: {app_name} | Level: {level}\n{sanitized_text}"
                if en
                else f"App: {app_name} | Nível: {level}\n{sanitized_text}"
            ),
            return_json=False,
            task="Log error triage" if en else "Triagem de erros de logs",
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
        )
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
        return None

    def analyze_anomaly(
        self, app_name: str, service_name: str, anomaly_type: str, summary_text: str
    ) -> Optional[str]:
        en = is_english(self.language)
        svc = (service_name or app_name).strip()
        input_text = (
            f"App: {app_name} | Service: {svc} | Type: {anomaly_type}\n{summary_text[:2500]}"
            if en
            else f"App: {app_name} | Serviço: {svc} | Tipo: {anomaly_type}\n{summary_text[:2500]}"
        )
        raw = self._call_analyze(
            prompt=_ANOMALY_PROMPT_EN if en else _ANOMALY_PROMPT,
            input_text=input_text,
            return_json=False,
            task="Log anomaly analysis" if en else "Análise de anomalias de logs",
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
