from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
import time
from typing import Dict, List, Optional, Tuple

_DOCKER_TS_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})\s+(.*)$"
)

_DURATION_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*(ns|us|µs|ms|s|m|h)?\s*$", re.IGNORECASE)
_UUID_SEG_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_SEG_RE = re.compile(
    r"^(?:0x[0-9a-fA-F]+|(?=[0-9a-fA-F]*[a-fA-F])(?=[0-9a-fA-F]*\d)[0-9a-fA-F]{8,}|(?=[0-9a-fA-F]*[a-fA-F])[0-9a-fA-F]{16,})$"
)
_INT_SEG_RE = re.compile(r"^\d+$")
_PROBE_EXT_RE = re.compile(
    r"\.(?:php\d?|phtml|asp|aspx|ashx|asmx|jsp|jspx|cgi|bak|old|orig|swp|sql|sqlite|ini|htaccess|htpasswd|ds_store|pem|key)$",
    re.IGNORECASE,
)
_PROBE_SEGMENTS = frozenset(
    {
        "wp-admin",
        "wp-login",
        "wp-content",
        "wp-includes",
        "wp-json",
        "wp-config",
        "wordpress",
        "xmlrpc",
        "cgi-bin",
        "phpmyadmin",
        "pma",
        "myadmin",
        "adminer",
        "boaform",
        "hnap1",
        "autodiscover",
        "eval-stdin",
        "jmx-console",
        "web-console",
        ".git",
        ".svn",
        ".hg",
        ".aws",
        ".ssh",
        ".vscode",
        ".idea",
        ".htaccess",
        ".htpasswd",
        ".ds_store",
        ".bashrc",
        ".profile",
    }
)
_PROBE_SUBPATHS = (
    "/vendor/phpunit",
    "/owa/auth",
    "/ecp/",
    "/cgi-bin/",
)

_LEVEL_MAP = {
    "CRITICAL": "CRITICAL",
    "CRIT": "CRITICAL",
    "FATAL": "CRITICAL",
    "PANIC": "CRITICAL",
    "EMERG": "CRITICAL",
    "EMERGENCY": "CRITICAL",
    "ALERT": "CRITICAL",
    "ERROR": "ERROR",
    "ERR": "ERROR",
    "SEVERE": "ERROR",
    "WARN": "WARNING",
    "WARNING": "WARNING",
    "INFO": "INFO",
    "INFORMATION": "INFO",
    "NOTICE": "INFO",
    "DEBUG": "DEBUG",
    "TRACE": "TRACE",
}

_GUESS_CRITICAL_RE = re.compile(
    r"(?:\[(?:fatal|crit|critical|panic|emerg)\]|"
    r"<(?:Fatal|Critical)>|"
    r"\blevel\s*=\s*(?:fatal|crit|critical|panic)\b|"
    r"(?:^|\s)(?:FATAL|CRITICAL|PANIC)(?:\s*:|\s+-\s+|\s+\[))",
    re.IGNORECASE,
)

_GUESS_ERROR_RE = re.compile(
    r"(?:\[(?:err|error)\]|"
    r"<Error>|"
    r"\blevel\s*=\s*(?:err|error)\b|"
    r"Traceback \(most recent call last\):|"
    r"(?:^|\s)(?:ERROR|SEVERE)(?:\s*:|\s+-\s+|\s+\[|\s+\S)|"
    r"^\s*[A-Za-z_][A-Za-z0-9_.]*(?:Exception|Error)\s*:)",
    re.IGNORECASE,
)

_GUESS_WARN_RE = re.compile(
    r"(?:\[(?:warn|warning)\]|"
    r"<Warning>|"
    r"\blevel\s*=\s*warn(?:ing)?\b|"
    r"(?:^|\s)WARN(?:ING)?(?:\s*:|\s+-\s+|\s+\[|\s+\S))",
    re.IGNORECASE,
)

_GUESS_DEBUG_RE = re.compile(
    r"(?:\[(?:debug|trace)\]|"
    r"\blevel\s*=\s*(?:debug|trace)\b|"
    r"(?:^|\s)(?:DEBUG|TRACE)(?:\s*:|\s+-\s+|\s+\[))",
    re.IGNORECASE,
)

_OWN_LOG_PREFIX_RE = re.compile(
    r"^(?:\d{4}[-/]\d{2}[-/]\d{2}[T\s]\d{2}:\d{2}:\d{2}|"
    r"\[\d{4}[-/]\d{2}[-/]\d{2}|"
    r"\{\s*\")"
)

_CONTINUATION_RE = re.compile(
    r"^(?:\s+\S|"
    r"\s*at\s+[\w.$<>]+\(|"
    r"\s*Caused by:|"
    r"\s*Suppressed:|"
    r"\s*\.\.\.\s*\d+\s+more\b|"
    r'\s*File\s+"[^"]+",\s+line\s+\d+|'
    r"During handling of the above exception|"
    r"The above exception was the direct cause|"
    r"[A-Za-z_][A-Za-z0-9_.]*(?:Exception|Error)\s*:)"
)

_SENSITIVE_KEYS = (
    "password|passwd|pwd|secret|token|api_key|apikey|"
    "access_token|refresh_token|client_secret|private_key"
)

_DLP_PATTERNS = (
    (
        re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@"),
        r"\1[REDACTED]:[REDACTED]@",
    ),
    (
        re.compile(r"(https?://api\.telegram\.org/bot)([^/\s]+)", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"(Authorization\s*[:=]\s*(?:Bearer|Basic|Token)\s+)([^\s,;\"']+)",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(Authorization\s*[:=]\s*)([^\s,;\"']+)", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"\b(Bearer\s+)([A-Za-z0-9._~+/=-]{6,})", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), "[REDACTED]"),
    (re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{12,}\b"), "[REDACTED]"),
    (
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        "[REDACTED]",
    ),
    (re.compile(r"\btskey-[A-Za-z0-9-]{12,}\b"), "[REDACTED]"),
    (re.compile(r"\bpypi-[A-Za-z0-9_-]{16,}\b"), "[REDACTED]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED]"),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\b"),
        "[REDACTED]",
    ),
    (
        re.compile(
            rf'(["\'](?:{_SENSITIVE_KEYS})["\']\s*:\s*["\'])([^"\']*)(["\'])',
            re.IGNORECASE,
        ),
        r"\1[REDACTED]\3",
    ),
    (
        re.compile(
            rf'(\b(?:{_SENSITIVE_KEYS})\b\s*[:=]\s*)([^\s,;}}\]]+)',
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
)

_NORM_PATTERNS = (
    (
        re.compile(
            r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
            r"(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
        ),
        "<TS>",
    ),
    (re.compile(r"\b\d{4}[-/]\d{2}[-/]\d{2}\b"), "<DATE>"),
    (re.compile(r"\b\d{2}[-/]\d{2}[-/]\d{4}\b"), "<DATE>"),
    (re.compile(r"\b\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\b"), "<TIME>"),
    (
        re.compile(
            r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
            r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
        ),
        "<UUID>",
    ),
    (
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "<EMAIL>",
    ),
    (re.compile(r"(?<=[A-Za-z0-9_/-])\?[^\s\"'<>)\]}]+"), "?<QS>"),
    (
        re.compile(
            r"(?<![A-Za-z0-9_:])(?:"
            r"(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|"
            r"(?:[0-9a-fA-F]{1,4}:){1,7}:(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*)?|"
            r"::(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*)?"
            r")(?![A-Za-z0-9_:])"
        ),
        "<IP>",
    ),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b"), "<IP>"),
    (re.compile(r"\b0x[0-9a-fA-F]+\b"), "<HEX>"),
    (
        re.compile(r"\b(?=[0-9a-fA-F]*[a-fA-F])(?=[0-9a-fA-F]*\d)[0-9a-fA-F]{8,}\b"),
        "<HEX>",
    ),
    (re.compile(r"\b(?=[0-9a-fA-F]*[a-fA-F])[0-9a-fA-F]{16,}\b"), "<HEX>"),
    (
        re.compile(
            r"(?<![A-Za-z0-9_])\d+(?:\.\d+)?\s*(?:ns|us|µs|ms|s|m|h)\b",
            re.IGNORECASE,
        ),
        "<DUR>",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9_])\d+(?:\.\d+)?\s*(?:tb|gb|mb|kb|b|req/s|rps|%)(?![A-Za-z0-9_])",
            re.IGNORECASE,
        ),
        "<SIZE>",
    ),
    (re.compile(r"\b\d+(?:\.\d+)?\b"), "<NUM>"),
)

_HTTP_SUMMARY_LINE_RE = re.compile(
    r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+([^\s]+)\s+->\s+(\d{3})(?:\s*\([^)\r\n]*\))?",
    re.IGNORECASE,
)
_HTTP_STATUS_MARKER_RE = re.compile(r"__HTTP_STATUS_(\d{3})__")
_PY_FILE_FRAME_RE = re.compile(r'^\s*File\s+"[^"]+",\s+line\s+\d+')
_JAVA_AT_FRAME_RE = re.compile(r"^\s*at\s+[\w.$<>]+\(")
_CAUSED_BY_RE = re.compile(r"^\s*Caused by:\s*")
_EXC_LINE_RE = re.compile(r"^\s*[A-Za-z_][A-Za-z0-9_.]*(?:Exception|Error)\b")


@dataclass
class HttpMetric:
    method: str
    path: str
    status: int
    duration_seconds: Optional[float] = None


@dataclass
class ParsedLogEvent:
    ts: datetime
    ts_ns: int
    level: str
    app_name: str
    container_name: str
    message: str
    service_name: str = ""
    http_metric: Optional[HttpMetric] = None
    raw_json: Optional[dict] = None


def parse_docker_timestamp(raw_line: str) -> Tuple[datetime, int, str]:
    match = _DOCKER_TS_RE.match(raw_line)
    if not match:
        now = datetime.now(timezone.utc)
        return now, int(now.timestamp() * 1_000_000_000), raw_line

    date_part, time_part, frac_part, tz_part, rest = match.groups()
    frac = frac_part or ""
    micro = frac[:6].ljust(6, "0") if frac else "000000"
    nano_tail = int(frac[6:9].ljust(3, "0")) if len(frac) > 6 else 0
    tz_iso = "+00:00" if tz_part == "Z" else tz_part
    dt = datetime.fromisoformat(f"{date_part}T{time_part}.{micro}{tz_iso}").astimezone(
        timezone.utc
    )
    epoch_delta = dt - datetime(1970, 1, 1, tzinfo=timezone.utc)
    ts_ns = (
        (epoch_delta.days * 86400 + epoch_delta.seconds) * 1_000_000_000
        + epoch_delta.microseconds * 1_000
        + nano_tail
    )
    return dt, ts_ns, rest


def parse_duration_seconds(value) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value) if value >= 0 else None
    if not isinstance(value, str):
        return None
    match = _DURATION_RE.match(value)
    if not match:
        return None
    num = float(match.group(1))
    unit = (match.group(2) or "s").lower()
    factors = {
        "ns": 1e-9,
        "us": 1e-6,
        "µs": 1e-6,
        "ms": 1e-3,
        "s": 1.0,
        "m": 60.0,
        "h": 3600.0,
    }
    return num * factors.get(unit, 1.0)


def is_probe_path(path: str) -> bool:
    """Detect obvious external vulnerability scanner probes (collapsing to /:probe)."""
    if not path:
        return False
    clean = str(path).split("?", 1)[0].split("#", 1)[0].strip()
    if not clean or clean == "/":
        return False
    low = clean.lower()
    if clean == "/:probe":
        return True
    if ".." in low or "%2e%2e" in low or "%00" in low or "\x00" in low:
        return True
    if any(sub in low for sub in _PROBE_SUBPATHS):
        return True
    parts = [seg for seg in low.split("/") if seg]
    if not parts:
        return False
    # Preserve /.well-known/* (ACME / standard metadata)
    if parts[0] == ".well-known":
        return False
    for seg in parts:
        if seg in _PROBE_SEGMENTS or seg.startswith(".env") or seg.startswith("wp-"):
            return True
    if _PROBE_EXT_RE.search(parts[-1]):
        return True
    return False


def normalize_http_path(path: str) -> str:
    if not path:
        return "/"
    clean = str(path).split("?", 1)[0].split("#", 1)[0].strip()
    if not clean:
        return "/"
    if is_probe_path(clean):
        return "/:probe"
    parts = [seg for seg in clean.split("/") if seg]
    if not parts:
        return "/"
    normalized = []
    for seg in parts:
        if _UUID_SEG_RE.match(seg):
            normalized.append(":uuid")
        elif _HEX_SEG_RE.match(seg):
            normalized.append(":hex")
        elif _INT_SEG_RE.match(seg):
            normalized.append(":id")
        else:
            normalized.append(seg)
    return "/" + "/".join(normalized)


def normalize_level(raw: Optional[str]) -> Optional[str]:
    if not raw or not isinstance(raw, str):
        return None
    return _LEVEL_MAP.get(raw.strip().upper())


def guess_log_level(line: str) -> str:
    if not line:
        return "INFO"
    if _GUESS_CRITICAL_RE.search(line):
        return "CRITICAL"
    if _GUESS_ERROR_RE.search(line):
        return "ERROR"
    if _GUESS_WARN_RE.search(line):
        return "WARNING"
    if _GUESS_DEBUG_RE.search(line):
        return "DEBUG"
    return "INFO"


def _extract_json_level(data: dict) -> str:
    for key in ("levelname", "type", "level", "severity", "lvl"):
        val = data.get(key)
        norm = normalize_level(val) if isinstance(val, str) else None
        if norm:
            return norm

    log_obj = data.get("log")
    if isinstance(log_obj, dict):
        norm = normalize_level(log_obj.get("level"))
        if norm:
            return norm

    # Structured JSON without explicit level: treat status >= 500 or non-empty exception as ERROR
    try:
        status_val = data.get("status")
        if status_val is not None and int(status_val) >= 500:
            return "ERROR"
    except (TypeError, ValueError):
        pass

    if data.get("exception") or data.get("stacktrace") or data.get("traceback"):
        return "ERROR"
    return "INFO"


_ACCESS_LOG_RE = re.compile(
    r'"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+([^\s"]+)\s+HTTP/\d(?:\.\d)?"\s+(\d{3})\b',
    re.IGNORECASE,
)
_TEXT_DURATION_RE = re.compile(
    r"\b(?:request_time|rt|duration|elapsed)\s*=\s*([0-9]+(?:\.[0-9]+)?\s*(?:ns|us|µs|ms|s)?)",
    re.IGNORECASE,
)


def _extract_http_metric(data: dict) -> Optional[HttpMetric]:
    method = data.get("method") or data.get("http_method") or data.get("httpMethod")
    path = (
        data.get("path")
        or data.get("uri")
        or data.get("url")
        or data.get("request_path")
        or data.get("requestPath")
    )
    status_raw = None
    for key in ("status", "status_code", "statusCode", "http_status", "httpStatus"):
        if data.get(key) is not None:
            status_raw = data.get(key)
            break
    if not method or not path or status_raw is None or isinstance(status_raw, bool):
        return None
    try:
        status = int(status_raw)
    except (TypeError, ValueError):
        return None
    if status < 100 or status > 599:
        return None

    duration_seconds = None
    for key in ("duration", "latency", "response_time", "responseTime"):
        if data.get(key) is not None:
            duration_seconds = parse_duration_seconds(data.get(key))
            if duration_seconds is not None:
                break
    if duration_seconds is None:
        for ms_key in ("duration_ms", "response_time_ms"):
            raw_ms = data.get(ms_key)
            if raw_ms is not None and not isinstance(raw_ms, bool):
                duration_seconds = parse_duration_seconds(raw_ms)
                if isinstance(raw_ms, (int, float)) or (
                    isinstance(raw_ms, str) and raw_ms.strip().replace(".", "", 1).isdigit()
                ):
                    try:
                        duration_seconds = float(raw_ms) / 1000.0
                    except (TypeError, ValueError):
                        pass
                if duration_seconds is not None:
                    break

    return HttpMetric(
        method=str(method).strip().upper(),
        path=normalize_http_path(str(path)),
        status=status,
        duration_seconds=duration_seconds,
    )


def _extract_http_metric_from_text(line: str) -> Optional[HttpMetric]:
    if not line:
        return None
    match = _ACCESS_LOG_RE.search(line)
    if not match:
        return None
    method, raw_path, status_str = match.groups()
    try:
        status = int(status_str)
    except ValueError:
        return None
    if status < 100 or status > 599:
        return None

    duration_seconds = None
    dur_match = _TEXT_DURATION_RE.search(line)
    if dur_match:
        duration_seconds = parse_duration_seconds(dur_match.group(1))

    return HttpMetric(
        method=method.strip().upper(),
        path=normalize_http_path(raw_path),
        status=status,
        duration_seconds=duration_seconds,
    )


def _format_json_message(data: dict, fallback: str) -> str:
    msg = data.get("message") or data.get("msg") or ""
    exc = data.get("exc_info") or data.get("exception") or data.get("traceback") or ""
    method = data.get("method") or data.get("http_method") or data.get("httpMethod")
    path = (
        data.get("path")
        or data.get("uri")
        or data.get("url")
        or data.get("request_path")
        or data.get("requestPath")
    )
    status = None
    for key in ("status", "status_code", "statusCode", "http_status", "httpStatus"):
        if data.get(key) is not None:
            status = data.get(key)
            break
    duration = (
        data.get("duration")
        if data.get("duration") is not None
        else data.get("duration_ms") or data.get("latency")
    )

    parts = []
    if method and path and status is not None:
        http_summary = f"{method} {path} -> {status}"
        if duration is not None:
            http_summary += f" ({duration})"
        parts.append(http_summary)
    if msg:
        parts.append(str(msg))
    if exc:
        parts.append(str(exc))
    if parts:
        return "\n".join(parts)
    return fallback


def parse_log_line(
    raw_line: str,
    default_app_name: str,
    container_name: str,
    service_name: Optional[str] = None,
    http_5xx_as_error: bool = False,
) -> Tuple[ParsedLogEvent, bool]:
    ts, ts_ns, clean_line = parse_docker_timestamp(raw_line)
    stripped = clean_line.strip()
    resolved_service = (service_name or default_app_name or container_name).strip()

    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            data = json.loads(stripped)
        except Exception:
            data = None
        if isinstance(data, dict):
            raw_app = data.get("appName") or data.get("app_name")
            app_name = (
                str(raw_app).strip()
                if isinstance(raw_app, str) and raw_app.strip()
                else resolved_service
            )
            level = _extract_json_level(data)
            http_metric = _extract_http_metric(data)
            if (
                http_5xx_as_error
                and http_metric is not None
                and http_metric.status >= 500
                and level in {"INFO", "DEBUG", "TRACE"}
            ):
                level = "ERROR"
            message = _format_json_message(data, stripped)
            return (
                ParsedLogEvent(
                    ts=ts,
                    ts_ns=ts_ns,
                    level=level,
                    app_name=app_name,
                    container_name=container_name,
                    message=message,
                    service_name=resolved_service,
                    http_metric=http_metric,
                    raw_json=data,
                ),
                True,
            )

    level = guess_log_level(clean_line)
    http_metric = _extract_http_metric_from_text(clean_line)
    if (
        http_5xx_as_error
        and http_metric is not None
        and http_metric.status >= 500
        and level in {"INFO", "DEBUG", "TRACE"}
    ):
        level = "ERROR"
    return (
        ParsedLogEvent(
            ts=ts,
            ts_ns=ts_ns,
            level=level,
            app_name=resolved_service,
            container_name=container_name,
            message=clean_line,
            service_name=resolved_service,
            http_metric=http_metric,
            raw_json=None,
        ),
        False,
    )


def sanitize_sensitive_data(text: str) -> str:
    if not text:
        return ""
    result = str(text)
    for pattern, replacement in _DLP_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def normalize_log_text(text: str) -> str:
    if not text:
        return ""
    result = str(text)
    result = _HTTP_SUMMARY_LINE_RE.sub(
        lambda m: (
            f"{m.group(1).upper()} {normalize_http_path(m.group(2))} "
            f"-> __HTTP_STATUS_{m.group(3)}__"
        ),
        result,
    )
    result = _ACCESS_LOG_RE.sub(
        lambda m: (
            f'"{m.group(1).upper()} {normalize_http_path(m.group(2))} HTTP/1.1" '
            f"__HTTP_STATUS_{m.group(3)}__"
        ),
        result,
    )
    for pattern, placeholder in _NORM_PATTERNS:
        result = pattern.sub(placeholder, result)
    result = _HTTP_STATUS_MARKER_RE.sub(r"HTTP_\1", result)
    return re.sub(r"\s+", " ", result).strip()


def _extract_fingerprint_signature(message: str) -> str:
    lines = [ln.strip() for ln in str(message or "").splitlines() if ln.strip()]
    if not lines:
        return ""
    is_stack = len(lines) > 1 and any(
        "Traceback (most recent call last):" in ln
        or _PY_FILE_FRAME_RE.match(ln)
        or _JAVA_AT_FRAME_RE.match(ln)
        or _CAUSED_BY_RE.match(ln)
        for ln in lines
    )
    if not is_stack:
        return "\n".join(lines)[:800]

    sig_parts: List[str] = [lines[0]]
    py_frames = [ln for ln in lines if _PY_FILE_FRAME_RE.match(ln)]
    java_frames = [ln for ln in lines if _JAVA_AT_FRAME_RE.match(ln)]
    caused_by = [ln for ln in lines if _CAUSED_BY_RE.match(ln)]
    exc_lines = [
        ln
        for ln in lines[1:]
        if _EXC_LINE_RE.match(ln) and not _CAUSED_BY_RE.match(ln)
    ]

    if py_frames:
        sig_parts.append(py_frames[-1])
        tail = lines[-1]
        if not _PY_FILE_FRAME_RE.match(tail):
            sig_parts.append(tail)
    else:
        if exc_lines:
            sig_parts.append(exc_lines[0])
        if java_frames:
            sig_parts.append(java_frames[0])
        sig_parts.extend(caused_by)

    deduped: List[str] = []
    seen = set()
    for part in sig_parts:
        if part not in seen:
            seen.add(part)
            deduped.append(part)
    return "\n".join(deduped)[:800]


def compute_fingerprint(message: str) -> str:
    sig = _extract_fingerprint_signature(message or "")
    norm = normalize_log_text(sig)
    digest = hashlib.sha256(norm.encode("utf-8", errors="replace")).hexdigest()[:12]
    return f"fp:{digest}"


def compute_docker_event_fingerprint(event_type: str, exit_code: str = "") -> str:
    key = f"docker_event:{event_type}:{exit_code}".strip(":")
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]
    return f"fp:{digest}"


class MultilineBuffer:
    """Groups multiline stacktraces per container using a short timeout window."""

    MAX_LINES = 60
    MAX_BYTES = 8192

    def __init__(self, timeout_ms: int = 350):
        self.timeout_seconds = max(0.05, timeout_ms / 1000.0)
        self._pending: Dict[str, Tuple[ParsedLogEvent, int, float]] = {}

    @staticmethod
    def _is_continuation(clean_line: str) -> bool:
        if not clean_line or _OWN_LOG_PREFIX_RE.match(clean_line):
            return False
        return bool(_CONTINUATION_RE.match(clean_line))

    @staticmethod
    def _starts_multiline(event: ParsedLogEvent) -> bool:
        if event.level in {"ERROR", "CRITICAL", "WARNING"}:
            return True
        return "Traceback (most recent call last):" in event.message

    def feed(
        self,
        container_id: str,
        event: ParsedLogEvent,
        is_structured_json: bool,
        now_mono: Optional[float] = None,
    ) -> List[ParsedLogEvent]:
        now = time.monotonic() if now_mono is None else now_mono
        emitted: List[ParsedLogEvent] = []
        pending = self._pending.get(container_id)

        if is_structured_json:
            if pending is not None:
                emitted.append(self._pending.pop(container_id)[0])
            emitted.append(event)
            return emitted

        if pending is not None:
            parent_ev, line_count, _ = pending
            if (
                self._is_continuation(event.message)
                and line_count < self.MAX_LINES
                and len(parent_ev.message) + len(event.message) + 1 <= self.MAX_BYTES
            ):
                parent_ev.message = f"{parent_ev.message}\n{event.message}"
                if event.level == "CRITICAL":
                    parent_ev.level = "CRITICAL"
                elif event.level == "ERROR" and parent_ev.level not in {
                    "ERROR",
                    "CRITICAL",
                }:
                    parent_ev.level = "ERROR"
                self._pending[container_id] = (parent_ev, line_count + 1, now)
                return emitted

            emitted.append(self._pending.pop(container_id)[0])

        if self._starts_multiline(event):
            self._pending[container_id] = (event, 1, now)
        else:
            emitted.append(event)
        return emitted

    def flush_expired(self, now_mono: Optional[float] = None) -> List[ParsedLogEvent]:
        now = time.monotonic() if now_mono is None else now_mono
        emitted: List[ParsedLogEvent] = []
        expired_ids = [
            cid
            for cid, (_, _, last_at) in self._pending.items()
            if (now - last_at) >= self.timeout_seconds
        ]
        for cid in expired_ids:
            emitted.append(self._pending.pop(cid)[0])
        return emitted

    def flush_container(self, container_id: str) -> Optional[ParsedLogEvent]:
        item = self._pending.pop(container_id, None)
        return item[0] if item is not None else None

    def flush_all(self) -> List[ParsedLogEvent]:
        emitted = [ev for ev, _, _ in self._pending.values()]
        self._pending.clear()
        return emitted
