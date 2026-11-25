from dataclasses import dataclass, field
import os
from typing import FrozenSet, Optional, Tuple

from dotenv import load_dotenv


def _get_str_env(name: str, default: str = "") -> str:
    raw = os.getenv(name)
    if raw is None:
        return default
    stripped = raw.strip()
    return stripped if stripped else default


def _get_int_env(name: str, default: int, minimum: Optional[int] = None) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        val = default
    else:
        try:
            val = int(raw.strip())
        except ValueError:
            val = default
    return max(minimum, val) if minimum is not None else val


def _get_float_env(name: str, default: float, minimum: Optional[float] = None) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        val = default
    else:
        try:
            val = float(raw.strip())
        except ValueError:
            val = default
    return max(minimum, val) if minimum is not None else val


def _get_bool_env(name: str, default: bool = True) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    normalized = raw.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    return default


def _get_csv_set(name: str) -> FrozenSet[str]:
    raw = _get_str_env(name, "")
    if not raw:
        return frozenset()
    return frozenset(item.strip() for item in raw.split(",") if item.strip())


def _get_csv_tuple(name: str) -> Tuple[str, ...]:
    raw = _get_str_env(name, "")
    if not raw:
        return ()
    return tuple(item.strip().lower() for item in raw.split(",") if item.strip())


@dataclass
class MonitorConfig:
    port: int = 5000
    docker_socket_url: str = "unix:///var/run/docker.sock"
    opt_out_label: str = "logmonitor.enabled"
    exclude_containers: Tuple[str, ...] = ()
    db_path: str = "/app/data/monitor.db"
    flush_interval_seconds: int = 30
    retention_days: int = 30
    max_backfill_hours: int = 24
    multiline_timeout_ms: int = 350
    max_path_cardinality: int = 200
    telegram_token: str = ""
    telegram_chat_id: str = ""
    telegram_allowed_user_ids: FrozenSet[str] = field(default_factory=frozenset)
    telegram_nl_enabled: bool = True
    ai_provider: str = "csctracker"
    ai_enabled: bool = True
    ai_url: str = "http://ai-processor:5000/analyze"
    ai_auth_token: str = ""
    ai_timeout_seconds: float = 8.0
    unknown_cooldown_minutes: int = 15
    critical_cooldown_minutes: int = 15
    known_threshold: int = 3
    known_window_minutes: int = 5
    known_cooldown_minutes: int = 30

    @classmethod
    def from_env(cls, env_file: Optional[str] = None) -> "MonitorConfig":
        if env_file:
            load_dotenv(env_file)
        else:
            load_dotenv()

        telegram_token = _get_str_env("TELEGRAM_MONITOR_TOKEN") or _get_str_env(
            "TELEGRAM_TOKEN"
        )
        ai_url = _get_str_env("AI_URL")
        if not ai_url:
            url_bff = _get_str_env("URL_BFF").rstrip("/")
            ai_url = (
                f"{url_bff}/ai-processor/analyze"
                if url_bff
                else "http://ai-processor:5000/analyze"
            )
        ai_auth_token = _get_str_env("TOKEN_CSCTRACKER") or _get_str_env("API_TOKEN")

        return cls(
            port=_get_int_env("PORT", 5000, minimum=1),
            docker_socket_url=_get_str_env(
                "DOCKER_SOCKET_URL", "unix:///var/run/docker.sock"
            ),
            opt_out_label=_get_str_env("MONITOR_OPT_OUT_LABEL", "logmonitor.enabled"),
            exclude_containers=_get_csv_tuple("MONITOR_EXCLUDE_CONTAINERS"),
            db_path=_get_str_env("MONITOR_DB_PATH", "/app/data/monitor.db"),
            flush_interval_seconds=_get_int_env(
                "MONITOR_FLUSH_INTERVAL_SECONDS", 30, minimum=5
            ),
            retention_days=_get_int_env("MONITOR_RETENTION_DAYS", 30, minimum=1),
            max_backfill_hours=_get_int_env("MONITOR_MAX_BACKFILL_HOURS", 24, minimum=0),
            multiline_timeout_ms=_get_int_env(
                "MONITOR_MULTILINE_TIMEOUT_MS", 350, minimum=50
            ),
            max_path_cardinality=_get_int_env(
                "MONITOR_MAX_PATH_CARDINALITY", 200, minimum=10
            ),
            telegram_token=telegram_token,
            telegram_chat_id=_get_str_env("TELEGRAM_MONITOR_CHAT_ID"),
            telegram_allowed_user_ids=_get_csv_set("TELEGRAM_ALLOWED_USER_IDS"),
            telegram_nl_enabled=_get_bool_env("TELEGRAM_NL_ENABLED", True),
            ai_provider=_get_str_env("AI_PROVIDER", "csctracker").lower(),
            ai_enabled=_get_bool_env("AI_ENABLED", True),
            ai_url=ai_url,
            ai_auth_token=ai_auth_token,
            ai_timeout_seconds=_get_float_env("AI_TIMEOUT_SECONDS", 8.0, minimum=0.5),
            unknown_cooldown_minutes=_get_int_env(
                "MONITOR_UNKNOWN_COOLDOWN_MINUTES", 15, minimum=0
            ),
            critical_cooldown_minutes=_get_int_env(
                "MONITOR_CRITICAL_COOLDOWN_MINUTES", 15, minimum=0
            ),
            known_threshold=_get_int_env("MONITOR_KNOWN_THRESHOLD", 3, minimum=1),
            known_window_minutes=_get_int_env(
                "MONITOR_KNOWN_WINDOW_MINUTES", 5, minimum=1
            ),
            known_cooldown_minutes=_get_int_env(
                "MONITOR_KNOWN_COOLDOWN_MINUTES", 30, minimum=0
            ),
        )
