from dataclasses import dataclass, field
import os
from typing import FrozenSet, List, Optional, Tuple

from dotenv import load_dotenv

from monitor.i18n import normalize_language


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


def _parse_remote_hosts(raw: str) -> Tuple[Tuple[str, str], ...]:
    if not raw or not raw.strip():
        return ()
    hosts: List[Tuple[str, str]] = []
    seen_names = set()
    for entry in raw.split(","):
        item = entry.strip()
        if not item:
            continue
        if "|" in item:
            url_part, name_part = item.split("|", 1)
            name = name_part.strip()
            url = url_part.strip()
        elif "=" in item:
            name_part, url_part = item.split("=", 1)
            name = name_part.strip()
            url = url_part.strip()
        else:
            url = item
            name = item.replace("tcp://", "").replace("unix://", "").split(":", 1)[0].strip() or item
        if url and name and name not in seen_names:
            seen_names.add(name)
            hosts.append((name, url))
    return tuple(hosts)


@dataclass
class MonitorConfig:
    port: int = 5000
    language: str = "pt-BR"
    host_name: str = "VPS"
    docker_socket_url: str = "unix:///var/run/docker.sock"
    remote_hosts: Tuple[Tuple[str, str], ...] = ()
    remote_docker_timeout: int = 15
    host_offline_minutes: int = 3
    reconcile_interval_seconds: int = 60
    opt_out_label: str = "logmonitor.enabled"
    exclude_containers: Tuple[str, ...] = ()
    db_path: str = "/app/data/monitor.db"
    flush_interval_seconds: int = 30
    retention_days: int = 30
    max_backfill_hours: int = 24
    multiline_timeout_ms: int = 350
    max_path_cardinality: int = 80
    docker_max_pool_size: int = 64
    http_5xx_as_error: bool = False
    telegram_token: str = ""
    telegram_chat_id: str = ""
    telegram_noise_chat_id: str = ""
    telegram_allowed_user_ids: FrozenSet[str] = field(default_factory=frozenset)
    telegram_nl_enabled: bool = True
    noise_ai_enabled: bool = True
    noise_rate_limit_per_minute: int = 15
    ai_provider: str = "csctracker"
    ai_enabled: bool = True
    ai_url: str = "http://ai-processor:5000/analyze"
    ai_auth_token: str = ""
    ai_timeout_seconds: float = 8.0
    unknown_cooldown_minutes: int = 15
    critical_cooldown_minutes: int = 15
    known_threshold: int = 5
    known_window_minutes: int = 1
    known_cooldown_minutes: int = 30
    error_threshold: Optional[int] = None
    error_window_minutes: Optional[int] = None
    error_cooldown_minutes: Optional[int] = None
    critical_threshold_ratio: float = 0.10
    service_rate_limit: int = 3
    service_rate_window_minutes: int = 10
    global_rate_limit: int = 10
    global_rate_window_minutes: int = 10
    anomaly_enabled: bool = True
    anomaly_check_interval_seconds: int = 60
    anomaly_window_minutes: int = 5
    anomaly_warmup_hours: int = 24
    anomaly_cooldown_minutes: int = 30
    anomaly_log_factor: float = 4.0
    anomaly_log_floor: int = 300
    anomaly_error_factor: float = 3.0
    anomaly_error_floor: int = 15
    anomaly_http_min_requests: int = 10
    anomaly_latency_factor: float = 3.0
    anomaly_latency_floor_seconds: float = 2.0
    anomaly_http_5xx_pct: float = 5.0
    anomaly_http_4xx_pct: float = 25.0
    anomaly_restart_threshold: int = 3
    anomaly_restart_window_minutes: int = 10
    anomaly_silence_minutes: int = 15
    anomaly_silence_services: Tuple[str, ...] = ()
    anomaly_baseline_days: int = 14
    anomaly_peak_factor: float = 1.5
    anomaly_log_spike_consecutive: int = 2
    anomaly_escalation_factor: float = 5.0
    anomaly_http_volume_factor: float = 4.0
    anomaly_http_volume_floor: int = 150
    anomaly_http_volume_consecutive: int = 2
    anomaly_http_endpoint_min_requests: int = 5
    anomaly_endpoint_latency_floor_seconds: float = 3.0
    anomaly_http_drop_baseline_floor: int = 50
    anomaly_http_drop_ratio: float = 0.20
    anomaly_http_drop_severe_ratio: float = 0.05
    anomaly_http_drop_consecutive: int = 3
    anomaly_http_drop_severe_consecutive: int = 10
    anomaly_http_drop_p05_margin: float = 0.10
    anomaly_http_drop_recent_days: int = 3

    def __post_init__(self) -> None:
        self.language = normalize_language(self.language)
        self.error_threshold = (
            max(1, int(self.known_threshold))
            if self.error_threshold is None
            else max(1, int(self.error_threshold))
        )
        self.known_threshold = self.error_threshold
        self.error_window_minutes = (
            max(1, int(self.known_window_minutes))
            if self.error_window_minutes is None
            else max(1, int(self.error_window_minutes))
        )
        self.known_window_minutes = self.error_window_minutes
        self.error_cooldown_minutes = (
            max(0, int(self.known_cooldown_minutes))
            if self.error_cooldown_minutes is None
            else max(0, int(self.error_cooldown_minutes))
        )
        self.known_cooldown_minutes = self.error_cooldown_minutes
        self.critical_threshold_ratio = max(0.01, float(self.critical_threshold_ratio))
        self.docker_max_pool_size = max(10, int(self.docker_max_pool_size))
        self.reconcile_interval_seconds = max(10, int(self.reconcile_interval_seconds))
        self.noise_rate_limit_per_minute = max(1, int(self.noise_rate_limit_per_minute))
        self.service_rate_limit = max(0, int(self.service_rate_limit))
        self.service_rate_window_minutes = max(1, int(self.service_rate_window_minutes))
        self.global_rate_limit = max(0, int(self.global_rate_limit))
        self.global_rate_window_minutes = max(1, int(self.global_rate_window_minutes))
        self.anomaly_baseline_days = max(1, int(self.anomaly_baseline_days))
        self.anomaly_peak_factor = max(1.0, float(self.anomaly_peak_factor))
        self.anomaly_log_spike_consecutive = max(1, int(self.anomaly_log_spike_consecutive))
        self.anomaly_escalation_factor = max(1.5, float(self.anomaly_escalation_factor))
        self.anomaly_http_volume_factor = max(1.1, float(self.anomaly_http_volume_factor))
        self.anomaly_http_volume_floor = max(1, int(self.anomaly_http_volume_floor))
        self.anomaly_http_volume_consecutive = max(1, int(self.anomaly_http_volume_consecutive))
        self.anomaly_http_endpoint_min_requests = max(1, int(self.anomaly_http_endpoint_min_requests))
        self.anomaly_endpoint_latency_floor_seconds = max(
            0.1, float(self.anomaly_endpoint_latency_floor_seconds)
        )
        self.anomaly_http_drop_baseline_floor = max(1, int(self.anomaly_http_drop_baseline_floor))
        self.anomaly_http_drop_ratio = min(0.95, max(0.01, float(self.anomaly_http_drop_ratio)))
        self.anomaly_http_drop_severe_ratio = min(
            self.anomaly_http_drop_ratio, max(0.0, float(self.anomaly_http_drop_severe_ratio))
        )
        self.anomaly_http_drop_consecutive = max(1, int(self.anomaly_http_drop_consecutive))
        self.anomaly_http_drop_severe_consecutive = max(
            1, int(self.anomaly_http_drop_severe_consecutive)
        )
        self.anomaly_http_drop_p05_margin = min(
            0.90, max(0.0, float(self.anomaly_http_drop_p05_margin))
        )
        self.anomaly_http_drop_recent_days = max(1, int(self.anomaly_http_drop_recent_days))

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

        remote_raw = _get_str_env("MONITOR_REMOTE_HOSTS") or _get_str_env(
            "MONITOR_DOCKER_HOSTS"
        )
        err_threshold = _get_int_env(
            "MONITOR_ERROR_THRESHOLD",
            _get_int_env("MONITOR_KNOWN_THRESHOLD", 5, minimum=1),
            minimum=1,
        )
        err_window = _get_int_env(
            "MONITOR_ERROR_WINDOW_MINUTES",
            _get_int_env("MONITOR_KNOWN_WINDOW_MINUTES", 1, minimum=1),
            minimum=1,
        )
        err_cooldown = _get_int_env(
            "MONITOR_ERROR_COOLDOWN_MINUTES",
            _get_int_env("MONITOR_KNOWN_COOLDOWN_MINUTES", 30, minimum=0),
            minimum=0,
        )
        return cls(
            port=_get_int_env("PORT", 5000, minimum=1),
            language=normalize_language(_get_str_env("MONITOR_LANGUAGE", "pt-BR")),
            host_name=_get_str_env("MONITOR_HOST_NAME", "VPS"),
            docker_socket_url=_get_str_env(
                "DOCKER_SOCKET_URL", "unix:///var/run/docker.sock"
            ),
            remote_hosts=_parse_remote_hosts(remote_raw),
            remote_docker_timeout=_get_int_env(
                "MONITOR_REMOTE_DOCKER_TIMEOUT", 15, minimum=3
            ),
            host_offline_minutes=_get_int_env(
                "MONITOR_HOST_OFFLINE_MINUTES", 3, minimum=1
            ),
            reconcile_interval_seconds=_get_int_env(
                "MONITOR_RECONCILE_INTERVAL_SECONDS", 60, minimum=10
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
                "MONITOR_MAX_PATH_CARDINALITY", 80, minimum=10
            ),
            docker_max_pool_size=_get_int_env(
                "MONITOR_DOCKER_MAX_POOL_SIZE", 64, minimum=10
            ),
            http_5xx_as_error=_get_bool_env("HTTP_5XX_AS_ERROR", False),
            telegram_token=telegram_token,
            telegram_chat_id=_get_str_env("TELEGRAM_MONITOR_CHAT_ID"),
            telegram_noise_chat_id=_get_str_env("TELEGRAM_NOISE_CHAT_ID"),
            telegram_allowed_user_ids=_get_csv_set("TELEGRAM_ALLOWED_USER_IDS"),
            telegram_nl_enabled=_get_bool_env("TELEGRAM_NL_ENABLED", True),
            noise_ai_enabled=_get_bool_env("MONITOR_NOISE_AI_ENABLED", True),
            noise_rate_limit_per_minute=_get_int_env(
                "MONITOR_NOISE_RATE_LIMIT_PER_MIN", 15, minimum=1
            ),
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
            known_threshold=err_threshold,
            known_window_minutes=err_window,
            known_cooldown_minutes=err_cooldown,
            error_threshold=err_threshold,
            error_window_minutes=err_window,
            error_cooldown_minutes=err_cooldown,
            critical_threshold_ratio=_get_float_env(
                "MONITOR_CRITICAL_THRESHOLD_RATIO", 0.10, minimum=0.01
            ),
            service_rate_limit=_get_int_env(
                "MONITOR_SERVICE_RATE_LIMIT", 3, minimum=0
            ),
            service_rate_window_minutes=_get_int_env(
                "MONITOR_SERVICE_RATE_WINDOW_MINUTES", 10, minimum=1
            ),
            global_rate_limit=_get_int_env("MONITOR_GLOBAL_RATE_LIMIT", 10, minimum=0),
            global_rate_window_minutes=_get_int_env(
                "MONITOR_GLOBAL_RATE_WINDOW_MINUTES", 10, minimum=1
            ),
            anomaly_enabled=_get_bool_env("ANOMALY_ENABLED", True),
            anomaly_check_interval_seconds=_get_int_env(
                "ANOMALY_CHECK_INTERVAL_SECONDS", 60, minimum=15
            ),
            anomaly_window_minutes=_get_int_env("ANOMALY_WINDOW_MINUTES", 5, minimum=1),
            anomaly_warmup_hours=_get_int_env("ANOMALY_WARMUP_HOURS", 24, minimum=0),
            anomaly_cooldown_minutes=_get_int_env(
                "ANOMALY_COOLDOWN_MINUTES", 30, minimum=0
            ),
            anomaly_log_factor=_get_float_env("ANOMALY_LOG_FACTOR", 4.0, minimum=1.1),
            anomaly_log_floor=_get_int_env("ANOMALY_LOG_FLOOR", 300, minimum=1),
            anomaly_error_factor=_get_float_env("ANOMALY_ERROR_FACTOR", 3.0, minimum=1.1),
            anomaly_error_floor=_get_int_env("ANOMALY_ERROR_FLOOR", 15, minimum=1),
            anomaly_http_min_requests=_get_int_env(
                "ANOMALY_HTTP_MIN_REQUESTS", 10, minimum=1
            ),
            anomaly_latency_factor=_get_float_env(
                "ANOMALY_LATENCY_FACTOR", 3.0, minimum=1.1
            ),
            anomaly_latency_floor_seconds=_get_float_env(
                "ANOMALY_LATENCY_FLOOR_SEC", 2.0, minimum=0.1
            ),
            anomaly_http_5xx_pct=_get_float_env("ANOMALY_HTTP_5XX_PCT", 5.0, minimum=0.1),
            anomaly_http_4xx_pct=_get_float_env(
                "ANOMALY_HTTP_4XX_PCT", 25.0, minimum=0.1
            ),
            anomaly_restart_threshold=_get_int_env(
                "ANOMALY_RESTART_THRESHOLD", 3, minimum=2
            ),
            anomaly_restart_window_minutes=_get_int_env(
                "ANOMALY_RESTART_WINDOW_MINUTES", 10, minimum=1
            ),
            anomaly_silence_minutes=_get_int_env(
                "ANOMALY_SILENCE_MINUTES", 15, minimum=1
            ),
            anomaly_silence_services=_get_csv_tuple("ANOMALY_SILENCE_SERVICES"),
            anomaly_baseline_days=_get_int_env(
                "ANOMALY_BASELINE_DAYS", 14, minimum=1
            ),
            anomaly_peak_factor=_get_float_env(
                "ANOMALY_PEAK_FACTOR", 1.5, minimum=1.0
            ),
            anomaly_log_spike_consecutive=_get_int_env(
                "ANOMALY_LOG_SPIKE_CONSECUTIVE", 2, minimum=1
            ),
            anomaly_escalation_factor=_get_float_env(
                "ANOMALY_ESCALATION_FACTOR", 5.0, minimum=1.5
            ),
            anomaly_http_volume_factor=_get_float_env(
                "ANOMALY_HTTP_VOLUME_FACTOR", 4.0, minimum=1.1
            ),
            anomaly_http_volume_floor=_get_int_env(
                "ANOMALY_HTTP_VOLUME_FLOOR", 150, minimum=1
            ),
            anomaly_http_volume_consecutive=_get_int_env(
                "ANOMALY_HTTP_VOLUME_CONSECUTIVE", 2, minimum=1
            ),
            anomaly_http_endpoint_min_requests=_get_int_env(
                "ANOMALY_HTTP_ENDPOINT_MIN_REQUESTS", 5, minimum=1
            ),
            anomaly_endpoint_latency_floor_seconds=_get_float_env(
                "ANOMALY_ENDPOINT_LATENCY_FLOOR_SEC",
                _get_float_env("ANOMALY_ENDPOINT_LATENCY_FLOOR_SECONDS", 3.0, minimum=0.1),
                minimum=0.1,
            ),
            anomaly_http_drop_baseline_floor=_get_int_env(
                "ANOMALY_HTTP_DROP_BASELINE_FLOOR", 50, minimum=1
            ),
            anomaly_http_drop_ratio=_get_float_env(
                "ANOMALY_HTTP_DROP_RATIO", 0.20, minimum=0.01
            ),
            anomaly_http_drop_severe_ratio=_get_float_env(
                "ANOMALY_HTTP_DROP_SEVERE_RATIO", 0.05, minimum=0.0
            ),
            anomaly_http_drop_consecutive=_get_int_env(
                "ANOMALY_HTTP_DROP_CONSECUTIVE", 3, minimum=1
            ),
            anomaly_http_drop_severe_consecutive=_get_int_env(
                "ANOMALY_HTTP_DROP_SEVERE_CONSECUTIVE", 10, minimum=1
            ),
            anomaly_http_drop_p05_margin=_get_float_env(
                "ANOMALY_HTTP_DROP_P05_MARGIN", 0.10, minimum=0.0
            ),
            anomaly_http_drop_recent_days=_get_int_env(
                "ANOMALY_HTTP_DROP_RECENT_DAYS", 3, minimum=1
            ),
        )

    def get_docker_hosts(self) -> List[Tuple[str, str, bool]]:
        local_name = self.host_name or "VPS"
        hosts: List[Tuple[str, str, bool]] = []
        has_local_in_remote = any(
            name == local_name and url.startswith("unix://")
            for name, url in self.remote_hosts
        )
        if not has_local_in_remote:
            hosts.append((local_name, self.docker_socket_url, True))
        for name, url in self.remote_hosts:
            is_local = url.startswith("unix://") and name == local_name
            hosts.append((name, url, is_local))
        return hosts
