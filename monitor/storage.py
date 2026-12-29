from datetime import datetime, timedelta, timezone
import math
import os
import sqlite3
import threading
from typing import Dict, List, Optional, Set, Tuple, Union

from monitor.parser import HttpMetric


def _parse_iso_utc(value: Optional[str]) -> Optional[datetime]:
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
    return dt.astimezone(timezone.utc)


def _minute_bucket(ts: datetime) -> str:
    dt = ts.astimezone(timezone.utc) if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    return dt.replace(second=0, microsecond=0).strftime("%Y-%m-%dT%H:%M:00Z")


def _status_class(status: int) -> str:
    return f"{status // 100}xx"


def _normalize_fp(fp: str) -> str:
    cleaned = (fp or "").strip()
    if not cleaned:
        return ""
    if cleaned == "*":
        return "*"
    return cleaned if cleaned.startswith("fp:") else f"fp:{cleaned}"


def _resolve_svc(app_name: str, service_name: Optional[str]) -> str:
    return (service_name or app_name or "").strip()


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil(pct * len(ordered)) - 1))
    return float(ordered[idx])


def _format_app_service(app_name: str, service_name: Optional[str]) -> str:
    if service_name and service_name != app_name:
        return f"{app_name} ({service_name})"
    return app_name


class MonitorStorage:
    """Thread-safe SQLite WAL storage with in-RAM batch accumulator for stats."""

    def __init__(self, db_path: str, retention_days: int = 30, default_host: str = "VPS"):
        self.db_path = db_path
        self.retention_days = max(1, retention_days)
        self.default_host = (default_host or "VPS").strip()
        parent = os.path.dirname(os.path.abspath(db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)

        self._db_lock = threading.Lock()
        self._buf_lock = threading.Lock()
        self._rules_lock = threading.Lock()
        self._rules_cache: Optional[List[dict]] = None
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

        self._checkpoints: Dict[Tuple[str, str], Tuple[str, str, str, int]] = {}
        self._log_buckets: Dict[Tuple[str, str, str, str, str, str], int] = {}
        self._http_buckets: Dict[Tuple[str, str, str, str, str, str, str, int], List[float]] = {}
        self._error_updates: Dict[Tuple[str, str, str, str], dict] = {}
        self._error_buckets: Dict[Tuple[str, str, str, str, str], int] = {}
        self._docker_events: List[Tuple[str, str, str, str, str, str, str, str]] = []

    def _resolve_host(self, host_name: str = "") -> str:
        return (host_name or self.default_host or "VPS").strip()

    @staticmethod
    def _table_columns(cur: sqlite3.Cursor, table: str) -> Set[str]:
        rows = cur.execute(f"PRAGMA table_info({table})").fetchall()
        return {row[1] for row in rows}

    def _migrate_add_service_name(self, cur: sqlite3.Cursor) -> None:
        if "service_name" not in self._table_columns(cur, "container_checkpoints"):
            cur.execute(
                "ALTER TABLE container_checkpoints ADD COLUMN service_name TEXT NOT NULL DEFAULT ''"
            )
            cur.execute(
                "UPDATE container_checkpoints SET service_name = app_name WHERE service_name = ''"
            )

        if "service_name" not in self._table_columns(cur, "docker_events"):
            cur.execute(
                "ALTER TABLE docker_events ADD COLUMN service_name TEXT NOT NULL DEFAULT ''"
            )
            cur.execute(
                "UPDATE docker_events SET service_name = app_name WHERE service_name = ''"
            )

        if "service_name" not in self._table_columns(cur, "error_fingerprints"):
            cur.executescript(
                """
                CREATE TABLE error_fingerprints_new (
                    fingerprint TEXT NOT NULL,
                    app_name TEXT NOT NULL,
                    service_name TEXT NOT NULL DEFAULT '',
                    level TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    count INTEGER NOT NULL,
                    last_sample TEXT NOT NULL,
                    ai_summary TEXT,
                    PRIMARY KEY(fingerprint, app_name, service_name)
                );
                INSERT INTO error_fingerprints_new
                    (fingerprint, app_name, service_name, level, first_seen, last_seen, count, last_sample, ai_summary)
                SELECT fingerprint, app_name, app_name, level, first_seen, last_seen, count, last_sample, ai_summary
                FROM error_fingerprints;
                DROP TABLE error_fingerprints;
                ALTER TABLE error_fingerprints_new RENAME TO error_fingerprints;
                """
            )

        if "service_name" not in self._table_columns(cur, "log_stats_buckets"):
            cur.executescript(
                """
                CREATE TABLE log_stats_buckets_new (
                    bucket_ts TEXT NOT NULL,
                    app_name TEXT NOT NULL,
                    service_name TEXT NOT NULL DEFAULT '',
                    container_name TEXT NOT NULL,
                    level TEXT NOT NULL,
                    count INTEGER NOT NULL,
                    PRIMARY KEY(bucket_ts, app_name, service_name, container_name, level)
                );
                INSERT INTO log_stats_buckets_new
                    (bucket_ts, app_name, service_name, container_name, level, count)
                SELECT bucket_ts, app_name, app_name, container_name, level, count
                FROM log_stats_buckets;
                DROP TABLE log_stats_buckets;
                ALTER TABLE log_stats_buckets_new RENAME TO log_stats_buckets;
                """
            )

        if "service_name" not in self._table_columns(cur, "http_endpoint_stats"):
            cur.executescript(
                """
                CREATE TABLE http_endpoint_stats_new (
                    bucket_ts TEXT NOT NULL,
                    app_name TEXT NOT NULL,
                    service_name TEXT NOT NULL DEFAULT '',
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    status_class TEXT NOT NULL,
                    count INTEGER NOT NULL,
                    duration_sum REAL NOT NULL,
                    duration_max REAL NOT NULL,
                    PRIMARY KEY(bucket_ts, app_name, service_name, method, path, status_class)
                );
                INSERT INTO http_endpoint_stats_new
                    (bucket_ts, app_name, service_name, method, path, status_class, count, duration_sum, duration_max)
                SELECT bucket_ts, app_name, app_name, method, path, status_class, count, duration_sum, duration_max
                FROM http_endpoint_stats;
                DROP TABLE http_endpoint_stats;
                ALTER TABLE http_endpoint_stats_new RENAME TO http_endpoint_stats;
                """
            )

    def _migrate_add_status_code(self, cur: sqlite3.Cursor) -> None:
        if "status_code" not in self._table_columns(cur, "http_endpoint_stats"):
            cur.executescript(
                """
                CREATE TABLE http_endpoint_stats_new (
                    bucket_ts TEXT NOT NULL,
                    app_name TEXT NOT NULL,
                    service_name TEXT NOT NULL DEFAULT '',
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    status_class TEXT NOT NULL,
                    status_code INTEGER NOT NULL DEFAULT 0,
                    count INTEGER NOT NULL,
                    duration_sum REAL NOT NULL,
                    duration_max REAL NOT NULL,
                    PRIMARY KEY(bucket_ts, app_name, service_name, method, path, status_class, status_code)
                );
                INSERT INTO http_endpoint_stats_new
                    (bucket_ts, app_name, service_name, method, path, status_class, status_code, count, duration_sum, duration_max)
                SELECT bucket_ts, app_name, service_name, method, path, status_class, 0, count, duration_sum, duration_max
                FROM http_endpoint_stats;
                DROP TABLE http_endpoint_stats;
                ALTER TABLE http_endpoint_stats_new RENAME TO http_endpoint_stats;
                """
            )

    def _migrate_add_host_name(self, cur: sqlite3.Cursor) -> None:
        host = self.default_host

        if "host_name" not in self._table_columns(cur, "rules"):
            cur.executescript(
                """
                CREATE TABLE rules_new (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scope TEXT NOT NULL,
                    host_name TEXT NOT NULL DEFAULT '*',
                    service_name TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    action TEXT NOT NULL,
                    threshold INTEGER,
                    window_minutes INTEGER,
                    cooldown_minutes INTEGER,
                    expires_at TEXT,
                    reason TEXT,
                    updated_at TEXT NOT NULL,
                    UNIQUE(scope, host_name, service_name, fingerprint)
                );
                INSERT INTO rules_new
                    (id, scope, host_name, service_name, fingerprint, action, threshold,
                     window_minutes, cooldown_minutes, expires_at, reason, updated_at)
                SELECT id, scope, '*', service_name, fingerprint, action, threshold,
                       window_minutes, cooldown_minutes, expires_at, reason, updated_at
                FROM rules;
                DROP TABLE rules;
                ALTER TABLE rules_new RENAME TO rules;
                """
            )

        if "host_name" not in self._table_columns(cur, "container_checkpoints"):
            cur.execute(
                """
                CREATE TABLE container_checkpoints_new (
                    host_name TEXT NOT NULL DEFAULT '',
                    container_id TEXT NOT NULL,
                    container_name TEXT NOT NULL,
                    app_name TEXT NOT NULL,
                    service_name TEXT NOT NULL DEFAULT '',
                    last_ts_ns INTEGER NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY(host_name, container_id)
                )
                """
            )
            cur.execute(
                """
                INSERT INTO container_checkpoints_new
                    (host_name, container_id, container_name, app_name, service_name, last_ts_ns, updated_at)
                SELECT ?, container_id, container_name, app_name, service_name, last_ts_ns, updated_at
                FROM container_checkpoints
                """,
                (host,),
            )
            cur.execute("DROP TABLE container_checkpoints")
            cur.execute("ALTER TABLE container_checkpoints_new RENAME TO container_checkpoints")

        if "host_name" not in self._table_columns(cur, "error_fingerprints"):
            cur.execute(
                """
                CREATE TABLE error_fingerprints_new (
                    fingerprint TEXT NOT NULL,
                    host_name TEXT NOT NULL DEFAULT '',
                    app_name TEXT NOT NULL,
                    service_name TEXT NOT NULL DEFAULT '',
                    level TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    count INTEGER NOT NULL,
                    last_sample TEXT NOT NULL,
                    ai_summary TEXT,
                    PRIMARY KEY(fingerprint, host_name, app_name, service_name)
                )
                """
            )
            cur.execute(
                """
                INSERT INTO error_fingerprints_new
                    (fingerprint, host_name, app_name, service_name, level, first_seen, last_seen, count, last_sample, ai_summary)
                SELECT fingerprint, ?, app_name, service_name, level, first_seen, last_seen, count, last_sample, ai_summary
                FROM error_fingerprints
                """,
                (host,),
            )
            cur.execute("DROP TABLE error_fingerprints")
            cur.execute("ALTER TABLE error_fingerprints_new RENAME TO error_fingerprints")

        if "host_name" not in self._table_columns(cur, "log_stats_buckets"):
            cur.execute(
                """
                CREATE TABLE log_stats_buckets_new (
                    bucket_ts TEXT NOT NULL,
                    host_name TEXT NOT NULL DEFAULT '',
                    app_name TEXT NOT NULL,
                    service_name TEXT NOT NULL DEFAULT '',
                    container_name TEXT NOT NULL,
                    level TEXT NOT NULL,
                    count INTEGER NOT NULL,
                    PRIMARY KEY(bucket_ts, host_name, app_name, service_name, container_name, level)
                )
                """
            )
            cur.execute(
                """
                INSERT INTO log_stats_buckets_new
                    (bucket_ts, host_name, app_name, service_name, container_name, level, count)
                SELECT bucket_ts, ?, app_name, service_name, container_name, level, count
                FROM log_stats_buckets
                """,
                (host,),
            )
            cur.execute("DROP TABLE log_stats_buckets")
            cur.execute("ALTER TABLE log_stats_buckets_new RENAME TO log_stats_buckets")

        if "host_name" not in self._table_columns(cur, "http_endpoint_stats"):
            cur.execute(
                """
                CREATE TABLE http_endpoint_stats_new (
                    bucket_ts TEXT NOT NULL,
                    host_name TEXT NOT NULL DEFAULT '',
                    app_name TEXT NOT NULL,
                    service_name TEXT NOT NULL DEFAULT '',
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    status_class TEXT NOT NULL,
                    status_code INTEGER NOT NULL DEFAULT 0,
                    count INTEGER NOT NULL,
                    duration_sum REAL NOT NULL,
                    duration_max REAL NOT NULL,
                    PRIMARY KEY(bucket_ts, host_name, app_name, service_name, method, path, status_class, status_code)
                )
                """
            )
            cur.execute(
                """
                INSERT INTO http_endpoint_stats_new
                    (bucket_ts, host_name, app_name, service_name, method, path, status_class, status_code, count, duration_sum, duration_max)
                SELECT bucket_ts, ?, app_name, service_name, method, path, status_class, status_code, count, duration_sum, duration_max
                FROM http_endpoint_stats
                """,
                (host,),
            )
            cur.execute("DROP TABLE http_endpoint_stats")
            cur.execute("ALTER TABLE http_endpoint_stats_new RENAME TO http_endpoint_stats")

        if "host_name" not in self._table_columns(cur, "docker_events"):
            cur.execute(
                "ALTER TABLE docker_events ADD COLUMN host_name TEXT NOT NULL DEFAULT ''"
            )
            cur.execute(
                "UPDATE docker_events SET host_name = ? WHERE host_name = ''",
                (host,),
            )

    def _migrate_add_ai_prompt_version(self, cur: sqlite3.Cursor) -> None:
        if "ai_prompt_version" not in self._table_columns(cur, "error_fingerprints"):
            cur.execute(
                "ALTER TABLE error_fingerprints ADD COLUMN ai_prompt_version TEXT"
            )

    def _init_schema(self) -> None:
        with self._db_lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode = WAL")
            cur.execute("PRAGMA synchronous = NORMAL")
            cur.execute("PRAGMA busy_timeout = 5000")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scope TEXT NOT NULL,
                    host_name TEXT NOT NULL DEFAULT '*',
                    service_name TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    action TEXT NOT NULL,
                    threshold INTEGER,
                    window_minutes INTEGER,
                    cooldown_minutes INTEGER,
                    expires_at TEXT,
                    reason TEXT,
                    updated_at TEXT NOT NULL,
                    UNIQUE(scope, host_name, service_name, fingerprint)
                );

                CREATE TABLE IF NOT EXISTS container_checkpoints (
                    host_name TEXT NOT NULL DEFAULT '',
                    container_id TEXT NOT NULL,
                    container_name TEXT NOT NULL,
                    app_name TEXT NOT NULL,
                    service_name TEXT NOT NULL DEFAULT '',
                    last_ts_ns INTEGER NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY(host_name, container_id)
                );

                CREATE TABLE IF NOT EXISTS error_fingerprints (
                    fingerprint TEXT NOT NULL,
                    host_name TEXT NOT NULL DEFAULT '',
                    app_name TEXT NOT NULL,
                    service_name TEXT NOT NULL DEFAULT '',
                    level TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    count INTEGER NOT NULL,
                    last_sample TEXT NOT NULL,
                    ai_summary TEXT,
                    ai_prompt_version TEXT,
                    PRIMARY KEY(fingerprint, host_name, app_name, service_name)
                );

                CREATE TABLE IF NOT EXISTS error_fingerprint_buckets (
                    bucket_ts TEXT NOT NULL,
                    host_name TEXT NOT NULL DEFAULT '',
                    app_name TEXT NOT NULL,
                    service_name TEXT NOT NULL DEFAULT '',
                    fingerprint TEXT NOT NULL,
                    count INTEGER NOT NULL,
                    PRIMARY KEY(bucket_ts, host_name, app_name, service_name, fingerprint)
                );

                CREATE TABLE IF NOT EXISTS log_stats_buckets (
                    bucket_ts TEXT NOT NULL,
                    host_name TEXT NOT NULL DEFAULT '',
                    app_name TEXT NOT NULL,
                    service_name TEXT NOT NULL DEFAULT '',
                    container_name TEXT NOT NULL,
                    level TEXT NOT NULL,
                    count INTEGER NOT NULL,
                    PRIMARY KEY(bucket_ts, host_name, app_name, service_name, container_name, level)
                );

                CREATE TABLE IF NOT EXISTS http_endpoint_stats (
                    bucket_ts TEXT NOT NULL,
                    host_name TEXT NOT NULL DEFAULT '',
                    app_name TEXT NOT NULL,
                    service_name TEXT NOT NULL DEFAULT '',
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    status_class TEXT NOT NULL,
                    status_code INTEGER NOT NULL DEFAULT 0,
                    count INTEGER NOT NULL,
                    duration_sum REAL NOT NULL,
                    duration_max REAL NOT NULL,
                    PRIMARY KEY(bucket_ts, host_name, app_name, service_name, method, path, status_class, status_code)
                );

                CREATE TABLE IF NOT EXISTS docker_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    host_name TEXT NOT NULL DEFAULT '',
                    app_name TEXT NOT NULL,
                    service_name TEXT NOT NULL DEFAULT '',
                    container_name TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    exit_code TEXT,
                    details TEXT
                );
                """
            )
            self._migrate_add_service_name(cur)
            self._migrate_add_status_code(cur)
            self._migrate_add_host_name(cur)
            self._migrate_add_ai_prompt_version(cur)
            cur.executescript(
                """
                CREATE INDEX IF NOT EXISTS idx_log_buckets_ts ON log_stats_buckets(bucket_ts);
                CREATE INDEX IF NOT EXISTS idx_http_stats_ts ON http_endpoint_stats(bucket_ts);
                CREATE INDEX IF NOT EXISTS idx_docker_events_ts ON docker_events(ts);
                CREATE INDEX IF NOT EXISTS idx_error_fp_last_seen ON error_fingerprints(last_seen);
                CREATE INDEX IF NOT EXISTS idx_error_fp_buckets_ts ON error_fingerprint_buckets(bucket_ts);
                """
            )
            self._conn.commit()

    def close(self) -> None:
        self.flush()
        with self._db_lock:
            self._conn.close()

    # ------------------------------------------------------------------
    # In-RAM Batch Accumulators
    # ------------------------------------------------------------------
    def update_checkpoint(
        self,
        container_id: str,
        container_name: str,
        app_name: str,
        ts_ns: int,
        service_name: str = "",
        host_name: str = "",
    ) -> None:
        h = self._resolve_host(host_name)
        svc = _resolve_svc(app_name, service_name)
        key = (h, container_id)
        with self._buf_lock:
            existing = self._checkpoints.get(key)
            if existing is None or ts_ns > existing[3]:
                self._checkpoints[key] = (container_name, app_name, svc, ts_ns)

    def record_log(
        self,
        ts: datetime,
        app_name: str,
        container_name: str,
        level: str,
        service_name: str = "",
        host_name: str = "",
    ) -> None:
        h = self._resolve_host(host_name)
        svc = _resolve_svc(app_name, service_name)
        key = (_minute_bucket(ts), h, app_name, svc, container_name, level)
        with self._buf_lock:
            self._log_buckets[key] = self._log_buckets.get(key, 0) + 1

    def record_http(
        self,
        ts: datetime,
        app_name: str,
        metric: HttpMetric,
        service_name: str = "",
        host_name: str = "",
    ) -> None:
        h = self._resolve_host(host_name)
        svc = _resolve_svc(app_name, service_name)
        status_code = int(metric.status)
        key = (
            _minute_bucket(ts),
            h,
            app_name,
            svc,
            metric.method,
            metric.path,
            _status_class(status_code),
            status_code,
        )
        dur = metric.duration_seconds if metric.duration_seconds is not None else 0.0
        with self._buf_lock:
            entry = self._http_buckets.get(key)
            if entry is None:
                self._http_buckets[key] = [1, dur, dur]
            else:
                entry[0] += 1
                entry[1] += dur
                if dur > entry[2]:
                    entry[2] = dur

    def record_error(
        self,
        fingerprint: str,
        app_name: str,
        level: str,
        ts: datetime,
        sample: str,
        ai_summary: Optional[str] = None,
        service_name: str = "",
        host_name: str = "",
        ai_prompt_version: Optional[str] = None,
    ) -> None:
        h = self._resolve_host(host_name)
        fp = _normalize_fp(fingerprint)
        svc = _resolve_svc(app_name, service_name)
        ts_iso = (
            ts.astimezone(timezone.utc) if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        key = (fp, h, app_name, svc)
        bucket_key = (_minute_bucket(ts), h, app_name, svc, fp)
        with self._buf_lock:
            existing = self._error_updates.get(key)
            if existing is None:
                self._error_updates[key] = {
                    "level": level,
                    "first_seen": ts_iso,
                    "last_seen": ts_iso,
                    "count": 1,
                    "sample": sample[:1000],
                    "ai_summary": ai_summary,
                    "ai_prompt_version": ai_prompt_version if ai_summary else None,
                }
            else:
                existing["level"] = level
                if ts_iso < existing["first_seen"]:
                    existing["first_seen"] = ts_iso
                if ts_iso >= existing["last_seen"]:
                    existing["last_seen"] = ts_iso
                    existing["sample"] = sample[:1000]
                existing["count"] += 1
                if ai_summary:
                    existing["ai_summary"] = ai_summary
                    existing["ai_prompt_version"] = ai_prompt_version
            self._error_buckets[bucket_key] = self._error_buckets.get(bucket_key, 0) + 1

    def update_error_ai_summary(
        self,
        fingerprint: str,
        app_name: str,
        ai_summary: str,
        service_name: str = "",
        host_name: str = "",
        prompt_version: Optional[str] = None,
    ) -> None:
        if not ai_summary:
            return
        h = self._resolve_host(host_name)
        fp = _normalize_fp(fingerprint)
        svc = _resolve_svc(app_name, service_name)
        trimmed = ai_summary[:1000]
        with self._buf_lock:
            existing = self._error_updates.get((fp, h, app_name, svc))
            if existing is not None:
                existing["ai_summary"] = trimmed
                existing["ai_prompt_version"] = prompt_version
                return
        with self._db_lock:
            self._conn.execute(
                """
                UPDATE error_fingerprints
                SET ai_summary = ?, ai_prompt_version = ?
                WHERE fingerprint = ? AND host_name = ? AND app_name = ? AND service_name = ?
                """,
                (trimmed, prompt_version, fp, h, app_name, svc),
            )
            self._conn.commit()

    def get_error_ai_summary(
        self,
        fingerprint: str,
        app_name: str,
        service_name: str = "",
        host_name: str = "",
        expected_prompt_version: Optional[str] = None,
    ) -> Optional[str]:
        h = self._resolve_host(host_name)
        fp = _normalize_fp(fingerprint)
        svc = _resolve_svc(app_name, service_name)
        with self._buf_lock:
            existing = self._error_updates.get((fp, h, app_name, svc))
            if existing is not None and existing.get("ai_summary"):
                if (
                    expected_prompt_version is None
                    or existing.get("ai_prompt_version") == expected_prompt_version
                ):
                    return existing["ai_summary"]
                return None
        with self._db_lock:
            row = self._conn.execute(
                """
                SELECT ai_summary, ai_prompt_version FROM error_fingerprints
                WHERE fingerprint = ? AND host_name = ? AND app_name = ? AND service_name = ?
                """,
                (fp, h, app_name, svc),
            ).fetchone()
            if row is not None and row["ai_summary"]:
                if (
                    expected_prompt_version is None
                    or row["ai_prompt_version"] == expected_prompt_version
                ):
                    return row["ai_summary"]
            return None

    def get_operational_context(
        self,
        host_name: str,
        app_name: str,
        service_name: str,
        fingerprint: str,
        now_utc: Optional[datetime] = None,
        co_window_minutes: int = 2,
        restart_window_minutes: int = 15,
        max_co_errors: int = 4,
    ) -> dict:
        """Return compact operational context from SQLite + in-RAM buffers without forcing flush."""
        h = self._resolve_host(host_name)
        svc = _resolve_svc(app_name, service_name)
        fp = _normalize_fp(fingerprint)
        now = now_utc or datetime.now(timezone.utc)
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        else:
            now = now.astimezone(timezone.utc)

        now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        cutoff_24h_bucket = _minute_bucket(now - timedelta(hours=24))
        cutoff_15m_iso = (now - timedelta(minutes=max(1, restart_window_minutes))).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        co_start_iso = (now - timedelta(minutes=max(1, co_window_minutes))).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        co_end_iso = (now + timedelta(minutes=max(1, co_window_minutes))).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )

        ram_fp: Optional[dict] = None
        ram_24h = 0
        ram_die = 0
        ram_restart = 0
        ram_co: Dict[Tuple[str, str, str], dict] = {}
        with self._buf_lock:
            raw_cur = self._error_updates.get((fp, h, app_name, svc))
            if raw_cur is not None:
                ram_fp = dict(raw_cur)
            for (b_ts, bh, bapp, bsvc, bfp), cnt in self._error_buckets.items():
                if (
                    bh == h
                    and bapp == app_name
                    and bsvc == svc
                    and bfp == fp
                    and b_ts >= cutoff_24h_bucket
                ):
                    ram_24h += cnt
            for ev_ts, ev_h, ev_app, ev_svc, _cname, ev_type, _ec, _det in self._docker_events:
                if (
                    ev_h == h
                    and (ev_svc == svc or ev_app == app_name)
                    and cutoff_15m_iso <= ev_ts <= now_iso
                ):
                    if ev_type == "die":
                        ram_die += 1
                    elif ev_type == "restart":
                        ram_restart += 1
            for (efp, eh, eapp, esvc), item in self._error_updates.items():
                if eh != h or (efp == fp and eapp == app_name and esvc == svc):
                    continue
                last_seen = item.get("last_seen") or ""
                if co_start_iso <= last_seen <= co_end_iso:
                    ram_co[(eapp, esvc, efp)] = {
                        "app_name": eapp,
                        "service_name": esvc,
                        "fingerprint": efp,
                        "level": item.get("level") or "ERROR",
                        "last_seen": last_seen,
                        "sample": item.get("sample") or "",
                    }

        with self._db_lock:
            fp_row = self._conn.execute(
                """
                SELECT first_seen, count
                FROM error_fingerprints
                WHERE fingerprint = ? AND host_name = ? AND app_name = ? AND service_name = ?
                """,
                (fp, h, app_name, svc),
            ).fetchone()

            win_row = self._conn.execute(
                """
                SELECT COALESCE(SUM(count), 0) AS total
                FROM error_fingerprint_buckets
                WHERE bucket_ts >= ? AND host_name = ? AND app_name = ? AND service_name = ? AND fingerprint = ?
                """,
                (cutoff_24h_bucket, h, app_name, svc, fp),
            ).fetchone()

            res_row = self._conn.execute(
                """
                SELECT
                    SUM(CASE WHEN event_type = 'die' THEN 1 ELSE 0 END) AS die_count,
                    SUM(CASE WHEN event_type = 'restart' THEN 1 ELSE 0 END) AS restart_count
                FROM docker_events
                WHERE host_name = ?
                  AND (service_name = ? OR app_name = ?)
                  AND ts >= ? AND ts <= ?
                  AND event_type IN ('die', 'restart')
                """,
                (h, svc, app_name, cutoff_15m_iso, now_iso),
            ).fetchone()

            co_rows = self._conn.execute(
                """
                SELECT app_name, service_name, fingerprint, level, last_seen, last_sample
                FROM error_fingerprints
                WHERE host_name = ?
                  AND last_seen >= ? AND last_seen <= ?
                  AND NOT (fingerprint = ? AND app_name = ? AND service_name = ?)
                ORDER BY last_seen DESC
                LIMIT ?
                """,
                (h, co_start_iso, co_end_iso, fp, app_name, svc, max(1, max_co_errors) * 2),
            ).fetchall()

        db_first = str(fp_row["first_seen"]) if fp_row is not None and fp_row["first_seen"] else ""
        ram_first = str(ram_fp["first_seen"]) if ram_fp and ram_fp.get("first_seen") else ""
        candidates_first = [x for x in (db_first, ram_first) if x]
        first_seen = min(candidates_first) if candidates_first else now_iso

        db_count = int(fp_row["count"] or 0) if fp_row is not None else 0
        ram_count = int(ram_fp.get("count") or 0) if ram_fp else 0
        total_count = db_count + ram_count

        db_24h = int(win_row["total"] or 0) if win_row is not None else 0
        window_count_24h = db_24h + ram_24h

        db_die = int(res_row["die_count"] or 0) if res_row is not None else 0
        db_restart = int(res_row["restart_count"] or 0) if res_row is not None else 0
        restarts_15m = max(db_die + ram_die, db_restart + ram_restart)

        merged_co: Dict[Tuple[str, str, str], dict] = {}
        for r in co_rows:
            k = (r["app_name"], r["service_name"], r["fingerprint"])
            merged_co[k] = {
                "app_name": r["app_name"],
                "service_name": r["service_name"],
                "fingerprint": r["fingerprint"],
                "level": r["level"] or "ERROR",
                "last_seen": r["last_seen"] or "",
                "sample": r["last_sample"] or "",
            }
        for k, item in ram_co.items():
            prev = merged_co.get(k)
            if prev is None or item["last_seen"] >= prev["last_seen"]:
                merged_co[k] = item

        co_sorted = sorted(
            merged_co.values(), key=lambda x: x["last_seen"], reverse=True
        )[: max(1, max_co_errors)]
        co_compact = []
        for item in co_sorted:
            first_line = ""
            for ln in str(item.get("sample") or "").splitlines():
                if ln.strip():
                    first_line = ln.strip()
                    break
            co_compact.append(
                {
                    "app_name": item["app_name"],
                    "service_name": item["service_name"],
                    "fingerprint": item["fingerprint"],
                    "level": item["level"],
                    "sample_head": first_line[:60],
                }
            )

        return {
            "host_name": h,
            "app_name": app_name,
            "service_name": svc,
            "fingerprint": fp,
            "first_seen": first_seen,
            "window_count_24h": window_count_24h,
            "total_count": total_count,
            "restarts_15m": restarts_15m,
            "co_occurring_errors": co_compact,
        }

    def record_docker_event(
        self,
        ts: datetime,
        app_name: str,
        container_name: str,
        event_type: str,
        exit_code: str = "",
        details: str = "",
        service_name: str = "",
        host_name: str = "",
    ) -> None:
        h = self._resolve_host(host_name)
        svc = _resolve_svc(app_name, service_name)
        ts_iso = (
            ts.astimezone(timezone.utc) if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._buf_lock:
            self._docker_events.append(
                (ts_iso, h, app_name, svc, container_name, event_type, exit_code or "", details[:500])
            )

    def flush(self) -> None:
        with self._buf_lock:
            if not (
                self._checkpoints
                or self._log_buckets
                or self._http_buckets
                or self._error_updates
                or self._error_buckets
                or self._docker_events
            ):
                return
            checkpoints = self._checkpoints
            log_buckets = self._log_buckets
            http_buckets = self._http_buckets
            error_updates = self._error_updates
            error_buckets = self._error_buckets
            docker_events = self._docker_events
            self._checkpoints = {}
            self._log_buckets = {}
            self._http_buckets = {}
            self._error_updates = {}
            self._error_buckets = {}
            self._docker_events = []

        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._db_lock:
            with self._conn:
                if checkpoints:
                    self._conn.executemany(
                        """
                        INSERT INTO container_checkpoints
                            (host_name, container_id, container_name, app_name, service_name, last_ts_ns, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(host_name, container_id) DO UPDATE SET
                            container_name = excluded.container_name,
                            app_name = excluded.app_name,
                            service_name = excluded.service_name,
                            last_ts_ns = MAX(container_checkpoints.last_ts_ns, excluded.last_ts_ns),
                            updated_at = excluded.updated_at
                        """,
                        [
                            (h, cid, cname, app, svc, ts_ns, now_iso)
                            for (h, cid), (cname, app, svc, ts_ns) in checkpoints.items()
                        ],
                    )

                if log_buckets:
                    self._conn.executemany(
                        """
                        INSERT INTO log_stats_buckets
                            (bucket_ts, host_name, app_name, service_name, container_name, level, count)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(bucket_ts, host_name, app_name, service_name, container_name, level) DO UPDATE SET
                            count = log_stats_buckets.count + excluded.count
                        """,
                        [
                            (b_ts, h, app, svc, cname, lvl, cnt)
                            for (b_ts, h, app, svc, cname, lvl), cnt in log_buckets.items()
                        ],
                    )

                if http_buckets:
                    self._conn.executemany(
                        """
                        INSERT INTO http_endpoint_stats
                            (bucket_ts, host_name, app_name, service_name, method, path, status_class, status_code, count, duration_sum, duration_max)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(bucket_ts, host_name, app_name, service_name, method, path, status_class, status_code) DO UPDATE SET
                            count = http_endpoint_stats.count + excluded.count,
                            duration_sum = http_endpoint_stats.duration_sum + excluded.duration_sum,
                            duration_max = MAX(http_endpoint_stats.duration_max, excluded.duration_max)
                        """,
                        [
                            (b_ts, h, app, svc, method, path, sclass, scode, int(vals[0]), vals[1], vals[2])
                            for (b_ts, h, app, svc, method, path, sclass, scode), vals in http_buckets.items()
                        ],
                    )

                if error_updates:
                    self._conn.executemany(
                        """
                        INSERT INTO error_fingerprints
                            (fingerprint, host_name, app_name, service_name, level, first_seen, last_seen, count, last_sample, ai_summary, ai_prompt_version)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(fingerprint, host_name, app_name, service_name) DO UPDATE SET
                            level = excluded.level,
                            first_seen = MIN(error_fingerprints.first_seen, excluded.first_seen),
                            last_seen = MAX(error_fingerprints.last_seen, excluded.last_seen),
                            count = error_fingerprints.count + excluded.count,
                            last_sample = excluded.last_sample,
                            ai_summary = COALESCE(excluded.ai_summary, error_fingerprints.ai_summary),
                            ai_prompt_version = CASE
                                WHEN excluded.ai_summary IS NOT NULL THEN excluded.ai_prompt_version
                                ELSE error_fingerprints.ai_prompt_version
                            END
                        """,
                        [
                            (
                                fp,
                                h,
                                app,
                                svc,
                                item["level"],
                                item["first_seen"],
                                item["last_seen"],
                                item["count"],
                                item["sample"],
                                item["ai_summary"],
                                item.get("ai_prompt_version"),
                            )
                            for (fp, h, app, svc), item in error_updates.items()
                        ],
                    )

                if error_buckets:
                    self._conn.executemany(
                        """
                        INSERT INTO error_fingerprint_buckets
                            (bucket_ts, host_name, app_name, service_name, fingerprint, count)
                        VALUES (?, ?, ?, ?, ?, ?)
                        ON CONFLICT(bucket_ts, host_name, app_name, service_name, fingerprint) DO UPDATE SET
                            count = error_fingerprint_buckets.count + excluded.count
                        """,
                        [
                            (b_ts, h, app, svc, fp, cnt)
                            for (b_ts, h, app, svc, fp), cnt in error_buckets.items()
                        ],
                    )

                if docker_events:
                    self._conn.executemany(
                        """
                        INSERT INTO docker_events
                            (ts, host_name, app_name, service_name, container_name, event_type, exit_code, details)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        docker_events,
                    )

    # ------------------------------------------------------------------
    # Checkpoints & Retention
    # ------------------------------------------------------------------
    def get_checkpoint(self, container_id: str, host_name: str = "") -> Optional[int]:
        h = self._resolve_host(host_name)
        with self._buf_lock:
            buffered = self._checkpoints.get((h, container_id))
            if buffered is not None:
                return buffered[3]
        with self._db_lock:
            row = self._conn.execute(
                "SELECT last_ts_ns FROM container_checkpoints WHERE host_name = ? AND container_id = ?",
                (h, container_id),
            ).fetchone()
            return int(row["last_ts_ns"]) if row is not None else None

    def prune_old_data(self, now_utc: Optional[datetime] = None) -> int:
        now = now_utc or datetime.now(timezone.utc)
        cutoff = (now - timedelta(days=self.retention_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        deleted = 0
        with self._db_lock:
            with self._conn:
                for table, col in (
                    ("log_stats_buckets", "bucket_ts"),
                    ("http_endpoint_stats", "bucket_ts"),
                    ("error_fingerprint_buckets", "bucket_ts"),
                    ("docker_events", "ts"),
                    ("error_fingerprints", "last_seen"),
                ):
                    cur = self._conn.execute(
                        f"DELETE FROM {table} WHERE {col} < ?", (cutoff,)
                    )
                    deleted += cur.rowcount
        return deleted

    # ------------------------------------------------------------------
    # Rules CRUD & Precedence (with in-RAM cache & wildcard '*' support)
    # ------------------------------------------------------------------
    def _invalidate_rules_cache(self) -> None:
        with self._rules_lock:
            self._rules_cache = None

    def _get_cached_rules_snapshot(
        self, now_utc: Optional[datetime] = None
    ) -> List[dict]:
        now = now_utc or datetime.now(timezone.utc)
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)

        with self._rules_lock:
            cached = self._rules_cache

        if cached is None:
            with self._db_lock:
                rows = self._conn.execute(
                    "SELECT * FROM rules ORDER BY updated_at DESC"
                ).fetchall()
            cached = [dict(row) for row in rows]
            with self._rules_lock:
                self._rules_cache = cached

        active: List[dict] = []
        expired_ids: List[Tuple[int]] = []
        for row in cached:
            exp_dt = _parse_iso_utc(row.get("expires_at"))
            if exp_dt is not None and exp_dt <= now:
                if row.get("id") is not None:
                    expired_ids.append((row["id"],))
                continue
            active.append(row)

        if expired_ids:
            with self._db_lock:
                with self._conn:
                    self._conn.executemany(
                        "DELETE FROM rules WHERE id = ?", expired_ids
                    )
            with self._rules_lock:
                self._rules_cache = list(active)

        return [dict(r) for r in active]

    def get_all_seen_fingerprints(self) -> Set[Tuple[str, str, str, str]]:
        seen: Set[Tuple[str, str, str, str]] = set()
        with self._db_lock:
            rows = self._conn.execute(
                "SELECT host_name, app_name, service_name, fingerprint FROM error_fingerprints"
            ).fetchall()
        for row in rows:
            h = self._resolve_host(row["host_name"])
            app = (row["app_name"] or "").strip()
            svc = _resolve_svc(app, row["service_name"])
            fp = _normalize_fp(row["fingerprint"])
            if fp and app:
                seen.add((h, app, svc, fp))

        with self._buf_lock:
            for fp, h, app_name, svc in self._error_updates.keys():
                resolved_h = self._resolve_host(h)
                resolved_svc = _resolve_svc(app_name, svc)
                norm_fp = _normalize_fp(fp)
                if norm_fp and app_name:
                    seen.add((resolved_h, app_name, resolved_svc, norm_fp))
        return seen

    def upsert_rule(
        self,
        scope: str,
        service_name: str,
        fingerprint: str,
        action: str,
        threshold: Optional[int] = None,
        window_minutes: Optional[int] = None,
        cooldown_minutes: Optional[int] = None,
        expires_at: Optional[str] = None,
        reason: Optional[str] = None,
        host_name: str = "*",
    ) -> None:
        fp = _normalize_fp(fingerprint)
        if scope == "global":
            svc = "global"
            h = "*"
        elif scope == "service":
            svc = service_name.strip()
            h = "*"
        else:
            svc = service_name.strip()
            h = self._resolve_host(host_name if host_name and host_name != "*" else "")
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._db_lock:
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO rules
                        (scope, host_name, service_name, fingerprint, action, threshold, window_minutes,
                         cooldown_minutes, expires_at, reason, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(scope, host_name, service_name, fingerprint) DO UPDATE SET
                        action = excluded.action,
                        threshold = excluded.threshold,
                        window_minutes = excluded.window_minutes,
                        cooldown_minutes = excluded.cooldown_minutes,
                        expires_at = excluded.expires_at,
                        reason = excluded.reason,
                        updated_at = excluded.updated_at
                    """,
                    (
                        scope,
                        h,
                        svc,
                        fp,
                        action,
                        threshold,
                        window_minutes,
                        cooldown_minutes,
                        expires_at,
                        reason,
                        now_iso,
                    ),
                )
        self._invalidate_rules_cache()

    def delete_rule(
        self,
        scope: str,
        service_name: str,
        fingerprint: str,
        host_name: str = "*",
    ) -> int:
        fp = _normalize_fp(fingerprint)
        if scope == "global":
            svc = "global"
            h = "*"
        elif scope == "service":
            svc = service_name.strip()
            h = "*"
        else:
            svc = service_name.strip()
            h = self._resolve_host(host_name if host_name and host_name != "*" else "")
        with self._db_lock:
            with self._conn:
                cur = self._conn.execute(
                    "DELETE FROM rules WHERE scope = ? AND host_name = ? AND service_name = ? AND fingerprint = ?",
                    (scope, h, svc, fp),
                )
                deleted = cur.rowcount
        if deleted:
            self._invalidate_rules_cache()
        return deleted

    def get_effective_rule(
        self,
        app_name: str,
        fingerprint: str,
        now_utc: Optional[datetime] = None,
        service_name: str = "",
        host_name: str = "",
    ) -> Optional[dict]:
        fp = _normalize_fp(fingerprint)
        if not fp:
            return None
        h = self._resolve_host(host_name)
        h_low = h.lower()
        svc = _resolve_svc(app_name, service_name)
        app_clean = (app_name or "").strip()
        svc_low = svc.lower()
        app_low = app_clean.lower()

        active_rules = self._get_cached_rules_snapshot(now_utc=now_utc)
        best_rank = None
        selected = None

        for rule in active_rules:
            r_fp = rule.get("fingerprint") or ""
            if r_fp == fp:
                base = 0
            elif r_fp == "*":
                base = 10
            else:
                continue

            r_scope = rule.get("scope") or ""
            r_host = (rule.get("host_name") or "*").strip()
            r_svc = (rule.get("service_name") or "").strip()
            r_svc_low = r_svc.lower()

            if r_scope == "host_service" and r_host.lower() == h_low:
                if r_svc == svc:
                    rank = base + 0
                elif r_svc == app_clean:
                    rank = base + 1
                elif r_svc_low in {svc_low, app_low}:
                    rank = base + 2
                else:
                    continue
            elif r_scope == "service":
                if r_svc == svc:
                    rank = base + 3
                elif r_svc == app_clean:
                    rank = base + 4
                elif r_svc_low in {svc_low, app_low}:
                    rank = base + 5
                else:
                    continue
            elif r_scope == "global":
                rank = base + 6
            else:
                continue

            if best_rank is None or rank < best_rank:
                best_rank = rank
                selected = rule

        return dict(selected) if selected is not None else None

    def list_active_rules(self, now_utc: Optional[datetime] = None) -> List[dict]:
        return self._get_cached_rules_snapshot(now_utc=now_utc)

    # ------------------------------------------------------------------
    # Queries for Telegram Commands, /stats & Natural Language
    # ------------------------------------------------------------------
    @staticmethod
    def _resolve_window_minutes(
        hours: Optional[float] = 24,
        minutes: Optional[int] = None,
    ) -> int:
        if minutes is not None:
            return max(1, min(43200, int(minutes)))
        if hours is None:
            return 24 * 60
        return max(1, min(43200, int(round(float(hours) * 60.0))))

    @staticmethod
    def _format_effective_hours(window_minutes: int) -> Union[int, float]:
        if window_minutes % 60 == 0:
            return window_minutes // 60
        return round(window_minutes / 60.0, 4)

    @staticmethod
    def _resolve_window_cutoffs(
        hours: Optional[float] = 24,
        minutes: Optional[int] = None,
        now_utc: Optional[datetime] = None,
    ) -> Tuple[int, str, str]:
        win_min = MonitorStorage._resolve_window_minutes(hours=hours, minutes=minutes)
        now = now_utc or datetime.now(timezone.utc)
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        else:
            now = now.astimezone(timezone.utc)
        cutoff_dt = now - timedelta(minutes=win_min)
        cutoff_iso = cutoff_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        bucket_cutoff = _minute_bucket(cutoff_dt)
        return win_min, cutoff_iso, bucket_cutoff

    @staticmethod
    def _build_filter_clauses(
        app_name: Optional[str],
        service_name: Optional[str],
        match_any: Optional[str],
        host_name: Optional[str] = None,
        table_alias: str = "",
    ) -> Tuple[str, list]:
        prefix = f"{table_alias}." if table_alias else ""
        clauses = []
        params: list = []
        if host_name:
            clauses.append(f"LOWER({prefix}host_name) = LOWER(?)")
            params.append(host_name.strip())
        if app_name:
            clauses.append(f"LOWER({prefix}app_name) = LOWER(?)")
            params.append(app_name.strip())
        if service_name:
            clauses.append(f"LOWER({prefix}service_name) = LOWER(?)")
            params.append(service_name.strip())
        if match_any:
            clauses.append(
                f"(LOWER({prefix}app_name) = LOWER(?) OR LOWER({prefix}service_name) = LOWER(?) OR LOWER({prefix}host_name) = LOWER(?))"
            )
            cleaned = match_any.strip()
            params.extend([cleaned, cleaned, cleaned])
        where_sql = (" AND " + " AND ".join(clauses)) if clauses else ""
        return where_sql, params

    def get_status_summary(
        self,
        hours: float = 24,
        host_name: Optional[str] = None,
        minutes: Optional[int] = None,
        now_utc: Optional[datetime] = None,
    ) -> dict:
        self.flush()
        win_min, cutoff_iso, bucket_cutoff = self._resolve_window_cutoffs(
            hours=hours, minutes=minutes, now_utc=now_utc
        )
        where_sql, filter_params = self._build_filter_clauses(
            None, None, None, host_name=host_name
        )
        with self._db_lock:
            log_rows = self._conn.execute(
                f"""
                SELECT level, SUM(count) AS total
                FROM log_stats_buckets
                WHERE bucket_ts >= ? {where_sql}
                GROUP BY level
                """,
                [bucket_cutoff, *filter_params],
            ).fetchall()
            levels = {r["level"]: int(r["total"]) for r in log_rows}

            app_rows = self._conn.execute(
                f"""
                SELECT host_name, app_name, service_name,
                       SUM(CASE WHEN level IN ('ERROR', 'CRITICAL') THEN count ELSE 0 END) AS errors,
                       SUM(count) AS total
                FROM log_stats_buckets
                WHERE bucket_ts >= ? {where_sql}
                GROUP BY host_name, app_name, service_name
                ORDER BY errors DESC, total DESC
                LIMIT 15
                """,
                [bucket_cutoff, *filter_params],
            ).fetchall()

            ev_rows = self._conn.execute(
                f"""
                SELECT event_type, COUNT(*) AS total
                FROM docker_events
                WHERE ts >= ? {where_sql}
                GROUP BY event_type
                ORDER BY total DESC
                """,
                [cutoff_iso, *filter_params],
            ).fetchall()

            http_summary = self._query_http_status_summary_locked(
                bucket_cutoff, where_sql, filter_params
            )

            return {
                "hours": self._format_effective_hours(win_min),
                "window_minutes": win_min,
                "levels": levels,
                "top_apps": [dict(r) for r in app_rows],
                "docker_events": [dict(r) for r in ev_rows],
                "http_status": http_summary,
            }

    def _query_http_status_summary_locked(
        self, cutoff: str, where_sql: str, filter_params: list
    ) -> dict:
        class_rows = self._conn.execute(
            f"""
            SELECT status_class, SUM(count) AS total
            FROM http_endpoint_stats
            WHERE bucket_ts >= ? {where_sql}
            GROUP BY status_class
            """,
            [cutoff, *filter_params],
        ).fetchall()
        classes = {r["status_class"]: int(r["total"] or 0) for r in class_rows}

        code_rows = self._conn.execute(
            f"""
            SELECT status_code, SUM(count) AS total
            FROM http_endpoint_stats
            WHERE bucket_ts >= ? AND status_code > 0 {where_sql}
            GROUP BY status_code
            ORDER BY total DESC, status_code ASC
            """,
            [cutoff, *filter_params],
        ).fetchall()
        codes = {str(int(r["status_code"])): int(r["total"] or 0) for r in code_rows}

        total_reqs = sum(classes.values())
        return {
            "total_requests": total_reqs,
            "classes": classes,
            "codes": codes,
            "err_4xx": classes.get("4xx", 0),
            "err_5xx": classes.get("5xx", 0),
        }

    def get_http_status_summary(
        self,
        hours: float = 24,
        app_name: Optional[str] = None,
        service_name: Optional[str] = None,
        match_any: Optional[str] = None,
        host_name: Optional[str] = None,
        minutes: Optional[int] = None,
        now_utc: Optional[datetime] = None,
    ) -> dict:
        self.flush()
        _, _, bucket_cutoff = self._resolve_window_cutoffs(
            hours=hours, minutes=minutes, now_utc=now_utc
        )
        where_sql, filter_params = self._build_filter_clauses(
            app_name, service_name, match_any, host_name=host_name
        )
        with self._db_lock:
            return self._query_http_status_summary_locked(
                bucket_cutoff, where_sql, filter_params
            )

    def get_http_error_endpoints(
        self,
        hours: float = 24,
        app_name: Optional[str] = None,
        service_name: Optional[str] = None,
        match_any: Optional[str] = None,
        host_name: Optional[str] = None,
        limit: int = 10,
        minutes: Optional[int] = None,
        now_utc: Optional[datetime] = None,
    ) -> List[dict]:
        self.flush()
        _, _, bucket_cutoff = self._resolve_window_cutoffs(
            hours=hours, minutes=minutes, now_utc=now_utc
        )
        where_sql, filter_params = self._build_filter_clauses(
            app_name, service_name, match_any, host_name=host_name
        )
        with self._db_lock:
            rows = self._conn.execute(
                f"""
                SELECT host_name, app_name, service_name, method, path,
                       SUM(count) AS total_requests,
                       SUM(duration_sum) / MAX(SUM(count), 1) AS avg_seconds,
                       MAX(duration_max) AS max_seconds,
                       SUM(CASE WHEN status_class = '5xx' THEN count ELSE 0 END) AS err_5xx,
                       SUM(CASE WHEN status_class = '4xx' THEN count ELSE 0 END) AS err_4xx
                FROM http_endpoint_stats
                WHERE bucket_ts >= ? {where_sql}
                GROUP BY host_name, app_name, service_name, method, path
                HAVING err_5xx > 0 OR err_4xx > 0
                ORDER BY err_5xx DESC, err_4xx DESC, total_requests DESC
                LIMIT ?
                """,
                [bucket_cutoff, *filter_params, limit],
            ).fetchall()

            results = []
            for r in rows:
                item = dict(r)
                code_rows = self._conn.execute(
                    """
                    SELECT status_code, SUM(count) AS total
                    FROM http_endpoint_stats
                    WHERE bucket_ts >= ?
                      AND host_name = ? AND app_name = ? AND service_name = ? AND method = ? AND path = ?
                      AND status_class IN ('4xx', '5xx') AND status_code > 0
                    GROUP BY status_code
                    ORDER BY total DESC, status_code ASC
                    """,
                    (
                        bucket_cutoff,
                        item["host_name"],
                        item["app_name"],
                        item["service_name"],
                        item["method"],
                        item["path"],
                    ),
                ).fetchall()
                item["codes"] = {
                    str(int(cr["status_code"])): int(cr["total"] or 0)
                    for cr in code_rows
                }
                results.append(item)
            return results

    def get_http_errors_by_service(
        self,
        hours: float = 24,
        limit: int = 12,
        host_name: Optional[str] = None,
        minutes: Optional[int] = None,
        now_utc: Optional[datetime] = None,
    ) -> List[dict]:
        self.flush()
        _, _, bucket_cutoff = self._resolve_window_cutoffs(
            hours=hours, minutes=minutes, now_utc=now_utc
        )
        where_sql, filter_params = self._build_filter_clauses(
            None, None, None, host_name=host_name
        )
        with self._db_lock:
            rows = self._conn.execute(
                f"""
                SELECT host_name, app_name, service_name, status_class, status_code,
                       SUM(count) AS total
                FROM http_endpoint_stats
                WHERE bucket_ts >= ? AND status_class IN ('4xx', '5xx') {where_sql}
                GROUP BY host_name, app_name, service_name, status_class, status_code
                ORDER BY total DESC
                """,
                [bucket_cutoff, *filter_params],
            ).fetchall()

        grouped: Dict[Tuple[str, str, str], dict] = {}
        for r in rows:
            h = r["host_name"]
            app = r["app_name"]
            svc = r["service_name"]
            cnt = int(r["total"] or 0)
            if cnt <= 0:
                continue
            code_val = int(r["status_code"] or 0)
            code_key = str(code_val) if code_val > 0 else r["status_class"]
            entry = grouped.setdefault(
                (h, app, svc),
                {
                    "host_name": h,
                    "app_name": app,
                    "service_name": svc,
                    "total_errors": 0,
                    "codes": {},
                },
            )
            entry["total_errors"] += cnt
            entry["codes"][code_key] = entry["codes"].get(code_key, 0) + cnt

        items = sorted(
            grouped.values(), key=lambda x: x["total_errors"], reverse=True
        )
        return items[:limit]

    def get_docker_events(
        self,
        hours: float = 24,
        host_name: Optional[str] = None,
        app_name: Optional[str] = None,
        service_name: Optional[str] = None,
        container_name: Optional[str] = None,
        event_types: Optional[List[str]] = None,
        limit: int = 50,
        minutes: Optional[int] = None,
        now_utc: Optional[datetime] = None,
    ) -> List[dict]:
        self.flush()
        _, cutoff_iso, _ = self._resolve_window_cutoffs(
            hours=hours, minutes=minutes, now_utc=now_utc
        )
        where_sql, filter_params = self._build_filter_clauses(
            app_name, service_name, None, host_name=host_name
        )
        extra_clauses = []
        extra_params: list = []
        if container_name and container_name.strip():
            extra_clauses.append("LOWER(container_name) = LOWER(?)")
            extra_params.append(container_name.strip())
        clean_types = [
            t.strip().lower() for t in (event_types or []) if isinstance(t, str) and t.strip()
        ]
        if clean_types:
            placeholders = ", ".join("?" for _ in clean_types)
            extra_clauses.append(f"LOWER(event_type) IN ({placeholders})")
            extra_params.extend(clean_types)
        if extra_clauses:
            where_sql = f"{where_sql} AND " + " AND ".join(extra_clauses)
        with self._db_lock:
            rows = self._conn.execute(
                f"""
                SELECT id, ts, host_name, app_name, service_name,
                       container_name, event_type, exit_code, details
                FROM docker_events
                WHERE ts >= ? {where_sql}
                ORDER BY ts DESC, id DESC
                LIMIT ?
                """,
                [cutoff_iso, *filter_params, *extra_params, limit],
            ).fetchall()
            return [dict(r) for r in rows]

    def get_top_errors(
        self,
        hours: float = 24,
        app_name: Optional[str] = None,
        service_name: Optional[str] = None,
        match_any: Optional[str] = None,
        host_name: Optional[str] = None,
        levels: Optional[List[str]] = None,
        limit: int = 10,
        minutes: Optional[int] = None,
        now_utc: Optional[datetime] = None,
    ) -> List[dict]:
        self.flush()
        _, cutoff_iso, bucket_cutoff = self._resolve_window_cutoffs(
            hours=hours, minutes=minutes, now_utc=now_utc
        )
        b_where_sql, b_filter_params = self._build_filter_clauses(
            app_name, service_name, match_any, host_name=host_name
        )
        ef_where_sql, ef_filter_params = self._build_filter_clauses(
            app_name, service_name, match_any, host_name=host_name, table_alias="ef"
        )
        clean_levels = [
            lv.strip().upper() for lv in (levels or []) if isinstance(lv, str) and lv.strip()
        ]
        if clean_levels:
            placeholders = ", ".join("?" for _ in clean_levels)
            ef_where_sql = f"{ef_where_sql} AND UPPER(ef.level) IN ({placeholders})"
            ef_filter_params = [*ef_filter_params, *clean_levels]
        with self._db_lock:
            rows = self._conn.execute(
                f"""
                SELECT ef.*,
                       COALESCE(wb.window_count, 0) AS window_count
                FROM error_fingerprints ef
                LEFT JOIN (
                    SELECT fingerprint, host_name, app_name, service_name,
                           SUM(count) AS window_count
                    FROM error_fingerprint_buckets
                    WHERE bucket_ts >= ? {b_where_sql}
                    GROUP BY fingerprint, host_name, app_name, service_name
                ) wb
                  ON wb.fingerprint = ef.fingerprint
                 AND wb.host_name = ef.host_name
                 AND wb.app_name = ef.app_name
                 AND wb.service_name = ef.service_name
                WHERE ef.last_seen >= ? {ef_where_sql}
                ORDER BY CASE WHEN wb.window_count IS NOT NULL THEN wb.window_count ELSE ef.count END DESC,
                         ef.last_seen DESC
                LIMIT ?
                """,
                [bucket_cutoff, *b_filter_params, cutoff_iso, *ef_filter_params, limit],
            ).fetchall()
            return [dict(r) for r in rows]

    def get_slowest_endpoints(
        self,
        hours: float = 24,
        app_name: Optional[str] = None,
        service_name: Optional[str] = None,
        match_any: Optional[str] = None,
        host_name: Optional[str] = None,
        limit: int = 10,
        minutes: Optional[int] = None,
        now_utc: Optional[datetime] = None,
    ) -> List[dict]:
        self.flush()
        _, _, bucket_cutoff = self._resolve_window_cutoffs(
            hours=hours, minutes=minutes, now_utc=now_utc
        )
        where_sql, filter_params = self._build_filter_clauses(
            app_name, service_name, match_any, host_name=host_name
        )
        with self._db_lock:
            rows = self._conn.execute(
                f"""
                SELECT host_name, app_name, service_name, method, path,
                       SUM(count) AS total_requests,
                       SUM(duration_sum) / MAX(SUM(count), 1) AS avg_seconds,
                       MAX(duration_max) AS max_seconds,
                       SUM(CASE WHEN status_class = '5xx' THEN count ELSE 0 END) AS err_5xx,
                       SUM(CASE WHEN status_class = '4xx' THEN count ELSE 0 END) AS err_4xx
                FROM http_endpoint_stats
                WHERE bucket_ts >= ? {where_sql}
                GROUP BY host_name, app_name, service_name, method, path
                ORDER BY avg_seconds DESC, max_seconds DESC
                LIMIT ?
                """,
                [bucket_cutoff, *filter_params, limit],
            ).fetchall()
            return [dict(r) for r in rows]

    def build_nl_context_snapshot(self, hours: int = 24) -> str:
        summary = self.get_status_summary(hours=hours)
        http_by_svc = self.get_http_errors_by_service(hours=hours, limit=12)
        top_errors = self.get_top_errors(hours=hours, limit=6)
        slowest = self.get_slowest_endpoints(hours=hours, limit=8)
        http_err_eps = self.get_http_error_endpoints(hours=hours, limit=8)
        rules = self.list_active_rules()

        lines = [f"Janela analisada: últimas {hours}h"]
        lines.append(f"Logs por nível: {summary['levels']}")
        http_sum = summary.get("http_status") or {}
        if http_sum.get("total_requests", 0) > 0:
            cls_txt = ", ".join(
                f"{k}={v}" for k, v in sorted((http_sum.get("classes") or {}).items())
            )
            codes_txt = ", ".join(
                f"{k}={v}" for k, v in list((http_sum.get("codes") or {}).items())[:10]
            )
            lines.append(
                f"HTTP resumo (total={http_sum['total_requests']}): {cls_txt}"
                + (f" | códigos: {codes_txt}" if codes_txt else "")
            )
        if http_by_svc:
            svc_parts = []
            for item in http_by_svc:
                label = _format_app_service(item["app_name"], item.get("service_name"))
                h_it = item.get("host_name") or ""
                if h_it and h_it != self.default_host:
                    label = f"[{h_it}] {label}"
                c_txt = ", ".join(
                    f"{k}:{v}"
                    for k, v in sorted(
                        (item.get("codes") or {}).items(),
                        key=lambda kv: kv[1],
                        reverse=True,
                    )
                )
                svc_parts.append(f"{label}({c_txt})")
            lines.append(f"Erros HTTP por serviço/código: {', '.join(svc_parts)}")
        if summary["top_apps"]:
            apps_txt = ", ".join(
                f"{'[' + a['host_name'] + '] ' if a.get('host_name') and a['host_name'] != self.default_host else ''}"
                f"{_format_app_service(a['app_name'], a.get('service_name'))}"
                f"(total={a['total']}, erros={a['errors']})"
                for a in summary["top_apps"]
            )
            lines.append(f"Serviços: {apps_txt}")
        if summary["docker_events"]:
            ev_txt = ", ".join(
                f"{e['event_type']}={e['total']}" for e in summary["docker_events"]
            )
            lines.append(f"Eventos Docker: {ev_txt}")
        if top_errors:
            lines.append("Top erros:")
            for err in top_errors:
                sample_line = (err["last_sample"] or "").splitlines()[0][:90]
                label = _format_app_service(err["app_name"], err.get("service_name"))
                if err.get("host_name") and err["host_name"] != self.default_host:
                    label = f"[{err['host_name']}] {label}"
                lines.append(
                    f"- [{err['level']}] {label} {err['fingerprint']} "
                    f"x{err['count']} (ultimo={err['last_seen']}): {sample_line}"
                )
        if http_err_eps:
            lines.append("Top endpoints com erros HTTP (4xx/5xx):")
            for ep in http_err_eps:
                label = _format_app_service(ep["app_name"], ep.get("service_name"))
                if ep.get("host_name") and ep["host_name"] != self.default_host:
                    label = f"[{ep['host_name']}] {label}"
                codes_str = ", ".join(
                    f"{k}:{v}" for k, v in (ep.get("codes") or {}).items()
                )
                lines.append(
                    f"- {label} {ep['method']} {ep['path']}: "
                    f"5xx={ep['err_5xx']} 4xx={ep['err_4xx']} reqs={ep['total_requests']}"
                    + (f" ({codes_str})" if codes_str else "")
                )
        if slowest:
            lines.append("Endpoints mais lentos:")
            for ep in slowest:
                label = _format_app_service(ep["app_name"], ep.get("service_name"))
                if ep.get("host_name") and ep["host_name"] != self.default_host:
                    label = f"[{ep['host_name']}] {label}"
                lines.append(
                    f"- {label} {ep['method']} {ep['path']}: "
                    f"avg={ep['avg_seconds']:.3f}s max={ep['max_seconds']:.3f}s "
                    f"reqs={ep['total_requests']} 5xx={ep['err_5xx']} 4xx={ep.get('err_4xx', 0)}"
                )
        lines.append(f"Regras ativas no monitor: {len(rules)}")
        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Behavioral Anomaly Queries (SQLite WAL Read-Only Aggregations)
    # ------------------------------------------------------------------
    @staticmethod
    def _matching_utc_hours(now_utc: datetime) -> Tuple[str, str, str]:
        dt = now_utc.astimezone(timezone.utc) if now_utc.tzinfo else now_utc.replace(tzinfo=timezone.utc)
        h = dt.hour
        return (
            f"{(h - 1) % 24:02d}",
            f"{h:02d}",
            f"{(h + 1) % 24:02d}",
        )

    def get_oldest_log_bucket_ts(self) -> Optional[datetime]:
        with self._db_lock:
            row = self._conn.execute(
                "SELECT MIN(bucket_ts) AS min_ts FROM log_stats_buckets"
            ).fetchone()
            if row is None or not row["min_ts"]:
                return None
            return _parse_iso_utc(row["min_ts"])

    def get_log_window_and_baseline(
        self,
        now_utc: datetime,
        window_minutes: int = 5,
        baseline_days: int = 14,
    ) -> Tuple[int, List[dict]]:
        now_min = (
            now_utc.astimezone(timezone.utc)
            if now_utc.tzinfo
            else now_utc.replace(tzinfo=timezone.utc)
        ).replace(second=0, microsecond=0)
        now_iso = now_min.strftime("%Y-%m-%dT%H:%M:00Z")
        recent_cutoff = (now_min - timedelta(minutes=window_minutes)).strftime(
            "%Y-%m-%dT%H:%M:00Z"
        )
        hist_start = (now_min - timedelta(days=baseline_days)).strftime(
            "%Y-%m-%dT%H:%M:00Z"
        )
        hist_end = min(
            recent_cutoff,
            (now_min - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:00Z"),
        )
        h1, h2, h3 = self._matching_utc_hours(now_min)
        win_sec = max(60, int(window_minutes) * 60)

        with self._db_lock:
            mins_row = self._conn.execute(
                """
                SELECT COUNT(DISTINCT bucket_ts) AS mins
                FROM log_stats_buckets
                WHERE bucket_ts >= ? AND bucket_ts <= ?
                  AND substr(bucket_ts, 12, 2) IN (?, ?, ?)
                """,
                (hist_start, hist_end, h1, h2, h3),
            ).fetchone()
            baseline_minutes = int(mins_row["mins"] or 0) if mins_row is not None else 0

            recent_rows = self._conn.execute(
                """
                SELECT host_name, app_name, service_name,
                       SUM(count) AS recent_total,
                       SUM(CASE WHEN level IN ('ERROR', 'CRITICAL') THEN count ELSE 0 END) AS recent_errors
                FROM log_stats_buckets
                WHERE bucket_ts > ? AND bucket_ts <= ?
                GROUP BY host_name, app_name, service_name
                """,
                (recent_cutoff, now_iso),
            ).fetchall()

            hist_rows = self._conn.execute(
                """
                SELECT host_name, app_name, service_name,
                       SUM(count) AS hist_total,
                       SUM(CASE WHEN level IN ('ERROR', 'CRITICAL') THEN count ELSE 0 END) AS hist_errors
                FROM log_stats_buckets
                WHERE bucket_ts >= ? AND bucket_ts <= ?
                  AND substr(bucket_ts, 12, 2) IN (?, ?, ?)
                GROUP BY host_name, app_name, service_name
                """,
                (hist_start, hist_end, h1, h2, h3),
            ).fetchall()

            win_rows = self._conn.execute(
                """
                SELECT host_name, app_name, service_name,
                       CAST(strftime('%s', bucket_ts) AS INTEGER) / ? AS win_bucket,
                       SUM(count) AS win_total,
                       SUM(CASE WHEN level IN ('ERROR', 'CRITICAL') THEN count ELSE 0 END) AS win_errors
                FROM log_stats_buckets
                WHERE bucket_ts >= ? AND bucket_ts <= ?
                GROUP BY host_name, app_name, service_name, win_bucket
                """,
                (win_sec, hist_start, hist_end),
            ).fetchall()

        hist_map = {
            (r["host_name"], r["app_name"], r["service_name"]): (
                int(r["hist_total"] or 0),
                int(r["hist_errors"] or 0),
            )
            for r in hist_rows
        }

        win_totals_map: Dict[Tuple[str, str, str], List[float]] = {}
        win_errors_map: Dict[Tuple[str, str, str], List[float]] = {}
        for wr in win_rows:
            wk = (wr["host_name"], wr["app_name"], wr["service_name"])
            win_totals_map.setdefault(wk, []).append(float(wr["win_total"] or 0))
            err_v = float(wr["win_errors"] or 0)
            if err_v > 0:
                win_errors_map.setdefault(wk, []).append(err_v)

        results = []
        for r in recent_rows:
            h_name = r["host_name"]
            app_name = r["app_name"]
            svc = r["service_name"]
            wk = (h_name, app_name, svc)
            hist_total, hist_errors = hist_map.get(wk, (0, 0))
            if baseline_minutes > 0:
                baseline_total = (hist_total / baseline_minutes) * window_minutes
                baseline_errors = (hist_errors / baseline_minutes) * window_minutes
            else:
                baseline_total = 0.0
                baseline_errors = 0.0
            results.append(
                {
                    "host_name": h_name,
                    "app_name": app_name,
                    "service_name": svc,
                    "recent_total": int(r["recent_total"] or 0),
                    "recent_errors": int(r["recent_errors"] or 0),
                    "baseline_total": baseline_total,
                    "baseline_errors": baseline_errors,
                    "p99_total": _percentile(win_totals_map.get(wk, []), 0.99),
                    "p99_errors": _percentile(win_errors_map.get(wk, []), 0.99),
                }
            )
        return baseline_minutes, results

    def _window_bounds(
        self,
        now_utc: datetime,
        window_minutes: int,
        baseline_days: int,
    ) -> Tuple[datetime, str, str, str, str, Tuple[str, str, str], int]:
        now_min = (
            now_utc.astimezone(timezone.utc)
            if now_utc.tzinfo
            else now_utc.replace(tzinfo=timezone.utc)
        ).replace(second=0, microsecond=0)
        now_iso = now_min.strftime("%Y-%m-%dT%H:%M:00Z")
        recent_cutoff = (now_min - timedelta(minutes=window_minutes)).strftime(
            "%Y-%m-%dT%H:%M:00Z"
        )
        hist_start = (now_min - timedelta(days=baseline_days)).strftime(
            "%Y-%m-%dT%H:%M:00Z"
        )
        hist_end = min(
            recent_cutoff,
            (now_min - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:00Z"),
        )
        hours = self._matching_utc_hours(now_min)
        win_sec = max(60, int(window_minutes) * 60)
        return now_min, now_iso, recent_cutoff, hist_start, hist_end, hours, win_sec

    def get_http_window_and_baseline(
        self,
        now_utc: datetime,
        window_minutes: int = 5,
        baseline_days: int = 14,
    ) -> List[dict]:
        _, now_iso, recent_cutoff, hist_start, hist_end, (h1, h2, h3), win_sec = (
            self._window_bounds(now_utc, window_minutes, baseline_days)
        )

        with self._db_lock:
            log_mins_row = self._conn.execute(
                """
                SELECT COUNT(DISTINCT bucket_ts) AS mins
                FROM log_stats_buckets
                WHERE bucket_ts >= ? AND bucket_ts <= ?
                  AND substr(bucket_ts, 12, 2) IN (?, ?, ?)
                """,
                (hist_start, hist_end, h1, h2, h3),
            ).fetchone()
            http_mins_row = self._conn.execute(
                """
                SELECT COUNT(DISTINCT bucket_ts) AS mins
                FROM http_endpoint_stats
                WHERE bucket_ts >= ? AND bucket_ts <= ?
                  AND substr(bucket_ts, 12, 2) IN (?, ?, ?)
                """,
                (hist_start, hist_end, h1, h2, h3),
            ).fetchone()
            mins_log = int(log_mins_row["mins"] or 0) if log_mins_row is not None else 0
            mins_http = int(http_mins_row["mins"] or 0) if http_mins_row is not None else 0
            baseline_minutes = max(mins_log, mins_http)

            recent_rows = self._conn.execute(
                """
                SELECT host_name, app_name, service_name,
                       SUM(count) AS recent_reqs,
                       SUM(duration_sum) / MAX(SUM(count), 1) AS recent_avg_sec,
                       SUM(CASE WHEN status_class = '5xx' THEN count ELSE 0 END) AS recent_5xx,
                       SUM(CASE WHEN status_class = '4xx' THEN count ELSE 0 END) AS recent_4xx
                FROM http_endpoint_stats
                WHERE bucket_ts > ? AND bucket_ts <= ?
                GROUP BY host_name, app_name, service_name
                """,
                (recent_cutoff, now_iso),
            ).fetchall()

            worst_rows = self._conn.execute(
                """
                SELECT host_name, app_name, service_name, method, path,
                       SUM(count) AS ep_reqs,
                       SUM(duration_sum) / MAX(SUM(count), 1) AS ep_avg_sec
                FROM http_endpoint_stats
                WHERE bucket_ts > ? AND bucket_ts <= ?
                GROUP BY host_name, app_name, service_name, method, path
                ORDER BY ep_avg_sec DESC
                """,
                (recent_cutoff, now_iso),
            ).fetchall()

            hist_rows = self._conn.execute(
                """
                SELECT host_name, app_name, service_name,
                       SUM(count) AS hist_reqs,
                       SUM(duration_sum) / MAX(SUM(count), 1) AS hist_avg_sec,
                       SUM(CASE WHEN status_class = '5xx' THEN count ELSE 0 END) AS hist_5xx,
                       SUM(CASE WHEN status_class = '4xx' THEN count ELSE 0 END) AS hist_4xx
                FROM http_endpoint_stats
                WHERE bucket_ts >= ? AND bucket_ts <= ?
                  AND substr(bucket_ts, 12, 2) IN (?, ?, ?)
                GROUP BY host_name, app_name, service_name
                """,
                (hist_start, hist_end, h1, h2, h3),
            ).fetchall()

            http_win_rows = self._conn.execute(
                """
                SELECT host_name, app_name, service_name,
                       CAST(strftime('%s', bucket_ts) AS INTEGER) / ? AS win_bucket,
                       SUM(count) AS win_reqs,
                       SUM(duration_sum) / MAX(SUM(count), 1) AS win_avg_sec
                FROM http_endpoint_stats
                WHERE bucket_ts >= ? AND bucket_ts <= ?
                GROUP BY host_name, app_name, service_name, win_bucket
                """,
                (win_sec, hist_start, hist_end),
            ).fetchall()

        worst_map = {}
        top_vol_map = {}
        for w in worst_rows:
            k = (w["host_name"], w["app_name"], w["service_name"])
            if k not in worst_map:
                worst_map[k] = (
                    w["method"],
                    w["path"],
                    float(w["ep_avg_sec"] or 0.0),
                )
            ep_reqs = int(w["ep_reqs"] or 0)
            prev_top = top_vol_map.get(k)
            if prev_top is None or ep_reqs > prev_top[2]:
                top_vol_map[k] = (w["method"], w["path"], ep_reqs)

        hist_map = {
            (r["host_name"], r["app_name"], r["service_name"]): r for r in hist_rows
        }
        http_p99_map: Dict[Tuple[str, str, str], List[float]] = {}
        http_vol_p99_map: Dict[Tuple[str, str, str], List[float]] = {}
        for hw in http_win_rows:
            wk = (hw["host_name"], hw["app_name"], hw["service_name"])
            win_reqs = int(hw["win_reqs"] or 0)
            if win_reqs > 0:
                http_vol_p99_map.setdefault(wk, []).append(float(win_reqs))
            if win_reqs >= 3:
                http_p99_map.setdefault(wk, []).append(float(hw["win_avg_sec"] or 0.0))

        results = []
        for r in recent_rows:
            k = (r["host_name"], r["app_name"], r["service_name"])
            hr = hist_map.get(k)
            w_method, w_path, w_avg = worst_map.get(k, ("", "", 0.0))
            t_method, t_path, t_reqs = top_vol_map.get(k, ("", "", 0))
            hist_reqs = int(hr["hist_reqs"] or 0) if hr is not None else 0
            baseline_reqs = (
                (hist_reqs / baseline_minutes) * window_minutes
                if baseline_minutes > 0
                else 0.0
            )
            results.append(
                {
                    "host_name": r["host_name"],
                    "app_name": r["app_name"],
                    "service_name": r["service_name"],
                    "recent_reqs": int(r["recent_reqs"] or 0),
                    "recent_avg_sec": float(r["recent_avg_sec"] or 0.0),
                    "recent_5xx": int(r["recent_5xx"] or 0),
                    "recent_4xx": int(r["recent_4xx"] or 0),
                    "worst_method": w_method,
                    "worst_path": w_path,
                    "worst_avg_sec": w_avg,
                    "top_method": t_method,
                    "top_path": t_path,
                    "top_reqs": t_reqs,
                    "hist_reqs": hist_reqs,
                    "hist_avg_sec": float(hr["hist_avg_sec"] or 0.0) if hr is not None else 0.0,
                    "hist_5xx": int(hr["hist_5xx"] or 0) if hr is not None else 0,
                    "hist_4xx": int(hr["hist_4xx"] or 0) if hr is not None else 0,
                    "baseline_minutes": baseline_minutes,
                    "baseline_reqs": baseline_reqs,
                    "p99_avg_sec": _percentile(http_p99_map.get(k, []), 0.99),
                    "p99_reqs": _percentile(http_vol_p99_map.get(k, []), 0.99),
                }
            )
        return results

    def get_http_endpoint_latency_and_baseline(
        self,
        now_utc: datetime,
        window_minutes: int = 5,
        baseline_days: int = 14,
        min_endpoint_reqs: int = 5,
    ) -> List[dict]:
        """Return per-endpoint 5m latency stats alongside matching-hour historical baseline and p99."""
        _, now_iso, recent_cutoff, hist_start, hist_end, (h1, h2, h3), win_sec = (
            self._window_bounds(now_utc, window_minutes, baseline_days)
        )
        min_reqs = max(1, int(min_endpoint_reqs))

        with self._db_lock:
            recent_ep_rows = self._conn.execute(
                """
                SELECT host_name, app_name, service_name, method, path,
                       SUM(count) AS recent_reqs,
                       SUM(duration_sum) / MAX(SUM(count), 1) AS recent_avg_sec,
                       MAX(duration_max) AS recent_max_sec
                FROM http_endpoint_stats
                WHERE bucket_ts > ? AND bucket_ts <= ?
                GROUP BY host_name, app_name, service_name, method, path
                HAVING SUM(count) >= ?
                """,
                (recent_cutoff, now_iso, min_reqs),
            ).fetchall()

            if not recent_ep_rows:
                return []

            hist_ep_rows = self._conn.execute(
                """
                SELECT host_name, app_name, service_name, method, path,
                       SUM(count) AS hist_reqs,
                       SUM(duration_sum) / MAX(SUM(count), 1) AS hist_avg_sec
                FROM http_endpoint_stats
                WHERE bucket_ts >= ? AND bucket_ts <= ?
                  AND substr(bucket_ts, 12, 2) IN (?, ?, ?)
                GROUP BY host_name, app_name, service_name, method, path
                """,
                (hist_start, hist_end, h1, h2, h3),
            ).fetchall()

            win_ep_rows = self._conn.execute(
                """
                SELECT host_name, app_name, service_name, method, path,
                       CAST(strftime('%s', bucket_ts) AS INTEGER) / ? AS win_bucket,
                       SUM(duration_sum) / MAX(SUM(count), 1) AS win_avg_sec
                FROM http_endpoint_stats
                WHERE bucket_ts >= ? AND bucket_ts <= ?
                GROUP BY host_name, app_name, service_name, method, path, win_bucket
                HAVING SUM(count) >= 2
                """,
                (win_sec, hist_start, hist_end),
            ).fetchall()

        hist_map = {
            (r["host_name"], r["app_name"], r["service_name"], r["method"], r["path"]): r
            for r in hist_ep_rows
        }
        p99_map: Dict[Tuple[str, str, str, str, str], List[float]] = {}
        for wr in win_ep_rows:
            wk = (wr["host_name"], wr["app_name"], wr["service_name"], wr["method"], wr["path"])
            p99_map.setdefault(wk, []).append(float(wr["win_avg_sec"] or 0.0))

        results = []
        for r in recent_ep_rows:
            k = (r["host_name"], r["app_name"], r["service_name"], r["method"], r["path"])
            hr = hist_map.get(k)
            results.append(
                {
                    "host_name": r["host_name"],
                    "app_name": r["app_name"],
                    "service_name": r["service_name"],
                    "method": r["method"],
                    "path": r["path"],
                    "recent_reqs": int(r["recent_reqs"] or 0),
                    "recent_avg_sec": float(r["recent_avg_sec"] or 0.0),
                    "recent_max_sec": float(r["recent_max_sec"] or 0.0),
                    "hist_reqs": int(hr["hist_reqs"] or 0) if hr is not None else 0,
                    "hist_avg_sec": float(hr["hist_avg_sec"] or 0.0) if hr is not None else 0.0,
                    "p99_avg_sec": _percentile(p99_map.get(k, []), 0.99),
                }
            )
        return results

    def get_http_volume_drop_baseline(
        self,
        now_utc: datetime,
        window_minutes: int = 5,
        baseline_days: int = 14,
    ) -> Tuple[int, List[dict]]:
        """Return matching-hour and day-type (weekday vs weekend) HTTP request baselines with p05."""
        now_min, now_iso, recent_cutoff, hist_start, hist_end, (h1, h2, h3), win_sec = (
            self._window_bounds(now_utc, window_minutes, baseline_days)
        )
        is_weekend = now_min.weekday() >= 5
        day_filter = (
            "strftime('%w', bucket_ts) IN ('0', '6')"
            if is_weekend
            else "strftime('%w', bucket_ts) NOT IN ('0', '6')"
        )
        params = (hist_start, hist_end, h1, h2, h3)

        with self._db_lock:
            mins_row = self._conn.execute(
                f"""
                SELECT COUNT(*) AS mins FROM (
                    SELECT bucket_ts FROM log_stats_buckets
                    WHERE bucket_ts >= ? AND bucket_ts <= ?
                      AND substr(bucket_ts, 12, 2) IN (?, ?, ?)
                      AND {day_filter}
                    UNION
                    SELECT bucket_ts FROM http_endpoint_stats
                    WHERE bucket_ts >= ? AND bucket_ts <= ?
                      AND substr(bucket_ts, 12, 2) IN (?, ?, ?)
                      AND {day_filter}
                )
                """,
                params + params,
            ).fetchone()
            baseline_daytype_minutes = int(mins_row["mins"] or 0) if mins_row is not None else 0

            win_cnt_row = self._conn.execute(
                f"""
                SELECT COUNT(*) AS wins FROM (
                    SELECT CAST(strftime('%s', bucket_ts) AS INTEGER) / ? AS win_bucket
                    FROM log_stats_buckets
                    WHERE bucket_ts >= ? AND bucket_ts <= ?
                      AND substr(bucket_ts, 12, 2) IN (?, ?, ?)
                      AND {day_filter}
                    UNION
                    SELECT CAST(strftime('%s', bucket_ts) AS INTEGER) / ? AS win_bucket
                    FROM http_endpoint_stats
                    WHERE bucket_ts >= ? AND bucket_ts <= ?
                      AND substr(bucket_ts, 12, 2) IN (?, ?, ?)
                      AND {day_filter}
                )
                """,
                (win_sec,) + params + (win_sec,) + params,
            ).fetchone()
            total_active_windows = (
                int(win_cnt_row["wins"] or 0) if win_cnt_row is not None else 0
            )

            hist_rows = self._conn.execute(
                f"""
                SELECT host_name, app_name, service_name,
                       SUM(count) AS hist_reqs
                FROM http_endpoint_stats
                WHERE bucket_ts >= ? AND bucket_ts <= ?
                  AND substr(bucket_ts, 12, 2) IN (?, ?, ?)
                  AND {day_filter}
                GROUP BY host_name, app_name, service_name
                """,
                params,
            ).fetchall()

            hist_win_rows = self._conn.execute(
                f"""
                SELECT host_name, app_name, service_name,
                       CAST(strftime('%s', bucket_ts) AS INTEGER) / ? AS win_bucket,
                       SUM(count) AS win_reqs
                FROM http_endpoint_stats
                WHERE bucket_ts >= ? AND bucket_ts <= ?
                  AND substr(bucket_ts, 12, 2) IN (?, ?, ?)
                  AND {day_filter}
                GROUP BY host_name, app_name, service_name, win_bucket
                """,
                (win_sec,) + params,
            ).fetchall()

            recent_rows = self._conn.execute(
                """
                SELECT host_name, app_name, service_name,
                       SUM(count) AS recent_reqs
                FROM http_endpoint_stats
                WHERE bucket_ts > ? AND bucket_ts <= ?
                GROUP BY host_name, app_name, service_name
                """,
                (recent_cutoff, now_iso),
            ).fetchall()

        win_vals_map: Dict[Tuple[str, str, str], List[float]] = {}
        for wr in hist_win_rows:
            wk = (wr["host_name"], wr["app_name"], wr["service_name"])
            win_vals_map.setdefault(wk, []).append(float(wr["win_reqs"] or 0))

        recent_map = {
            (r["host_name"], r["app_name"], r["service_name"]): int(r["recent_reqs"] or 0)
            for r in recent_rows
        }

        results = []
        for hr in hist_rows:
            k = (hr["host_name"], hr["app_name"], hr["service_name"])
            hist_reqs = int(hr["hist_reqs"] or 0)
            baseline_reqs = (
                (hist_reqs / baseline_daytype_minutes) * window_minutes
                if baseline_daytype_minutes > 0
                else 0.0
            )
            observed_vals = win_vals_map.get(k, [])
            if total_active_windows > 0:
                zero_windows = max(0, total_active_windows - len(observed_vals))
                p05_reqs = _percentile([0.0] * zero_windows + observed_vals, 0.05)
            else:
                p05_reqs = 0.0

            results.append(
                {
                    "host_name": hr["host_name"],
                    "app_name": hr["app_name"],
                    "service_name": hr["service_name"],
                    "recent_reqs": recent_map.get(k, 0),
                    "baseline_reqs": baseline_reqs,
                    "p05_reqs": p05_reqs,
                    "is_weekend": is_weekend,
                }
            )
        return baseline_daytype_minutes, results

    def get_recent_restart_counts(
        self, now_utc: datetime, window_minutes: int = 10
    ) -> List[dict]:
        now_dt = (
            now_utc.astimezone(timezone.utc)
            if now_utc.tzinfo
            else now_utc.replace(tzinfo=timezone.utc)
        )
        now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        cutoff = (now_dt - timedelta(minutes=window_minutes)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        with self._db_lock:
            rows = self._conn.execute(
                """
                SELECT host_name, app_name, service_name, container_name,
                       SUM(CASE WHEN event_type = 'die' THEN 1 ELSE 0 END) AS die_count,
                       SUM(CASE WHEN event_type = 'restart' THEN 1 ELSE 0 END) AS restart_count
                FROM docker_events
                WHERE ts >= ? AND ts <= ?
                  AND event_type IN ('die', 'restart')
                GROUP BY host_name, app_name, service_name, container_name
                """,
                (cutoff, now_iso),
            ).fetchall()

        results = []
        for r in rows:
            die_cnt = int(r["die_count"] or 0)
            res_cnt = int(r["restart_count"] or 0)
            results.append(
                {
                    "host_name": r["host_name"],
                    "app_name": r["app_name"],
                    "service_name": r["service_name"],
                    "container_name": r["container_name"],
                    "die_count": die_cnt,
                    "restart_count": res_cnt,
                    "effective_restarts": max(die_cnt, res_cnt),
                }
            )
        return results

    def get_active_services_in_window(
        self, now_utc: datetime, window_minutes: int, include_http: bool = True
    ) -> Set[Tuple[str, str]]:
        now_min = (
            now_utc.astimezone(timezone.utc)
            if now_utc.tzinfo
            else now_utc.replace(tzinfo=timezone.utc)
        ).replace(second=0, microsecond=0)
        cutoff = (now_min - timedelta(minutes=window_minutes)).strftime(
            "%Y-%m-%dT%H:%M:00Z"
        )
        tables = (
            ("log_stats_buckets", "http_endpoint_stats")
            if include_http
            else ("log_stats_buckets",)
        )
        active: Set[Tuple[str, str]] = set()
        with self._db_lock:
            for table in tables:
                rows = self._conn.execute(
                    f"SELECT DISTINCT host_name, app_name, service_name FROM {table} WHERE bucket_ts >= ?",
                    (cutoff,),
                ).fetchall()
                for r in rows:
                    h_low = str(r["host_name"] or "").strip().lower()
                    if r["app_name"]:
                        active.add((h_low, str(r["app_name"]).strip().lower()))
                    if r["service_name"]:
                        active.add((h_low, str(r["service_name"]).strip().lower()))
        return active
