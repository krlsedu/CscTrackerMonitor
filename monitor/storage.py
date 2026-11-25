from datetime import datetime, timedelta, timezone
import os
import sqlite3
import threading
from typing import Dict, List, Optional, Tuple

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
    return cleaned if cleaned.startswith("fp:") else f"fp:{cleaned}"


class MonitorStorage:
    """Thread-safe SQLite WAL storage with in-RAM batch accumulator for stats."""

    def __init__(self, db_path: str, retention_days: int = 30):
        self.db_path = db_path
        self.retention_days = max(1, retention_days)
        parent = os.path.dirname(os.path.abspath(db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)

        self._db_lock = threading.Lock()
        self._buf_lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

        self._checkpoints: Dict[str, Tuple[str, str, int]] = {}
        self._log_buckets: Dict[Tuple[str, str, str, str], int] = {}
        self._http_buckets: Dict[Tuple[str, str, str, str, str], List[float]] = {}
        self._error_updates: Dict[Tuple[str, str], dict] = {}
        self._docker_events: List[Tuple[str, str, str, str, str, str]] = []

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
                    service_name TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    action TEXT NOT NULL,
                    threshold INTEGER,
                    window_minutes INTEGER,
                    cooldown_minutes INTEGER,
                    expires_at TEXT,
                    reason TEXT,
                    updated_at TEXT NOT NULL,
                    UNIQUE(scope, service_name, fingerprint)
                );

                CREATE TABLE IF NOT EXISTS container_checkpoints (
                    container_id TEXT PRIMARY KEY,
                    container_name TEXT NOT NULL,
                    app_name TEXT NOT NULL,
                    last_ts_ns INTEGER NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS error_fingerprints (
                    fingerprint TEXT NOT NULL,
                    app_name TEXT NOT NULL,
                    level TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    count INTEGER NOT NULL,
                    last_sample TEXT NOT NULL,
                    ai_summary TEXT,
                    PRIMARY KEY(fingerprint, app_name)
                );

                CREATE TABLE IF NOT EXISTS log_stats_buckets (
                    bucket_ts TEXT NOT NULL,
                    app_name TEXT NOT NULL,
                    container_name TEXT NOT NULL,
                    level TEXT NOT NULL,
                    count INTEGER NOT NULL,
                    PRIMARY KEY(bucket_ts, app_name, container_name, level)
                );

                CREATE TABLE IF NOT EXISTS http_endpoint_stats (
                    bucket_ts TEXT NOT NULL,
                    app_name TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    status_class TEXT NOT NULL,
                    count INTEGER NOT NULL,
                    duration_sum REAL NOT NULL,
                    duration_max REAL NOT NULL,
                    PRIMARY KEY(bucket_ts, app_name, method, path, status_class)
                );

                CREATE TABLE IF NOT EXISTS docker_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    app_name TEXT NOT NULL,
                    container_name TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    exit_code TEXT,
                    details TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_log_buckets_ts ON log_stats_buckets(bucket_ts);
                CREATE INDEX IF NOT EXISTS idx_http_stats_ts ON http_endpoint_stats(bucket_ts);
                CREATE INDEX IF NOT EXISTS idx_docker_events_ts ON docker_events(ts);
                CREATE INDEX IF NOT EXISTS idx_error_fp_last_seen ON error_fingerprints(last_seen);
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
        self, container_id: str, container_name: str, app_name: str, ts_ns: int
    ) -> None:
        with self._buf_lock:
            existing = self._checkpoints.get(container_id)
            if existing is None or ts_ns > existing[2]:
                self._checkpoints[container_id] = (container_name, app_name, ts_ns)

    def record_log(
        self, ts: datetime, app_name: str, container_name: str, level: str
    ) -> None:
        key = (_minute_bucket(ts), app_name, container_name, level)
        with self._buf_lock:
            self._log_buckets[key] = self._log_buckets.get(key, 0) + 1

    def record_http(self, ts: datetime, app_name: str, metric: HttpMetric) -> None:
        key = (
            _minute_bucket(ts),
            app_name,
            metric.method,
            metric.path,
            _status_class(metric.status),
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
    ) -> None:
        fp = _normalize_fp(fingerprint)
        ts_iso = (
            ts.astimezone(timezone.utc) if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        key = (fp, app_name)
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

    def update_error_ai_summary(
        self, fingerprint: str, app_name: str, ai_summary: str
    ) -> None:
        if not ai_summary:
            return
        fp = _normalize_fp(fingerprint)
        with self._buf_lock:
            existing = self._error_updates.get((fp, app_name))
            if existing is not None:
                existing["ai_summary"] = ai_summary
                return
        with self._db_lock:
            self._conn.execute(
                "UPDATE error_fingerprints SET ai_summary = ? WHERE fingerprint = ? AND app_name = ?",
                (ai_summary[:1000], fp, app_name),
            )
            self._conn.commit()

    def record_docker_event(
        self,
        ts: datetime,
        app_name: str,
        container_name: str,
        event_type: str,
        exit_code: str = "",
        details: str = "",
    ) -> None:
        ts_iso = (
            ts.astimezone(timezone.utc) if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._buf_lock:
            self._docker_events.append(
                (ts_iso, app_name, container_name, event_type, exit_code or "", details[:500])
            )

    def flush(self) -> None:
        with self._buf_lock:
            if not (
                self._checkpoints
                or self._log_buckets
                or self._http_buckets
                or self._error_updates
                or self._docker_events
            ):
                return
            checkpoints = self._checkpoints
            log_buckets = self._log_buckets
            http_buckets = self._http_buckets
            error_updates = self._error_updates
            docker_events = self._docker_events
            self._checkpoints = {}
            self._log_buckets = {}
            self._http_buckets = {}
            self._error_updates = {}
            self._docker_events = []

        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._db_lock:
            with self._conn:
                if checkpoints:
                    self._conn.executemany(
                        """
                        INSERT INTO container_checkpoints
                            (container_id, container_name, app_name, last_ts_ns, updated_at)
                        VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT(container_id) DO UPDATE SET
                            container_name = excluded.container_name,
                            app_name = excluded.app_name,
                            last_ts_ns = MAX(container_checkpoints.last_ts_ns, excluded.last_ts_ns),
                            updated_at = excluded.updated_at
                        """,
                        [
                            (cid, cname, app, ts_ns, now_iso)
                            for cid, (cname, app, ts_ns) in checkpoints.items()
                        ],
                    )

                if log_buckets:
                    self._conn.executemany(
                        """
                        INSERT INTO log_stats_buckets
                            (bucket_ts, app_name, container_name, level, count)
                        VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT(bucket_ts, app_name, container_name, level) DO UPDATE SET
                            count = log_stats_buckets.count + excluded.count
                        """,
                        [
                            (b_ts, app, cname, lvl, cnt)
                            for (b_ts, app, cname, lvl), cnt in log_buckets.items()
                        ],
                    )

                if http_buckets:
                    self._conn.executemany(
                        """
                        INSERT INTO http_endpoint_stats
                            (bucket_ts, app_name, method, path, status_class, count, duration_sum, duration_max)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(bucket_ts, app_name, method, path, status_class) DO UPDATE SET
                            count = http_endpoint_stats.count + excluded.count,
                            duration_sum = http_endpoint_stats.duration_sum + excluded.duration_sum,
                            duration_max = MAX(http_endpoint_stats.duration_max, excluded.duration_max)
                        """,
                        [
                            (b_ts, app, method, path, sclass, int(vals[0]), vals[1], vals[2])
                            for (b_ts, app, method, path, sclass), vals in http_buckets.items()
                        ],
                    )

                if error_updates:
                    self._conn.executemany(
                        """
                        INSERT INTO error_fingerprints
                            (fingerprint, app_name, level, first_seen, last_seen, count, last_sample, ai_summary)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(fingerprint, app_name) DO UPDATE SET
                            level = excluded.level,
                            first_seen = MIN(error_fingerprints.first_seen, excluded.first_seen),
                            last_seen = MAX(error_fingerprints.last_seen, excluded.last_seen),
                            count = error_fingerprints.count + excluded.count,
                            last_sample = excluded.last_sample,
                            ai_summary = COALESCE(excluded.ai_summary, error_fingerprints.ai_summary)
                        """,
                        [
                            (
                                fp,
                                app,
                                item["level"],
                                item["first_seen"],
                                item["last_seen"],
                                item["count"],
                                item["sample"],
                                item["ai_summary"],
                            )
                            for (fp, app), item in error_updates.items()
                        ],
                    )

                if docker_events:
                    self._conn.executemany(
                        """
                        INSERT INTO docker_events
                            (ts, app_name, container_name, event_type, exit_code, details)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        docker_events,
                    )

    # ------------------------------------------------------------------
    # Checkpoints & Retention
    # ------------------------------------------------------------------
    def get_checkpoint(self, container_id: str) -> Optional[int]:
        with self._buf_lock:
            buffered = self._checkpoints.get(container_id)
            if buffered is not None:
                return buffered[2]
        with self._db_lock:
            row = self._conn.execute(
                "SELECT last_ts_ns FROM container_checkpoints WHERE container_id = ?",
                (container_id,),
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
                    ("docker_events", "ts"),
                    ("error_fingerprints", "last_seen"),
                ):
                    cur = self._conn.execute(
                        f"DELETE FROM {table} WHERE {col} < ?", (cutoff,)
                    )
                    deleted += cur.rowcount
        return deleted

    # ------------------------------------------------------------------
    # Rules CRUD & Precedence
    # ------------------------------------------------------------------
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
    ) -> None:
        fp = _normalize_fp(fingerprint)
        svc = "global" if scope == "global" else service_name.strip()
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._db_lock:
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO rules
                        (scope, service_name, fingerprint, action, threshold, window_minutes,
                         cooldown_minutes, expires_at, reason, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(scope, service_name, fingerprint) DO UPDATE SET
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

    def delete_rule(self, scope: str, service_name: str, fingerprint: str) -> int:
        fp = _normalize_fp(fingerprint)
        svc = "global" if scope == "global" else service_name.strip()
        with self._db_lock:
            with self._conn:
                cur = self._conn.execute(
                    "DELETE FROM rules WHERE scope = ? AND service_name = ? AND fingerprint = ?",
                    (scope, svc, fp),
                )
                return cur.rowcount

    def get_effective_rule(
        self, app_name: str, fingerprint: str, now_utc: Optional[datetime] = None
    ) -> Optional[dict]:
        fp = _normalize_fp(fingerprint)
        if not fp:
            return None
        now = now_utc or datetime.now(timezone.utc)
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)

        with self._db_lock:
            rows = self._conn.execute(
                """
                SELECT * FROM rules
                WHERE fingerprint = ?
                  AND ((scope = 'service' AND service_name = ?) OR scope = 'global')
                ORDER BY CASE WHEN scope = 'service' THEN 0 ELSE 1 END
                """,
                (fp, app_name),
            ).fetchall()

            expired_ids = []
            selected = None
            for row in rows:
                exp_dt = _parse_iso_utc(row["expires_at"])
                if exp_dt is not None and exp_dt <= now:
                    expired_ids.append((row["id"],))
                    continue
                if selected is None:
                    selected = dict(row)

            if expired_ids:
                with self._conn:
                    self._conn.executemany("DELETE FROM rules WHERE id = ?", expired_ids)

            return selected

    def list_active_rules(self, now_utc: Optional[datetime] = None) -> List[dict]:
        now = now_utc or datetime.now(timezone.utc)
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        with self._db_lock:
            rows = self._conn.execute(
                "SELECT * FROM rules ORDER BY updated_at DESC"
            ).fetchall()
            active = []
            expired_ids = []
            for row in rows:
                exp_dt = _parse_iso_utc(row["expires_at"])
                if exp_dt is not None and exp_dt <= now:
                    expired_ids.append((row["id"],))
                    continue
                active.append(dict(row))
            if expired_ids:
                with self._conn:
                    self._conn.executemany("DELETE FROM rules WHERE id = ?", expired_ids)
            return active

    # ------------------------------------------------------------------
    # Queries for Telegram Commands & Natural Language
    # ------------------------------------------------------------------
    def get_status_summary(self, hours: int = 24) -> dict:
        self.flush()
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        with self._db_lock:
            log_rows = self._conn.execute(
                """
                SELECT level, SUM(count) AS total
                FROM log_stats_buckets
                WHERE bucket_ts >= ?
                GROUP BY level
                """,
                (cutoff,),
            ).fetchall()
            levels = {r["level"]: int(r["total"]) for r in log_rows}

            app_rows = self._conn.execute(
                """
                SELECT app_name,
                       SUM(CASE WHEN level IN ('ERROR', 'CRITICAL') THEN count ELSE 0 END) AS errors,
                       SUM(count) AS total
                FROM log_stats_buckets
                WHERE bucket_ts >= ?
                GROUP BY app_name
                ORDER BY errors DESC, total DESC
                LIMIT 10
                """,
                (cutoff,),
            ).fetchall()

            ev_rows = self._conn.execute(
                """
                SELECT event_type, COUNT(*) AS total
                FROM docker_events
                WHERE ts >= ?
                GROUP BY event_type
                ORDER BY total DESC
                """,
                (cutoff,),
            ).fetchall()

            return {
                "hours": hours,
                "levels": levels,
                "top_apps": [dict(r) for r in app_rows],
                "docker_events": [dict(r) for r in ev_rows],
            }

    def get_top_errors(
        self, hours: int = 24, app_name: Optional[str] = None, limit: int = 10
    ) -> List[dict]:
        self.flush()
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        with self._db_lock:
            if app_name:
                rows = self._conn.execute(
                    """
                    SELECT * FROM error_fingerprints
                    WHERE last_seen >= ? AND LOWER(app_name) = LOWER(?)
                    ORDER BY count DESC, last_seen DESC
                    LIMIT ?
                    """,
                    (cutoff, app_name.strip(), limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT * FROM error_fingerprints
                    WHERE last_seen >= ?
                    ORDER BY count DESC, last_seen DESC
                    LIMIT ?
                    """,
                    (cutoff, limit),
                ).fetchall()
            return [dict(r) for r in rows]

    def get_slowest_endpoints(
        self, hours: int = 24, app_name: Optional[str] = None, limit: int = 10
    ) -> List[dict]:
        self.flush()
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        with self._db_lock:
            params: list = [cutoff]
            where_app = ""
            if app_name:
                where_app = "AND LOWER(app_name) = LOWER(?)"
                params.append(app_name.strip())
            params.append(limit)
            rows = self._conn.execute(
                f"""
                SELECT app_name, method, path,
                       SUM(count) AS total_requests,
                       SUM(duration_sum) / MAX(SUM(count), 1) AS avg_seconds,
                       MAX(duration_max) AS max_seconds,
                       SUM(CASE WHEN status_class = '5xx' THEN count ELSE 0 END) AS err_5xx
                FROM http_endpoint_stats
                WHERE bucket_ts >= ? {where_app}
                GROUP BY app_name, method, path
                ORDER BY avg_seconds DESC, max_seconds DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
            return [dict(r) for r in rows]

    def build_nl_context_snapshot(self, hours: int = 24) -> str:
        summary = self.get_status_summary(hours=hours)
        top_errors = self.get_top_errors(hours=hours, limit=8)
        slowest = self.get_slowest_endpoints(hours=hours, limit=8)
        rules = self.list_active_rules()

        lines = [f"Janela analisada: últimas {hours}h"]
        lines.append(f"Logs por nível: {summary['levels']}")
        if summary["top_apps"]:
            apps_txt = ", ".join(
                f"{a['app_name']}(total={a['total']}, erros={a['errors']})"
                for a in summary["top_apps"]
            )
            lines.append(f"Apps: {apps_txt}")
        if summary["docker_events"]:
            ev_txt = ", ".join(
                f"{e['event_type']}={e['total']}" for e in summary["docker_events"]
            )
            lines.append(f"Eventos Docker: {ev_txt}")
        if top_errors:
            lines.append("Top erros:")
            for err in top_errors:
                sample_line = (err["last_sample"] or "").splitlines()[0][:160]
                lines.append(
                    f"- [{err['level']}] {err['app_name']} {err['fingerprint']} "
                    f"x{err['count']} (ultimo={err['last_seen']}): {sample_line}"
                )
        if slowest:
            lines.append("Endpoints mais lentos:")
            for ep in slowest:
                lines.append(
                    f"- {ep['app_name']} {ep['method']} {ep['path']}: "
                    f"avg={ep['avg_seconds']:.3f}s max={ep['max_seconds']:.3f}s "
                    f"reqs={ep['total_requests']} 5xx={ep['err_5xx']}"
                )
        lines.append(f"Regras ativas no monitor: {len(rules)}")
        return "\n".join(lines)
