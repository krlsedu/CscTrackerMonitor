import sqlite3
from typing import Set


def table_columns(cur: sqlite3.Cursor, table: str) -> Set[str]:
    rows = cur.execute(f"PRAGMA table_info({table})").fetchall()
    return {row[1] for row in rows}


def _migrate_add_service_name(cur: sqlite3.Cursor) -> None:
    if "service_name" not in table_columns(cur, "container_checkpoints"):
        cur.execute(
            "ALTER TABLE container_checkpoints ADD COLUMN service_name TEXT NOT NULL DEFAULT ''"
        )
        cur.execute(
            "UPDATE container_checkpoints SET service_name = app_name WHERE service_name = ''"
        )

    if "service_name" not in table_columns(cur, "docker_events"):
        cur.execute(
            "ALTER TABLE docker_events ADD COLUMN service_name TEXT NOT NULL DEFAULT ''"
        )
        cur.execute(
            "UPDATE docker_events SET service_name = app_name WHERE service_name = ''"
        )

    if "service_name" not in table_columns(cur, "error_fingerprints"):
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

    if "service_name" not in table_columns(cur, "log_stats_buckets"):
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

    if "service_name" not in table_columns(cur, "http_endpoint_stats"):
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


def _migrate_add_status_code(cur: sqlite3.Cursor) -> None:
    if "status_code" not in table_columns(cur, "http_endpoint_stats"):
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


def _migrate_add_host_name(cur: sqlite3.Cursor, default_host: str) -> None:
    host = (default_host or "VPS").strip()

    if "host_name" not in table_columns(cur, "rules"):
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

    if "host_name" not in table_columns(cur, "container_checkpoints"):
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

    if "host_name" not in table_columns(cur, "error_fingerprints"):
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

    if "host_name" not in table_columns(cur, "log_stats_buckets"):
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

    if "host_name" not in table_columns(cur, "http_endpoint_stats"):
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

    if "host_name" not in table_columns(cur, "docker_events"):
        cur.execute(
            "ALTER TABLE docker_events ADD COLUMN host_name TEXT NOT NULL DEFAULT ''"
        )
        cur.execute(
            "UPDATE docker_events SET host_name = ? WHERE host_name = ''",
            (host,),
        )


def _migrate_add_ai_prompt_version(cur: sqlite3.Cursor) -> None:
    if "ai_prompt_version" not in table_columns(cur, "error_fingerprints"):
        cur.execute(
            "ALTER TABLE error_fingerprints ADD COLUMN ai_prompt_version TEXT"
        )


def run_migrations(cur: sqlite3.Cursor, default_host: str = "VPS") -> None:
    """Apply idempotent SQLite schema migrations in historical order."""
    _migrate_add_service_name(cur)
    _migrate_add_status_code(cur)
    _migrate_add_host_name(cur, default_host)
    _migrate_add_ai_prompt_version(cur)
