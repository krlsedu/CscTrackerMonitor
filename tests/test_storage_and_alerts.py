from datetime import datetime, timedelta, timezone
import os
import sqlite3
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from monitor.ai_provider import NullAIProvider
from monitor.alert_engine import TELEGRAM_MAX_LEN, AlertEngine
from monitor.config import MonitorConfig
from monitor.metrics import MonitorMetrics
from monitor.parser import HttpMetric
from monitor.storage import MonitorStorage


class TestStorageMetricsAndAlerts(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp.name, "monitor.db")
        self.storage = MonitorStorage(self.db_path, retention_days=30)
        self.config = MonitorConfig(
            db_path=self.db_path,
            telegram_token="tg-token",
            telegram_chat_id="-100999",
            unknown_cooldown_minutes=15,
            critical_cooldown_minutes=15,
            known_threshold=3,
            known_window_minutes=5,
            known_cooldown_minutes=30,
        )

    def tearDown(self):
        self.storage.close()
        self._tmp.cleanup()

    def test_batch_flush_checkpoints_http_stats_and_retention(self):
        now = datetime.now(timezone.utc)
        self.storage.update_checkpoint("cid-1", "bff-1", "CscTrackerBff", 1_700_000_000_000_000_123)
        self.storage.record_log(now, "CscTrackerBff", "bff-1", "ERROR")
        self.storage.record_http(
            now, "CscTrackerBff", HttpMetric("GET", "/users/:id", 500, 0.75)
        )
        self.storage.record_http(
            now, "CscTrackerBff", HttpMetric("GET", "/users/:id", 200, 0.25)
        )
        self.storage.record_error("fp:aaa111", "CscTrackerBff", "ERROR", now, "Boom")
        self.storage.record_docker_event(now, "CscTrackerBff", "bff-1", "restart", "", "restarted")
        self.storage.flush()

        self.assertEqual(self.storage.get_checkpoint("cid-1"), 1_700_000_000_000_000_123)
        summary = self.storage.get_status_summary(hours=24)
        self.assertEqual(summary["levels"].get("ERROR"), 1)
        slowest = self.storage.get_slowest_endpoints(hours=24)
        self.assertEqual(len(slowest), 1)
        self.assertAlmostEqual(slowest[0]["avg_seconds"], 0.5)
        self.assertEqual(slowest[0]["err_5xx"], 1)

        # Insert old bucket beyond retention and prune
        old_ts = now - timedelta(days=45)
        self.storage.record_log(old_ts, "OldApp", "old-1", "INFO")
        self.storage.flush()
        deleted = self.storage.prune_old_data(now_utc=now)
        self.assertGreaterEqual(deleted, 1)

    def test_rules_precedence_and_snooze_expiration(self):
        now = datetime(2026, 11, 25, 12, 0, 0, tzinfo=timezone.utc)
        fp = "fp:123456abcdef"
        self.storage.upsert_rule("global", "global", fp, "ignore")
        rule = self.storage.get_effective_rule("Bff", fp, now_utc=now)
        self.assertEqual(rule["action"], "ignore")

        # Service rule overrides global
        snooze_exp = (now + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.storage.upsert_rule("service", "Bff", fp, "snooze", expires_at=snooze_exp)
        rule = self.storage.get_effective_rule("Bff", fp, now_utc=now)
        self.assertEqual(rule["action"], "snooze")

        # After expiration, snooze is purged and falls back to global ignore
        rule_after = self.storage.get_effective_rule(
            "Bff", fp, now_utc=now + timedelta(hours=2)
        )
        self.assertEqual(rule_after["action"], "ignore")

    def test_alert_engine_thresholds_anti_loop_and_formatting(self):
        ai_mock = MagicMock()
        ai_mock.triage_error.return_value = "Banco indisponível <check>"
        metrics = MonitorMetrics(max_path_cardinality=2)
        engine = AlertEngine(
            config=self.config,
            storage=self.storage,
            ai_provider=ai_mock,
            metrics=metrics,
            async_dispatch=False,
        )

        fp = "fp:err998877"
        # Unknown error -> immediate alert
        ok, reason, _ = engine.should_alert("OrderApp", fp, "ERROR", now_mono=10.0)
        self.assertTrue(ok)
        self.assertEqual(reason, "first_seen_error")

        # During 15m cooldown -> suppressed
        ok, reason, _ = engine.should_alert("OrderApp", fp, "ERROR", now_mono=100.0)
        self.assertFalse(ok)
        self.assertEqual(reason, "known_cooldown")

        # After cooldown -> known requires >= 3 in 5m
        self.assertFalse(engine.should_alert("OrderApp", fp, "ERROR", now_mono=1000.0)[0])
        self.assertFalse(engine.should_alert("OrderApp", fp, "ERROR", now_mono=1050.0)[0])
        ok, reason, count = engine.should_alert("OrderApp", fp, "ERROR", now_mono=1100.0)
        self.assertTrue(ok)
        self.assertEqual(reason, "known_threshold")
        self.assertEqual(count, 3)

        # Anti-loop blocks AI for CscTrackerIA / CscTrackerAI / CscTrackerMonitor
        self.assertFalse(AlertEngine.is_ai_allowed_for_app("CscTrackerIA"))
        self.assertFalse(AlertEngine.is_ai_allowed_for_app("CscTrackerAI"))
        self.assertFalse(AlertEngine.is_ai_allowed_for_app("CscTrackerMonitor"))
        self.assertTrue(AlertEngine.is_ai_allowed_for_app("OrderApp"))

        with patch("monitor.alert_engine.requests.post") as mock_post:
            mock_post.return_value = MagicMock(status_code=200)
            engine.handle_alert(
                app_name="CscTrackerAI",
                container_name="ai-1",
                fingerprint="fp:aifp1234",
                level="CRITICAL",
                raw_message="sk-proj-secret1234567890 <boom> & " + ("x" * 5000),
                now_mono=50.0,
            )
            ai_mock.triage_error.assert_not_called()
            sent_text = mock_post.call_args.kwargs["json"]["text"]
            self.assertLessEqual(len(sent_text), TELEGRAM_MAX_LEN)
            self.assertNotIn("sk-proj-secret", sent_text)
            self.assertIn("&lt;boom&gt;", sent_text)
            self.assertTrue(sent_text.endswith("🔖 fp:aifp1234 | svc:CscTrackerAI | host:VPS"))

    def test_prometheus_cardinality_guard_and_render(self):
        metrics = MonitorMetrics(max_path_cardinality=2)
        metrics.record_http("AppA", HttpMetric("GET", "/p1", 200, 0.1))
        metrics.record_http("AppA", HttpMetric("GET", "/p2", 200, 0.2))
        metrics.record_http("AppA", HttpMetric("GET", "/p3", 200, 0.3))
        metrics.record_log("AppA", "app-a-1", "INFO")
        metrics.set_monitored_containers(3)

        output = metrics.render_prometheus().decode("utf-8")
        self.assertIn('path="/p1"', output)
        self.assertIn('path="/p2"', output)
        self.assertIn('path="/:other"', output)
        self.assertNotIn('path="/p3"', output)
        self.assertIn('monitor_monitored_containers{host="VPS"} 3.0', output)

    def test_same_app_name_separated_by_service_name(self):
        now = datetime.now(timezone.utc)
        self.storage.record_log(
            now, "CscTrackerBff", "bff-1", "ERROR", service_name="bff"
        )
        self.storage.record_log(
            now, "CscTrackerBff", "bff-ext-1", "ERROR", service_name="bff-externo"
        )
        self.storage.record_http(
            now,
            "CscTrackerBff",
            HttpMetric("GET", "/a", 200, 0.4),
            service_name="bff",
        )
        self.storage.record_http(
            now,
            "CscTrackerBff",
            HttpMetric("GET", "/a", 200, 0.1),
            service_name="bff-externo",
        )
        self.storage.record_error(
            "fp:same123", "CscTrackerBff", "ERROR", now, "Err 1", service_name="bff"
        )
        self.storage.record_error(
            "fp:same123",
            "CscTrackerBff",
            "ERROR",
            now,
            "Err 2",
            service_name="bff-externo",
        )

        summary = self.storage.get_status_summary(hours=24)
        svc_set = {(r["app_name"], r["service_name"]) for r in summary["top_apps"]}
        self.assertEqual(
            svc_set,
            {("CscTrackerBff", "bff"), ("CscTrackerBff", "bff-externo")},
        )
        only_ext = self.storage.get_top_errors(
            hours=24, app_name="CscTrackerBff", service_name="bff-externo"
        )
        self.assertEqual(len(only_ext), 1)
        self.assertEqual(only_ext[0]["service_name"], "bff-externo")

        slow_all = self.storage.get_slowest_endpoints(hours=24)
        self.assertEqual(len(slow_all), 2)
        self.assertEqual(slow_all[0]["service_name"], "bff")
        self.assertEqual(slow_all[1]["service_name"], "bff-externo")

    def test_sqlite_auto_migration_from_v1_schema_without_service_name(self):
        with tempfile.TemporaryDirectory() as mig_dir:
            legacy_db = os.path.join(mig_dir, "legacy.db")
            conn = sqlite3.connect(legacy_db)
            conn.executescript(
                """
                CREATE TABLE rules (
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
                CREATE TABLE container_checkpoints (
                    container_id TEXT PRIMARY KEY,
                    container_name TEXT NOT NULL,
                    app_name TEXT NOT NULL,
                    last_ts_ns INTEGER NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE error_fingerprints (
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
                CREATE TABLE log_stats_buckets (
                    bucket_ts TEXT NOT NULL,
                    app_name TEXT NOT NULL,
                    container_name TEXT NOT NULL,
                    level TEXT NOT NULL,
                    count INTEGER NOT NULL,
                    PRIMARY KEY(bucket_ts, app_name, container_name, level)
                );
                CREATE TABLE http_endpoint_stats (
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
                CREATE TABLE docker_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    app_name TEXT NOT NULL,
                    container_name TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    exit_code TEXT,
                    details TEXT
                );
                """
            )
            now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            bucket_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:00Z")
            conn.execute(
                "INSERT INTO container_checkpoints VALUES ('c1', 'legacy-1', 'LegacyApp', 12345, ?)",
                (now_iso,),
            )
            conn.execute(
                "INSERT INTO log_stats_buckets VALUES (?, 'LegacyApp', 'legacy-1', 'ERROR', 4)",
                (bucket_iso,),
            )
            conn.execute(
                "INSERT INTO http_endpoint_stats VALUES (?, 'LegacyApp', 'GET', '/ping', '2xx', 10, 2.0, 0.5)",
                (bucket_iso,),
            )
            conn.execute(
                "INSERT INTO error_fingerprints VALUES ('fp:leg1', 'LegacyApp', 'ERROR', ?, ?, 4, 'Legacy boom', NULL)",
                (now_iso, now_iso),
            )
            conn.execute(
                "INSERT INTO docker_events (ts, app_name, container_name, event_type, exit_code, details) VALUES (?, 'LegacyApp', 'legacy-1', 'start', '', 'start')",
                (now_iso,),
            )
            conn.commit()
            conn.close()

            migrated = MonitorStorage(legacy_db, retention_days=30)
            try:
                self.assertEqual(migrated.get_checkpoint("c1"), 12345)
                errs = migrated.get_top_errors(hours=24)
                self.assertEqual(len(errs), 1)
                self.assertEqual(errs[0]["app_name"], "LegacyApp")
                self.assertEqual(errs[0]["service_name"], "LegacyApp")

                # Can now insert same app_name with a distinct service_name
                now = datetime.now(timezone.utc)
                migrated.record_error(
                    "fp:leg1",
                    "LegacyApp",
                    "ERROR",
                    now,
                    "New svc boom",
                    service_name="legacy-worker",
                )
                errs_after = migrated.get_top_errors(hours=24)
                self.assertEqual(len(errs_after), 2)
                self.assertEqual(
                    {r["service_name"] for r in errs_after},
                    {"LegacyApp", "legacy-worker"},
                )
            finally:
                migrated.close()

    def test_alert_engine_reuses_cached_ai_summary_across_recurrences_and_restarts(self):
        ai_mock = MagicMock()
        ai_mock.triage_error.return_value = "Timeout ao conectar no Postgres"
        engine = AlertEngine(
            config=self.config,
            storage=self.storage,
            ai_provider=ai_mock,
            async_dispatch=False,
        )

        fp = "fp:cache123456"
        app = "OrderApp"
        svc = "order-api"
        now = datetime.now(timezone.utc)
        self.storage.record_error(fp, app, "ERROR", now, "Connection timed out", service_name=svc)

        with patch("monitor.alert_engine.requests.post") as mock_post:
            mock_post.return_value = MagicMock(status_code=200)

            # 1st alert -> calls AI once and saves ai_summary
            sent1 = engine.handle_alert(
                app_name=app,
                container_name="order-1",
                fingerprint=fp,
                level="ERROR",
                raw_message="Connection timed out",
                now_mono=10.0,
                service_name=svc,
            )
            self.assertTrue(sent1)
            self.assertEqual(ai_mock.triage_error.call_count, 1)
            self.assertIn(
                "Timeout ao conectar no Postgres",
                mock_post.call_args.kwargs["json"]["text"],
            )

            # Recurrence after 15m cooldown + threshold (3x in 5m) -> reuses cached summary
            engine.handle_alert(app, "order-1", fp, "ERROR", "Connection timed out", now_mono=1000.0, service_name=svc)
            engine.handle_alert(app, "order-1", fp, "ERROR", "Connection timed out", now_mono=1020.0, service_name=svc)
            sent2 = engine.handle_alert(
                app_name=app,
                container_name="order-1",
                fingerprint=fp,
                level="ERROR",
                raw_message="Connection timed out",
                now_mono=1040.0,
                service_name=svc,
            )
            self.assertTrue(sent2)
            self.assertEqual(ai_mock.triage_error.call_count, 1)
            self.assertIn(
                "Timeout ao conectar no Postgres",
                mock_post.call_args.kwargs["json"]["text"],
            )

            # Simulate container restart: flush to SQLite and create a fresh AlertEngine
            self.storage.flush()
            restarted_engine = AlertEngine(
                config=self.config,
                storage=self.storage,
                ai_provider=ai_mock,
                async_dispatch=False,
            )
            sent3 = restarted_engine.handle_alert(
                app_name=app,
                container_name="order-1",
                fingerprint=fp,
                level="ERROR",
                raw_message="Connection timed out",
                now_mono=10.0,
                service_name=svc,
            )
            self.assertTrue(sent3)
            self.assertEqual(ai_mock.triage_error.call_count, 1)
            self.assertIn(
                "Timeout ao conectar no Postgres",
                mock_post.call_args.kwargs["json"]["text"],
            )

    def test_http_status_code_migration_4xx_5xx_summary_and_fast_error_endpoints(self):
        # Verify migration on DB missing status_code preserves legacy rows as status_code=0
        with tempfile.TemporaryDirectory() as mig_dir:
            legacy_db = os.path.join(mig_dir, "legacy_status.db")
            conn = sqlite3.connect(legacy_db)
            conn.executescript(
                """
                CREATE TABLE http_endpoint_stats (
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
                """
            )
            now = datetime.now(timezone.utc)
            bucket_iso = now.replace(second=0, microsecond=0).strftime("%Y-%m-%dT%H:%M:00Z")
            conn.execute(
                "INSERT INTO http_endpoint_stats VALUES (?, 'Bff', 'bff', 'GET', '/legacy', '4xx', 3, 0.3, 0.1)",
                (bucket_iso,),
            )
            conn.commit()
            conn.close()

            migrated = MonitorStorage(legacy_db)
            try:
                migrated.record_http(now, "Bff", HttpMetric("GET", "/auth", 401, 0.01), service_name="bff")
                migrated.record_http(now, "Bff", HttpMetric("GET", "/auth", 404, 0.02), service_name="bff")
                migrated.record_http(now, "Bff", HttpMetric("POST", "/slow-ok", 200, 3.5), service_name="bff")
                migrated.record_http(now, "Bff", HttpMetric("POST", "/boom", 502, 0.01), service_name="bff")

                http_sum = migrated.get_http_status_summary(hours=24)
                self.assertEqual(http_sum["total_requests"], 7)
                self.assertEqual(http_sum["err_4xx"], 5)
                self.assertEqual(http_sum["err_5xx"], 1)
                self.assertEqual(http_sum["codes"].get("401"), 1)
                self.assertEqual(http_sum["codes"].get("502"), 1)

                slowest = migrated.get_slowest_endpoints(hours=24)
                self.assertEqual(slowest[0]["path"], "/slow-ok")
                by_path = {r["path"]: r for r in slowest}
                self.assertEqual(by_path["/auth"]["err_4xx"], 2)

                # Fast 10ms endpoints with 502/401 appear at the top of get_http_error_endpoints
                err_eps = migrated.get_http_error_endpoints(hours=24)
                self.assertEqual(err_eps[0]["path"], "/boom")
                self.assertEqual(err_eps[0]["codes"], {"502": 1})
                self.assertEqual(err_eps[1]["path"], "/legacy")
                self.assertEqual(err_eps[2]["path"], "/auth")
                self.assertEqual(err_eps[2]["codes"], {"401": 1, "404": 1})

                snap = migrated.build_nl_context_snapshot(hours=24)
                self.assertIn("4xx=5", snap)
                self.assertIn("401=1", snap)
                self.assertIn("Erros HTTP por serviço/código:", snap)
                self.assertIn("502:1", snap)
                self.assertIn("Top endpoints com erros HTTP (4xx/5xx):", snap)
                if "Top erros:" in snap:
                    self.assertLess(
                        snap.index("Erros HTTP por serviço/código:"),
                        snap.index("Top erros:"),
                    )
            finally:
                migrated.close()


if __name__ == "__main__":
    unittest.main()
