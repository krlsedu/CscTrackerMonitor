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
            error_threshold=5,
            error_window_minutes=1,
            error_cooldown_minutes=30,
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
        # Default ERROR policy: NO alert on 1st..4th occurrence; fires at 5th in 1m window
        for i in range(4):
            ok, reason, seen_cnt = engine.should_alert(
                "OrderApp", fp, "ERROR", now_mono=10.0 + i * 10.0
            )
            self.assertFalse(ok)
            self.assertEqual(reason, "below_threshold")
            self.assertEqual(seen_cnt, i + 1)

        ok, reason, count = engine.should_alert("OrderApp", fp, "ERROR", now_mono=50.0)
        self.assertTrue(ok)
        self.assertEqual(reason, "error_threshold")
        self.assertEqual(count, 5)

        # During 30m cooldown -> suppressed
        ok, reason, _ = engine.should_alert("OrderApp", fp, "ERROR", now_mono=200.0)
        self.assertFalse(ok)
        self.assertEqual(reason, "error_cooldown")

        # Anti-loop blocks AI for CscTrackerIA / CscTrackerAI / CscTrackerMonitor
        self.assertFalse(AlertEngine.is_ai_allowed_for_app("CscTrackerIA"))
        self.assertFalse(AlertEngine.is_ai_allowed_for_app("CscTrackerAI"))
        self.assertFalse(AlertEngine.is_ai_allowed_for_app("CscTrackerMonitor"))
        self.assertTrue(AlertEngine.is_ai_allowed_for_app("OrderApp"))

        with patch("monitor.alert_engine.requests.Session.post") as mock_post:
            mock_post.return_value = MagicMock(status_code=200)
            engine.handle_alert(
                app_name="CscTrackerAI",
                container_name="ai-1",
                fingerprint="fp:aifp1234",
                level="CRITICAL",
                raw_message="sk-proj-secret1234567890 <boom> & " + ("x" * 5000),
                now_mono=50.0,
                immediate_critical=True,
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
        cfg = MonitorConfig(
            db_path=self.db_path,
            telegram_token="tg-token",
            telegram_chat_id="-100999",
            error_threshold=3,
            error_window_minutes=5,
            error_cooldown_minutes=10,
        )
        ai_mock = MagicMock()
        ai_mock.triage_error.return_value = "Timeout ao conectar no Postgres"
        engine = AlertEngine(
            config=cfg,
            storage=self.storage,
            ai_provider=ai_mock,
            async_dispatch=False,
        )

        fp = "fp:cache123456"
        app = "OrderApp"
        svc = "order-api"
        now = datetime.now(timezone.utc)
        self.storage.record_error(fp, app, "ERROR", now, "Connection timed out", service_name=svc)

        with patch("monitor.alert_engine.requests.Session.post") as mock_post:
            mock_post.return_value = MagicMock(status_code=200)

            # First 3 occurrences -> calls AI once and saves ai_summary
            self.assertFalse(engine.handle_alert(app, "order-1", fp, "ERROR", "Connection timed out", now_mono=10.0, service_name=svc))
            self.assertFalse(engine.handle_alert(app, "order-1", fp, "ERROR", "Connection timed out", now_mono=12.0, service_name=svc))
            sent1 = engine.handle_alert(
                app_name=app,
                container_name="order-1",
                fingerprint=fp,
                level="ERROR",
                raw_message="Connection timed out",
                now_mono=15.0,
                service_name=svc,
            )
            self.assertTrue(sent1)
            self.assertEqual(ai_mock.triage_error.call_count, 1)
            self.assertIn(
                "Timeout ao conectar no Postgres",
                mock_post.call_args.kwargs["json"]["text"],
            )

            # Recurrence after 10m cooldown + threshold (3x in 5m) -> reuses cached summary
            engine.handle_alert(app, "order-1", fp, "ERROR", "Connection timed out", now_mono=700.0, service_name=svc)
            engine.handle_alert(app, "order-1", fp, "ERROR", "Connection timed out", now_mono=720.0, service_name=svc)
            sent2 = engine.handle_alert(
                app_name=app,
                container_name="order-1",
                fingerprint=fp,
                level="ERROR",
                raw_message="Connection timed out",
                now_mono=740.0,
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
                config=cfg,
                storage=self.storage,
                ai_provider=ai_mock,
                async_dispatch=False,
            )
            restarted_engine.handle_alert(app, "order-1", fp, "ERROR", "Connection timed out", now_mono=10.0, service_name=svc)
            restarted_engine.handle_alert(app, "order-1", fp, "ERROR", "Connection timed out", now_mono=12.0, service_name=svc)
            sent3 = restarted_engine.handle_alert(
                app_name=app,
                container_name="order-1",
                fingerprint=fp,
                level="ERROR",
                raw_message="Connection timed out",
                now_mono=15.0,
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

    def test_wildcard_rules_precedence_and_ram_cache(self):
        now = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)
        fp = "fp:wild001122"
        self.storage.upsert_rule("global", "global", "*", "threshold", threshold=20, window_minutes=2, cooldown_minutes=15)
        self.storage.upsert_rule("service", "bff", "*", "threshold", threshold=30, window_minutes=5, cooldown_minutes=30)
        self.storage.upsert_rule("host_service", "bff", "*", "threshold", threshold=40, window_minutes=5, cooldown_minutes=30, host_name="Vigilante")

        r_vps = self.storage.get_effective_rule("Bff", fp, now_utc=now, service_name="bff", host_name="VPS")
        self.assertEqual(r_vps["threshold"], 30)
        r_vig = self.storage.get_effective_rule("Bff", fp, now_utc=now, service_name="bff", host_name="Vigilante")
        self.assertEqual(r_vig["threshold"], 40)
        r_other = self.storage.get_effective_rule("Other", fp, now_utc=now, service_name="other", host_name="VPS")
        self.assertEqual(r_other["threshold"], 20)

        # Specific fingerprint rule overrides wildcard '*'
        self.storage.upsert_rule("service", "bff", fp, "threshold", threshold=2, window_minutes=1, cooldown_minutes=10)
        r_specific = self.storage.get_effective_rule("Bff", fp, now_utc=now, service_name="bff", host_name="Vigilante")
        self.assertEqual(r_specific["threshold"], 2)

        # Warm cache serves reads without SQLite lock/query until invalidated
        with patch.object(self.storage, "_db_lock", side_effect=AssertionError("Should read from RAM cache")):
            cached_rule = self.storage.get_effective_rule("Bff", fp, now_utc=now, service_name="bff", host_name="VPS")
            self.assertEqual(cached_rule["threshold"], 2)

    def test_critical_ratio_antistorm_noise_group_and_forever_hydration(self):
        # 1. CRITICAL = ceil(10% of effective threshold)
        cfg = MonitorConfig(
            db_path=self.db_path,
            telegram_token="tg-token",
            telegram_chat_id="-100999",
            telegram_noise_chat_id="-100888",
            noise_ai_enabled=True,
            error_threshold=25,
            error_window_minutes=2,
            critical_threshold_ratio=0.10,
            service_rate_limit=2,
            service_rate_window_minutes=10,
            global_rate_limit=3,
            global_rate_window_minutes=10,
        )
        ai_mock = MagicMock()
        ai_mock.triage_error.return_value = "Falha de conexão"
        ai_mock.analyze_anomaly.return_value = "Desvio de host"
        engine = AlertEngine(cfg, self.storage, ai_mock, async_dispatch=False)

        with patch("monitor.alert_engine.requests.Session.post") as mock_post:
            mock_post.return_value = MagicMock(status_code=200)

            # CRITICAL threshold for eff=25 -> ceil(2.5) = 3
            # 1st CRITICAL goes to noise chat with AI enabled
            ok1 = engine.handle_alert("PayApp", "pay-1", "fp:crit1", "CRITICAL", "Crash 1", now_mono=10.0)
            self.assertTrue(ok1)
            self.assertEqual(mock_post.call_count, 1)
            self.assertEqual(mock_post.call_args.kwargs["json"]["chat_id"], "-100888")
            self.assertIn("[1º Registro]", mock_post.call_args.kwargs["json"]["text"])
            self.assertEqual(ai_mock.triage_error.call_count, 1)

            # 2nd CRITICAL -> below threshold (no duplicate noise, not main yet)
            self.assertFalse(engine.handle_alert("PayApp", "pay-1", "fp:crit1", "CRITICAL", "Crash 2", now_mono=15.0))
            # 3rd CRITICAL -> hits ceil(2.5)=3 -> goes to MAIN group reusing cached AI
            ok3 = engine.handle_alert("PayApp", "pay-1", "fp:crit1", "CRITICAL", "Crash 3", now_mono=20.0)
            self.assertTrue(ok3)
            self.assertEqual(mock_post.call_args.kwargs["json"]["chat_id"], "-100999")
            self.assertEqual(ai_mock.triage_error.call_count, 1)

            # Anti-storm: trigger 2nd main alert on same service (hits service_rate_limit=2)
            # Then 3rd distinct fp hitting threshold overflows to TEMPESTADE notice on main + noise group
            self.storage.upsert_rule("service", "PayApp", "*", "threshold", threshold=1, window_minutes=1, cooldown_minutes=0)
            calls_before = mock_post.call_count
            engine.handle_alert("PayApp", "pay-1", "fp:err2", "ERROR", "Err 2", now_mono=30.0)
            engine.handle_alert("PayApp", "pay-1", "fp:err3", "ERROR", "Err 3", now_mono=31.0)
            new_calls = mock_post.call_args_list[calls_before:]
            storm_main = [c for c in new_calls if c.kwargs["json"]["chat_id"] == "-100999" and "TEMPESTADE DE ALERTAS" in c.kwargs["json"]["text"]]
            storm_noise = [c for c in new_calls if c.kwargs["json"]["chat_id"] == "-100888" and "[Tempestade]" in c.kwargs["json"]["text"]]
            self.assertEqual(len(storm_main), 1)
            self.assertGreaterEqual(len(storm_noise), 1)

            # handle_anomaly_alert with now_utc=None works cleanly (timezone bug fixed)
            self.assertTrue(
                engine.handle_anomaly_alert(
                    app_name="DockerHost",
                    service_name="Vigilante",
                    anomaly_type="host_offline",
                    title="HOST OFFLINE",
                    fingerprint="fp:hostoff1",
                    summary_text="Host offline",
                    level="CRITICAL",
                    now_mono=50.0,
                    now_utc=None,
                    host_name="Vigilante",
                )
            )

        # 2. Forever SQLite hydration across restarts: pre-existing fp from 40 days ago MUST NOT resend [1º Registro]
        old_ts = datetime.now(timezone.utc) - timedelta(days=40)
        self.storage.record_error("fp:forever1", "LegacySvc", "ERROR", old_ts, "Old boom", service_name="legacy")
        self.storage.flush()
        rebooted = AlertEngine(cfg, self.storage, ai_mock, async_dispatch=False)
        with patch("monitor.alert_engine.requests.Session.post") as mock_post:
            mock_post.return_value = MagicMock(status_code=200)
            sent = rebooted.handle_alert(
                "LegacySvc", "legacy-1", "fp:forever1", "ERROR", "Old boom", now_mono=10.0, service_name="legacy"
            )
            self.assertFalse(sent)
            mock_post.assert_not_called()

    def test_error_fingerprint_buckets_window_count_ordering_and_retention(self):
        now = datetime(2026, 12, 20, 18, 30, 0, tzinfo=timezone.utc)
        old_2h = now - timedelta(hours=2)
        old_3h = now - timedelta(hours=3)
        recent_5m = now - timedelta(minutes=5)

        for _ in range(10):
            self.storage.record_error(
                "fp:heavy01", "OrderApp", "ERROR", old_2h, "Historical DB lock", service_name="orders"
            )
        self.storage.record_error(
            "fp:heavy01", "OrderApp", "ERROR", recent_5m, "Historical DB lock", service_name="orders"
        )
        for _ in range(4):
            self.storage.record_error(
                "fp:burst02", "OrderApp", "ERROR", recent_5m, "Recent timeout", service_name="orders"
            )
        for _ in range(25):
            self.storage.record_error(
                "fp:onlyold03", "OrderApp", "ERROR", old_3h, "Old outage", service_name="orders"
            )

        # In a 30m window, fp:onlyold03 is excluded and fp:burst02 (window_count=4) ranks above fp:heavy01 (window_count=1, count=11)
        win_30 = self.storage.get_top_errors(minutes=30, now_utc=now)
        self.assertEqual([e["fingerprint"] for e in win_30], ["fp:burst02", "fp:heavy01"])
        self.assertEqual(win_30[0]["window_count"], 4)
        self.assertEqual(win_30[0]["count"], 4)
        self.assertEqual(win_30[1]["window_count"], 1)
        self.assertEqual(win_30[1]["count"], 11)

        # Fractional hours (0.5h == 30m) produces identical windowed counts
        win_half_h = self.storage.get_top_errors(hours=0.5, now_utc=now)
        self.assertEqual([e["fingerprint"] for e in win_half_h], ["fp:burst02", "fp:heavy01"])
        self.assertEqual(win_half_h[1]["window_count"], 1)

        # In a 24h window, all 3 appear with full window counts
        win_24h = self.storage.get_top_errors(hours=24, now_utc=now)
        self.assertEqual([e["fingerprint"] for e in win_24h], ["fp:onlyold03", "fp:heavy01", "fp:burst02"])
        self.assertEqual(win_24h[0]["window_count"], 25)
        self.assertEqual(win_24h[1]["window_count"], 11)

        # Retention pruning removes old buckets from error_fingerprint_buckets
        very_old = now - timedelta(days=45)
        self.storage.record_error(
            "fp:ancient04", "OrderApp", "ERROR", very_old, "Ancient err", service_name="orders"
        )
        self.storage.flush()
        self.storage.prune_old_data(now_utc=now)
        with self.storage._db_lock:
            row = self.storage._conn.execute(
                "SELECT COUNT(*) AS c FROM error_fingerprint_buckets WHERE fingerprint = 'fp:ancient04'"
            ).fetchone()
            self.assertEqual(row["c"], 0)


if __name__ == "__main__":
    unittest.main()
