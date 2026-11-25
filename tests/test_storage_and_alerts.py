from datetime import datetime, timedelta, timezone
import os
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
            self.assertTrue(sent_text.endswith("🔖 fp:aifp1234 | svc:CscTrackerAI"))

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
        self.assertIn("monitor_monitored_containers 3.0", output)


if __name__ == "__main__":
    unittest.main()
