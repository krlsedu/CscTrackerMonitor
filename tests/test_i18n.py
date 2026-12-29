from datetime import datetime, timedelta, timezone
import json
import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from monitor.ai_provider import CscTrackerAIProvider, build_ai_provider
from monitor.alert_engine import AlertEngine
from monitor.anomaly_detector import AnomalyDetector
from monitor.config import MonitorConfig
from monitor.docker_watcher import is_critical_docker_event
from monitor.i18n import is_english, normalize_language
from monitor.parser import HttpMetric
from monitor.storage import MonitorStorage
from monitor.telegram_bot import TelegramBot, extract_alert_host, extract_alert_metadata


class TestI18nSupport(unittest.TestCase):
    def test_language_normalization(self):
        self.assertEqual(normalize_language(None), "pt-BR")
        self.assertEqual(normalize_language(""), "pt-BR")
        self.assertEqual(normalize_language("pt-BR"), "pt-BR")
        self.assertEqual(normalize_language("fr"), "pt-BR")
        self.assertEqual(normalize_language("en"), "en")
        self.assertEqual(normalize_language("en-US"), "en")
        self.assertTrue(is_english("EN"))
        self.assertFalse(is_english("pt-BR"))

        with patch.dict(os.environ, {"MONITOR_LANGUAGE": "en-GB"}, clear=False):
            cfg = MonitorConfig.from_env()
            self.assertEqual(cfg.language, "en")

    def test_english_telegram_bot_commands_and_aliases(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "monitor.db")
            storage = MonitorStorage(db_path)
            try:
                cfg = MonitorConfig(
                    db_path=db_path,
                    language="en",
                    telegram_token="tg-token",
                    telegram_chat_id="-100123",
                    telegram_allowed_user_ids=frozenset({"42"}),
                    telegram_nl_enabled=True,
                )
                ai_mock = MagicMock()
                bot = TelegramBot(
                    config=cfg,
                    storage=storage,
                    ai_provider=ai_mock,
                    get_monitored_count=lambda: 3,
                    get_recent_anomalies=lambda: [
                        {
                            "type": "log_spike",
                            "app_name": "Orders",
                            "service_name": "orders",
                            "host_name": "VPS",
                            "fingerprint": "fp:abc123",
                            "summary": "Log volume spike",
                        }
                    ],
                )
                now = datetime.now(timezone.utc)
                storage.record_log(now, "Orders", "orders-1", "ERROR")
                storage.record_error("fp:deadbeef", "Orders", "ERROR", now, "DB error")
                storage.record_http(now, "Orders", HttpMetric("GET", "/orders", 500, 1.5))
                storage.upsert_rule("service", "Orders", "fp:deadbeef", "ignore")

                help_msg = bot.process_message({"chat": {"id": -100123}, "from": {"id": 42}, "text": "/help"})
                self.assertIn("Commands", help_msg)
                self.assertIn("/errors", help_msg)

                status_msg = bot.process_message({"chat": {"id": -100123}, "from": {"id": 42}, "text": "/status"})
                self.assertIn("Monitored containers: <b>3</b>", status_msg)
                self.assertIn("Active rules: <b>1</b>", status_msg)

                # Both EN and PT-BR aliases respond in English
                err_en = bot.process_message({"chat": {"id": -100123}, "from": {"id": 42}, "text": "/errors Orders"})
                err_pt = bot.process_message({"chat": {"id": -100123}, "from": {"id": 42}, "text": "/erros Orders"})
                self.assertIn("Top Errors (last 24h)", err_en)
                self.assertIn("Top Errors (last 24h)", err_pt)

                slow_en = bot.process_message({"chat": {"id": -100123}, "from": {"id": 42}, "text": "/slow"})
                self.assertIn("Slowest Endpoints (last 24h)", slow_en)

                http_en = bot.process_message({"chat": {"id": -100123}, "from": {"id": 42}, "text": "/http Orders"})
                self.assertIn("HTTP Status (last 24h)", http_en)
                self.assertIn("Top Endpoints with Errors", http_en)

                anom_en = bot.process_message({"chat": {"id": -100123}, "from": {"id": 42}, "text": "/anomalies"})
                self.assertIn("Recent Anomalies", anom_en)

                rules_en = bot.process_message({"chat": {"id": -100123}, "from": {"id": 42}, "text": "/rules"})
                self.assertIn("Active Rules", rules_en)

                th_en = bot.process_message({"chat": {"id": -100123}, "from": {"id": 42}, "text": "/threshold"})
                self.assertIn("Current Thresholds", th_en)

                ai_mock.answer_stats_question.return_value = None
                nl_fallback = bot.process_message({"chat": {"id": -100123}, "from": {"id": 42}, "text": "any errors?"})
                self.assertIn("Could not reach AI", nl_fallback)

                ai_mock.parse_rule_command.return_value = {
                    "action": "ignore",
                    "scope": "service",
                    "apply_to_all_errors": False,
                    "reason": "known noise",
                }
                reply_msg = bot.process_message(
                    {
                        "chat": {"id": -100123},
                        "from": {"id": 42},
                        "text": "ignore this",
                        "reply_to_message": {"text": "⚠️ ERROR\n🔖 fp:abc123def456 | svc:Orders | host:VPS"},
                    }
                )
                self.assertIn("Rule <b>ignore</b> applied", reply_msg)
            finally:
                storage.close()

    def test_english_alert_engine_docker_events_and_ai_provider(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "monitor.db")
            storage = MonitorStorage(db_path)
            try:
                cfg = MonitorConfig(
                    db_path=db_path,
                    language="en",
                    telegram_token="tg-token",
                    telegram_chat_id="-100123",
                    ai_provider="csctracker",
                    ai_url="http://ai.local/analyze",
                )
                provider = build_ai_provider(cfg)
                self.assertIsInstance(provider, CscTrackerAIProvider)
                self.assertEqual(provider.language, "en")

                with patch("monitor.ai_provider.requests.Session.post") as mock_post:
                    mock_resp = MagicMock()
                    mock_resp.status_code = 200
                    mock_resp.json.return_value = {"response": "Check database pool."}
                    mock_post.return_value = mock_resp
                    triage = provider.triage_error("Orders", "ERROR", "Timeout")
                    self.assertEqual(triage, "Check database pool.")
                    sent_payload = mock_post.call_args.kwargs["json"]
                    self.assertIn("Reply in English", sent_payload["prompt"])

                engine = AlertEngine(config=cfg, storage=storage, ai_provider=provider, async_dispatch=False)
                msg = engine.format_telegram_message(
                    app_name="Orders",
                    container_name="orders-1",
                    fingerprint="fp:1234567890ab",
                    level="ERROR",
                    body="Connection refused",
                    ai_summary="Restart DB",
                    reason="error_threshold",
                    count=5,
                    service_name="orders",
                    host_name="VPS",
                )
                self.assertIn("<b>ERROR</b> in <code>Orders</code>", msg)
                self.assertIn("Recurrence: 5x in window", msg)
                self.assertIn("AI Triage:", msg)
                self.assertEqual(extract_alert_metadata(msg), ("fp:1234567890ab", "orders"))
                self.assertEqual(extract_alert_host(msg), "VPS")

                is_crit, reason = is_critical_docker_event("oom", {}, language="en")
                self.assertTrue(is_crit)
                self.assertIn("OOMKilled", reason)

                now = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
                for i in range(3):
                    storage.record_docker_event(
                        now - timedelta(minutes=i),
                        "Orders",
                        "orders-1",
                        "restart",
                        service_name="orders",
                        host_name="VPS",
                    )
                detector = AnomalyDetector(
                    config=cfg,
                    storage=storage,
                    alert_engine=engine,
                    boot_ts=now - timedelta(hours=2),
                )
                anomalies = detector.evaluate_once(now_utc=now, now_mono=100.0)
                self.assertEqual(len(anomalies), 1)
                self.assertIn("restarted", anomalies[0]["summary"])
            finally:
                storage.close()

    def test_grafana_dashboards_en_and_pt_parity(self):
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        pt_path = os.path.join(base_dir, "grafana", "dashboard_csctracker_monitor.json")
        en_path = os.path.join(base_dir, "grafana", "dashboard_csctracker_monitor_en.json")

        with open(pt_path, "r", encoding="utf-8") as fh:
            pt_data = json.load(fh)
        with open(en_path, "r", encoding="utf-8") as fh:
            en_data = json.load(fh)

        self.assertNotEqual(pt_data["uid"], en_data["uid"])
        self.assertEqual(len(pt_data["panels"]), len(en_data["panels"]))
        self.assertEqual(
            [p["id"] for p in pt_data["panels"]],
            [p["id"] for p in en_data["panels"]],
        )


if __name__ == "__main__":
    unittest.main()
