from datetime import datetime, timezone
import os
import tempfile
import unittest
from unittest.mock import MagicMock

from monitor.config import MonitorConfig
from monitor.parser import HttpMetric
from monitor.storage import MonitorStorage
from monitor.telegram_bot import TelegramBot, extract_alert_metadata


class TestTelegramBot(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp.name, "monitor.db")
        self.storage = MonitorStorage(self.db_path)
        self.config = MonitorConfig(
            db_path=self.db_path,
            telegram_token="tg-token",
            telegram_chat_id="-100123",
            telegram_noise_chat_id="-100888",
            telegram_allowed_user_ids=frozenset({"42"}),
            telegram_nl_enabled=True,
        )
        self.ai_mock = MagicMock()
        self.bot = TelegramBot(
            config=self.config,
            storage=self.storage,
            ai_provider=self.ai_mock,
            get_monitored_count=lambda: 5,
        )

    def tearDown(self):
        self.storage.close()
        self._tmp.cleanup()

    def test_extract_alert_metadata_and_authorization_filter(self):
        self.assertEqual(
            extract_alert_metadata("⚠️ ERROR\n...\n🔖 fp:abc123def456 | svc:CscTrackerBff"),
            ("fp:abc123def456", "CscTrackerBff"),
        )
        # Wrong chat_id ignored
        self.assertIsNone(
            self.bot.process_message(
                {"chat": {"id": -999}, "from": {"id": 42}, "text": "/status"}
            )
        )
        # Unauthorized user ignored
        self.assertIsNone(
            self.bot.process_message(
                {"chat": {"id": -100123}, "from": {"id": 999}, "text": "/status"}
            )
        )

    def test_commands_run_without_calling_ai(self):
        now = datetime.now(timezone.utc)
        self.storage.record_log(now, "CscTrackerBff", "bff-1", "ERROR")
        self.storage.record_error("fp:deadbeef1111", "CscTrackerBff", "ERROR", now, "DB fail")
        self.storage.record_http(
            now, "CscTrackerBff", HttpMetric("POST", "/analyze", 200, 1.25)
        )
        self.storage.record_http(
            now, "CscTrackerBff", HttpMetric("GET", "/auth", 401, 0.01)
        )
        self.storage.upsert_rule("service", "CscTrackerBff", "fp:deadbeef1111", "ignore")

        status_reply = self.bot.process_message(
            {"chat": {"id": -100123}, "from": {"id": 42}, "text": "/status@MonitorBot"}
        )
        self.assertIn("Containers monitorados: <b>5</b>", status_reply)
        self.assertIn("ERROR=1", status_reply)
        self.assertIn("4xx=1", status_reply)

        err_reply = self.bot.process_message(
            {"chat": {"id": -100123}, "from": {"id": 42}, "text": "/erros CscTrackerBff"}
        )
        self.assertIn("fp:deadbeef1111", err_reply)

        slow_reply = self.bot.process_message(
            {"chat": {"id": -100123}, "from": {"id": 42}, "text": "/lentos"}
        )
        self.assertIn("POST /analyze", slow_reply)
        self.assertIn("1.250s", slow_reply)
        self.assertIn("4xx=", slow_reply)

        http_reply = self.bot.process_message(
            {"chat": {"id": -100123}, "from": {"id": 42}, "text": "/http CscTrackerBff"}
        )
        self.assertIn("Status HTTP", http_reply)
        self.assertIn("4xx=1", http_reply)
        self.assertIn("401: 1", http_reply)
        self.assertIn("GET /auth", http_reply)

        rules_reply = self.bot.process_message(
            {"chat": {"id": -100123}, "from": {"id": 42}, "text": "/regras"}
        )
        self.assertIn("ignore", rules_reply)
        self.ai_mock.assert_not_called()

    def test_reply_rule_creation_removal_and_invalid_fallback(self):
        self.ai_mock.parse_rule_command.return_value = {
            "action": "snooze",
            "scope": "service",
            "threshold": None,
            "window_minutes": None,
            "cooldown_minutes": None,
            "expires_at": "2026-12-01T18:00:00Z",
            "reason": "silenciado",
        }
        reply = self.bot.process_message(
            {
                "chat": {"id": -100123},
                "from": {"id": 42},
                "text": "silencia por 7 dias",
                "reply_to_message": {
                    "text": "⚠️ ERROR\n🔖 fp:cafe00112233 | svc:CscTrackerBff"
                },
            }
        )
        self.assertIn("Regra <b>snooze</b> aplicada", reply)
        rule = self.storage.get_effective_rule(
            "CscTrackerBff",
            "fp:cafe00112233",
            now_utc=datetime(2026, 11, 25, 12, 0, tzinfo=timezone.utc),
        )
        self.assertIsNotNone(rule)
        self.assertEqual(rule["action"], "snooze")

        # Remove rule via reply
        self.ai_mock.parse_rule_command.return_value = {
            "action": "remove",
            "scope": "service",
            "threshold": None,
            "window_minutes": None,
            "cooldown_minutes": None,
            "expires_at": None,
            "reason": "removida",
        }
        rem_reply = self.bot.process_message(
            {
                "chat": {"id": -100123},
                "from": {"id": 42},
                "text": "volta a avisar",
                "reply_to_message": {
                    "text": "⚠️ ERROR\n🔖 fp:cafe00112233 | svc:CscTrackerBff"
                },
            }
        )
        self.assertIn("Regra removida", rem_reply)
        self.assertIsNone(self.storage.get_effective_rule("CscTrackerBff", "fp:cafe00112233"))

        # Invalid AI parse
        self.ai_mock.parse_rule_command.return_value = None
        fail_reply = self.bot.process_message(
            {
                "chat": {"id": -100123},
                "from": {"id": 42},
                "text": "blabla",
                "reply_to_message": {
                    "text": "⚠️ ERROR\n🔖 fp:cafe00112233 | svc:CscTrackerBff"
                },
            }
        )
        self.assertIn("Não consegui interpretar", fail_reply)

    def test_natural_language_question_uses_sqlite_snapshot(self):
        now = datetime.now(timezone.utc)
        self.storage.record_error("fp:abcd1234", "AuthApp", "ERROR", now, "JWT expired")
        self.ai_mock.answer_stats_question.return_value = "O AuthApp teve 1 erro de JWT."

        reply = self.bot.process_message(
            {
                "chat": {"id": -100123},
                "from": {"id": 42},
                "text": "quais erros deram hoje?",
            }
        )
        self.assertIn("AuthApp teve 1 erro", reply)
        self.ai_mock.answer_stats_question.assert_called_once()
        snapshot_arg = self.ai_mock.answer_stats_question.call_args[0][1]
        self.assertIn("fp:abcd1234", snapshot_arg)

    def test_threshold_command_wildcard_rules_and_noise_group_auth(self):
        # /threshold overview without args (zero AI)
        overview = self.bot.process_message(
            {"chat": {"id": -100123}, "from": {"id": 42}, "text": "/threshold"}
        )
        self.assertIn("5x em 1m", overview)
        self.assertIn("<b>CRITICAL (10%):</b> 1x", overview)

        # Configure global, service wildcard, and specific fp thresholds from noise chat too!
        r_glob = self.bot.process_message(
            {"chat": {"id": -100888}, "from": {"id": 42}, "text": "/threshold global 20 2 15"}
        )
        self.assertIn("20x em 2m", r_glob)
        self.assertIn("CRITICAL=2x", r_glob)

        r_svc = self.bot.process_message(
            {"chat": {"id": -100888}, "from": {"id": 42}, "text": "/threshold auth-java 30 5"}
        )
        self.assertIn("auth-java", r_svc)
        self.assertIn("CRITICAL=3x", r_svc)

        rules_reply = self.bot.process_message(
            {"chat": {"id": -100123}, "from": {"id": 42}, "text": "/regras"}
        )
        self.assertIn("[todos:*]", rules_reply)
        self.ai_mock.assert_not_called()

        # Reply from noise chat with apply_to_all_errors=True creates wildcard rule '*'
        self.ai_mock.parse_rule_command.return_value = {
            "action": "threshold",
            "scope": "service",
            "apply_to_all_errors": True,
            "threshold": 10,
            "window_minutes": 1,
            "cooldown_minutes": 20,
            "expires_at": None,
            "reason": "ajuste geral no serviço",
        }
        reply_noise = self.bot.process_message(
            {
                "chat": {"id": -100888},
                "from": {"id": 42},
                "text": "só avisa qualquer erro desse serviço se der 10x em 1 min",
                "reply_to_message": {
                    "text": "🆕 [1º Registro] ⚠️ ERROR\n🔖 fp:feed123456 | svc:CscTrackerBff | host:VPS"
                },
            }
        )
        self.assertIn("<code>*</code>", reply_noise)
        eff = self.storage.get_effective_rule("CscTrackerBff", "fp:anyother12")
        self.assertEqual(eff["threshold"], 10)

        # Reset threshold
        reset_reply = self.bot.process_message(
            {"chat": {"id": -100123}, "from": {"id": 42}, "text": "/threshold reset auth-java"}
        )
        self.assertIn("Threshold removido", reset_reply)


if __name__ == "__main__":
    unittest.main()
