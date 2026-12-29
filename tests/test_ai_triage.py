from datetime import datetime, timedelta, timezone
import os
import sqlite3
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from monitor.ai_provider import (
    AIProvider,
    CscTrackerAIProvider,
    PROMPT_VERSION,
    prune_stacktrace_for_ai,
    resolve_ai_routing,
)
from monitor.alert_engine import AlertEngine
from monitor.config import MonitorConfig
from monitor.storage import MonitorStorage


class _LegacyCustomAIProvider(AIProvider):
    """Simulates a third-party AIProvider subclass using legacy positional signatures."""

    def triage_error(self, app_name: str, level: str, sanitized_text: str):
        return f"Legacy triage: {app_name}/{level}"

    def parse_rule_command(self, alert_text: str, user_reply: str):
        return None

    def answer_stats_question(self, question: str, stats_snapshot: str):
        return None

    def analyze_anomaly(
        self, app_name: str, service_name: str, anomaly_type: str, summary_text: str
    ):
        return f"Legacy anomaly: {anomaly_type}"


class TestAITriageImprovements(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp.name, "monitor.db")
        self.storage = MonitorStorage(self.db_path, retention_days=30, default_host="VPS")
        self.config = MonitorConfig(
            db_path=self.db_path,
            language="pt-BR",
            host_name="VPS",
            telegram_token="tg-token",
            telegram_chat_id="-100999",
            telegram_noise_chat_id="-100888",
            noise_ai_enabled=True,
            error_threshold=2,
            error_window_minutes=5,
            error_cooldown_minutes=10,
        )

    def tearDown(self):
        self.storage.close()
        self._tmp.cleanup()

    def test_python_stacktrace_pruning_strips_framework_and_keeps_app_frames(self):
        raw_tb = "\n".join(
            [
                "POST /prices/sync -> 500 (1.2s)",
                "Traceback (most recent call last):",
                '  File "/usr/local/lib/python3.13/site-packages/flask/app.py", line 1473, in wsgi_app',
                "    response = self.full_dispatch_request()",
                '  File "/usr/local/lib/python3.13/site-packages/werkzeug/routing/map.py", line 624, in match',
                "    raise NotFound()",
                '  File "/app/routes/prices.py", line 42, in sync_prices',
                "    return att_prices_yahoo(payload)",
                '  File "/app/services/yahoo.py", line 118, in att_prices_yahoo',
                "    asset_id = item['id']",
                "KeyError: 'id'",
            ]
        )
        pruned = prune_stacktrace_for_ai(raw_tb)
        self.assertIn("POST /prices/sync -> 500", pruned)
        self.assertIn("/app/routes/prices.py", pruned)
        self.assertIn("/app/services/yahoo.py", pruned)
        self.assertIn("asset_id = item['id']", pruned)
        self.assertIn("KeyError: 'id'", pruned)
        self.assertNotIn("site-packages/flask", pruned)
        self.assertNotIn("werkzeug", pruned)

        # Caps to last 5 app frames when many app frames exist
        many_frames = ["Traceback (most recent call last):"]
        for i in range(1, 10):
            many_frames.append(f'  File "/app/mod_{i}.py", line {i * 10}, in fn_{i}')
            many_frames.append(f"    step_{i}()")
        many_frames.append("ValueError: invalid payload")
        pruned_many = prune_stacktrace_for_ai("\n".join(many_frames), max_app_frames=5)
        self.assertNotIn("mod_1.py", pruned_many)
        self.assertNotIn("mod_4.py", pruned_many)
        self.assertIn("mod_5.py", pruned_many)
        self.assertIn("mod_9.py", pruned_many)
        self.assertIn("ValueError: invalid payload", pruned_many)

    def test_java_stacktrace_pruning_keeps_causes_and_app_frames_only(self):
        java_tb = "\n".join(
            [
                "org.springframework.web.util.NestedServletException: Request processing failed",
                "\tat org.springframework.web.servlet.FrameworkServlet.processRequest(FrameworkServlet.java:1014)",
                "\tat jakarta.servlet.http.HttpServlet.service(HttpServlet.java:564)",
                "\tat com.csctracker.bff.web.OrderController.create(OrderController.java:88)",
                "\tat java.base/java.lang.Thread.run(Thread.java:1583)",
                "\t... 42 more",
                "Caused by: java.sql.SQLTransientConnectionException: HikariPool-1 - Connection is not available",
                "\tat com.zaxxer.hikari.pool.HikariPool.createTimeoutException(HikariPool.java:696)",
                "\tat com.csctracker.bff.repo.OrderRepository.save(OrderRepository.java:54)",
                "\tat org.hibernate.internal.SessionImpl.firePersist(SessionImpl.java:756)",
            ]
        )
        pruned = prune_stacktrace_for_ai(java_tb)
        self.assertIn("NestedServletException", pruned)
        self.assertIn("Caused by: java.sql.SQLTransientConnectionException", pruned)
        self.assertIn("com.csctracker.bff.repo.OrderRepository.save", pruned)
        self.assertIn("com.csctracker.bff.web.OrderController.create", pruned)
        self.assertNotIn("org.springframework.web.servlet", pruned)
        self.assertNotIn("java.base/java.lang.Thread", pruned)
        self.assertNotIn("com.zaxxer.hikari", pruned)
        self.assertNotIn("... 42 more", pruned)

    def test_severity_routing_and_static_prompt_payload(self):
        # Paid routing matrix
        self.assertEqual(resolve_ai_routing(level="WARNING", reason="error_threshold"), ("lite", "minimal"))
        self.assertEqual(resolve_ai_routing(level="ERROR", reason="error_threshold"), ("lite", "minimal"))
        self.assertEqual(resolve_ai_routing(level="CRITICAL", reason="first_seen_noise"), ("lite", "minimal"))
        self.assertEqual(resolve_ai_routing(level="CRITICAL", reason="critical_immediate"), ("flash", "low"))
        self.assertEqual(resolve_ai_routing(level="CRITICAL", reason="critical_threshold"), ("flash", "low"))

        self.assertEqual(resolve_ai_routing(level="WARNING", anomaly_type="log_spike"), ("lite", "minimal"))
        self.assertEqual(resolve_ai_routing(level="WARNING", anomaly_type="http_volume_drop"), ("lite", "minimal"))
        self.assertEqual(resolve_ai_routing(level="ERROR", anomaly_type="http_5xx_spike"), ("flash", "low"))
        self.assertEqual(resolve_ai_routing(level="ERROR", anomaly_type="http_volume_drop_severe"), ("flash", "low"))
        self.assertEqual(resolve_ai_routing(level="CRITICAL", anomaly_type="crash_loop"), ("flash", "low"))

        provider_pt = CscTrackerAIProvider("http://ai.local/analyze", language="pt-BR")
        with patch("monitor.ai_provider.requests.Session.post") as mock_post:
            mock_post.return_value = MagicMock(
                status_code=200,
                json=lambda: {
                    "response": (
                        "O que é: KeyError 'id' em /app/services/yahoo.py:118.\n"
                        "Causa: Incerta sem evidência literal do payload no log.\n"
                        "Próximo passo: Inspecionar item retornado antes de item['id']."
                    )
                },
            )
            res_err = provider_pt.triage_error(
                "CscTrackerInvest",
                "ERROR",
                "KeyError: 'id'",
                context_header="Contexto: host=VPS | svc=invest | count_24h=50",
                reason="error_threshold",
            )
            self.assertIn("O que é:", res_err)
            payload1 = mock_post.call_args.kwargs["json"]
            self.assertEqual(payload1["model"], "lite")
            self.assertEqual(payload1["thinking_level"], "minimal")
            self.assertNotIn("max_output_tokens", payload1)
            self.assertIn("O que é:", payload1["prompt"])
            self.assertIn("PROIBIDO inventar", payload1["prompt"])
            self.assertIn("Contexto: host=VPS", payload1["input_text"])

            provider_pt.triage_error(
                "OrderApi",
                "CRITICAL",
                "OOMKilled exit 137",
                context_header="Contexto: host=VPS | svc=orders | restarts_15m=3",
                reason="critical_immediate",
            )
            payload2 = mock_post.call_args.kwargs["json"]
            self.assertEqual(payload2["model"], "flash")
            self.assertEqual(payload2["thinking_level"], "low")
            # Prompt prefix must be 100% static across calls
            self.assertEqual(payload1["prompt"], payload2["prompt"])

            provider_pt.analyze_anomaly(
                "Bff",
                "bff",
                "http_5xx_spike",
                "Taxa HTTP 5xx em 5m: 25.0% (10/40 reqs)",
                level="ERROR",
                context_header="Contexto: host=VPS | svc=bff | restarts_15m=1",
            )
            payload3 = mock_post.call_args.kwargs["json"]
            self.assertEqual(payload3["model"], "flash")
            self.assertEqual(payload3["thinking_level"], "low")
            self.assertNotIn("max_output_tokens", payload3)
            self.assertIn("Contexto: host=VPS", payload3["input_text"])

    def test_operational_context_header_combines_sqlite_ram_restarts_and_correlation(self):
        now = datetime(2026, 12, 29, 15, 0, 0, tzinfo=timezone.utc)
        old_ts = now - timedelta(days=5)
        recent_ts = now - timedelta(minutes=1)
        outside_ts = now - timedelta(minutes=10)

        # Historical occurrences persisted to SQLite
        for _ in range(3):
            self.storage.record_error(
                "fp:target01", "InvestApp", "ERROR", old_ts, "KeyError: 'id'", service_name="invest", host_name="VPS"
            )
        self.storage.record_error(
            "fp:coerr01", "BffApp", "ERROR", recent_ts, "Connection refused to postgres token=secret123", service_name="bff", host_name="VPS"
        )
        self.storage.record_error(
            "fp:oldco02", "OldApp", "ERROR", outside_ts, "Old unrelated error", service_name="old", host_name="VPS"
        )
        self.storage.record_error(
            "fp:otherhost", "EdgeApp", "ERROR", recent_ts, "Other host error", service_name="edge", host_name="RemoteHost"
        )
        self.storage.record_docker_event(
            now - timedelta(minutes=5), "InvestApp", "invest-1", "die", exit_code="137", service_name="invest", host_name="VPS"
        )
        self.storage.flush()

        # Un-flushed RAM events (must be included without forcing flush)
        self.storage.record_error(
            "fp:target01", "InvestApp", "ERROR", now, "KeyError: 'id'", service_name="invest", host_name="VPS"
        )
        self.storage.record_docker_event(
            now - timedelta(minutes=2), "InvestApp", "invest-1", "die", exit_code="137", service_name="invest", host_name="VPS"
        )

        recent_anomalies = [
            {
                "ts": (now - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "type": "http_5xx_spike",
                "host_name": "VPS",
                "app_name": "BffApp",
                "service_name": "bff",
                "level": "ERROR",
                "fingerprint": "fp:anom5xx",
            },
            {
                "ts": (now - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "type": "crash_loop",
                "host_name": "RemoteHost",
                "app_name": "EdgeApp",
                "service_name": "edge",
                "level": "CRITICAL",
                "fingerprint": "fp:anomremote",
            },
        ]

        ai_mock = MagicMock()
        ai_mock.prompt_version = PROMPT_VERSION
        ai_mock.triage_error.return_value = "O que é: erro\nCausa: incerta\nPróximo passo: checar"
        engine = AlertEngine(
            config=self.config,
            storage=self.storage,
            ai_provider=ai_mock,
            async_dispatch=False,
            get_recent_anomalies=lambda: recent_anomalies,
        )

        header = engine._build_operational_context_header(
            host="VPS",
            app_name="InvestApp",
            service_name="invest",
            fingerprint="fp:target01",
            now_utc=now,
        )
        self.assertIn("host=VPS", header)
        self.assertIn("svc=invest", header)
        self.assertIn(f"first_seen={old_ts.strftime('%Y-%m-%dT%H:%M:%SZ')}", header)
        self.assertIn("count_24h=1", header)
        self.assertIn("count_total=4", header)
        self.assertIn("restarts_15m=2", header)
        self.assertIn("bff[ERROR]", header)
        self.assertIn("[REDACTED]", header)
        self.assertNotIn("secret123", header)
        self.assertIn("bff/http_5xx_spike [ERROR]", header)
        self.assertNotIn("OldApp", header)
        self.assertNotIn("EdgeApp", header)

    def test_versioned_cache_migration_and_lazy_reevaluation_preserves_history(self):
        # Create pre-223 DB missing ai_prompt_version with existing fingerprint + old summary
        with tempfile.TemporaryDirectory() as mig_dir:
            legacy_db = os.path.join(mig_dir, "legacy_v1.db")
            conn = sqlite3.connect(legacy_db)
            conn.executescript(
                """
                CREATE TABLE error_fingerprints (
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
                );
                """
            )
            first_seen_iso = "2026-12-01T10:00:00Z"
            conn.execute(
                """
                INSERT INTO error_fingerprints
                VALUES ('fp:yahoo01', 'VPS', 'InvestApp', 'invest', 'ERROR', ?, ?, 5766, 'KeyError: id', 'Chute antigo da API Yahoo')
                """,
                (first_seen_iso, "2026-12-28T10:00:00Z"),
            )
            conn.commit()
            conn.close()

            migrated = MonitorStorage(legacy_db, retention_days=30, default_host="VPS")
            try:
                # Existing history preserved; versioned lookup misses because ai_prompt_version IS NULL
                self.assertEqual(
                    migrated.get_error_ai_summary("fp:yahoo01", "InvestApp", service_name="invest", host_name="VPS"),
                    "Chute antigo da API Yahoo",
                )
                self.assertIsNone(
                    migrated.get_error_ai_summary(
                        "fp:yahoo01",
                        "InvestApp",
                        service_name="invest",
                        host_name="VPS",
                        expected_prompt_version=PROMPT_VERSION,
                    )
                )

                cfg = MonitorConfig(
                    db_path=legacy_db,
                    telegram_token="tg-token",
                    telegram_chat_id="-100999",
                    telegram_noise_chat_id="-100888",
                    error_threshold=2,
                    error_window_minutes=5,
                    error_cooldown_minutes=10,
                )
                ai_mock = MagicMock()
                ai_mock.prompt_version = PROMPT_VERSION
                ai_mock.triage_error.return_value = "O que é: KeyError 'id'\nCausa: Incerta\nPróximo passo: Logar payload"

                engine = AlertEngine(cfg, migrated, ai_mock, async_dispatch=False)
                now = datetime(2026, 12, 29, 15, 0, 0, tzinfo=timezone.utc)

                with patch("monitor.alert_engine.requests.Session.post") as mock_post:
                    mock_post.return_value = MagicMock(status_code=200)
                    # 1st occurrence MUST NOT trigger first_seen_noise because fp:yahoo01 was preserved!
                    migrated.record_error("fp:yahoo01", "InvestApp", "ERROR", now, "KeyError: 'id'", service_name="invest", host_name="VPS")
                    sent1 = engine.handle_alert(
                        "InvestApp", "invest-1", "fp:yahoo01", "ERROR", "KeyError: 'id'",
                        now_mono=10.0, now_utc=now, service_name="invest", host_name="VPS",
                    )
                    self.assertFalse(sent1)
                    ai_mock.triage_error.assert_not_called()

                    # 2nd occurrence hits threshold -> lazily re-evaluates with new prompt version
                    migrated.record_error("fp:yahoo01", "InvestApp", "ERROR", now, "KeyError: 'id'", service_name="invest", host_name="VPS")
                    sent2 = engine.handle_alert(
                        "InvestApp", "invest-1", "fp:yahoo01", "ERROR", "KeyError: 'id'",
                        now_mono=20.0, now_utc=now, service_name="invest", host_name="VPS",
                    )
                    self.assertTrue(sent2)
                    self.assertEqual(ai_mock.triage_error.call_count, 1)
                    self.assertIn("KeyError", mock_post.call_args.kwargs["json"]["text"])

                migrated.flush()
                # Verify first_seen & count preserved and ai_prompt_version saved
                with migrated._db_lock:
                    row = migrated._conn.execute(
                        "SELECT first_seen, count, ai_summary, ai_prompt_version FROM error_fingerprints WHERE fingerprint = 'fp:yahoo01'"
                    ).fetchone()
                self.assertEqual(row["first_seen"], first_seen_iso)
                self.assertEqual(row["count"], 5768)
                self.assertEqual(row["ai_prompt_version"], PROMPT_VERSION)
                self.assertIn("O que é:", row["ai_summary"])

                # Bumping prompt_version triggers lazy re-evaluation again on next alert
                ai_mock.prompt_version = "v3"
                ai_mock.triage_error.return_value = "O que é: v3\nCausa: v3\nPróximo passo: v3"
                with patch("monitor.alert_engine.requests.Session.post") as mock_post:
                    mock_post.return_value = MagicMock(status_code=200)
                    engine.handle_alert(
                        "InvestApp", "invest-1", "fp:yahoo01", "ERROR", "KeyError: 'id'",
                        now_mono=1000.0, now_utc=now, service_name="invest", host_name="VPS",
                    )
                    engine.handle_alert(
                        "InvestApp", "invest-1", "fp:yahoo01", "ERROR", "KeyError: 'id'",
                        now_mono=1010.0, now_utc=now, service_name="invest", host_name="VPS",
                    )
                    self.assertEqual(ai_mock.triage_error.call_count, 2)
                    self.assertIn("O que é: v3", mock_post.call_args.kwargs["json"]["text"])
            finally:
                migrated.close()

    def test_legacy_custom_ai_provider_subclass_remains_compatible(self):
        legacy_provider = _LegacyCustomAIProvider()
        engine = AlertEngine(self.config, self.storage, legacy_provider, async_dispatch=False)
        with patch("monitor.alert_engine.requests.Session.post") as mock_post:
            mock_post.return_value = MagicMock(status_code=200)
            sent = engine.handle_alert(
                "CustomApp",
                "custom-1",
                "fp:custom01",
                "CRITICAL",
                "Fatal crash",
                now_mono=10.0,
                immediate_critical=True,
            )
            self.assertTrue(sent)
            self.assertIn("Legacy triage: CustomApp/CRITICAL", mock_post.call_args.kwargs["json"]["text"])


if __name__ == "__main__":
    unittest.main()
