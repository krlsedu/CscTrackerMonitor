from datetime import datetime, timedelta, timezone
import os
import sqlite3
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import app as app_module
from monitor.ai_provider import NullAIProvider
from monitor.alert_engine import AlertEngine
from monitor.config import MonitorConfig, _parse_remote_hosts
from monitor.docker_watcher import DockerWatcher, MultiHostDockerWatcher
from monitor.metrics import MonitorMetrics
from monitor.parser import HttpMetric
from monitor.storage import MonitorStorage
from monitor.telegram_bot import TelegramBot, extract_alert_host, extract_alert_metadata


class TestMultiHost(unittest.TestCase):
    def test_parse_dozzle_and_equals_remote_hosts_formats(self):
        parsed = _parse_remote_hosts(
            "tcp://100.70.132.77:7007|Vigilante,tcp://100.125.241.118:7007|Telemetria"
        )
        self.assertEqual(
            parsed,
            (
                ("Vigilante", "tcp://100.70.132.77:7007"),
                ("Telemetria", "tcp://100.125.241.118:7007"),
            ),
        )

        cfg = MonitorConfig(host_name="VPS", remote_hosts=parsed)
        self.assertEqual(
            cfg.get_docker_hosts(),
            [
                ("VPS", "unix:///var/run/docker.sock", True),
                ("Vigilante", "tcp://100.70.132.77:7007", False),
                ("Telemetria", "tcp://100.125.241.118:7007", False),
            ],
        )

    def test_v2_to_multihost_sqlite_migration_and_rule_precedence(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "v2_legacy.db")
            conn = sqlite3.connect(db_path)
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
                    service_name TEXT NOT NULL DEFAULT '',
                    last_ts_ns INTEGER NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE error_fingerprints (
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
                CREATE TABLE log_stats_buckets (
                    bucket_ts TEXT NOT NULL,
                    app_name TEXT NOT NULL,
                    service_name TEXT NOT NULL DEFAULT '',
                    container_name TEXT NOT NULL,
                    level TEXT NOT NULL,
                    count INTEGER NOT NULL,
                    PRIMARY KEY(bucket_ts, app_name, service_name, container_name, level)
                );
                CREATE TABLE http_endpoint_stats (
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
                CREATE TABLE docker_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    app_name TEXT NOT NULL,
                    service_name TEXT NOT NULL DEFAULT '',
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
                "INSERT INTO error_fingerprints VALUES ('fp:aaa111', 'Bff', 'bff', 'ERROR', ?, ?, 2, 'Old VPS error', 'Cached AI')",
                (now_iso, now_iso),
            )
            conn.execute(
                "INSERT INTO log_stats_buckets VALUES (?, 'Bff', 'bff', 'bff-1', 'ERROR', 2)",
                (bucket_iso,),
            )
            conn.commit()
            conn.close()

            storage = MonitorStorage(db_path, default_host="VPS")
            try:
                errs = storage.get_top_errors(hours=24)
                self.assertEqual(len(errs), 1)
                self.assertEqual(errs[0]["host_name"], "VPS")

                # Add remote Vigilante data
                now = datetime.now(timezone.utc)
                storage.record_error(
                    "fp:bbb222", "VigilanteApp", "ERROR", now, "RTSP fail", service_name="vigilante", host_name="Vigilante"
                )
                storage.record_log(now, "VigilanteApp", "vigilante-1", "ERROR", service_name="vigilante", host_name="Vigilante")

                only_vig = storage.get_top_errors(hours=24, host_name="Vigilante")
                self.assertEqual(len(only_vig), 1)
                self.assertEqual(only_vig[0]["fingerprint"], "fp:bbb222")

                # Precedence: host_service > service > global
                fp = "fp:prec123456"
                storage.upsert_rule("global", "global", fp, "ignore")
                storage.upsert_rule("service", "bff", fp, "threshold", threshold=5, window_minutes=5)
                storage.upsert_rule("host_service", "bff", fp, "snooze", expires_at=(now + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ"), host_name="Vigilante")

                r_vps = storage.get_effective_rule("Bff", fp, now_utc=now, service_name="bff", host_name="VPS")
                self.assertEqual(r_vps["action"], "threshold")

                r_vig = storage.get_effective_rule("Bff", fp, now_utc=now, service_name="bff", host_name="Vigilante")
                self.assertEqual(r_vig["action"], "snooze")
            finally:
                storage.close()

    @patch("monitor.alert_engine.requests.Session.post")
    def test_host_offline_and_recovered_alerts_and_telegram_reply_host_scope(self, mock_post):
        mock_post.return_value = MagicMock(status_code=200)
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = MonitorConfig(
                db_path=os.path.join(tmpdir, "monitor.db"),
                host_name="VPS",
                remote_hosts=(("Vigilante", "tcp://100.70.132.77:7007"),),
                host_offline_minutes=3,
                telegram_token="tg-token",
                telegram_chat_id="-100999",
                telegram_allowed_user_ids=frozenset({"42"}),
            )
            storage = MonitorStorage(cfg.db_path, default_host="VPS")
            metrics = MonitorMetrics()
            engine = AlertEngine(cfg, storage, NullAIProvider(), metrics=metrics, async_dispatch=False)
            watcher = DockerWatcher(
                config=cfg,
                storage=storage,
                metrics=metrics,
                alert_engine=engine,
                docker_client=MagicMock(),
                host_name="Vigilante",
                docker_url="tcp://100.70.132.77:7007",
                is_local=False,
            )
            try:
                now = datetime(2026, 11, 25, 20, 0, 0, tzinfo=timezone.utc)
                watcher._mark_host_online(now_mono=10.0, now_utc=now)
                self.assertTrue(watcher.get_host_status()["online"])

                # First disconnect -> metric drops to 0, no Telegram alert before 3m
                watcher._mark_host_offline("Connection refused", now_mono=100.0, now_utc=now)
                self.assertFalse(watcher.get_host_status()["online"])
                self.assertEqual(mock_post.call_count, 0)
                prom_down = metrics.render_prometheus().decode("utf-8")
                self.assertIn('monitor_host_up{host="Vigilante"} 0.0', prom_down)

                # After >= 3m offline -> host_offline alert fires
                watcher._mark_host_offline("Connection refused", now_mono=300.0, now_utc=now + timedelta(minutes=3))
                self.assertEqual(mock_post.call_count, 1)
                self.assertIn("HOST OFFLINE", mock_post.call_args.kwargs["json"]["text"])
                self.assertIn("host:Vigilante", mock_post.call_args.kwargs["json"]["text"])

                # Host reconnects -> host_recovered fires and metric returns to 1
                watcher._mark_host_online(now_mono=400.0, now_utc=now + timedelta(minutes=5))
                self.assertEqual(mock_post.call_count, 2)
                self.assertIn("HOST RECONECTADO", mock_post.call_args.kwargs["json"]["text"])
                prom_up = metrics.render_prometheus().decode("utf-8")
                self.assertIn('monitor_host_up{host="Vigilante"} 1.0', prom_up)

                # Telegram Reply extracts host_name cleanly and saves host_service rule
                reply_sample = "⚠️ ERROR em vigilante\n🖥️ Host: Vigilante\n🔖 fp:feedface1234 | svc:frigate | host:Vigilante"
                self.assertEqual(extract_alert_metadata(reply_sample), ("fp:feedface1234", "frigate"))
                self.assertEqual(extract_alert_host(reply_sample), "Vigilante")

                ai_mock = MagicMock()
                ai_mock.parse_rule_command.return_value = {
                    "action": "ignore",
                    "scope": "host_service",
                    "threshold": None,
                    "window_minutes": None,
                    "cooldown_minutes": None,
                    "expires_at": None,
                    "reason": "ignorar só no Vigilante",
                }
                bot = TelegramBot(cfg, storage, ai_mock, get_hosts_status=lambda: [watcher.get_host_status()])
                bot_reply = bot.process_message(
                    {
                        "chat": {"id": -100999},
                        "from": {"id": 42},
                        "text": "ignora esse erro",
                        "reply_to_message": {"text": reply_sample},
                    }
                )
                self.assertIn("Vigilante / frigate", bot_reply)
                rule = storage.get_effective_rule("frigate", "fp:feedface1234", host_name="Vigilante")
                self.assertEqual(rule["scope"], "host_service")
                self.assertIsNone(storage.get_effective_rule("frigate", "fp:feedface1234", host_name="VPS"))
            finally:
                storage.close()

    def test_stats_and_health_filter_by_host(self):
        client = app_module.app.test_client()
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = MonitorConfig(db_path=os.path.join(tmpdir, "monitor.db"), host_name="VPS")
            fake_docker = MagicMock()
            fake_docker.containers.list.return_value = []
            fake_docker.events.return_value = iter([])

            with patch.object(app_module.TelegramBot, "start"):
                runtime = app_module.start_background_services(config=cfg, docker_client=fake_docker)
                try:
                    storage = runtime["storage"]
                    now = datetime.now(timezone.utc)
                    storage.record_error("fp:vps1", "Bff", "ERROR", now, "VPS err", service_name="bff", host_name="VPS")
                    storage.record_error("fp:vig1", "Frigate", "ERROR", now, "Vig err", service_name="frigate", host_name="Vigilante")
                    storage.record_http(now, "Frigate", HttpMetric("GET", "/snap", 500, 0.2), service_name="frigate", host_name="Vigilante")

                    h_resp = client.get("/health")
                    self.assertEqual(h_resp.status_code, 200)
                    self.assertIn("hosts", h_resp.get_json())

                    s_resp = client.get("/stats?hours=24&host=Vigilante")
                    self.assertEqual(s_resp.status_code, 200)
                    payload = s_resp.get_json()
                    self.assertEqual(payload["host_filter"], "Vigilante")
                    self.assertEqual(len(payload["top_errors"]), 1)
                    self.assertEqual(payload["top_errors"][0]["host_name"], "Vigilante")
                    self.assertEqual(payload["http_status_summary"]["err_5xx"], 1)
                finally:
                    app_module.starter.get_graceful_shutdown().wait_for_drain(timeout=2, exit_process=False)


if __name__ == "__main__":
    unittest.main()
