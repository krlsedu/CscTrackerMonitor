from datetime import datetime, timedelta, timezone
import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from monitor.ai_provider import CscTrackerAIProvider, NullAIProvider
from monitor.alert_engine import AlertEngine
from monitor.anomaly_detector import AnomalyDetector, compute_anomaly_fingerprint
from monitor.config import MonitorConfig
from monitor.metrics import MonitorMetrics
from monitor.parser import HttpMetric
from monitor.storage import MonitorStorage
from monitor.telegram_bot import TelegramBot


class TestAnomalyDetector(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp.name, "monitor.db")
        self.storage = MonitorStorage(self.db_path, retention_days=30)
        self.config = MonitorConfig(
            db_path=self.db_path,
            telegram_token="tg-token",
            telegram_chat_id="-100999",
            anomaly_enabled=True,
            anomaly_warmup_hours=24,
            anomaly_window_minutes=5,
            anomaly_cooldown_minutes=30,
            anomaly_log_factor=4.0,
            anomaly_log_floor=300,
            anomaly_error_factor=3.0,
            anomaly_error_floor=15,
            anomaly_http_min_requests=10,
            anomaly_latency_factor=3.0,
            anomaly_latency_floor_seconds=2.0,
            anomaly_http_5xx_pct=5.0,
            anomaly_http_4xx_pct=25.0,
            anomaly_restart_threshold=3,
            anomaly_restart_window_minutes=10,
            anomaly_silence_minutes=15,
            anomaly_silence_services=("critical-worker",),
        )
        self.metrics = MonitorMetrics()

    def tearDown(self):
        self.storage.close()
        self._tmp.cleanup()

    def _seed_matching_hour_baseline(
        self,
        now_utc: datetime,
        app_name: str,
        service_name: str,
        logs_per_min: int = 5,
        errors_per_min: int = 0,
        http_reqs_per_min: int = 2,
        http_dur_each: float = 0.2,
        http_4xx_per_min: int = 0,
    ) -> None:
        # 40 distinct minutes 25h ago inside the matching UTC hour band (h-1, h, h+1)
        base_start = now_utc - timedelta(hours=25)
        for i in range(40):
            ts = base_start + timedelta(minutes=i)
            for _ in range(logs_per_min):
                self.storage.record_log(
                    ts, app_name, f"{service_name}-1", "INFO", service_name=service_name
                )
            for _ in range(errors_per_min):
                self.storage.record_log(
                    ts, app_name, f"{service_name}-1", "ERROR", service_name=service_name
                )
            for _ in range(http_reqs_per_min):
                self.storage.record_http(
                    ts,
                    app_name,
                    HttpMetric("GET", "/ok", 200, http_dur_each),
                    service_name=service_name,
                )
            for _ in range(http_4xx_per_min):
                self.storage.record_http(
                    ts,
                    app_name,
                    HttpMetric("GET", "/bad", 404, 0.05),
                    service_name=service_name,
                )

    def test_warmup_blocks_relative_anomalies_until_24h(self):
        now = datetime(2026, 11, 25, 16, 0, 0, tzinfo=timezone.utc)
        # Baseline only 2h old -> warm-up (< 24h) should suppress log/error spikes
        for i in range(35):
            ts = now - timedelta(hours=2) + timedelta(minutes=i)
            self.storage.record_log(ts, "OrderApp", "order-1", "INFO", service_name="order")
        for _ in range(400):
            self.storage.record_log(now - timedelta(minutes=1), "OrderApp", "order-1", "INFO", service_name="order")

        ai_mock = MagicMock()
        ai_mock.analyze_anomaly.return_value = "Loop de logs"
        engine = AlertEngine(self.config, self.storage, ai_mock, metrics=self.metrics, async_dispatch=False)
        detector = AnomalyDetector(self.config, self.storage, engine, metrics=self.metrics, boot_ts=now - timedelta(hours=3))

        with patch("monitor.alert_engine.requests.post") as mock_post:
            mock_post.return_value = MagicMock(status_code=200)
            found = detector.evaluate_once(now_utc=now, now_mono=100.0)
            self.assertEqual(found, [])
            ai_mock.analyze_anomaly.assert_not_called()

    def test_log_error_http_spikes_ai_cache_and_reply_rules(self):
        now = datetime(2026, 11, 25, 16, 0, 0, tzinfo=timezone.utc)
        app, svc = "CscTrackerBff", "bff"
        self._seed_matching_hour_baseline(
            now, app, svc, logs_per_min=5, errors_per_min=0, http_reqs_per_min=3, http_dur_each=0.2
        )
        # Recent 5m spike: 400 INFO logs, 20 ERRORs, 15 slow HTTP requests with 400/500 errors
        for _ in range(400):
            self.storage.record_log(now - timedelta(minutes=1), app, "bff-1", "INFO", service_name=svc)
        for _ in range(20):
            self.storage.record_log(now - timedelta(minutes=1), app, "bff-1", "ERROR", service_name=svc)
        for _ in range(8):
            self.storage.record_http(now - timedelta(minutes=1), app, HttpMetric("GET", "/slow", 200, 3.5), service_name=svc)
        for _ in range(4):
            self.storage.record_http(now - timedelta(minutes=1), app, HttpMetric("GET", "/fail", 500, 3.5), service_name=svc)
        for _ in range(10):
            self.storage.record_http(now - timedelta(minutes=1), app, HttpMetric("GET", "/auth", 401, 2.5), service_name=svc)

        ai_mock = MagicMock()
        ai_mock.analyze_anomaly.return_value = "Possível loop de retry e gargalo no downstream."
        engine = AlertEngine(self.config, self.storage, ai_mock, metrics=self.metrics, async_dispatch=False)
        detector = AnomalyDetector(self.config, self.storage, engine, metrics=self.metrics, boot_ts=now - timedelta(hours=30))

        with patch("monitor.alert_engine.requests.post") as mock_post:
            mock_post.return_value = MagicMock(status_code=200)
            found = detector.evaluate_once(now_utc=now, now_mono=100.0)
            types = {a["type"] for a in found}
            self.assertEqual(
                types,
                {"log_spike", "error_spike", "http_latency", "http_5xx_spike", "http_4xx_spike"},
            )
            self.assertEqual(ai_mock.analyze_anomaly.call_count, 5)
            sent_texts = [c.kwargs["json"]["text"] for c in mock_post.call_args_list]
            self.assertTrue(all("Triagem IA" in txt for txt in sent_texts))
            self.assertTrue(all("🔖 fp:" in txt and "svc:bff" in txt for txt in sent_texts))

            # Prometheus counter incremented
            prom_out = self.metrics.render_prometheus().decode("utf-8")
            self.assertIn('monitor_anomalies_total{app="CscTrackerBff",host="VPS",service="bff",type="log_spike"} 1.0', prom_out)

            # Second run within 30m cooldown emits nothing
            self.assertEqual(detector.evaluate_once(now_utc=now, now_mono=200.0), [])
            self.assertEqual(ai_mock.analyze_anomaly.call_count, 5)

            # After restart & past cooldown, AI summary is reused from SQLite cache
            self.storage.flush()
            restarted_engine = AlertEngine(self.config, self.storage, ai_mock, metrics=self.metrics, async_dispatch=False)
            restarted_detector = AnomalyDetector(self.config, self.storage, restarted_engine, metrics=self.metrics, boot_ts=now - timedelta(hours=30))
            found2 = restarted_detector.evaluate_once(now_utc=now, now_mono=5000.0)
            self.assertEqual(len(found2), 5)
            self.assertEqual(ai_mock.analyze_anomaly.call_count, 5)

            # Applying an ignore rule suppresses that anomaly fingerprint
            fp_log = compute_anomaly_fingerprint("log_spike", app, svc)
            self.storage.upsert_rule("service", svc, fp_log, "ignore")
            found3 = restarted_detector.evaluate_once(now_utc=now, now_mono=9000.0)
            self.assertNotIn("log_spike", {a["type"] for a in found3})

            # /anomalias Telegram command formats recent anomalies without AI
            bot = TelegramBot(
                self.config,
                self.storage,
                ai_mock,
                get_recent_anomalies=restarted_detector.get_recent_anomalies,
            )
            reply = bot._handle_command("/anomalias bff")
            self.assertIn("Anomalias Recentes", reply)
            self.assertIn("bff", reply)

    def test_crash_loop_avoids_single_restart_false_positive_and_detects_storm(self):
        now = datetime(2026, 11, 25, 16, 0, 0, tzinfo=timezone.utc)
        ai_mock = MagicMock()
        ai_mock.analyze_anomaly.return_value = "Container reiniciando repetidamente."
        engine = AlertEngine(self.config, self.storage, ai_mock, metrics=self.metrics, async_dispatch=False)
        detector = AnomalyDetector(self.config, self.storage, engine, metrics=self.metrics, boot_ts=now - timedelta(hours=1))

        # 1 Docker restart emits die + start + restart -> effective_restarts=1 (must NOT trigger)
        for ev in ("die", "start", "restart"):
            self.storage.record_docker_event(
                now - timedelta(minutes=2), "WorkerApp", "worker-1", ev, exit_code="0", service_name="worker"
            )
        with patch("monitor.alert_engine.requests.post") as mock_post:
            mock_post.return_value = MagicMock(status_code=200)
            self.assertEqual(detector.evaluate_once(now_utc=now, now_mono=10.0), [])

            # 2 more restarts (total 3 die events in 10m, exitCode=0) -> triggers crash_loop
            for m in (4, 6):
                self.storage.record_docker_event(
                    now - timedelta(minutes=m), "WorkerApp", "worker-1", "die", exit_code="0", service_name="worker"
                )
            found = detector.evaluate_once(now_utc=now, now_mono=20.0)
            self.assertEqual([a["type"] for a in found], ["crash_loop"])
            self.assertIn("CRASH LOOP", mock_post.call_args.kwargs["json"]["text"])

    def test_silence_opt_in_only_and_container_opt_out_respected(self):
        now = datetime(2026, 11, 25, 16, 0, 0, tzinfo=timezone.utc)
        attached = now - timedelta(minutes=25)
        containers = [
            # Non opt-in container with zero logs -> must NOT alert
            {
                "container_id": "c1",
                "container_name": "cron-job-1",
                "service_name": "cron-job",
                "app_name": "CronJob",
                "attached_at": attached,
                "anomaly_opt_out": False,
                "watch_silence": False,
                "silence_minutes": None,
            },
            # Opt-in via label logmonitor.watch_silence=true with zero logs -> alerts silence
            {
                "container_id": "c2",
                "container_name": "payments-1",
                "service_name": "payments",
                "app_name": "PaymentsApp",
                "attached_at": attached,
                "anomaly_opt_out": False,
                "watch_silence": True,
                "silence_minutes": 15,
            },
            # Opt-in via ANOMALY_SILENCE_SERVICES but opted out via logmonitor.anomaly=false -> must NOT alert
            {
                "container_id": "c3",
                "container_name": "critical-worker-1",
                "service_name": "critical-worker",
                "app_name": "CriticalWorker",
                "attached_at": attached,
                "anomaly_opt_out": True,
                "watch_silence": False,
                "silence_minutes": None,
            },
        ]

        ai_mock = MagicMock()
        ai_mock.analyze_anomaly.return_value = "Consumidor possivelmente travado."
        engine = AlertEngine(self.config, self.storage, ai_mock, metrics=self.metrics, async_dispatch=False)
        detector = AnomalyDetector(
            self.config,
            self.storage,
            engine,
            metrics=self.metrics,
            get_containers_info=lambda: containers,
            boot_ts=attached,
        )

        with patch("monitor.alert_engine.requests.post") as mock_post:
            mock_post.return_value = MagicMock(status_code=200)
            found = detector.evaluate_once(now_utc=now, now_mono=10.0)
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0]["type"], "silence")
            self.assertEqual(found[0]["service_name"], "payments")
            self.assertIn("SILÊNCIO SÚBITO", mock_post.call_args.kwargs["json"]["text"])

    def test_ai_provider_uses_ptbr_anomaly_task_name(self):
        provider = CscTrackerAIProvider("http://ai-processor:5000/analyze", "tok")
        with patch("monitor.ai_provider.requests.post") as mock_post:
            mock_post.return_value = MagicMock(
                status_code=200,
                json=lambda: {"response": "Possível gargalo no banco."},
            )
            res = provider.analyze_anomaly("Bff", "bff", "log_spike", "atual=500 baseline=20")
            self.assertEqual(res, "Possível gargalo no banco.")
            payload = mock_post.call_args.kwargs["json"]
            self.assertEqual(payload["task"], "Análise de anomalias de logs")
            self.assertFalse(payload["return_json"])


if __name__ == "__main__":
    unittest.main()
