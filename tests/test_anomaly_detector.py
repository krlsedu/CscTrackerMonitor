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

        with patch("monitor.alert_engine.requests.Session.post") as mock_post:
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
        cfg_single_cycle = MonitorConfig(**{**self.config.__dict__, "anomaly_log_spike_consecutive": 1})
        engine = AlertEngine(cfg_single_cycle, self.storage, ai_mock, metrics=self.metrics, async_dispatch=False)
        detector = AnomalyDetector(cfg_single_cycle, self.storage, engine, metrics=self.metrics, boot_ts=now - timedelta(hours=30))

        with patch("monitor.alert_engine.requests.Session.post") as mock_post:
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
            restarted_engine = AlertEngine(cfg_single_cycle, self.storage, ai_mock, metrics=self.metrics, async_dispatch=False)
            restarted_detector = AnomalyDetector(cfg_single_cycle, self.storage, restarted_engine, metrics=self.metrics, boot_ts=now - timedelta(hours=30))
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
        with patch("monitor.alert_engine.requests.Session.post") as mock_post:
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

        with patch("monitor.alert_engine.requests.Session.post") as mock_post:
            mock_post.return_value = MagicMock(status_code=200)
            found = detector.evaluate_once(now_utc=now, now_mono=10.0)
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0]["type"], "silence")
            self.assertEqual(found[0]["service_name"], "payments")
            self.assertIn("SILÊNCIO SÚBITO", mock_post.call_args.kwargs["json"]["text"])

    def test_ai_provider_uses_ptbr_anomaly_task_name(self):
        provider = CscTrackerAIProvider("http://ai-processor:5000/analyze", "tok")
        with patch("monitor.ai_provider.requests.Session.post") as mock_post:
            mock_post.return_value = MagicMock(
                status_code=200,
                json=lambda: {"response": "Possível gargalo no banco."},
            )
            res = provider.analyze_anomaly("Bff", "bff", "log_spike", "atual=500 baseline=20")
            self.assertEqual(res, "Possível gargalo no banco.")
            payload = mock_post.call_args.kwargs["json"]
            self.assertEqual(payload["task"], "Análise de anomalias de logs")
            self.assertFalse(payload["return_json"])

    def test_dynamic_p99_floor_prevents_burst_false_positives_and_catches_real_loop(self):
        now = datetime(2026, 11, 26, 12, 0, 0, tzinfo=timezone.utc)
        app, svc = "CscTrackerInvest", "invest"
        # Matching-hour quiet baseline (10 logs/min -> avg 50/5m) PLUS one legitimate 500-log consultation 3 days ago
        self._seed_matching_hour_baseline(now, app, svc, logs_per_min=10, http_reqs_per_min=2)
        burst_ts = now - timedelta(days=3, hours=6)
        for _ in range(500):
            self.storage.record_log(burst_ts, app, "invest-1", "INFO", service_name=svc)

        # Recent legitimate 600-log consultation is below 500 * 1.5 = 750 -> NO log_spike!
        for _ in range(600):
            self.storage.record_log(now - timedelta(minutes=1), app, "invest-1", "INFO", service_name=svc)

        cfg = MonitorConfig(
            **{
                **self.config.__dict__,
                "anomaly_log_spike_consecutive": 1,
                "anomaly_peak_factor": 1.5,
            }
        )
        engine = AlertEngine(cfg, self.storage, NullAIProvider(), metrics=self.metrics, async_dispatch=False)
        detector = AnomalyDetector(cfg, self.storage, engine, metrics=self.metrics, boot_ts=now - timedelta(days=5))

        with patch("monitor.alert_engine.requests.Session.post") as mock_post:
            mock_post.return_value = MagicMock(status_code=200)
            found_ok = detector.evaluate_once(now_utc=now, now_mono=100.0)
            self.assertEqual(found_ok, [])

            # Now simulate an infinite INFO loop adding +400 logs in the same 5m window (total 1000 > 750)
            for _ in range(400):
                self.storage.record_log(now - timedelta(minutes=1), app, "invest-1", "INFO", service_name=svc)
            found_loop = detector.evaluate_once(now_utc=now, now_mono=200.0)
            self.assertEqual([a["type"] for a in found_loop], ["log_spike"])

    def test_log_spike_requires_consecutive_windows_and_resets_on_recovery(self):
        now = datetime(2026, 11, 26, 12, 0, 0, tzinfo=timezone.utc)
        app, svc = "WorkerApp", "worker"
        self._seed_matching_hour_baseline(now, app, svc, logs_per_min=5, http_reqs_per_min=2)

        cfg = MonitorConfig(**{**self.config.__dict__, "anomaly_log_spike_consecutive": 2})
        engine = AlertEngine(cfg, self.storage, NullAIProvider(), metrics=self.metrics, async_dispatch=False)
        detector = AnomalyDetector(cfg, self.storage, engine, metrics=self.metrics, boot_ts=now - timedelta(days=2))

        with patch("monitor.alert_engine.requests.Session.post") as mock_post:
            mock_post.return_value = MagicMock(status_code=200)
            # Cycle 1 above threshold -> suppressed (only 1 window)
            for _ in range(400):
                self.storage.record_log(now - timedelta(minutes=1), app, "w-1", "INFO", service_name=svc)
            self.assertEqual(detector.evaluate_once(now_utc=now, now_mono=10.0), [])

            # Cycle 2 returns to normal (10 logs in new 5m window) -> resets streak!
            t2 = now + timedelta(minutes=5)
            for _ in range(10):
                self.storage.record_log(t2 - timedelta(minutes=1), app, "w-1", "INFO", service_name=svc)
            self.assertEqual(detector.evaluate_once(now_utc=t2, now_mono=70.0), [])

            # Cycle 3 spikes again (only streak=1) -> still suppressed
            t3 = now + timedelta(minutes=10)
            for _ in range(400):
                self.storage.record_log(t3 - timedelta(minutes=1), app, "w-1", "INFO", service_name=svc)
            self.assertEqual(detector.evaluate_once(now_utc=t3, now_mono=130.0), [])

            # Cycle 4 stays spiked (streak=2) -> triggers log_spike
            t4 = now + timedelta(minutes=15)
            for _ in range(400):
                self.storage.record_log(t4 - timedelta(minutes=1), app, "w-1", "INFO", service_name=svc)
            found = detector.evaluate_once(now_utc=t4, now_mono=190.0)
            self.assertEqual([a["type"] for a in found], ["log_spike"])

    def test_warning_anomalies_route_to_noise_group_and_escalate_5x_to_main(self):
        now = datetime(2026, 11, 26, 12, 0, 0, tzinfo=timezone.utc)
        app, svc = "OrderApp", "orders"
        self._seed_matching_hour_baseline(now, app, svc, logs_per_min=5, http_reqs_per_min=2)

        cfg = MonitorConfig(
            **{
                **self.config.__dict__,
                "telegram_noise_chat_id": "-100888",
                "noise_ai_enabled": True,
                "anomaly_log_spike_consecutive": 2,
                "anomaly_escalation_factor": 5.0,
            }
        )
        ai_mock = MagicMock()
        ai_mock.analyze_anomaly.return_value = "Sobrecarga detectada."
        engine = AlertEngine(cfg, self.storage, ai_mock, metrics=self.metrics, async_dispatch=False)
        detector = AnomalyDetector(cfg, self.storage, engine, metrics=self.metrics, boot_ts=now - timedelta(days=2))

        with patch("monitor.alert_engine.requests.Session.post") as mock_post:
            mock_post.return_value = MagicMock(status_code=200)
            # Sustained 2 cycles at 400 logs (>300 limit, <1500 5x) -> WARNING goes to noise chat
            for cycle_min in (0, 5):
                t_c = now + timedelta(minutes=cycle_min)
                for _ in range(400):
                    self.storage.record_log(t_c - timedelta(minutes=1), app, "orders-1", "INFO", service_name=svc)
                res = detector.evaluate_once(now_utc=t_c, now_mono=10.0 + cycle_min * 10.0)

            self.assertEqual([a["type"] for a in res], ["log_spike"])
            self.assertEqual(res[0]["level"], "WARNING")
            self.assertEqual(mock_post.call_count, 1)
            self.assertEqual(mock_post.call_args.kwargs["json"]["chat_id"], "-100888")

            # Sustained 2 cycles at >= 1500 logs (5x limit=300) -> escalates immediately to MAIN chat as ERROR,
            # bypassing the active 30m WARNING cooldown!
            t_s1 = now + timedelta(minutes=10)
            t_s2 = now + timedelta(minutes=15)
            for t_c in (t_s1, t_s2):
                for _ in range(1600):
                    self.storage.record_log(t_c - timedelta(minutes=1), app, "orders-1", "INFO", service_name=svc)
            detector.evaluate_once(now_utc=t_s1, now_mono=120.0)
            res_sev = detector.evaluate_once(now_utc=t_s2, now_mono=180.0)

            self.assertEqual([a["type"] for a in res_sev], ["log_spike_severe"])
            self.assertEqual(res_sev[0]["level"], "ERROR")
            self.assertEqual(mock_post.call_count, 2)
            self.assertEqual(mock_post.call_args.kwargs["json"]["chat_id"], "-100999")
            self.assertIn("LOOP/SPIKE SEVERO", mock_post.call_args.kwargs["json"]["text"])

    def test_http_volume_spike_floor_consecutive_and_severe_5x(self):
        now = datetime(2026, 11, 26, 15, 0, 0, tzinfo=timezone.utc)
        app, svc = "PublicApi", "api"
        # Baseline 1 req/5m -> 40 minutes 25h ago with 1 req every 5m
        base_start = now - timedelta(hours=25)
        for i in range(40):
            ts = base_start + timedelta(minutes=i)
            self.storage.record_log(ts, app, "api-1", "INFO", service_name=svc)
            if i % 5 == 0:
                self.storage.record_http(ts, app, HttpMetric("GET", "/health", 200, 0.05), service_name=svc)

        cfg = MonitorConfig(
            **{
                **self.config.__dict__,
                "telegram_noise_chat_id": "-100888",
                "anomaly_http_volume_floor": 150,
                "anomaly_http_volume_consecutive": 2,
                "anomaly_escalation_factor": 5.0,
            }
        )
        engine = AlertEngine(cfg, self.storage, NullAIProvider(), metrics=self.metrics, async_dispatch=False)
        detector = AnomalyDetector(cfg, self.storage, engine, metrics=self.metrics, boot_ts=now - timedelta(days=2))

        with patch("monitor.alert_engine.requests.Session.post") as mock_post:
            mock_post.return_value = MagicMock(status_code=200)
            # 1 -> 6 reqs in 5m is absorbed by floor=150 across 2 cycles
            for m in (0, 5):
                t_ok = now + timedelta(minutes=m)
                for _ in range(6):
                    self.storage.record_http(t_ok - timedelta(minutes=1), app, HttpMetric("GET", "/items", 200, 0.05), service_name=svc)
                self.assertEqual(detector.evaluate_once(now_utc=t_ok, now_mono=10.0 + m), [])

            # Cycle 1 at 200 reqs -> suppressed (consecutive=1 < 2)
            t1 = now + timedelta(minutes=10)
            for _ in range(200):
                self.storage.record_http(t1 - timedelta(minutes=1), app, HttpMetric("POST", "/checkout", 200, 0.1), service_name=svc)
            self.assertEqual(detector.evaluate_once(now_utc=t1, now_mono=100.0), [])

            # Cycle 2 at 200 reqs -> WARNING to muted group with top endpoint
            t2 = now + timedelta(minutes=15)
            for _ in range(200):
                self.storage.record_http(t2 - timedelta(minutes=1), app, HttpMetric("POST", "/checkout", 200, 0.1), service_name=svc)
            res = detector.evaluate_once(now_utc=t2, now_mono=160.0)
            self.assertEqual([a["type"] for a in res], ["http_volume_spike"])
            self.assertEqual(res[0]["level"], "WARNING")
            self.assertEqual(mock_post.call_args.kwargs["json"]["chat_id"], "-100888")
            self.assertIn("endpoint mais acessado: POST /checkout", res[0]["summary"])

            # 1 -> 1000 reqs (>= 150 * 5 = 750) sustained for 2 cycles -> ERROR to main group
            t3 = now + timedelta(minutes=20)
            t4 = now + timedelta(minutes=25)
            for tc in (t3, t4):
                for _ in range(1000):
                    self.storage.record_http(tc - timedelta(minutes=1), app, HttpMetric("POST", "/checkout", 200, 0.1), service_name=svc)
            self.assertEqual(detector.evaluate_once(now_utc=t3, now_mono=220.0), [])
            res_sev = detector.evaluate_once(now_utc=t4, now_mono=280.0)
            self.assertEqual([a["type"] for a in res_sev], ["http_volume_spike_severe"])
            self.assertEqual(res_sev[0]["level"], "ERROR")
            self.assertEqual(mock_post.call_args.kwargs["json"]["chat_id"], "-100999")

    def test_http_endpoint_latency_catches_diluted_route_and_deduplicates_service_alert(self):
        now = datetime(2026, 11, 26, 15, 0, 0, tzinfo=timezone.utc)
        app, svc = "CscTrackerRepository", "repository"
        base_start = now - timedelta(hours=25)
        for i in range(40):
            ts = base_start + timedelta(minutes=i)
            self.storage.record_log(ts, app, "repo-1", "INFO", service_name=svc)
            for _ in range(2):
                self.storage.record_http(ts, app, HttpMetric("GET", "/fast", 200, 0.05), service_name=svc)
            if i < 10:
                self.storage.record_http(ts, app, HttpMetric("GET", "/slow-report", 200, 0.2), service_name=svc)
                self.storage.record_http(ts, app, HttpMetric("GET", "/rare-slow", 200, 0.2), service_name=svc)

        # Dilute service average (~0.33s < 2.0s) using 100 fast requests, while /slow-report (6 reqs) averages 4.0s
        # and /rare-slow has only 3 reqs (< 5 min) so it must not fire.
        for _ in range(100):
            self.storage.record_http(now - timedelta(minutes=1), app, HttpMetric("GET", "/fast", 200, 0.05), service_name=svc)
        for _ in range(6):
            self.storage.record_http(now - timedelta(minutes=1), app, HttpMetric("GET", "/slow-report", 200, 4.0), service_name=svc)
        for _ in range(3):
            self.storage.record_http(now - timedelta(minutes=1), app, HttpMetric("GET", "/rare-slow", 200, 6.0), service_name=svc)

        cfg = MonitorConfig(
            **{
                **self.config.__dict__,
                "telegram_noise_chat_id": "-100888",
                "anomaly_http_endpoint_min_requests": 5,
                "anomaly_endpoint_latency_floor_seconds": 3.0,
                "anomaly_escalation_factor": 5.0,
            }
        )
        engine = AlertEngine(cfg, self.storage, NullAIProvider(), metrics=self.metrics, async_dispatch=False)
        detector = AnomalyDetector(cfg, self.storage, engine, metrics=self.metrics, boot_ts=now - timedelta(days=2))

        with patch("monitor.alert_engine.requests.Session.post") as mock_post:
            mock_post.return_value = MagicMock(status_code=200)
            res = detector.evaluate_once(now_utc=now, now_mono=100.0)
            self.assertEqual([a["type"] for a in res], ["http_endpoint_latency"])
            self.assertEqual(res[0]["level"], "WARNING")
            self.assertIn("GET /slow-report", res[0]["summary"])
            self.assertEqual(mock_post.call_args.kwargs["json"]["chat_id"], "-100888")

            # Route-level fingerprint differs from other routes
            fp_other = compute_anomaly_fingerprint("http_endpoint_latency", app, svc, extra="GET:/other")
            self.assertNotEqual(res[0]["fingerprint"], fp_other)

            # Next window: /slow-report jumps to 16.0s (>= 3.0 * 5 = 15.0s) while service avg stays ~0.9s -> severe to main!
            t2 = now + timedelta(minutes=5)
            for _ in range(100):
                self.storage.record_http(t2 - timedelta(minutes=1), app, HttpMetric("GET", "/fast", 200, 0.05), service_name=svc)
            for _ in range(6):
                self.storage.record_http(t2 - timedelta(minutes=1), app, HttpMetric("GET", "/slow-report", 200, 16.0), service_name=svc)
            res_sev = detector.evaluate_once(now_utc=t2, now_mono=160.0)
            self.assertEqual([a["type"] for a in res_sev], ["http_endpoint_latency_severe"])
            self.assertEqual(res_sev[0]["level"], "ERROR")
            self.assertEqual(mock_post.call_args.kwargs["json"]["chat_id"], "-100999")

            # Window where service-wide http_latency ALSO triggers -> suppress duplicate WARNING http_endpoint_latency
            t3 = now + timedelta(minutes=10)
            for _ in range(20):
                self.storage.record_http(t3 - timedelta(minutes=1), app, HttpMetric("GET", "/slow-report", 200, 4.0), service_name=svc)
            res_dedup = detector.evaluate_once(now_utc=t3, now_mono=5000.0)
            types_dedup = {a["type"] for a in res_dedup}
            self.assertIn("http_latency", types_dedup)
            self.assertNotIn("http_endpoint_latency", types_dedup)

    def test_http_volume_drop_weekday_vs_weekend_p05_guard_and_severe_zero(self):
        # 2026-11-26 15:00Z is Thursday; 2026-11-28 15:00Z is Saturday
        thu_now = datetime(2026, 11, 26, 15, 0, 0, tzinfo=timezone.utc)
        sat_now = datetime(2026, 11, 28, 15, 0, 0, tzinfo=timezone.utc)

        # Seed weekday baseline across two 5m blocks:
        # 1) BffApp/bff: steady 20 req/min (100 reqs/5m), p05 > 0
        # 2) CronApi/cronapi: has empty windows (p05 == 0) -> must NEVER trigger drop
        for hours_ago in (24, 48):
            base_start = thu_now - timedelta(hours=hours_ago)
            for i in range(40):
                ts = base_start + timedelta(minutes=i)
                self.storage.record_log(ts, "BffApp", "bff-1", "INFO", service_name="bff")
                for _ in range(20):
                    self.storage.record_http(ts, "BffApp", HttpMetric("GET", "/home", 200, 0.05), service_name="bff")
                # CronApi only receives HTTP during the first 10 minutes -> remaining 30 minutes give p05=0 windows
                if i < 10:
                    for _ in range(20):
                        self.storage.record_http(ts, "CronApi", HttpMetric("GET", "/tick", 200, 0.05), service_name="cronapi")

        containers = [
            {
                "container_id": "c-bff",
                "container_name": "bff-1",
                "service_name": "bff",
                "app_name": "BffApp",
                "host_name": "VPS",
                "host_online": True,
                "attached_at": thu_now - timedelta(days=5),
                "anomaly_opt_out": False,
            },
            {
                "container_id": "c-cron",
                "container_name": "cronapi-1",
                "service_name": "cronapi",
                "app_name": "CronApi",
                "host_name": "VPS",
                "host_online": True,
                "attached_at": thu_now - timedelta(days=5),
                "anomaly_opt_out": False,
            },
        ]

        cfg = MonitorConfig(
            **{
                **self.config.__dict__,
                "telegram_noise_chat_id": "-100888",
                "anomaly_http_drop_baseline_floor": 50,
                "anomaly_http_drop_ratio": 0.20,
                "anomaly_http_drop_severe_ratio": 0.05,
                "anomaly_http_drop_consecutive": 3,
                "anomaly_http_drop_severe_consecutive": 10,
            }
        )
        engine = AlertEngine(cfg, self.storage, NullAIProvider(), metrics=self.metrics, async_dispatch=False)
        detector = AnomalyDetector(
            cfg,
            self.storage,
            engine,
            metrics=self.metrics,
            get_containers_info=lambda: containers,
            boot_ts=thu_now - timedelta(days=5),
        )

        with patch("monitor.alert_engine.requests.Session.post") as mock_post:
            mock_post.return_value = MagicMock(status_code=200)

            # Saturday with 0 traffic & no weekend baseline -> must NOT alert
            self.assertEqual(detector.evaluate_once(now_utc=sat_now, now_mono=10.0), [])

            # Offline host -> must NOT alert even on Thursday
            containers[0]["host_online"] = False
            self.assertEqual(detector.evaluate_once(now_utc=thu_now, now_mono=20.0), [])
            containers[0]["host_online"] = True

            # Thursday: 10 reqs/5m (90% drop, <= 20% of 100 and <= p05=100) for cycles 1 & 2 -> suppressed
            for cycle in (0, 5):
                t_c = thu_now + timedelta(minutes=cycle)
                for _ in range(10):
                    self.storage.record_http(t_c - timedelta(minutes=1), "BffApp", HttpMetric("GET", "/home", 200, 0.05), service_name="bff")
                self.assertEqual(detector.evaluate_once(now_utc=t_c, now_mono=100.0 + cycle * 10), [])

            # Cycle 3 -> WARNING http_volume_drop to muted group (CronApi stays silent due to p05 == 0)
            t_c3 = thu_now + timedelta(minutes=10)
            for _ in range(10):
                self.storage.record_http(t_c3 - timedelta(minutes=1), "BffApp", HttpMetric("GET", "/home", 200, 0.05), service_name="bff")
            res_drop = detector.evaluate_once(now_utc=t_c3, now_mono=200.0)
            self.assertEqual([a["type"] for a in res_drop], ["http_volume_drop"])
            self.assertEqual(res_drop[0]["service_name"], "bff")
            self.assertEqual(res_drop[0]["level"], "WARNING")
            self.assertEqual(mock_post.call_args.kwargs["json"]["chat_id"], "-100888")

            # Reset streak via normal traffic, then drop to 0 reqs across 10 consecutive cycles -> severe ERROR to main!
            t_ok = thu_now + timedelta(minutes=15)
            for _ in range(90):
                self.storage.record_http(t_ok - timedelta(minutes=1), "BffApp", HttpMetric("GET", "/home", 200, 0.05), service_name="bff")
            self.assertEqual(detector.evaluate_once(now_utc=t_ok, now_mono=250.0), [])

            res_sev = []
            for step in range(1, 11):
                t_zero = thu_now + timedelta(minutes=15 + step * 5)
                res_sev = detector.evaluate_once(now_utc=t_zero, now_mono=300.0 + step * 60.0)
                if step < 10:
                    # http_volume_drop WARNING stays in 30m cooldown until severe breaks through at step 10
                    self.assertEqual(res_sev, [])

            self.assertEqual([a["type"] for a in res_sev], ["http_volume_drop_severe"])
            self.assertEqual(res_sev[0]["level"], "ERROR")
            self.assertEqual(mock_post.call_args.kwargs["json"]["chat_id"], "-100999")

    def test_watch_http_false_suppresses_all_http_anomalies_and_keeps_log_anomalies(self):
        # 2026-11-26 15:00Z is Thursday
        now = datetime(2026, 11, 26, 15, 0, 0, tzinfo=timezone.utc)
        app, svc = "WorkerApp", "worker"

        # Seed weekday baseline with steady logs + HTTP traffic (enough for volume spike/latency/drop)
        for hours_ago in (24, 48):
            base_start = now - timedelta(hours=hours_ago)
            for i in range(40):
                ts = base_start + timedelta(minutes=i)
                for _ in range(5):
                    self.storage.record_log(ts, app, "worker-1", "INFO", service_name=svc)
                for _ in range(20):
                    self.storage.record_http(
                        ts, app, HttpMetric("GET", "/internal", 200, 0.1), service_name=svc
                    )

        # Recent 5m: log_spike + error_spike + severe HTTP latency/5xx/4xx/volume spikes
        for _ in range(400):
            self.storage.record_log(now - timedelta(minutes=1), app, "worker-1", "INFO", service_name=svc)
        for _ in range(20):
            self.storage.record_log(now - timedelta(minutes=1), app, "worker-1", "ERROR", service_name=svc)
        for _ in range(500):
            self.storage.record_http(now - timedelta(minutes=1), app, HttpMetric("GET", "/internal", 200, 3.5), service_name=svc)
        for _ in range(40):
            self.storage.record_http(now - timedelta(minutes=1), app, HttpMetric("GET", "/fail", 500, 3.5), service_name=svc)
        for _ in range(250):
            self.storage.record_http(now - timedelta(minutes=1), app, HttpMetric("GET", "/bad", 401, 2.5), service_name=svc)

        containers = [
            {
                "container_id": "c-worker",
                "container_name": "worker-1",
                "service_name": svc,
                "app_name": app,
                "host_name": "VPS",
                "host_online": True,
                "attached_at": now - timedelta(days=5),
                "anomaly_opt_out": False,
                "watch_http": False,
                "watch_silence": False,
            }
        ]
        cfg = MonitorConfig(
            **{
                **self.config.__dict__,
                "anomaly_log_spike_consecutive": 1,
                "anomaly_http_volume_consecutive": 1,
                "anomaly_http_drop_baseline_floor": 50,
                "anomaly_http_drop_consecutive": 1,
                "anomaly_http_drop_severe_consecutive": 1,
            }
        )
        engine = AlertEngine(cfg, self.storage, NullAIProvider(), metrics=self.metrics, async_dispatch=False)
        detector = AnomalyDetector(
            cfg,
            self.storage,
            engine,
            metrics=self.metrics,
            get_containers_info=lambda: containers,
            boot_ts=now - timedelta(days=5),
        )

        with patch("monitor.alert_engine.requests.Session.post") as mock_post:
            mock_post.return_value = MagicMock(status_code=200)
            found = detector.evaluate_once(now_utc=now, now_mono=100.0)
            types = {a["type"] for a in found}
            self.assertEqual(types, {"log_spike", "error_spike"})

            # Next window with 0 HTTP requests -> http_volume_drop / _severe must also be suppressed
            t_drop = now + timedelta(minutes=10)
            found_drop = detector.evaluate_once(now_utc=t_drop, now_mono=5000.0)
            self.assertFalse(any(a["type"].startswith("http_") for a in found_drop))

    def test_watch_http_false_silence_only_checks_logs_and_omits_http_in_pt_and_en(self):
        boot = datetime(2026, 11, 26, 12, 0, 0, tzinfo=timezone.utc)
        now_warn = boot + timedelta(minutes=20)
        now_sev = boot + timedelta(minutes=80)
        app, svc, cname = "VigilanteApp", "vigilante", "vigilante-1"

        # Record recent HTTP activity ONLY (no logs!) -> must still fire silence when watch_http=False
        self.storage.record_http(
            now_warn - timedelta(minutes=1), app, HttpMetric("GET", "/health", 200, 0.01), service_name=svc
        )
        self.storage.record_http(
            now_sev - timedelta(minutes=1), app, HttpMetric("GET", "/health", 200, 0.01), service_name=svc
        )

        containers = [
            {
                "container_id": "c-vig",
                "container_name": cname,
                "service_name": svc,
                "app_name": app,
                "host_name": "VPS",
                "host_online": True,
                "attached_at": boot,
                "anomaly_opt_out": False,
                "watch_http": False,
                "watch_silence": True,
                "silence_minutes": 15,
            }
        ]

        for lang, expected_warn, expected_sev in (
            ("pt-BR", "sem nenhum log há >= 15m", "sem nenhum log apesar do container vigilante-1"),
            ("en", "with no logs for >= 15m", "with no logs even though container vigilante-1"),
        ):
            cfg = MonitorConfig(**{**self.config.__dict__, "language": lang})
            engine = AlertEngine(cfg, self.storage, NullAIProvider(), metrics=self.metrics, async_dispatch=False)
            detector = AnomalyDetector(
                cfg,
                self.storage,
                engine,
                metrics=self.metrics,
                get_containers_info=lambda: containers,
                boot_ts=boot,
            )
            with patch("monitor.alert_engine.requests.Session.post") as mock_post:
                mock_post.return_value = MagicMock(status_code=200)
                res_warn = detector.evaluate_once(now_utc=now_warn, now_mono=100.0)
                self.assertEqual([a["type"] for a in res_warn], ["silence"])
                self.assertNotIn("http", res_warn[0]["summary"].lower())
                self.assertIn(expected_warn, res_warn[0]["summary"])

                res_sev = detector.evaluate_once(now_utc=now_sev, now_mono=5000.0)
                self.assertEqual([a["type"] for a in res_sev], ["silence_severe"])
                self.assertNotIn("http", res_sev[0]["summary"].lower())
                self.assertIn(expected_sev, res_sev[0]["summary"])

        # Once a real log arrives, silence must no longer trigger
        self.storage.record_log(now_warn - timedelta(minutes=1), app, cname, "INFO", service_name=svc)
        engine_ok = AlertEngine(self.config, self.storage, NullAIProvider(), metrics=self.metrics, async_dispatch=False)
        detector_ok = AnomalyDetector(
            self.config,
            self.storage,
            engine_ok,
            metrics=self.metrics,
            get_containers_info=lambda: containers,
            boot_ts=boot,
        )
        with patch("monitor.alert_engine.requests.Session.post") as mock_post:
            mock_post.return_value = MagicMock(status_code=200)
            self.assertEqual(detector_ok.evaluate_once(now_utc=now_warn, now_mono=9000.0), [])


if __name__ == "__main__":
    unittest.main()
