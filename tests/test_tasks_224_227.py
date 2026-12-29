from datetime import datetime, timedelta, timezone
import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import requests

from monitor.ai_provider import CscTrackerAIProvider, NullAIProvider
from monitor.alert_engine import AlertEngine, extract_telegram_retry_after
from monitor.anomaly_detector import AnomalyDetector
from monitor.config import MonitorConfig
from monitor.metrics import MonitorMetrics
from monitor.parser import HttpMetric, is_probe_path, normalize_http_path
from monitor.storage import MonitorStorage
from monitor.telegram_bot import TelegramBot


class TestTasks224To227(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp.name, "monitor.db")
        self.storage = MonitorStorage(self.db_path, retention_days=30, default_host="VPS")
        self.metrics = MonitorMetrics(max_path_cardinality=2)
        self.config = MonitorConfig(
            db_path=self.db_path,
            language="pt-BR",
            host_name="VPS",
            telegram_token="tg-token",
            telegram_chat_id="-100999",
            telegram_noise_chat_id="-100888",
            anomaly_enabled=True,
            anomaly_warmup_hours=24,
            anomaly_window_minutes=5,
            anomaly_cooldown_minutes=30,
            anomaly_http_drop_baseline_floor=50,
            anomaly_http_drop_ratio=0.20,
            anomaly_http_drop_severe_ratio=0.05,
            anomaly_http_drop_consecutive=2,
            anomaly_http_drop_severe_consecutive=4,
            anomaly_http_drop_p05_margin=0.10,
            anomaly_http_drop_recent_days=3,
        )

    def tearDown(self):
        self.storage.close()
        self._tmp.cleanup()

    # ------------------------------------------------------------------
    # Task #225 — External Scanner Probe Hygiene (/:probe)
    # ------------------------------------------------------------------
    def test_probe_paths_collapse_and_preserve_legitimate_routes(self):
        probes = [
            "/.env",
            "/.env.production",
            "/api/.env.local",
            "/wp-login.php",
            "/wp-admin/install.php",
            "/wp-content/plugins/evil.php",
            "/xmlrpc.php",
            "/cgi-bin/luci",
            "/phpmyadmin/index.php",
            "/boaform/admin/formLogin",
            "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
            "/.git/config",
            "/backup.sql",
            "/config.bak",
            "/app/../../etc/passwd",
            "/test%2e%2e/secret",
            "/index.aspx",
            "/autodiscover/autodiscover.xml",
        ]
        for path in probes:
            self.assertTrue(is_probe_path(path), f"Expected probe: {path}")
            self.assertEqual(normalize_http_path(path), "/:probe", f"Failed collapse: {path}")

        legitimate = [
            ("/", "/"),
            ("/health", "/health"),
            ("/metrics", "/metrics"),
            ("/actuator/health", "/actuator/health"),
            ("/actuator/prometheus", "/actuator/prometheus"),
            ("/.well-known/acme-challenge/tok123", "/.well-known/acme-challenge/tok123"),
            ("/api/v1/users/12345", "/api/v1/users/:id"),
            ("/swagger-ui/index.html", "/swagger-ui/index.html"),
            ("/assets/main.js", "/assets/main.js"),
        ]
        for raw, expected in legitimate:
            self.assertFalse(is_probe_path(raw), f"False positive probe: {raw}")
            self.assertEqual(normalize_http_path(raw), expected)

    def test_probe_paths_do_not_consume_prometheus_cardinality_budget(self):
        # max_path_cardinality=2 -> 2 real paths allowed, probes MUST NOT steal slots
        for i in range(25):
            self.metrics.record_http(
                "Bff", HttpMetric("GET", f"/scan_{i}.php", 404, 0.01), service="bff-externo"
            )
        self.metrics.record_http("Bff", HttpMetric("GET", "/real-a", 200, 0.05), service="bff-externo")
        self.metrics.record_http("Bff", HttpMetric("GET", "/real-b", 200, 0.05), service="bff-externo")
        self.metrics.record_http("Bff", HttpMetric("GET", "/real-c", 200, 0.05), service="bff-externo")

        prom = self.metrics.render_prometheus().decode("utf-8")
        self.assertIn('path="/:probe"', prom)
        self.assertIn('path="/real-a"', prom)
        self.assertIn('path="/real-b"', prom)
        self.assertIn('path="/:other"', prom)
        self.assertNotIn('path="/real-c"', prom)

    # ------------------------------------------------------------------
    # Task #224 — Strict p05 margin, adaptive 3d baseline, correlated drops
    # ------------------------------------------------------------------
    def _seed_weekday_windows(
        self,
        now_utc: datetime,
        days_back_list,
        service_reqs_per_5m: dict,
    ):
        """Seed 8 distinct 5m windows (40 mins) in matching UTC hour on each listed weekday."""
        for days_back in days_back_list:
            base_start = now_utc - timedelta(days=days_back)
            for w in range(8):
                ts = base_start + timedelta(minutes=w * 5)
                # Ensure active minute markers across all 5 minutes of the window
                for m in range(5):
                    self.storage.record_log(
                        ts + timedelta(minutes=m), "SysApp", "sys-1", "INFO", service_name="sys"
                    )
                for (app, svc), reqs in service_reqs_per_5m.items():
                    for _ in range(reqs):
                        self.storage.record_http(
                            ts, app, HttpMetric("GET", "/ok", 200, 0.02), service_name=svc
                        )

    def test_http_volume_drop_strict_p05_margin_blocks_exact_boundary(self):
        # 2026-12-29 15:00Z is Tuesday; days_back 1 (Mon) and 4 (Fri) are weekdays
        now = datetime(2026, 12, 29, 15, 0, 0, tzinfo=timezone.utc)
        # Seed baseline ~300 reqs/5m with one low historical window at 27 reqs/5m -> p05 = 27
        for days_back in (1, 4):
            base_start = now - timedelta(days=days_back)
            for w in range(8):
                ts = base_start + timedelta(minutes=w * 5)
                for m in range(5):
                    self.storage.record_log(ts + timedelta(minutes=m), "Sys", "sys-1", "INFO", service_name="sys")
                cnt = 27 if (days_back == 4 and w == 0) else 320
                for _ in range(cnt):
                    self.storage.record_http(ts, "Rabbit", HttpMetric("GET", "/q", 200, 0.01), service_name="rabbit")

        containers = [
            {
                "container_id": "c-rab",
                "container_name": "rabbit-1",
                "service_name": "rabbit",
                "app_name": "Rabbit",
                "host_name": "VPS",
                "host_online": True,
                "attached_at": now - timedelta(days=10),
                "anomaly_opt_out": False,
            }
        ]
        engine = AlertEngine(self.config, self.storage, NullAIProvider(), metrics=self.metrics, async_dispatch=False)
        detector = AnomalyDetector(
            self.config, self.storage, engine, metrics=self.metrics,
            get_containers_info=lambda: containers, boot_ts=now - timedelta(days=10),
        )

        with patch("monitor.alert_engine.requests.Session.post") as mock_post:
            mock_post.return_value = MagicMock(status_code=200)
            # Current = 27 (exact p05 boundary; 27 is NOT < 27 * 0.90 = 24.3) -> MUST NOT alert!
            for c in range(3):
                t = now + timedelta(minutes=c * 5)
                for _ in range(27):
                    self.storage.record_http(t - timedelta(minutes=1), "Rabbit", HttpMetric("GET", "/q", 200, 0.01), service_name="rabbit")
                self.assertEqual(detector.evaluate_once(now_utc=t, now_mono=100.0 + c * 60), [])

            # Current = 20 (< 24.3 and <= 20% of baseline) across 2 cycles -> fires WARNING!
            res = []
            for c in range(3, 5):
                t = now + timedelta(minutes=c * 5)
                for _ in range(20):
                    self.storage.record_http(t - timedelta(minutes=1), "Rabbit", HttpMetric("GET", "/q", 200, 0.01), service_name="rabbit")
                res = detector.evaluate_once(now_utc=t, now_mono=400.0 + c * 60)
            self.assertEqual([a["type"] for a in res], ["http_volume_drop"])
            self.assertEqual(res[0]["service_name"], "rabbit")

    def test_http_volume_drop_adaptive_recent_baseline_absorbs_quiet_holiday_week(self):
        # 2026-12-29 15:00Z is Tuesday:
        # 7 & 8 days ago (Mon/Tue previous week): heavy traffic 300 reqs/5m
        # 1 day ago (Mon, inside recent 3d window): holiday/recess traffic 30 reqs/5m (< floor 50)
        now = datetime(2026, 12, 29, 15, 0, 0, tzinfo=timezone.utc)
        self._seed_weekday_windows(now, [7, 8], {("BffApp", "bff"): 300})
        self._seed_weekday_windows(now, [1], {("BffApp", "bff"): 30})
        self.storage.flush()

        _, rows = self.storage.get_http_volume_drop_baseline(
            now_utc=now, window_minutes=5, baseline_days=14, recent_days=3
        )
        bff_row = next(r for r in rows if r["service_name"] == "bff")
        self.assertGreater(bff_row["baseline_full_reqs"], 150.0)
        self.assertAlmostEqual(bff_row["baseline_recent_reqs"], 30.0, delta=1.0)
        self.assertAlmostEqual(bff_row["baseline_reqs"], 30.0, delta=1.0)

        containers = [
            {
                "container_id": "c-bff",
                "container_name": "bff-1",
                "service_name": "bff",
                "app_name": "BffApp",
                "host_name": "VPS",
                "host_online": True,
                "attached_at": now - timedelta(days=10),
                "anomaly_opt_out": False,
            }
        ]
        engine = AlertEngine(self.config, self.storage, NullAIProvider(), metrics=self.metrics, async_dispatch=False)
        detector = AnomalyDetector(
            self.config, self.storage, engine, metrics=self.metrics,
            get_containers_info=lambda: containers, boot_ts=now - timedelta(days=10),
        )
        with patch("monitor.alert_engine.requests.Session.post") as mock_post:
            mock_post.return_value = MagicMock(status_code=200)
            for c in range(3):
                t = now + timedelta(minutes=c * 5)
                self.assertEqual(detector.evaluate_once(now_utc=t, now_mono=100.0 + c * 60), [])
            mock_post.assert_not_called()

    def test_http_volume_drop_correlates_multiple_services_on_same_host(self):
        now = datetime(2026, 12, 29, 15, 0, 0, tzinfo=timezone.utc)
        self._seed_weekday_windows(
            now,
            [1, 4],
            {
                ("BffApp", "bff"): 120,
                ("RabbitApp", "rabbit"): 200,
                ("RepoApp", "repository-clickhouse"): 150,
            },
        )
        containers = [
            {
                "container_id": f"c-{svc}",
                "container_name": f"{svc}-1",
                "service_name": svc,
                "app_name": app,
                "host_name": "VPS",
                "host_online": True,
                "attached_at": now - timedelta(days=10),
                "anomaly_opt_out": False,
            }
            for app, svc in (
                ("BffApp", "bff"),
                ("RabbitApp", "rabbit"),
                ("RepoApp", "repository-clickhouse"),
            )
        ]
        engine = AlertEngine(self.config, self.storage, NullAIProvider(), metrics=self.metrics, async_dispatch=False)
        detector = AnomalyDetector(
            self.config, self.storage, engine, metrics=self.metrics,
            get_containers_info=lambda: containers, boot_ts=now - timedelta(days=10),
        )

        with patch("monitor.alert_engine.requests.Session.post") as mock_post:
            mock_post.return_value = MagicMock(status_code=200)
            # Cycle 1 -> streak=1, no alert yet
            self.assertEqual(detector.evaluate_once(now_utc=now, now_mono=100.0), [])
            # Cycle 2 -> all 3 drop together -> SINGLE correlated WARNING alert!
            res_warn = detector.evaluate_once(now_utc=now + timedelta(minutes=5), now_mono=200.0)
            self.assertEqual(len(res_warn), 1)
            self.assertEqual(res_warn[0]["type"], "http_volume_drop_correlated")
            self.assertEqual(res_warn[0]["level"], "WARNING")
            self.assertIn("3 serviços", res_warn[0]["summary"])
            self.assertIn("bff", res_warn[0]["summary"])
            self.assertIn("rabbit", res_warn[0]["summary"])
            self.assertIn("repository-clickhouse", res_warn[0]["summary"])
            self.assertEqual(mock_post.call_count, 1)
            self.assertEqual(mock_post.call_args.kwargs["json"]["chat_id"], "-100888")

            # Cycles 3 & 4 -> hits severe consecutive=4 -> SINGLE correlated ERROR alert on main channel!
            self.assertEqual(detector.evaluate_once(now_utc=now + timedelta(minutes=10), now_mono=300.0), [])
            res_sev = detector.evaluate_once(now_utc=now + timedelta(minutes=15), now_mono=400.0)
            self.assertEqual(len(res_sev), 1)
            self.assertEqual(res_sev[0]["type"], "http_volume_drop_severe_correlated")
            self.assertEqual(res_sev[0]["level"], "ERROR")
            self.assertEqual(mock_post.call_args.kwargs["json"]["chat_id"], "-100999")

    # ------------------------------------------------------------------
    # Task #226 — requests.Session, Telegram 429 retry & Self-Observability
    # ------------------------------------------------------------------
    def test_session_reuse_telegram_429_retry_and_self_observability_metrics(self):
        provider = CscTrackerAIProvider("http://ai.local/analyze")
        self.assertIsInstance(provider._session, requests.Session)
        provider.close()

        engine = AlertEngine(
            self.config, self.storage, NullAIProvider(), metrics=self.metrics, async_dispatch=False
        )
        self.assertIsInstance(engine._session, requests.Session)

        # extract_telegram_retry_after supports JSON parameters.retry_after and Retry-After header with 30s cap
        resp_json_429 = MagicMock(status_code=429, headers={})
        resp_json_429.json.return_value = {"ok": False, "parameters": {"retry_after": 3}}
        self.assertEqual(extract_telegram_retry_after(resp_json_429), 3.0)

        resp_hdr_429 = MagicMock(status_code=429, headers={"Retry-After": "99"})
        resp_hdr_429.json.side_effect = ValueError("not json")
        self.assertEqual(extract_telegram_retry_after(resp_hdr_429), 30.0)

        # 429 followed by 200 -> retries honoring Retry-After and succeeds with 0 error/drop metrics
        resp_ok = MagicMock(status_code=200)
        with patch.object(engine._session, "post", side_effect=[resp_json_429, resp_ok]) as mock_post, \
             patch("monitor.alert_engine.time.sleep") as mock_sleep:
            ok = engine._send_telegram("hello")
            self.assertTrue(ok)
            self.assertEqual(mock_post.call_count, 2)
            mock_sleep.assert_called_once_with(3.0)

        # 3 consecutive 429s -> records http_429 telegram error + telegram_error alert drop
        with patch.object(engine._session, "post", return_value=resp_json_429), \
             patch("monitor.alert_engine.time.sleep") as mock_sleep:
            ok_fail = engine._send_telegram("hello-fail")
            self.assertFalse(ok_fail)
            self.assertEqual(mock_sleep.call_count, 2)

        # Exhaust semaphore -> queue_full alert drop metric
        async_engine = AlertEngine(
            self.config, self.storage, NullAIProvider(), metrics=self.metrics, async_dispatch=True
        )
        for _ in range(6):
            self.assertTrue(async_engine._dispatch_semaphore.acquire(blocking=False))
        self.assertFalse(async_engine._submit_dispatch("full-test", lambda: None))
        for _ in range(6):
            async_engine._dispatch_semaphore.release()

        # TelegramBot reply 429 retry + 500 error metric
        bot = TelegramBot(self.config, self.storage, NullAIProvider(), metrics=self.metrics)
        self.assertIsInstance(bot._poll_session, requests.Session)
        self.assertIsInstance(bot._reply_session, requests.Session)
        resp_500 = MagicMock(status_code=500)
        with patch.object(bot._reply_session, "post", side_effect=[resp_json_429, resp_ok]) as bot_post, \
             patch.object(bot._stop_event, "wait", return_value=False) as bot_wait:
            bot._send_reply("-100999", "hi")
            self.assertEqual(bot_post.call_count, 2)
            bot_wait.assert_called_once_with(3.0)
        with patch.object(bot._reply_session, "post", return_value=resp_500):
            bot._send_reply("-100999", "hi-500")

        # Flush duration histogram
        self.metrics.record_flush_duration(0.042)

        prom = self.metrics.render_prometheus().decode("utf-8")
        self.assertIn('monitor_telegram_errors_total{operation="send_alert",reason="http_429"} 1.0', prom)
        self.assertIn('monitor_telegram_errors_total{operation="send_reply",reason="http_5xx"} 1.0', prom)
        self.assertIn('monitor_alerts_dropped_total{reason="telegram_error"} 1.0', prom)
        self.assertIn('monitor_alerts_dropped_total{reason="queue_full"} 1.0', prom)
        self.assertIn("monitor_flush_duration_seconds_count 1.0", prom)

        bot.stop()
        engine.close()
        async_engine.close()


if __name__ == "__main__":
    unittest.main()
