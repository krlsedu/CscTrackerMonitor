from datetime import datetime, timedelta, timezone
import gzip
import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from csctracker_py_core.starter import Starter

import app as app_module
from monitor.config import MonitorConfig
from monitor.parser import HttpMetric


class TestAppStarter(unittest.TestCase):
    def test_starter_generates_flask_app_and_exposes_health_and_metrics(self):
        self.assertIsInstance(app_module.starter, Starter)
        self.assertIs(app_module.app, app_module.starter.get_app())

        app_module.monitor_metrics.record_log("TestApp", "test-1", "INFO")
        app_module.monitor_metrics.record_http(
            "TestApp", HttpMetric("GET", "/ping", 200, 0.05)
        )

        client = app_module.app.test_client()
        health_resp = client.get("/health")
        self.assertEqual(health_resp.status_code, 200)
        self.assertEqual(
            health_resp.get_json(),
            {"status": "UP", "monitored_containers": 0},
        )

        metrics_resp = client.get("/metrics")
        self.assertEqual(metrics_resp.status_code, 200)
        self.assertNotIn("Content-Encoding", metrics_resp.headers)
        body = metrics_resp.data.decode("utf-8")
        self.assertIn("monitor_logs_total", body)
        self.assertIn("monitor_http_request_duration_seconds", body)

        gz_resp = client.get("/metrics", headers={"Accept-Encoding": "gzip, deflate"})
        self.assertEqual(gz_resp.status_code, 200)
        self.assertEqual(gz_resp.headers.get("Content-Encoding"), "gzip")
        gz_body = gzip.decompress(gz_resp.data).decode("utf-8")
        self.assertIn("monitor_logs_total", gz_body)
        self.assertLess(len(gz_resp.data), len(metrics_resp.data))

    def test_start_background_services_registers_shutdown_hook(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = MonitorConfig(db_path=os.path.join(tmpdir, "monitor.db"))
            fake_docker = MagicMock()
            fake_docker.containers.list.return_value = []
            fake_docker.events.return_value = iter([])

            with patch.object(app_module.TelegramBot, "start") as mock_bot_start:
                runtime = app_module.start_background_services(
                    config=cfg, docker_client=fake_docker
                )
                try:
                    self.assertTrue(runtime["started"])
                    mock_bot_start.assert_called_once()
                    hooks = app_module.starter.get_graceful_shutdown()._shutdown_hooks
                    self.assertGreaterEqual(len(hooks), 1)
                finally:
                    app_module.starter.get_graceful_shutdown().wait_for_drain(
                        timeout=2, exit_process=False
                    )
                    self.assertFalse(runtime["started"])

    def test_stats_endpoint_returns_sqlite_summary(self):
        client = app_module.app.test_client()

        # Before background services start, /stats still returns 200 with empty stats
        empty_resp = client.get("/stats")
        self.assertEqual(empty_resp.status_code, 200)
        empty_data = empty_resp.get_json()
        self.assertEqual(empty_data["status"], "UP")
        self.assertEqual(empty_data["top_errors"], [])
        self.assertEqual(empty_data["slowest_endpoints"], [])

        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = MonitorConfig(db_path=os.path.join(tmpdir, "monitor.db"))
            fake_docker = MagicMock()
            fake_docker.containers.list.return_value = []
            fake_docker.events.return_value = iter([])

            with patch.object(app_module.TelegramBot, "start"):
                runtime = app_module.start_background_services(
                    config=cfg, docker_client=fake_docker
                )
                try:
                    storage = runtime["storage"]
                    now = datetime.now(timezone.utc)
                    storage.record_log(
                        now, "Bff", "bff-1", "ERROR", service_name="bff"
                    )
                    storage.record_log(
                        now,
                        "Bff",
                        "bff-externo-1",
                        "ERROR",
                        service_name="bff-externo",
                    )
                    storage.record_http(
                        now,
                        "Bff",
                        HttpMetric("GET", "/orders/:id", 500, 0.85),
                        service_name="bff",
                    )
                    storage.record_http(
                        now,
                        "Bff",
                        HttpMetric("GET", "/public/ping", 200, 0.15),
                        service_name="bff-externo",
                    )
                    storage.record_http(
                        now,
                        "Bff",
                        HttpMetric("GET", "/public/bad", 404, 0.01),
                        service_name="bff-externo",
                    )
                    storage.record_error(
                        "fp:stat123",
                        "Bff",
                        "ERROR",
                        now,
                        "DB timeout",
                        service_name="bff",
                    )
                    storage.record_error(
                        "fp:stat456",
                        "Bff",
                        "ERROR",
                        now,
                        "Proxy timeout",
                        service_name="bff-externo",
                    )

                    resp = client.get(
                        "/stats?hours=24&app=Bff&service=bff-externo&limit=5"
                    )
                    self.assertEqual(resp.status_code, 200)
                    payload = resp.get_json()
                    self.assertEqual(payload["hours"], 24)
                    self.assertEqual(payload["app_filter"], "Bff")
                    self.assertEqual(payload["service_filter"], "bff-externo")
                    self.assertEqual(payload["summary"]["levels"].get("ERROR"), 2)
                    self.assertEqual(len(payload["top_errors"]), 1)
                    self.assertEqual(
                        payload["top_errors"][0]["fingerprint"], "fp:stat456"
                    )
                    self.assertEqual(
                        payload["top_errors"][0]["service_name"], "bff-externo"
                    )
                    self.assertEqual(len(payload["slowest_endpoints"]), 2)
                    self.assertEqual(
                        payload["slowest_endpoints"][0]["service_name"], "bff-externo"
                    )
                    self.assertAlmostEqual(
                        payload["slowest_endpoints"][0]["avg_seconds"], 0.15
                    )
                    self.assertEqual(
                        payload["http_status_summary"]["err_4xx"], 1
                    )
                    self.assertEqual(
                        payload["http_error_endpoints"][0]["path"], "/public/bad"
                    )
                    self.assertEqual(payload["active_rules"], [])
                finally:
                    app_module.starter.get_graceful_shutdown().wait_for_drain(
                        timeout=2, exit_process=False
                    )

    def test_stats_endpoint_supports_minutes_and_fractional_hours_and_window_count(self):
        client = app_module.app.test_client()
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = MonitorConfig(db_path=os.path.join(tmpdir, "monitor.db"))
            fake_docker = MagicMock()
            fake_docker.containers.list.return_value = []
            fake_docker.events.return_value = iter([])

            with patch.object(app_module.TelegramBot, "start"):
                runtime = app_module.start_background_services(
                    config=cfg, docker_client=fake_docker
                )
                try:
                    storage = runtime["storage"]
                    now = datetime.now(timezone.utc)
                    old_90m = now - timedelta(minutes=90)
                    recent_5m = now - timedelta(minutes=5)

                    # Old traffic & errors (90m ago)
                    storage.record_http(
                        old_90m, "RepoApp", HttpMetric("GET", "/old-fail", 500, 0.9), service_name="repo"
                    )
                    for _ in range(5):
                        storage.record_error(
                            "fp:win_old", "RepoApp", "ERROR", old_90m, "Old DB error", service_name="repo"
                        )

                    # Recent traffic & errors (5m ago)
                    storage.record_http(
                        recent_5m, "RepoApp", HttpMetric("GET", "/ok", 200, 0.05), service_name="repo"
                    )
                    for _ in range(2):
                        storage.record_error(
                            "fp:win_old", "RepoApp", "ERROR", recent_5m, "Old DB error", service_name="repo"
                        )
                    for _ in range(3):
                        storage.record_error(
                            "fp:win_new", "RepoApp", "ERROR", recent_5m, "Fresh error", service_name="repo"
                        )

                    # Query via minutes=20 -> only recent 5m traffic & windowed error counts
                    r_min = client.get("/stats?minutes=20&service=repo")
                    self.assertEqual(r_min.status_code, 200)
                    p_min = r_min.get_json()
                    self.assertEqual(p_min["window_minutes"], 20)
                    self.assertEqual(p_min["summary"]["window_minutes"], 20)
                    self.assertEqual(p_min["http_status_summary"]["total_requests"], 1)
                    self.assertEqual(p_min["http_status_summary"]["err_5xx"], 0)
                    self.assertEqual(p_min["http_error_endpoints"], [])
                    self.assertEqual(
                        [e["fingerprint"] for e in p_min["top_errors"]],
                        ["fp:win_new", "fp:win_old"],
                    )
                    self.assertEqual(p_min["top_errors"][0]["window_count"], 3)
                    self.assertEqual(p_min["top_errors"][0]["count"], 3)
                    self.assertEqual(p_min["top_errors"][1]["window_count"], 2)
                    self.assertEqual(p_min["top_errors"][1]["count"], 7)

                    # Query via fractional hours=0.5 (30 min)
                    r_frac = client.get("/stats?hours=0.5&service=repo")
                    self.assertEqual(r_frac.status_code, 200)
                    p_frac = r_frac.get_json()
                    self.assertEqual(p_frac["window_minutes"], 30)
                    self.assertEqual(p_frac["hours"], 0.5)
                    self.assertEqual(p_frac["http_status_summary"]["total_requests"], 1)
                    self.assertEqual(p_frac["http_status_summary"]["err_5xx"], 0)

                    # minutes takes precedence over hours
                    r_prec = client.get("/stats?minutes=15&hours=24&service=repo")
                    self.assertEqual(r_prec.status_code, 200)
                    self.assertEqual(r_prec.get_json()["window_minutes"], 15)

                    # Integer hours=24 remains fully backward-compatible
                    r_24h = client.get("/stats?hours=24&service=repo")
                    self.assertEqual(r_24h.status_code, 200)
                    p_24h = r_24h.get_json()
                    self.assertEqual(p_24h["hours"], 24)
                    self.assertEqual(p_24h["window_minutes"], 1440)
                    self.assertEqual(p_24h["http_status_summary"]["total_requests"], 2)
                    self.assertEqual(p_24h["http_status_summary"]["err_5xx"], 1)
                    self.assertEqual(p_24h["top_errors"][0]["fingerprint"], "fp:win_old")
                    self.assertEqual(p_24h["top_errors"][0]["window_count"], 7)

                    # Invalid / non-finite values fall back cleanly to 24h (1440m)
                    for bad_q in ("hours=abc", "hours=nan", "hours=inf"):
                        r_bad = client.get(f"/stats?{bad_q}")
                        self.assertEqual(r_bad.status_code, 200)
                        self.assertEqual(r_bad.get_json()["hours"], 24)
                        self.assertEqual(r_bad.get_json()["window_minutes"], 1440)
                finally:
                    app_module.starter.get_graceful_shutdown().wait_for_drain(
                        timeout=2, exit_process=False
                    )


if __name__ == "__main__":
    unittest.main()
