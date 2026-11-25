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
        body = metrics_resp.data.decode("utf-8")
        self.assertIn("monitor_logs_total", body)
        self.assertIn("monitor_http_request_duration_seconds", body)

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


if __name__ == "__main__":
    unittest.main()
