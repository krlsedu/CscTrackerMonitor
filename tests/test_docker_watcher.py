from datetime import datetime, timedelta, timezone
import inspect
import json
import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from docker.api.container import ContainerApiMixin

from monitor.ai_provider import NullAIProvider
from monitor.alert_engine import AlertEngine
from monitor.config import MonitorConfig
from monitor.docker_watcher import (
    DockerWatcher,
    is_critical_docker_event,
    resolve_container_service_name,
    should_monitor_container,
)
from monitor.metrics import MonitorMetrics
from monitor.storage import MonitorStorage
from monitor.telegram_bot import TelegramBot


class TestDockerWatcher(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp.name, "monitor.db")
        self.storage = MonitorStorage(self.db_path)
        self.metrics = MonitorMetrics()
        self.config = MonitorConfig(
            db_path=self.db_path,
            telegram_token="tg-token",
            telegram_chat_id="-100999",
            max_backfill_hours=24,
        )
        self.alert_engine = AlertEngine(
            config=self.config,
            storage=self.storage,
            ai_provider=NullAIProvider(),
            metrics=self.metrics,
            async_dispatch=False,
        )
        self.boot_ts = (datetime.now(timezone.utc) - timedelta(minutes=30)).replace(
            microsecond=0
        )

    def tearDown(self):
        self.storage.close()
        self._tmp.cleanup()

    def test_opt_out_self_exclusion_and_service_resolution(self):
        self.assertFalse(
            should_monitor_container(
                container_id="self1234567890",
                container_name="/app",
                labels={},
                self_ids={"self12345678"},
            )
        )
        self.assertFalse(
            should_monitor_container(
                container_id="cid-2",
                container_name="/redis",
                labels={"logmonitor.enabled": "false"},
                self_ids=set(),
            )
        )
        self.assertTrue(
            should_monitor_container(
                container_id="cid-3",
                container_name="/bff-externo-1",
                labels={"com.docker.compose.service": "bff-externo"},
                self_ids=set(),
            )
        )
        self.assertEqual(
            resolve_container_service_name(
                "/csctracker-main-bff-externo-1",
                {"com.docker.compose.service": "bff-externo"},
            ),
            "bff-externo",
        )
        self.assertEqual(
            resolve_container_service_name("/auth-java-2", {}),
            "auth-java",
        )

    @patch("monitor.alert_engine.requests.post")
    def test_backfill_before_boot_updates_sqlite_only_and_post_boot_alerts(self, mock_post):
        mock_post.return_value = MagicMock(status_code=200)
        cfg = MonitorConfig(
            db_path=self.db_path,
            telegram_token="tg-token",
            telegram_chat_id="-100999",
            max_backfill_hours=24,
            error_threshold=1,
        )
        alert_engine = AlertEngine(
            config=cfg,
            storage=self.storage,
            ai_provider=NullAIProvider(),
            metrics=self.metrics,
            async_dispatch=False,
        )
        watcher = DockerWatcher(
            config=cfg,
            storage=self.storage,
            metrics=self.metrics,
            alert_engine=alert_engine,
            docker_client=MagicMock(),
            boot_ts=self.boot_ts,
        )

        # Save previous checkpoint 10 minutes before boot
        cp_dt = self.boot_ts - timedelta(minutes=10)
        cp_ns = int(cp_dt.timestamp() * 1_000_000_000)
        self.storage.update_checkpoint("cid-bff", "bff-1", "CscTrackerBff", cp_ns)
        self.storage.flush()

        since_sec, saved_cp = watcher._resolve_since_and_checkpoint("cid-bff", from_boot=True)
        self.assertEqual(saved_cp, cp_ns)
        self.assertEqual(since_sec, int(cp_dt.timestamp()))

        # Chunk 1: same ts as checkpoint (must be skipped) + pre-boot ERROR (split across chunks!)
        pre_boot_ts = (self.boot_ts - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        post_boot_ts = (self.boot_ts + timedelta(seconds=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        cp_ts_str = cp_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

        pre_err_json = json.dumps(
            {"levelname": "ERROR", "appName": "CscTrackerBff", "message": "Old DB timeout"}
        )
        post_err_json = json.dumps(
            {"levelname": "ERROR", "appName": "CscTrackerBff", "message": "New Redis down"}
        )

        chunk_1 = (
            f"{cp_ts_str} INFO already counted\n"
            f"{pre_boot_ts} {pre_err_json[:30]}"
        ).encode("utf-8")
        chunk_2 = (
            f"{pre_err_json[30:]}\n{post_boot_ts} {post_err_json}\n"
        ).encode("utf-8")

        fake_container = MagicMock()
        fake_container.logs.return_value = [chunk_1, chunk_2]

        watcher.consume_container_stream(
            container=fake_container,
            cid="cid-bff",
            cname="bff-1",
            default_app="bff",
            since_sec=since_sec,
            checkpoint_ns=saved_cp,
        )
        self.storage.flush()

        # Both pre-boot and post-boot ERRORs recorded in SQLite (checkpoint line skipped)
        summary = self.storage.get_status_summary(hours=24)
        self.assertEqual(summary["levels"].get("ERROR"), 2)
        self.assertIsNone(summary["levels"].get("INFO"))

        # Prometheus and Telegram only received the post-boot ERROR (no alert storm)
        prom_out = self.metrics.render_prometheus().decode("utf-8")
        self.assertIn(
            'monitor_logs_total{app="CscTrackerBff",container="bff-1",host="VPS",level="ERROR",service="bff"} 1.0',
            prom_out,
        )
        self.assertEqual(mock_post.call_count, 1)
        self.assertIn("New Redis down", mock_post.call_args.kwargs["json"]["text"])

    @patch("monitor.alert_engine.requests.post")
    def test_docker_events_critical_vs_normal(self, mock_post):
        mock_post.return_value = MagicMock(status_code=200)
        self.assertTrue(is_critical_docker_event("oom", {})[0])
        self.assertTrue(is_critical_docker_event("die", {"exitCode": "137"})[0])
        self.assertFalse(is_critical_docker_event("die", {"exitCode": "0"})[0])
        self.assertTrue(is_critical_docker_event("health_status: unhealthy", {})[0])

        fake_client = MagicMock()
        watcher = DockerWatcher(
            config=self.config,
            storage=self.storage,
            metrics=self.metrics,
            alert_engine=self.alert_engine,
            docker_client=fake_client,
            boot_ts=self.boot_ts,
        )

        ev_ts = int((self.boot_ts + timedelta(seconds=5)).timestamp())
        # Normal stop/die exitCode=0 -> stats/metrics only, no Telegram alert
        watcher.handle_docker_event(
            {
                "Type": "container",
                "Action": "die",
                "time": ev_ts,
                "Actor": {
                    "ID": "cid-ok",
                    "Attributes": {"name": "worker-1", "exitCode": "0"},
                },
            }
        )
        self.assertEqual(mock_post.call_count, 0)

        # OOM event -> stats/metrics AND CRITICAL alert
        watcher.handle_docker_event(
            {
                "Type": "container",
                "Action": "oom",
                "time": ev_ts + 1,
                "Actor": {
                    "ID": "cid-oom",
                    "Attributes": {
                        "name": "bff-1",
                        "com.docker.compose.service": "bff",
                    },
                },
            }
        )
        self.storage.flush()
        self.assertEqual(mock_post.call_count, 1)
        sent = mock_post.call_args.kwargs["json"]["text"]
        self.assertIn("OOMKilled", sent)
        self.assertIn("| svc:bff", sent)

    @patch("monitor.telegram_bot.requests.get")
    @patch("monitor.alert_engine.requests.post")
    def test_without_telegram_token_collects_stats_and_metrics_without_alerts(
        self, mock_post, mock_get
    ):
        cfg = MonitorConfig(
            db_path=self.db_path,
            telegram_token="",
            telegram_chat_id="",
        )
        ai_mock = MagicMock()
        alert_engine = AlertEngine(
            config=cfg,
            storage=self.storage,
            ai_provider=ai_mock,
            metrics=self.metrics,
            async_dispatch=False,
        )
        bot = TelegramBot(config=cfg, storage=self.storage, ai_provider=ai_mock)
        bot.start()
        self.assertIsNone(bot._thread)

        watcher = DockerWatcher(
            config=cfg,
            storage=self.storage,
            metrics=self.metrics,
            alert_engine=alert_engine,
            docker_client=MagicMock(),
            boot_ts=self.boot_ts,
        )

        post_ts = (self.boot_ts + timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        err_line = json.dumps(
            {
                "levelname": "ERROR",
                "appName": "OrdersApi",
                "method": "POST",
                "path": "/orders/99",
                "status": 500,
                "duration": "0.42s",
                "message": "Unhandled error",
            }
        )
        fake_container = MagicMock()
        fake_container.logs.return_value = [
            f"{post_ts} {err_line}\n".encode("utf-8")
        ]

        watcher.consume_container_stream(
            container=fake_container,
            cid="cid-orders",
            cname="orders-1",
            default_app="orders",
            since_sec=int(self.boot_ts.timestamp()),
            checkpoint_ns=0,
        )
        watcher.handle_docker_event(
            {
                "Type": "container",
                "Action": "oom",
                "time": int((self.boot_ts + timedelta(seconds=6)).timestamp()),
                "Actor": {
                    "ID": "cid-orders",
                    "Attributes": {"name": "orders-1"},
                },
            }
        )
        self.storage.flush()

        summary = self.storage.get_status_summary(hours=24)
        self.assertEqual(summary["levels"].get("ERROR"), 1)
        self.assertEqual(len(self.storage.get_top_errors(hours=24)), 2)
        self.assertEqual(len(self.storage.get_slowest_endpoints(hours=24)), 1)
        self.assertEqual(summary["docker_events"][0]["event_type"], "oom")

        prom = self.metrics.render_prometheus().decode("utf-8")
        self.assertIn("monitor_logs_total", prom)
        self.assertIn("monitor_http_requests_total", prom)
        self.assertIn("monitor_docker_events_total", prom)

        self.assertEqual(mock_post.call_count, 0)
        self.assertEqual(mock_get.call_count, 0)
        ai_mock.triage_error.assert_not_called()

    def test_container_logs_kwargs_match_docker_sdk_signature(self):
        watcher = DockerWatcher(
            config=self.config,
            storage=self.storage,
            metrics=self.metrics,
            alert_engine=self.alert_engine,
            docker_client=MagicMock(),
            boot_ts=self.boot_ts,
        )
        fake_container = MagicMock()
        fake_container.logs.return_value = []
        watcher.consume_container_stream(
            container=fake_container,
            cid="cid-sig",
            cname="sig-1",
            default_app="sig",
            since_sec=100,
            checkpoint_ns=0,
        )
        fake_container.logs.assert_called_once()
        called_kwargs = fake_container.logs.call_args.kwargs
        self.assertNotIn("demux", called_kwargs)
        valid_params = set(inspect.signature(ContainerApiMixin.logs).parameters.keys())
        self.assertTrue(set(called_kwargs.keys()).issubset(valid_params))

    @patch("monitor.docker_watcher.docker.DockerClient")
    def test_docker_client_uses_configured_max_pool_size(self, mock_docker_cls):
        cfg = MonitorConfig(
            db_path=self.db_path,
            docker_max_pool_size=64,
            remote_docker_timeout=15,
        )
        watcher = DockerWatcher(
            config=cfg,
            storage=self.storage,
            metrics=self.metrics,
            alert_engine=self.alert_engine,
            host_name="Vigilante",
            docker_url="tcp://100.70.132.77:7007",
            is_local=False,
        )
        watcher._get_client()
        mock_docker_cls.assert_called_once_with(
            base_url="tcp://100.70.132.77:7007",
            max_pool_size=64,
            timeout=15,
        )

    @patch("monitor.docker_watcher.threading.Thread")
    def test_attach_container_parses_watch_http_label(self, mock_thread_cls):
        mock_thread_cls.return_value = MagicMock()
        watcher = DockerWatcher(
            config=self.config,
            storage=self.storage,
            metrics=self.metrics,
            alert_engine=self.alert_engine,
            docker_client=MagicMock(),
            boot_ts=self.boot_ts,
        )

        cases = [
            ("cid-default", "svc-default-1", {}, True),
            ("cid-true", "svc-true-1", {"logmonitor.watch_http": "true"}, True),
            ("cid-false", "svc-false-1", {"logmonitor.watch_http": "false"}, False),
            ("cid-zero", "svc-zero-1", {"logmonitor.watch_http": "0"}, False),
            ("cid-no", "svc-no-1", {"logmonitor.watch_http": "NO"}, False),
            ("cid-off", "svc-off-1", {"logmonitor.watch_http": "off"}, False),
        ]
        for cid, cname, labels, expected in cases:
            fake_container = MagicMock()
            fake_container.id = cid
            fake_container.name = f"/{cname}"
            fake_container.labels = labels
            fake_container.attrs = {"Name": f"/{cname}", "Config": {"Labels": labels}}
            watcher._attach_container(fake_container, from_boot=False)

        meta_by_id = {c["container_id"]: c for c in watcher.get_monitored_containers_info()}
        for cid, _, _, expected in cases:
            self.assertEqual(meta_by_id[cid]["watch_http"], expected, msg=f"Failed for {cid}")


if __name__ == "__main__":
    unittest.main()
