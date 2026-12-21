from datetime import datetime, timedelta, timezone
import gzip
import json
import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from csctracker_py_core.starter import Starter
import docker.errors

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

    def test_events_endpoint_filters_window_host_container_action_and_limit(self):
        client = app_module.app.test_client()

        empty_resp = client.get("/events")
        self.assertEqual(empty_resp.status_code, 200)
        self.assertEqual(empty_resp.get_json()["events"], [])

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
                    storage.record_docker_event(
                        ts=now - timedelta(minutes=120),
                        app_name="Vigilante",
                        container_name="vigilante-1",
                        event_type="die",
                        exit_code="137",
                        details="Old die",
                        service_name="vigilante",
                        host_name="Vigilante",
                    )
                    storage.record_docker_event(
                        ts=now - timedelta(minutes=10),
                        app_name="Vigilante",
                        container_name="vigilante-1",
                        event_type="oom",
                        exit_code="",
                        details="OOMKilled",
                        service_name="vigilante",
                        host_name="Vigilante",
                    )
                    storage.record_docker_event(
                        ts=now - timedelta(minutes=5),
                        app_name="Vigilante",
                        container_name="vigilante-1",
                        event_type="die",
                        exit_code="137",
                        details="Exit 137",
                        service_name="vigilante",
                        host_name="Vigilante",
                    )
                    storage.record_docker_event(
                        ts=now - timedelta(minutes=3),
                        app_name="Bff",
                        container_name="bff-1",
                        event_type="restart",
                        exit_code="0",
                        details="Restarted",
                        service_name="bff",
                        host_name="VPS",
                    )

                    r1 = client.get(
                        "/events?minutes=30&host=vigilante&container=vigilante-1&action=oom,die&limit=10"
                    )
                    self.assertEqual(r1.status_code, 200)
                    p1 = r1.get_json()
                    self.assertEqual(p1["window_minutes"], 30)
                    self.assertEqual(p1["count"], 2)
                    self.assertEqual(
                        [e["event_type"] for e in p1["events"]],
                        ["die", "oom"],
                    )
                    self.assertEqual(p1["events"][0]["exit_code"], "137")

                    r2 = client.get("/events?hours=24&event_type=restart&host=VPS")
                    self.assertEqual(r2.status_code, 200)
                    p2 = r2.get_json()
                    self.assertEqual(p2["count"], 1)
                    self.assertEqual(p2["events"][0]["service_name"], "bff")

                    r_lim = client.get("/events?hours=24&limit=1")
                    self.assertEqual(r_lim.status_code, 200)
                    self.assertEqual(r_lim.get_json()["count"], 1)
                finally:
                    app_module.starter.get_graceful_shutdown().wait_for_drain(
                        timeout=2, exit_process=False
                    )

    def test_errors_endpoint_filters_level_host_service_and_recent_anomalies(self):
        client = app_module.app.test_client()

        empty_resp = client.get("/errors")
        self.assertEqual(empty_resp.status_code, 200)
        self.assertEqual(empty_resp.get_json()["errors"], [])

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
                    storage.record_error(
                        "fp:crit1", "Vigilante", "CRITICAL", now - timedelta(minutes=2),
                        "OOMKilled container", service_name="vigilante", host_name="Vigilante",
                    )
                    storage.record_error(
                        "fp:err1", "Vigilante", "ERROR", now - timedelta(minutes=2),
                        "RTSP timeout", service_name="vigilante", host_name="Vigilante",
                    )
                    storage.record_error(
                        "fp:warn1", "Bff", "WARNING", now - timedelta(minutes=2),
                        "Slow upstream", service_name="bff", host_name="VPS",
                    )

                    detector = runtime["anomaly_detector"]
                    with patch.object(
                        detector,
                        "get_recent_anomalies",
                        return_value=[
                            {
                                "host_name": "Vigilante",
                                "app_name": "Vigilante",
                                "service_name": "vigilante",
                                "anomaly_type": "crash_loop",
                            },
                            {
                                "host_name": "VPS",
                                "app_name": "Bff",
                                "service_name": "bff",
                                "anomaly_type": "http_latency",
                            },
                        ],
                    ):
                        r_crit = client.get(
                            "/errors?minutes=30&host=Vigilante&service=vigilante&level=CRITICAL"
                        )
                        self.assertEqual(r_crit.status_code, 200)
                        p_crit = r_crit.get_json()
                        self.assertEqual(p_crit["count"], 1)
                        self.assertEqual(p_crit["errors"][0]["fingerprint"], "fp:crit1")
                        self.assertEqual(p_crit["errors"][0]["window_count"], 1)
                        self.assertEqual(len(p_crit["recent_anomalies"]), 1)
                        self.assertEqual(
                            p_crit["recent_anomalies"][0]["anomaly_type"], "crash_loop"
                        )

                        r_multi = client.get("/errors?minutes=30&level=ERROR,WARNING&limit=10")
                        self.assertEqual(r_multi.status_code, 200)
                        fps = {e["fingerprint"] for e in r_multi.get_json()["errors"]}
                        self.assertEqual(fps, {"fp:err1", "fp:warn1"})
                finally:
                    app_module.starter.get_graceful_shutdown().wait_for_drain(
                        timeout=2, exit_process=False
                    )

    def test_inspect_container_endpoint_sanitizes_secrets_and_handles_multihost(self):
        client = app_module.app.test_client()

        unavail = client.get("/containers/vigilante/inspect")
        self.assertEqual(unavail.status_code, 503)

        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = MonitorConfig(
                db_path=os.path.join(tmpdir, "monitor.db"),
                host_name="VPS",
                remote_hosts=(("Vigilante", "tcp://127.0.0.1:2375"),),
            )
            fake_vps = MagicMock()
            fake_vps.containers.list.return_value = []
            fake_vps.events.return_value = iter([])

            fake_vigilante = MagicMock()
            fake_vigilante.containers.list.return_value = []
            fake_vigilante.events.return_value = iter([])

            raw_attrs = {
                "Id": "abcdef1234567890abcdef1234567890",
                "Name": "/vigilante",
                "Created": "2026-12-20T10:00:00Z",
                "Image": "sha256:1111",
                "RestartCount": 3,
                "Config": {
                    "Image": "example/vigilante:1.0.0",
                    "Env": [
                        "DB_PASSWORD=supersecret_db_pwd",
                        "API_TOKEN=tok_very_secret_value",
                        "LOG_LEVEL=INFO",
                    ],
                    "Labels": {
                        "com.docker.compose.service": "vigilante",
                        "custom.secret_token": "should_never_leak_label",
                    },
                },
                "State": {
                    "Status": "exited",
                    "Running": False,
                    "Paused": False,
                    "Restarting": False,
                    "OOMKilled": True,
                    "Dead": False,
                    "Pid": 0,
                    "ExitCode": 137,
                    "Error": "Killed with Bearer secret_bearer_xyz",
                    "StartedAt": "2026-12-20T10:00:01Z",
                    "FinishedAt": "2026-12-20T12:00:00Z",
                    "Health": {
                        "Status": "unhealthy",
                        "FailingStreak": 2,
                        "Log": [
                            {
                                "Start": "2026-12-20T11:59:00Z",
                                "End": "2026-12-20T11:59:01Z",
                                "ExitCode": 1,
                                "Output": "auth failed token=health_secret_999",
                            }
                        ],
                    },
                },
                "HostConfig": {
                    "Memory": 4294967296,
                    "MemoryReservation": 0,
                    "MemorySwap": 4294967296,
                    "NanoCpus": 2000000000,
                    "CpuQuota": 0,
                    "CpuPeriod": 0,
                    "CpuShares": 1024,
                    "RestartPolicy": {"Name": "unless-stopped", "MaximumRetryCount": 0},
                    "NetworkMode": "bridge",
                },
                "Mounts": [
                    {
                        "Type": "bind",
                        "Source": "/data/snapshots",
                        "Destination": "/app/snapshots",
                        "Mode": "ro",
                        "RW": False,
                    }
                ],
                "NetworkSettings": {
                    "Networks": {
                        "app_net": {"IPAddress": "172.18.0.5", "Aliases": ["vigilante"]}
                    }
                },
            }

            fake_container = MagicMock()
            fake_container.attrs = raw_attrs

            def _vps_get(ref):
                if ref == "shared-name":
                    return fake_container
                raise docker.errors.NotFound("not found")

            def _vig_get(ref):
                if ref in {"vigilante", "shared-name"}:
                    return fake_container
                raise docker.errors.NotFound("not found")

            fake_vps.containers.get.side_effect = _vps_get
            fake_vigilante.containers.get.side_effect = _vig_get

            with patch.object(app_module.TelegramBot, "start"):
                runtime = app_module.start_background_services(
                    config=cfg, docker_client=fake_vps
                )
                try:
                    # Inject fake remote client on second watcher
                    runtime["watcher"].watchers[1]._external_client = fake_vigilante
                    runtime["watcher"].watchers[1]._client = fake_vigilante

                    r_ok = client.get("/containers/vigilante/inspect")
                    self.assertEqual(r_ok.status_code, 200)
                    payload = r_ok.get_json()
                    c = payload["container"]
                    self.assertEqual(c["host_name"], "Vigilante")
                    self.assertEqual(c["id"], "abcdef123456")
                    self.assertEqual(c["restart_count"], 3)
                    self.assertTrue(c["state"]["oom_killed"])
                    self.assertEqual(c["state"]["exit_code"], 137)
                    self.assertEqual(c["state"]["health"]["status"], "unhealthy")
                    self.assertEqual(c["host_config"]["memory"], 4294967296)
                    self.assertEqual(
                        c["env_keys"], ["API_TOKEN", "DB_PASSWORD", "LOG_LEVEL"]
                    )
                    self.assertEqual(c["labels"]["custom.secret_token"], "[REDACTED]")
                    self.assertEqual(c["labels"]["com.docker.compose.service"], "vigilante")

                    dumped = json.dumps(payload)
                    for secret in (
                        "supersecret_db_pwd",
                        "tok_very_secret_value",
                        "should_never_leak_label",
                        "secret_bearer_xyz",
                        "health_secret_999",
                    ):
                        self.assertNotIn(secret, dumped)

                    # Ambiguous across multiple hosts without ?host= -> 409
                    r_conflict = client.get("/containers/shared-name/inspect")
                    self.assertEqual(r_conflict.status_code, 409)

                    # Disambiguated with ?host=VPS -> 200
                    r_disamb = client.get("/containers/shared-name/inspect?host=VPS")
                    self.assertEqual(r_disamb.status_code, 200)
                    self.assertEqual(r_disamb.get_json()["container"]["host_name"], "VPS")

                    # Unknown container / host -> 404
                    self.assertEqual(
                        client.get("/containers/does-not-exist/inspect").status_code, 404
                    )
                    self.assertEqual(
                        client.get("/containers/vigilante/inspect?host=Unknown").status_code,
                        404,
                    )
                finally:
                    app_module.starter.get_graceful_shutdown().wait_for_drain(
                        timeout=2, exit_process=False
                    )


if __name__ == "__main__":
    unittest.main()
