import json
import unittest

from monitor.parser import (
    MultilineBuffer,
    compute_fingerprint,
    guess_log_level,
    normalize_http_path,
    parse_docker_timestamp,
    parse_duration_seconds,
    parse_log_line,
    sanitize_sensitive_data,
)


class TestParser(unittest.TestCase):
    def test_python_and_java_structured_json_and_http_metrics(self):
        py_line = (
            "2026-11-25T12:10:48.123456789Z "
            + json.dumps(
                {
                    "levelname": "INFO",
                    "name": "interceptor.log_request:67",
                    "appName": "CscTrackerBff",
                    "method": "GET",
                    "path": "/users/42/orders/550e8400-e29b-41d4-a716-446655440000?full=1",
                    "status": 200,
                    "duration": "0.15s",
                }
            )
        )
        ev_py, is_json_py = parse_log_line(py_line, "bff-externo", "bff-externo-1")
        self.assertTrue(is_json_py)
        self.assertEqual(ev_py.level, "INFO")
        self.assertEqual(ev_py.app_name, "CscTrackerBff")
        self.assertEqual(ev_py.service_name, "bff-externo")
        self.assertIsNotNone(ev_py.http_metric)
        self.assertEqual(ev_py.http_metric.method, "GET")
        self.assertEqual(ev_py.http_metric.path, "/users/:id/orders/:uuid")
        self.assertEqual(ev_py.http_metric.status, 200)
        self.assertAlmostEqual(ev_py.http_metric.duration_seconds, 0.15)

        java_line = (
            "2026-11-25T12:10:48.500000000Z "
            + json.dumps(
                {
                    "method": "POST",
                    "path": "/backend/usage-info/abcdef1234567890",
                    "status": 500,
                    "duration": "320ms",
                    "type": "ERROR",
                    "appName": "CscTrackerBff",
                    "message": "NullPointerException",
                }
            )
        )
        ev_java, is_json_java = parse_log_line(java_line, "bff", "bff-1")
        self.assertTrue(is_json_java)
        self.assertEqual(ev_java.level, "ERROR")
        self.assertEqual(ev_java.app_name, "CscTrackerBff")
        self.assertEqual(ev_java.http_metric.path, "/backend/usage-info/:hex")
        self.assertAlmostEqual(ev_java.http_metric.duration_seconds, 0.32)

        generic_line = json.dumps({"severity": "FATAL", "msg": "Disk full"})
        ev_gen, is_json_gen = parse_log_line(generic_line, "clickhouse", "clickhouse")
        self.assertTrue(is_json_gen)
        self.assertEqual(ev_gen.level, "CRITICAL")
        self.assertEqual(ev_gen.app_name, "clickhouse")

    def test_guess_log_level_and_avoid_false_positive_json_200(self):
        self.assertEqual(
            guess_log_level("2026/11/25 12:00:00 [error] 1#1: *5 connect() failed"),
            "ERROR",
        )
        self.assertEqual(
            guess_log_level("2026-11-25 12:00:00.000 UTC [1] FATAL: password auth failed"),
            "CRITICAL",
        )
        self.assertEqual(
            guess_log_level("<Error> Access: Failed to connect to keeper"),
            "ERROR",
        )
        self.assertEqual(
            guess_log_level("level=warn msg=slow query"),
            "WARNING",
        )
        # Valid JSON with status 200 and word "error" in payload should stay INFO
        ok_json = json.dumps(
            {
                "status": 200,
                "path": "/api/check",
                "response": '{"has_error": false, "error_count": 0}',
            }
        )
        ev, is_json = parse_log_line(ok_json, "nginx", "nginx")
        self.assertTrue(is_json)
        self.assertEqual(ev.level, "INFO")

    def test_multiline_buffer_groups_stacktrace_and_flushes_on_timeout(self):
        buf = MultilineBuffer(timeout_ms=200)
        lines = [
            "2026-11-25T12:00:00Z ERROR com.app.Main: Failed to process job",
            "2026-11-25T12:00:00Z java.lang.RuntimeException: boom",
            "2026-11-25T12:00:00Z \tat com.app.Service.run(Service.java:42)",
            "2026-11-25T12:00:00Z Caused by: java.io.IOException: broken pipe",
        ]
        for idx, line in enumerate(lines):
            ev, is_json = parse_log_line(line, "auth-java", "auth-java-1")
            out = buf.feed("cid-1", ev, is_json, now_mono=100.0 + idx * 0.01)
            self.assertEqual(out, [])

        # Before timeout: nothing emitted yet
        self.assertEqual(buf.flush_expired(now_mono=100.1), [])
        # After timeout: single consolidated event with all 4 lines
        flushed = buf.flush_expired(now_mono=100.5)
        self.assertEqual(len(flushed), 1)
        self.assertEqual(flushed[0].level, "ERROR")
        self.assertIn("Caused by: java.io.IOException", flushed[0].message)
        self.assertIn("Service.java:42", flushed[0].message)

    def test_timestamp_duration_path_dlp_and_fingerprint(self):
        dt, ts_ns, clean = parse_docker_timestamp("2026-11-25T12:10:48.123456789Z hello")
        self.assertEqual(dt.year, 2026)
        self.assertTrue(str(ts_ns).endswith("123456789"))
        self.assertEqual(clean, "hello")

        self.assertAlmostEqual(parse_duration_seconds("150ms"), 0.15)
        self.assertAlmostEqual(parse_duration_seconds("1.5m"), 90.0)
        self.assertEqual(normalize_http_path("/a/123/b/550e8400-e29b-41d4-a716-446655440000?x=1"), "/a/:id/b/:uuid")

        raw = (
            "https://user:pass123@db.host/db "
            "https://api.telegram.org/bot999:ABC-SECRET/sendMessage "
            "Authorization: Bearer tok-secret-999 "
            "AIzaSyDummyKey12345678901234567890 sk-proj-secretkey123456"
        )
        clean_dlp = sanitize_sensitive_data(raw)
        for secret in ("pass123", "999:ABC-SECRET", "tok-secret-999", "AIzaSyDummyKey", "sk-proj-secretkey"):
            self.assertNotIn(secret, clean_dlp)

        fp1 = compute_fingerprint("2026-11-25T10:00:00Z Failed id=10 ip=10.0.0.1")
        fp2 = compute_fingerprint("2026-11-25T11:00:00Z Failed id=99 ip=192.168.1.5")
        self.assertTrue(fp1.startswith("fp:"))
        self.assertEqual(fp1, fp2)

    def test_http_aliases_plain_text_access_logs_and_5xx_promotion_flag(self):
        # JSON aliases + explicit INFO level with status 500
        info_500 = json.dumps(
            {
                "levelname": "INFO",
                "appName": "CscTrackerBff",
                "httpMethod": "POST",
                "uri": "/orders/99/pay?confirm=1",
                "statusCode": 502,
                "response_time_ms": 420,
            }
        )
        ev_default, _ = parse_log_line(info_500, "bff", "bff-1", http_5xx_as_error=False)
        self.assertEqual(ev_default.level, "INFO")
        self.assertIsNotNone(ev_default.http_metric)
        self.assertEqual(ev_default.http_metric.status, 502)
        self.assertEqual(ev_default.http_metric.path, "/orders/:id/pay")
        self.assertAlmostEqual(ev_default.http_metric.duration_seconds, 0.42)

        ev_promoted, _ = parse_log_line(info_500, "bff", "bff-1", http_5xx_as_error=True)
        self.assertEqual(ev_promoted.level, "ERROR")

        # Plain-text Nginx / Uvicorn / Werkzeug access logs
        nginx_line = '172.18.0.1 - - [25/Nov/2026:12:00:00 +0000] "GET /api/items/42 HTTP/1.1" 404 153 "-" "curl/8.0" request_time=0.012'
        ev_nginx, is_json_nx = parse_log_line(nginx_line, "nginx", "nginx-1", http_5xx_as_error=True)
        self.assertFalse(is_json_nx)
        self.assertEqual(ev_nginx.level, "INFO")
        self.assertIsNotNone(ev_nginx.http_metric)
        self.assertEqual(ev_nginx.http_metric.method, "GET")
        self.assertEqual(ev_nginx.http_metric.path, "/api/items/:id")
        self.assertEqual(ev_nginx.http_metric.status, 404)
        self.assertAlmostEqual(ev_nginx.http_metric.duration_seconds, 0.012)

        uvicorn_500 = 'INFO:     127.0.0.1:54321 - "POST /analyze HTTP/1.1" 500 Internal Server Error'
        ev_uv, _ = parse_log_line(uvicorn_500, "ai-processor", "ai-1", http_5xx_as_error=True)
        self.assertEqual(ev_uv.level, "ERROR")
        self.assertEqual(ev_uv.http_metric.status, 500)

    def test_fingerprint_v2_precision_and_short_hex_path_normalization(self):
        self.assertEqual(normalize_http_path("/jobs/a1b2c3d4/run"), "/jobs/:hex/run")
        self.assertEqual(normalize_http_path("/api/feedback/orders"), "/api/feedback/orders")
        self.assertEqual(normalize_http_path("/deadbeef/check"), "/deadbeef/check")

        # Variable execution data (durations, sizes, emails, query strings, IPv6, short hex) groups together
        fp_http_1 = compute_fingerprint(
            "POST /orders/123?tab=1 -> 500 (1.42s)\nUser a1@test.com hex ab12cd34 from 2001:db8::1 used 512MB (85%)"
        )
        fp_http_2 = compute_fingerprint(
            "POST /orders/987?tab=9 -> 500 (5012ms)\nUser b2@other.org hex ef56ab78 from fe80::1 used 1.2GB (91%)"
        )
        self.assertEqual(fp_http_1, fp_http_2)

        # Distinct HTTP statuses or distinct messages MUST produce distinct fingerprints
        fp_http_502 = compute_fingerprint(
            "POST /orders/987?tab=9 -> 502 (5012ms)\nUser b2@other.org hex ef56ab78 from fe80::1 used 1.2GB (91%)"
        )
        fp_http_get = compute_fingerprint(
            "GET /orders/987?tab=9 -> 500 (5012ms)\nUser b2@other.org hex ef56ab78 from fe80::1 used 1.2GB (91%)"
        )
        self.assertNotEqual(fp_http_1, fp_http_502)
        self.assertNotEqual(fp_http_1, fp_http_get)

        # Multiline Python traceback isolates header + root frame + final exception
        py_tb_1 = (
            "ERROR worker: Job failed for req ab12cd34 in 210ms\n"
            "Traceback (most recent call last):\n"
            '  File "/app/mid.py", line 10, in wrapper\n'
            "    return fn(payload={'id': 11})\n"
            '  File "/app/repo.py", line 88, in save\n'
            "    conn.execute(sql)\n"
            "TimeoutError: DB lock on row 44 after 2.1s"
        )
        py_tb_2 = (
            "ERROR worker: Job failed for req ff99ee11 in 950ms\n"
            "Traceback (most recent call last):\n"
            '  File "/app/mid.py", line 10, in wrapper\n'
            "    return fn(payload={'id': 99})\n"
            '  File "/app/repo.py", line 88, in save\n'
            "    conn.execute(sql)\n"
            "TimeoutError: DB lock on row 77 after 5.4s"
        )
        self.assertEqual(compute_fingerprint(py_tb_1), compute_fingerprint(py_tb_2))


if __name__ == "__main__":
    unittest.main()
