import threading
from typing import Dict, Optional, Set, Tuple

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram, generate_latest

from monitor.parser import HttpMetric, normalize_http_path


class MonitorMetrics:
    """Prometheus exporter metrics with bounded HTTP path cardinality per (app, service)."""

    HTTP_BUCKETS = (0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0)
    FLUSH_BUCKETS = (0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)

    def __init__(
        self,
        max_path_cardinality: int = 200,
        registry: Optional[CollectorRegistry] = None,
    ):
        self.max_path_cardinality = max(1, max_path_cardinality)
        self.registry = registry or CollectorRegistry()
        self._path_lock = threading.Lock()
        self._seen_paths: Dict[Tuple[str, str], Set[str]] = {}

        self.logs_total = Counter(
            "monitor_logs_total",
            "Total log entries processed since monitor boot",
            ["host", "app", "service", "container", "level"],
            registry=self.registry,
        )
        self.http_requests_total = Counter(
            "monitor_http_requests_total",
            "Total HTTP requests parsed from structured container logs",
            ["host", "app", "service", "method", "path", "status", "status_class"],
            registry=self.registry,
        )
        self.http_request_duration_seconds = Histogram(
            "monitor_http_request_duration_seconds",
            "HTTP request latency in seconds parsed from container logs",
            ["host", "app", "service", "method", "path"],
            buckets=self.HTTP_BUCKETS,
            registry=self.registry,
        )
        self.docker_events_total = Counter(
            "monitor_docker_events_total",
            "Total Docker container lifecycle events observed",
            ["host", "app", "service", "container", "event"],
            registry=self.registry,
        )
        self.alerts_sent_total = Counter(
            "monitor_alerts_sent_total",
            "Total alerts dispatched to Telegram",
            ["host", "app", "service", "level", "reason"],
            registry=self.registry,
        )
        self.anomalies_total = Counter(
            "monitor_anomalies_total",
            "Total behavioral anomalies detected",
            ["host", "app", "service", "type"],
            registry=self.registry,
        )
        self.monitored_containers = Gauge(
            "monitor_monitored_containers",
            "Current number of containers actively monitored",
            ["host"],
            registry=self.registry,
        )
        self.host_up = Gauge(
            "monitor_host_up",
            "Docker host connectivity status (1=up, 0=down)",
            ["host"],
            registry=self.registry,
        )
        self.alerts_dropped_total = Counter(
            "monitor_alerts_dropped_total",
            "Total alerts dropped before or during Telegram delivery",
            ["reason"],
            registry=self.registry,
        )
        self.telegram_errors_total = Counter(
            "monitor_telegram_errors_total",
            "Total Telegram Bot API HTTP or network errors",
            ["operation", "reason"],
            registry=self.registry,
        )
        self.flush_duration_seconds = Histogram(
            "monitor_flush_duration_seconds",
            "SQLite WAL batch flush duration in seconds",
            buckets=self.FLUSH_BUCKETS,
            registry=self.registry,
        )

    def _bound_path(self, app: str, service: str, raw_path: str, host: str = "VPS") -> str:
        norm = normalize_http_path(raw_path)
        if norm == "/:probe":
            return "/:probe"
        key = (host or "VPS", app, service)
        with self._path_lock:
            bucket = self._seen_paths.setdefault(key, set())
            if norm in bucket:
                return norm
            if len(bucket) < self.max_path_cardinality:
                bucket.add(norm)
                return norm
            return "/:other"

    def record_log(
        self, app: str, container: str, level: str, service: str = "", host: str = "VPS"
    ) -> None:
        svc = service or app
        h = host or "VPS"
        self.logs_total.labels(
            host=h, app=app, service=svc, container=container, level=level
        ).inc()

    def record_http(
        self, app: str, metric: HttpMetric, service: str = "", host: str = "VPS"
    ) -> None:
        svc = service or app
        h = host or "VPS"
        bounded_path = self._bound_path(app, svc, metric.path, host=h)
        status_str = str(metric.status)
        status_class = f"{metric.status // 100}xx"
        self.http_requests_total.labels(
            host=h,
            app=app,
            service=svc,
            method=metric.method,
            path=bounded_path,
            status=status_str,
            status_class=status_class,
        ).inc()
        if metric.duration_seconds is not None and metric.duration_seconds >= 0:
            self.http_request_duration_seconds.labels(
                host=h,
                app=app,
                service=svc,
                method=metric.method,
                path=bounded_path,
            ).observe(metric.duration_seconds)

    def record_docker_event(
        self, app: str, container: str, event: str, service: str = "", host: str = "VPS"
    ) -> None:
        svc = service or app
        h = host or "VPS"
        self.docker_events_total.labels(
            host=h, app=app, service=svc, container=container, event=event
        ).inc()

    def record_alert(
        self, app: str, level: str, reason: str, service: str = "", host: str = "VPS"
    ) -> None:
        svc = service or app
        h = host or "VPS"
        self.alerts_sent_total.labels(
            host=h, app=app, service=svc, level=level, reason=reason
        ).inc()

    def record_anomaly(
        self, app: str, anomaly_type: str, service: str = "", host: str = "VPS"
    ) -> None:
        svc = service or app
        h = host or "VPS"
        self.anomalies_total.labels(
            host=h, app=app, service=svc, type=anomaly_type
        ).inc()

    def set_monitored_containers(self, count: int, host: str = "VPS") -> None:
        self.monitored_containers.labels(host=host or "VPS").set(max(0, count))

    def set_host_up(self, host: str, is_up: bool) -> None:
        self.host_up.labels(host=host or "VPS").set(1.0 if is_up else 0.0)

    def record_alert_dropped(self, reason: str) -> None:
        self.alerts_dropped_total.labels(reason=(reason or "unknown").strip()).inc()

    def record_telegram_error(self, operation: str, reason: str) -> None:
        self.telegram_errors_total.labels(
            operation=(operation or "unknown").strip(),
            reason=(reason or "unknown").strip(),
        ).inc()

    def record_flush_duration(self, duration_seconds: float) -> None:
        if duration_seconds is not None and duration_seconds >= 0:
            self.flush_duration_seconds.observe(float(duration_seconds))

    def render_prometheus(self) -> bytes:
        return generate_latest(self.registry)
