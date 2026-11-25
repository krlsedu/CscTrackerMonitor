import threading
from typing import Dict, Optional, Set, Tuple

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram, generate_latest

from monitor.parser import HttpMetric, normalize_http_path


class MonitorMetrics:
    """Prometheus exporter metrics with bounded HTTP path cardinality per (app, service)."""

    HTTP_BUCKETS = (0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0)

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
            ["app", "service", "container", "level"],
            registry=self.registry,
        )
        self.http_requests_total = Counter(
            "monitor_http_requests_total",
            "Total HTTP requests parsed from structured container logs",
            ["app", "service", "method", "path", "status", "status_class"],
            registry=self.registry,
        )
        self.http_request_duration_seconds = Histogram(
            "monitor_http_request_duration_seconds",
            "HTTP request latency in seconds parsed from container logs",
            ["app", "service", "method", "path"],
            buckets=self.HTTP_BUCKETS,
            registry=self.registry,
        )
        self.docker_events_total = Counter(
            "monitor_docker_events_total",
            "Total Docker container lifecycle events observed",
            ["app", "service", "container", "event"],
            registry=self.registry,
        )
        self.alerts_sent_total = Counter(
            "monitor_alerts_sent_total",
            "Total alerts dispatched to Telegram",
            ["app", "service", "level", "reason"],
            registry=self.registry,
        )
        self.anomalies_total = Counter(
            "monitor_anomalies_total",
            "Total behavioral anomalies detected",
            ["app", "service", "type"],
            registry=self.registry,
        )
        self.monitored_containers = Gauge(
            "monitor_monitored_containers",
            "Current number of containers actively monitored",
            registry=self.registry,
        )

    def _bound_path(self, app: str, service: str, raw_path: str) -> str:
        norm = normalize_http_path(raw_path)
        key = (app, service)
        with self._path_lock:
            bucket = self._seen_paths.setdefault(key, set())
            if norm in bucket:
                return norm
            if len(bucket) < self.max_path_cardinality:
                bucket.add(norm)
                return norm
            return "/:other"

    def record_log(
        self, app: str, container: str, level: str, service: str = ""
    ) -> None:
        svc = service or app
        self.logs_total.labels(
            app=app, service=svc, container=container, level=level
        ).inc()

    def record_http(self, app: str, metric: HttpMetric, service: str = "") -> None:
        svc = service or app
        bounded_path = self._bound_path(app, svc, metric.path)
        status_str = str(metric.status)
        status_class = f"{metric.status // 100}xx"
        self.http_requests_total.labels(
            app=app,
            service=svc,
            method=metric.method,
            path=bounded_path,
            status=status_str,
            status_class=status_class,
        ).inc()
        if metric.duration_seconds is not None and metric.duration_seconds >= 0:
            self.http_request_duration_seconds.labels(
                app=app,
                service=svc,
                method=metric.method,
                path=bounded_path,
            ).observe(metric.duration_seconds)

    def record_docker_event(
        self, app: str, container: str, event: str, service: str = ""
    ) -> None:
        svc = service or app
        self.docker_events_total.labels(
            app=app, service=svc, container=container, event=event
        ).inc()

    def record_alert(
        self, app: str, level: str, reason: str, service: str = ""
    ) -> None:
        svc = service or app
        self.alerts_sent_total.labels(
            app=app, service=svc, level=level, reason=reason
        ).inc()

    def record_anomaly(
        self, app: str, anomaly_type: str, service: str = ""
    ) -> None:
        svc = service or app
        self.anomalies_total.labels(
            app=app, service=svc, type=anomaly_type
        ).inc()

    def set_monitored_containers(self, count: int) -> None:
        self.monitored_containers.set(max(0, count))

    def render_prometheus(self) -> bytes:
        return generate_latest(self.registry)
