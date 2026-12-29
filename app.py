# -*- coding: utf-8 -*-
import gzip
import logging
import math
import threading
import time
from typing import List, Optional, Tuple, Union

from csctracker_py_core.starter import Starter
from flask import jsonify, request
from prometheus_client import REGISTRY

from monitor.ai_provider import build_ai_provider
from monitor.alert_engine import AlertEngine
from monitor.anomaly_detector import AnomalyDetector
from monitor.config import MonitorConfig
from monitor.docker_watcher import MultiHostDockerWatcher
from monitor.metrics import MonitorMetrics
from monitor.storage import MonitorStorage
from monitor.telegram_bot import TelegramBot

logger = logging.getLogger(__name__)

starter = Starter(save_request=False)
app = starter.get_app()

_startup_config = MonitorConfig.from_env()
monitor_metrics = MonitorMetrics(
    max_path_cardinality=_startup_config.max_path_cardinality,
    registry=REGISTRY,
)


@app.after_request
def compress_metrics_response(response):
    if (
        request.path == "/metrics"
        and response.status_code == 200
        and not response.direct_passthrough
        and "Content-Encoding" not in response.headers
        and "gzip" in request.headers.get("Accept-Encoding", "").lower()
    ):
        raw = response.get_data()
        if len(raw) >= 512:
            compressed = gzip.compress(raw, compresslevel=6)
            response.set_data(compressed)
            response.headers["Content-Encoding"] = "gzip"
            response.headers["Content-Length"] = str(len(compressed))
            response.headers.add("Vary", "Accept-Encoding")
    return response

_runtime_lock = threading.Lock()
_runtime = {
    "started": False,
    "storage": None,
    "watcher": None,
    "bot": None,
    "anomaly_detector": None,
    "stop_event": None,
}


_MIN_STATS_MINUTES = 1
_MAX_STATS_MINUTES = 720 * 60
_DEFAULT_STATS_MINUTES = 24 * 60


def _bounded_int_arg(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = request.args.get(name)
    if raw is None or not str(raw).strip():
        return default
    try:
        value = int(str(raw).strip())
    except ValueError:
        return default
    return max(minimum, min(maximum, value))


def _resolve_stats_window() -> Tuple[Union[int, float], int]:
    raw_minutes = request.args.get("minutes")
    if raw_minutes is not None and str(raw_minutes).strip():
        try:
            minutes_val = int(str(raw_minutes).strip())
            win_min = max(_MIN_STATS_MINUTES, min(_MAX_STATS_MINUTES, minutes_val))
            eff_hours: Union[int, float] = (
                win_min // 60 if win_min % 60 == 0 else round(win_min / 60.0, 4)
            )
            return eff_hours, win_min
        except ValueError:
            pass

    raw_hours = request.args.get("hours")
    if raw_hours is not None and str(raw_hours).strip():
        try:
            hours_val = float(str(raw_hours).strip())
            if math.isfinite(hours_val):
                win_min = max(
                    _MIN_STATS_MINUTES,
                    min(_MAX_STATS_MINUTES, int(round(hours_val * 60.0))),
                )
                eff_hours = (
                    win_min // 60 if win_min % 60 == 0 else round(win_min / 60.0, 4)
                )
                return eff_hours, win_min
        except ValueError:
            pass

    return 24, _DEFAULT_STATS_MINUTES


def _clean_str_arg(name: str) -> Optional[str]:
    raw = request.args.get(name)
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    return None


def _parse_csv_arg(name: str) -> Optional[List[str]]:
    raw = _clean_str_arg(name)
    if not raw:
        return None
    items = [part.strip() for part in raw.split(",") if part.strip()]
    return items or None


@app.route("/health", methods=["GET"])
def health_check():
    watcher = _runtime.get("watcher")
    count = watcher.get_monitored_count() if watcher is not None else 0
    payload = {"status": "UP", "monitored_containers": count}
    if watcher is not None and hasattr(watcher, "get_hosts_status"):
        payload["hosts"] = watcher.get_hosts_status()
    return jsonify(payload), 200


@app.route("/stats", methods=["GET"])
def get_stats():
    hours, window_minutes = _resolve_stats_window()
    limit = _bounded_int_arg("limit", default=10, minimum=1, maximum=100)
    raw_app = request.args.get("app")
    app_filter = raw_app.strip() if isinstance(raw_app, str) and raw_app.strip() else None
    raw_svc = request.args.get("service")
    service_filter = (
        raw_svc.strip() if isinstance(raw_svc, str) and raw_svc.strip() else None
    )
    raw_host = request.args.get("host")
    host_filter = (
        raw_host.strip() if isinstance(raw_host, str) and raw_host.strip() else None
    )

    watcher = _runtime.get("watcher")
    storage = _runtime.get("storage")
    count = watcher.get_monitored_count() if watcher is not None else 0
    hosts_status = (
        watcher.get_hosts_status()
        if watcher is not None and hasattr(watcher, "get_hosts_status")
        else []
    )

    if storage is None:
        return (
            jsonify(
                {
                    "status": "UP",
                    "monitored_containers": count,
                    "hours": hours,
                    "window_minutes": window_minutes,
                    "host_filter": host_filter,
                    "app_filter": app_filter,
                    "service_filter": service_filter,
                    "hosts": hosts_status,
                    "summary": {
                        "hours": hours,
                        "window_minutes": window_minutes,
                        "levels": {},
                        "top_apps": [],
                        "docker_events": [],
                        "http_status": {
                            "total_requests": 0,
                            "classes": {},
                            "codes": {},
                            "err_4xx": 0,
                            "err_5xx": 0,
                        },
                    },
                    "top_errors": [],
                    "slowest_endpoints": [],
                    "http_status_summary": {
                        "total_requests": 0,
                        "classes": {},
                        "codes": {},
                        "err_4xx": 0,
                        "err_5xx": 0,
                    },
                    "http_error_endpoints": [],
                    "active_rules": [],
                    "recent_anomalies": [],
                }
            ),
            200,
        )

    detector = _runtime.get("anomaly_detector")
    recent_anoms = detector.get_recent_anomalies() if detector is not None else []
    if host_filter:
        recent_anoms = [
            a for a in recent_anoms if str(a.get("host_name", "")).lower() == host_filter.lower()
        ]
    return (
        jsonify(
            {
                "status": "UP",
                "monitored_containers": count,
                "hours": hours,
                "window_minutes": window_minutes,
                "host_filter": host_filter,
                "app_filter": app_filter,
                "service_filter": service_filter,
                "hosts": hosts_status,
                "summary": storage.get_status_summary(
                    minutes=window_minutes, host_name=host_filter
                ),
                "top_errors": storage.get_top_errors(
                    minutes=window_minutes,
                    app_name=app_filter,
                    service_name=service_filter,
                    host_name=host_filter,
                    limit=limit,
                ),
                "slowest_endpoints": storage.get_slowest_endpoints(
                    minutes=window_minutes,
                    app_name=app_filter,
                    service_name=service_filter,
                    host_name=host_filter,
                    limit=limit,
                ),
                "http_status_summary": storage.get_http_status_summary(
                    minutes=window_minutes,
                    app_name=app_filter,
                    service_name=service_filter,
                    host_name=host_filter,
                ),
                "http_error_endpoints": storage.get_http_error_endpoints(
                    minutes=window_minutes,
                    app_name=app_filter,
                    service_name=service_filter,
                    host_name=host_filter,
                    limit=limit,
                ),
                "active_rules": storage.list_active_rules(),
                "recent_anomalies": recent_anoms,
            }
        ),
        200,
    )


@app.route("/events", methods=["GET"])
def get_docker_events():
    hours, window_minutes = _resolve_stats_window()
    limit = _bounded_int_arg("limit", default=50, minimum=1, maximum=200)
    host_filter = _clean_str_arg("host")
    app_filter = _clean_str_arg("app")
    service_filter = _clean_str_arg("service")
    container_filter = _clean_str_arg("container")
    action_list = _parse_csv_arg("action") or _parse_csv_arg("event_type")

    storage = _runtime.get("storage")
    events = (
        storage.get_docker_events(
            minutes=window_minutes,
            host_name=host_filter,
            app_name=app_filter,
            service_name=service_filter,
            container_name=container_filter,
            event_types=action_list,
            limit=limit,
        )
        if storage is not None
        else []
    )
    return (
        jsonify(
            {
                "status": "UP",
                "hours": hours,
                "window_minutes": window_minutes,
                "host_filter": host_filter,
                "app_filter": app_filter,
                "service_filter": service_filter,
                "container_filter": container_filter,
                "action_filter": action_list,
                "count": len(events),
                "events": events,
            }
        ),
        200,
    )


@app.route("/errors", methods=["GET"])
def get_errors_detail():
    hours, window_minutes = _resolve_stats_window()
    limit = _bounded_int_arg("limit", default=20, minimum=1, maximum=100)
    host_filter = _clean_str_arg("host")
    app_filter = _clean_str_arg("app")
    service_filter = _clean_str_arg("service")
    level_list = _parse_csv_arg("level")

    storage = _runtime.get("storage")
    detector = _runtime.get("anomaly_detector")

    errors = (
        storage.get_top_errors(
            minutes=window_minutes,
            host_name=host_filter,
            app_name=app_filter,
            service_name=service_filter,
            levels=level_list,
            limit=limit,
        )
        if storage is not None
        else []
    )
    recent_anoms = detector.get_recent_anomalies() if detector is not None else []
    if host_filter:
        recent_anoms = [
            a
            for a in recent_anoms
            if str(a.get("host_name", "")).lower() == host_filter.lower()
        ]
    if app_filter:
        recent_anoms = [
            a
            for a in recent_anoms
            if str(a.get("app_name", "")).lower() == app_filter.lower()
        ]
    if service_filter:
        recent_anoms = [
            a
            for a in recent_anoms
            if str(a.get("service_name", "")).lower() == service_filter.lower()
        ]

    return (
        jsonify(
            {
                "status": "UP",
                "hours": hours,
                "window_minutes": window_minutes,
                "host_filter": host_filter,
                "app_filter": app_filter,
                "service_filter": service_filter,
                "level_filter": level_list,
                "count": len(errors),
                "errors": errors,
                "recent_anomalies": recent_anoms,
            }
        ),
        200,
    )


@app.route("/containers/<path:container_ref>/inspect", methods=["GET"])
def inspect_container_endpoint(container_ref: str):
    host_filter = _clean_str_arg("host")
    watcher = _runtime.get("watcher")
    if watcher is None or not hasattr(watcher, "inspect_container"):
        return (
            jsonify(
                {
                    "status": "UNAVAILABLE",
                    "error": "Docker watcher is not initialized",
                }
            ),
            503,
        )
    info, err, status_code = watcher.inspect_container(
        container_ref=container_ref,
        host_name=host_filter,
    )
    if err is not None:
        return jsonify({"status": "ERROR", "error": err}), status_code
    return jsonify({"status": "UP", "container": info}), 200


def start_background_services(
    config: Optional[MonitorConfig] = None,
    docker_client=None,
) -> dict:
    with _runtime_lock:
        if _runtime["started"]:
            return _runtime

        cfg = config or MonitorConfig.from_env()
        storage = MonitorStorage(
            db_path=cfg.db_path,
            retention_days=cfg.retention_days,
            default_host=cfg.host_name,
        )
        ai_provider = build_ai_provider(cfg)
        alert_engine = AlertEngine(
            config=cfg,
            storage=storage,
            ai_provider=ai_provider,
            metrics=monitor_metrics,
        )
        watcher = MultiHostDockerWatcher(
            config=cfg,
            storage=storage,
            metrics=monitor_metrics,
            alert_engine=alert_engine,
            docker_client=docker_client,
        )
        anomaly_detector = AnomalyDetector(
            config=cfg,
            storage=storage,
            alert_engine=alert_engine,
            metrics=monitor_metrics,
            get_containers_info=watcher.get_monitored_containers_info,
            boot_ts=watcher.boot_ts,
        )
        alert_engine.set_recent_anomalies_provider(anomaly_detector.get_recent_anomalies)
        bot = TelegramBot(
            config=cfg,
            storage=storage,
            ai_provider=ai_provider,
            get_monitored_count=watcher.get_monitored_count,
            get_recent_anomalies=anomaly_detector.get_recent_anomalies,
            get_hosts_status=watcher.get_hosts_status,
            metrics=monitor_metrics,
        )
        stop_event = threading.Event()

        def _flush_loop():
            last_prune = time.monotonic()
            while not stop_event.wait(cfg.flush_interval_seconds):
                try:
                    t0 = time.monotonic()
                    storage.flush()
                    monitor_metrics.record_flush_duration(time.monotonic() - t0)
                    if time.monotonic() - last_prune >= 86400:
                        storage.prune_old_data()
                        last_prune = time.monotonic()
                except Exception as exc:
                    logger.error(f"Erro no flush periódico do SQLite: {exc}")

        def _shutdown_runtime():
            stop_event.set()
            try:
                anomaly_detector.stop()
            except Exception as exc:
                logger.error(f"Erro ao encerrar AnomalyDetector: {exc}")
            try:
                watcher.stop()
            except Exception as exc:
                logger.error(f"Erro ao encerrar DockerWatcher: {exc}")
            try:
                bot.stop()
            except Exception as exc:
                logger.error(f"Erro ao encerrar TelegramBot: {exc}")
            try:
                alert_engine.close()
            except Exception as exc:
                logger.error(f"Erro ao encerrar AlertEngine: {exc}")
            if hasattr(ai_provider, "close"):
                try:
                    ai_provider.close()
                except Exception as exc:
                    logger.error(f"Erro ao encerrar AIProvider: {exc}")
            try:
                storage.close()
            except Exception as exc:
                logger.error(f"Erro ao fechar MonitorStorage: {exc}")
            with _runtime_lock:
                _runtime["started"] = False
                _runtime["storage"] = None
                _runtime["watcher"] = None
                _runtime["bot"] = None
                _runtime["anomaly_detector"] = None
                _runtime["stop_event"] = None

        starter.register_shutdown_hook(_shutdown_runtime)
        watcher.start()
        anomaly_detector.start()
        bot.start()
        threading.Thread(
            target=_flush_loop, daemon=True, name="storage-flusher"
        ).start()

        _runtime["started"] = True
        _runtime["storage"] = storage
        _runtime["watcher"] = watcher
        _runtime["bot"] = bot
        _runtime["anomaly_detector"] = anomaly_detector
        _runtime["stop_event"] = stop_event
        return _runtime


if __name__ == "__main__":
    start_background_services()
    starter.start()
