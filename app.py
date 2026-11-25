# -*- coding: utf-8 -*-
import logging
import threading
import time
from typing import Optional

from csctracker_py_core.starter import Starter
from flask import jsonify, request
from prometheus_client import REGISTRY

from monitor.ai_provider import build_ai_provider
from monitor.alert_engine import AlertEngine
from monitor.config import MonitorConfig
from monitor.docker_watcher import DockerWatcher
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

_runtime_lock = threading.Lock()
_runtime = {
    "started": False,
    "storage": None,
    "watcher": None,
    "bot": None,
    "stop_event": None,
}


def _bounded_int_arg(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = request.args.get(name)
    if raw is None or not str(raw).strip():
        return default
    try:
        value = int(str(raw).strip())
    except ValueError:
        return default
    return max(minimum, min(maximum, value))


@app.route("/health", methods=["GET"])
def health_check():
    watcher = _runtime.get("watcher")
    count = watcher.get_monitored_count() if watcher is not None else 0
    return jsonify({"status": "UP", "monitored_containers": count}), 200


@app.route("/stats", methods=["GET"])
def get_stats():
    hours = _bounded_int_arg("hours", default=24, minimum=1, maximum=720)
    limit = _bounded_int_arg("limit", default=10, minimum=1, maximum=100)
    raw_app = request.args.get("app")
    app_filter = raw_app.strip() if isinstance(raw_app, str) and raw_app.strip() else None
    raw_svc = request.args.get("service")
    service_filter = (
        raw_svc.strip() if isinstance(raw_svc, str) and raw_svc.strip() else None
    )

    watcher = _runtime.get("watcher")
    storage = _runtime.get("storage")
    count = watcher.get_monitored_count() if watcher is not None else 0

    if storage is None:
        return (
            jsonify(
                {
                    "status": "UP",
                    "monitored_containers": count,
                    "hours": hours,
                    "app_filter": app_filter,
                    "service_filter": service_filter,
                    "summary": {
                        "hours": hours,
                        "levels": {},
                        "top_apps": [],
                        "docker_events": [],
                    },
                    "top_errors": [],
                    "slowest_endpoints": [],
                    "active_rules": [],
                }
            ),
            200,
        )

    return (
        jsonify(
            {
                "status": "UP",
                "monitored_containers": count,
                "hours": hours,
                "app_filter": app_filter,
                "service_filter": service_filter,
                "summary": storage.get_status_summary(hours=hours),
                "top_errors": storage.get_top_errors(
                    hours=hours,
                    app_name=app_filter,
                    service_name=service_filter,
                    limit=limit,
                ),
                "slowest_endpoints": storage.get_slowest_endpoints(
                    hours=hours,
                    app_name=app_filter,
                    service_name=service_filter,
                    limit=limit,
                ),
                "active_rules": storage.list_active_rules(),
            }
        ),
        200,
    )


def start_background_services(
    config: Optional[MonitorConfig] = None,
    docker_client=None,
) -> dict:
    with _runtime_lock:
        if _runtime["started"]:
            return _runtime

        cfg = config or MonitorConfig.from_env()
        storage = MonitorStorage(
            db_path=cfg.db_path, retention_days=cfg.retention_days
        )
        ai_provider = build_ai_provider(cfg)
        alert_engine = AlertEngine(
            config=cfg,
            storage=storage,
            ai_provider=ai_provider,
            metrics=monitor_metrics,
        )
        watcher = DockerWatcher(
            config=cfg,
            storage=storage,
            metrics=monitor_metrics,
            alert_engine=alert_engine,
            docker_client=docker_client,
        )
        bot = TelegramBot(
            config=cfg,
            storage=storage,
            ai_provider=ai_provider,
            get_monitored_count=watcher.get_monitored_count,
        )
        stop_event = threading.Event()

        def _flush_loop():
            last_prune = time.monotonic()
            while not stop_event.wait(cfg.flush_interval_seconds):
                try:
                    storage.flush()
                    if time.monotonic() - last_prune >= 86400:
                        storage.prune_old_data()
                        last_prune = time.monotonic()
                except Exception as exc:
                    logger.error(f"Erro no flush periódico do SQLite: {exc}")

        def _shutdown_runtime():
            stop_event.set()
            try:
                watcher.stop()
            except Exception as exc:
                logger.error(f"Erro ao encerrar DockerWatcher: {exc}")
            try:
                bot.stop()
            except Exception as exc:
                logger.error(f"Erro ao encerrar TelegramBot: {exc}")
            try:
                storage.close()
            except Exception as exc:
                logger.error(f"Erro ao fechar MonitorStorage: {exc}")
            with _runtime_lock:
                _runtime["started"] = False
                _runtime["storage"] = None
                _runtime["watcher"] = None
                _runtime["bot"] = None
                _runtime["stop_event"] = None

        starter.register_shutdown_hook(_shutdown_runtime)
        watcher.start()
        bot.start()
        threading.Thread(
            target=_flush_loop, daemon=True, name="storage-flusher"
        ).start()

        _runtime["started"] = True
        _runtime["storage"] = storage
        _runtime["watcher"] = watcher
        _runtime["bot"] = bot
        _runtime["stop_event"] = stop_event
        return _runtime


if __name__ == "__main__":
    start_background_services()
    starter.start()
