# -*- coding: utf-8 -*-
import logging
import threading
import time
from typing import Optional

from csctracker_py_core.starter import Starter
from flask import jsonify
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


@app.route("/health", methods=["GET"])
def health_check():
    watcher = _runtime.get("watcher")
    count = watcher.get_monitored_count() if watcher is not None else 0
    return jsonify({"status": "UP", "monitored_containers": count}), 200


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
