from datetime import datetime, timedelta, timezone
import fnmatch
import os
import re
import socket
import sys
import threading
import time
from typing import Dict, List, Optional, Set, Tuple

import docker
import requests
from urllib3.connection import HTTPConnection

from monitor.alert_engine import AlertEngine
from monitor.config import MonitorConfig
from monitor.i18n import is_english
from monitor.metrics import MonitorMetrics
from monitor.parser import (
    MultilineBuffer,
    ParsedLogEvent,
    compute_docker_event_fingerprint,
    compute_fingerprint,
    parse_log_line,
    sanitize_sensitive_data,
)
from monitor.storage import MonitorStorage

_TRACKED_DOCKER_EVENTS = {
    "start",
    "stop",
    "restart",
    "die",
    "oom",
    "kill",
    "destroy",
    "health_status",
}


def _stderr(msg: str) -> None:
    try:
        sys.stderr.write(f"[DockerWatcher] {msg}\n")
    except Exception:
        pass


def _build_tcp_keepalive_socket_options() -> List[tuple]:
    opts = list(HTTPConnection.default_socket_options)
    opts.append((socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1))
    if hasattr(socket, "TCP_KEEPIDLE"):
        opts.append((socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 30))
    if hasattr(socket, "TCP_KEEPINTVL"):
        opts.append((socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10))
    if hasattr(socket, "TCP_KEEPCNT"):
        opts.append((socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3))
    return opts


class _TCPKeepAliveHTTPAdapter(requests.adapters.HTTPAdapter):
    """HTTPAdapter enabling TCP keepalive socket options for long-lived Docker streams."""

    def __init__(self, socket_options: Optional[List[tuple]] = None, **kwargs):
        self._socket_options = list(socket_options) if socket_options else None
        super().__init__(**kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        if self._socket_options:
            pool_kwargs["socket_options"] = self._socket_options
        super().init_poolmanager(connections, maxsize, block=block, **pool_kwargs)


def resolve_container_service_name(container_name: str, labels: Optional[dict]) -> str:
    lbls = labels or {}
    compose_svc = lbls.get("com.docker.compose.service")
    if isinstance(compose_svc, str) and compose_svc.strip():
        return compose_svc.strip()
    swarm_svc = lbls.get("com.docker.swarm.service.name")
    if isinstance(swarm_svc, str) and swarm_svc.strip():
        return swarm_svc.strip()

    clean = (container_name or "").lstrip("/").strip()
    if not clean:
        return "unknown"
    # Strip Swarm replica suffix (<svc>.1.<hash>) or Compose replica suffix (<svc>-1)
    clean = re.sub(r"\.\d+\.[a-z0-9]+$", "", clean)
    clean = re.sub(r"-\d+$", "", clean)
    return clean or "unknown"


def should_monitor_container(
    container_id: str,
    container_name: str,
    labels: Optional[dict],
    self_ids: Set[str],
    opt_out_label: str = "logmonitor.enabled",
    exclude_patterns: Tuple[str, ...] = (),
    is_local: bool = True,
) -> bool:
    cid = (container_id or "").strip()
    if cid and (cid in self_ids or cid[:12] in self_ids):
        return False

    lbls = labels or {}
    opt_val = lbls.get(opt_out_label)
    if opt_val is not None and str(opt_val).strip().lower() in {
        "false",
        "0",
        "no",
        "off",
    }:
        return False

    clean_name = (container_name or "").lstrip("/").strip().lower()
    svc_name = resolve_container_service_name(clean_name, lbls).lower()
    if is_local and clean_name in {"csctracker-monitor"}:
        return False

    for pattern in exclude_patterns:
        if fnmatch.fnmatch(clean_name, pattern) or fnmatch.fnmatch(svc_name, pattern):
            return False

    return True


def is_critical_docker_event(
    action: str, attributes: Optional[dict], language: str = "pt-BR"
) -> Tuple[bool, str]:
    act = (action or "").strip().lower()
    attrs = attributes or {}
    en = is_english(language)
    if act == "oom":
        return (
            True,
            "Container was OOMKilled (out of memory)"
            if en
            else "Container sofreu OOMKilled (falta de memória)",
        )
    if act == "die":
        exit_code = str(attrs.get("exitCode", "")).strip()
        if exit_code and exit_code != "0":
            return (
                True,
                f"Container exited unexpectedly (exitCode={exit_code})"
                if en
                else f"Container encerrou inesperadamente (exitCode={exit_code})",
            )
    if act == "health_status" or act.startswith("health_status:"):
        status_val = str(attrs.get("health_status", "")).strip().lower()
        if "unhealthy" in act or "unhealthy" in status_val:
            return (
                True,
                "Container healthcheck reported unhealthy"
                if en
                else "Healthcheck do container reportou unhealthy",
            )
    return False, ""


_SENSITIVE_KEY_MARKERS = (
    "secret",
    "token",
    "password",
    "passwd",
    "pwd",
    "apikey",
    "api_key",
    "api-key",
    "private",
    "credential",
    "cred",
    "auth",
    "cookie",
    "dsn",
    "signature",
)


def _is_sensitive_key(key: str) -> bool:
    low = (key or "").strip().lower()
    if not low:
        return False
    return any(marker in low for marker in _SENSITIVE_KEY_MARKERS)


def sanitize_container_inspect(attrs: Optional[dict], host_name: str = "") -> dict:
    """Return a strict read-only allowlist of container inspect metadata with zero secret values."""
    data = attrs if isinstance(attrs, dict) else {}
    cfg = data.get("Config") if isinstance(data.get("Config"), dict) else {}
    state = data.get("State") if isinstance(data.get("State"), dict) else {}
    host_cfg = data.get("HostConfig") if isinstance(data.get("HostConfig"), dict) else {}
    net_settings = (
        data.get("NetworkSettings")
        if isinstance(data.get("NetworkSettings"), dict)
        else {}
    )

    health_raw = state.get("Health")
    health_obj = None
    if isinstance(health_raw, dict):
        raw_log = health_raw.get("Log") if isinstance(health_raw.get("Log"), list) else []
        trimmed_log = []
        for entry in raw_log[-5:]:
            if not isinstance(entry, dict):
                continue
            out_txt = sanitize_sensitive_data(str(entry.get("Output") or ""))[:300]
            trimmed_log.append(
                {
                    "start": entry.get("Start"),
                    "end": entry.get("End"),
                    "exit_code": entry.get("ExitCode"),
                    "output": out_txt,
                }
            )
        health_obj = {
            "status": health_raw.get("Status"),
            "failing_streak": int(health_raw.get("FailingStreak") or 0),
            "log": trimmed_log,
        }

    raw_labels = cfg.get("Labels") if isinstance(cfg.get("Labels"), dict) else {}
    safe_labels: Dict[str, str] = {}
    for k, v in raw_labels.items():
        ks = str(k)
        if _is_sensitive_key(ks):
            safe_labels[ks] = "[REDACTED]"
        else:
            safe_labels[ks] = sanitize_sensitive_data(str(v))

    raw_env = cfg.get("Env") if isinstance(cfg.get("Env"), list) else []
    env_keys = sorted(
        {
            entry.split("=", 1)[0].strip()
            for entry in raw_env
            if isinstance(entry, str) and entry.split("=", 1)[0].strip()
        }
    )

    raw_mounts = data.get("Mounts") if isinstance(data.get("Mounts"), list) else []
    mounts = [
        {
            "type": m.get("Type"),
            "source": m.get("Source"),
            "destination": m.get("Destination"),
            "mode": m.get("Mode"),
            "rw": m.get("RW"),
        }
        for m in raw_mounts
        if isinstance(m, dict)
    ]

    raw_nets = (
        net_settings.get("Networks")
        if isinstance(net_settings.get("Networks"), dict)
        else {}
    )
    networks = {
        str(net_name): {
            "ip_address": net_cfg.get("IPAddress"),
            "aliases": list(net_cfg.get("Aliases") or []),
        }
        for net_name, net_cfg in raw_nets.items()
        if isinstance(net_cfg, dict)
    }

    cid = str(data.get("Id") or "")
    state_err = sanitize_sensitive_data(str(state.get("Error") or ""))[:500]
    return {
        "host_name": host_name,
        "id": cid[:12],
        "full_id": cid,
        "name": str(data.get("Name") or "").lstrip("/"),
        "created": data.get("Created"),
        "image": cfg.get("Image"),
        "image_id": data.get("Image"),
        "restart_count": int(data.get("RestartCount") or 0),
        "state": {
            "status": state.get("Status"),
            "running": bool(state.get("Running")),
            "paused": bool(state.get("Paused")),
            "restarting": bool(state.get("Restarting")),
            "oom_killed": bool(state.get("OOMKilled")),
            "dead": bool(state.get("Dead")),
            "pid": state.get("Pid"),
            "exit_code": state.get("ExitCode"),
            "error": state_err,
            "started_at": state.get("StartedAt"),
            "finished_at": state.get("FinishedAt"),
            "health": health_obj,
        },
        "host_config": {
            "memory": host_cfg.get("Memory"),
            "memory_reservation": host_cfg.get("MemoryReservation"),
            "memory_swap": host_cfg.get("MemorySwap"),
            "nano_cpus": host_cfg.get("NanoCpus"),
            "cpu_quota": host_cfg.get("CpuQuota"),
            "cpu_period": host_cfg.get("CpuPeriod"),
            "cpu_shares": host_cfg.get("CpuShares"),
            "restart_policy": host_cfg.get("RestartPolicy"),
            "network_mode": host_cfg.get("NetworkMode"),
        },
        "mounts": mounts,
        "networks": networks,
        "labels": safe_labels,
        "env_keys": env_keys,
    }


def detect_self_container_ids() -> Set[str]:
    ids: Set[str] = set()
    try:
        with open("/etc/hostname", "r", encoding="utf-8") as fh:
            host = fh.read().strip()
            if host:
                ids.add(host)
                ids.add(host[:12])
    except OSError:
        pass
    try:
        with open("/proc/self/cgroup", "r", encoding="utf-8") as fh:
            for line in fh:
                match = re.search(r"([0-9a-f]{12,64})", line)
                if match:
                    cid = match.group(1)
                    ids.add(cid)
                    ids.add(cid[:12])
    except OSError:
        pass
    return ids


class DockerWatcher:
    """Streams logs and lifecycle events from a Docker host via socket/TCP."""

    def __init__(
        self,
        config: MonitorConfig,
        storage: MonitorStorage,
        metrics: MonitorMetrics,
        alert_engine: AlertEngine,
        docker_client=None,
        boot_ts: Optional[datetime] = None,
        host_name: str = "",
        docker_url: str = "",
        is_local: bool = True,
    ):
        self.config = config
        self.storage = storage
        self.metrics = metrics
        self.alert_engine = alert_engine
        self._external_client = docker_client
        self._client = docker_client
        self.host_name = (host_name or config.host_name or "VPS").strip()
        self.docker_url = (docker_url or config.docker_socket_url).strip()
        self.is_local = is_local
        self.boot_ts = boot_ts or datetime.now(timezone.utc)
        if self.boot_ts.tzinfo is None:
            self.boot_ts = self.boot_ts.replace(tzinfo=timezone.utc)

        self.self_ids = detect_self_container_ids() if is_local else set()
        self.multiline = MultilineBuffer(timeout_ms=config.multiline_timeout_ms)
        self._multiline_lock = threading.Lock()
        self._workers_lock = threading.Lock()
        self._host_lock = threading.Lock()
        self._client_lock = threading.Lock()
        self._events_stream_lock = threading.Lock()
        self._active_events_stream = None
        self._online: bool = True
        self._offline_since_mono: Optional[float] = None
        self._offline_alerted: bool = False
        self._last_error: str = ""
        self._last_seen_utc: Optional[datetime] = None
        self._stop_event = threading.Event()
        self._workers: Dict[str, Tuple[threading.Event, threading.Thread]] = {}
        self._container_app_map: Dict[str, str] = {}
        self._container_meta: Dict[str, dict] = {}
        self._events_thread: Optional[threading.Thread] = None
        self._reconcile_thread: Optional[threading.Thread] = None
        self._flush_thread: Optional[threading.Thread] = None

    def _configure_remote_keepalive(self, client) -> None:
        if self.is_local or not self.docker_url.lower().startswith(
            ("tcp://", "http://", "https://")
        ):
            return
        api = getattr(client, "api", None)
        if not isinstance(api, requests.Session):
            return
        pool_size = max(10, int(self.config.docker_max_pool_size))
        adapter = _TCPKeepAliveHTTPAdapter(
            socket_options=_build_tcp_keepalive_socket_options(),
            pool_connections=pool_size,
            pool_maxsize=pool_size,
        )
        api.mount("http://", adapter)
        api.mount("https://", adapter)

    def _get_client(self):
        with self._client_lock:
            if self._client is None:
                kwargs = {
                    "base_url": self.docker_url,
                    "max_pool_size": self.config.docker_max_pool_size,
                }
                if not self.is_local:
                    kwargs["timeout"] = self.config.remote_docker_timeout
                client = docker.DockerClient(**kwargs)
                self._configure_remote_keepalive(client)
                self._client = client
            return self._client

    def _close_events_stream(self) -> None:
        with self._events_stream_lock:
            stream = self._active_events_stream
            self._active_events_stream = None
        if stream is not None and hasattr(stream, "close"):
            try:
                stream.close()
            except Exception:
                pass

    def _reset_client(self) -> None:
        self._close_events_stream()
        old_client = None
        with self._client_lock:
            if self._client is not None and self._external_client is None:
                old_client = self._client
                self._client = None
        if old_client is not None:
            try:
                old_client.close()
            except Exception:
                pass

    @staticmethod
    def _ping_client(client) -> None:
        ping_fn = getattr(client, "ping", None)
        if callable(ping_fn):
            if ping_fn() is False:
                raise ConnectionError("Docker daemon ping returned False")

    def _mark_host_online(
        self,
        now_mono: Optional[float] = None,
        now_utc: Optional[datetime] = None,
    ) -> None:
        now = now_utc or datetime.now(timezone.utc)
        was_alerted = False
        with self._host_lock:
            was_alerted = self._offline_alerted
            self._online = True
            self._offline_since_mono = None
            self._offline_alerted = False
            self._last_error = ""
            self._last_seen_utc = now
        self.metrics.set_host_up(self.host_name, True)
        if was_alerted:
            en = is_english(self.config.language)
            self.alert_engine.handle_anomaly_alert(
                app_name="DockerHost",
                service_name=self.host_name,
                anomaly_type="host_recovered",
                title="🟢 HOST RECONNECTED" if en else "🟢 HOST RECONECTADO",
                fingerprint=compute_docker_event_fingerprint(
                    "host_recovered", self.host_name.lower()
                ),
                summary_text=(
                    f"Connectivity to host {self.host_name} ({self.docker_url}) restored."
                    if en
                    else f"Conectividade com o host {self.host_name} ({self.docker_url}) restabelecida."
                ),
                level="INFO",
                now_mono=now_mono,
                now_utc=now,
                host_name=self.host_name,
            )

    def _mark_host_offline(
        self,
        err_msg: str,
        now_mono: Optional[float] = None,
        now_utc: Optional[datetime] = None,
    ) -> None:
        mono = time.monotonic() if now_mono is None else now_mono
        now = now_utc or datetime.now(timezone.utc)
        should_alert = False
        with self._host_lock:
            self._online = False
            self._last_error = err_msg[:200]
            if self._offline_since_mono is None:
                self._offline_since_mono = mono
            elapsed = mono - self._offline_since_mono
            if (
                not self._offline_alerted
                and elapsed >= self.config.host_offline_minutes * 60.0
            ):
                self._offline_alerted = True
                should_alert = True
        self.metrics.set_host_up(self.host_name, False)
        if should_alert:
            en = is_english(self.config.language)
            self.alert_engine.handle_anomaly_alert(
                app_name="DockerHost",
                service_name=self.host_name,
                anomaly_type="host_offline",
                title="🔴 HOST OFFLINE",
                fingerprint=compute_docker_event_fingerprint(
                    "host_offline", self.host_name.lower()
                ),
                summary_text=(
                    (
                        f"Host {self.host_name} ({self.docker_url}) unreachable for >= "
                        f"{self.config.host_offline_minutes}m: {err_msg[:200]}"
                    )
                    if en
                    else (
                        f"Host {self.host_name} ({self.docker_url}) inacessível há >= "
                        f"{self.config.host_offline_minutes}m: {err_msg[:200]}"
                    )
                ),
                level="CRITICAL",
                now_mono=mono,
                now_utc=now,
                host_name=self.host_name,
            )

    def get_host_status(self) -> dict:
        with self._host_lock:
            online = self._online
            last_err = self._last_error
            last_seen = (
                self._last_seen_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
                if self._last_seen_utc is not None
                else None
            )
        return {
            "host_name": self.host_name,
            "url": self.docker_url,
            "is_local": self.is_local,
            "online": online,
            "monitored_containers": self.get_monitored_count(),
            "last_seen": last_seen,
            "last_error": last_err,
        }

    def get_monitored_count(self) -> int:
        with self._workers_lock:
            return len(self._workers)

    def get_monitored_containers_info(self) -> List[dict]:
        with self._host_lock:
            online = self._online
        with self._workers_lock:
            items = []
            for meta in self._container_meta.values():
                copy_meta = dict(meta)
                copy_meta["host_online"] = online
                items.append(copy_meta)
            return items

    def start(self) -> None:
        self._stop_event.clear()
        self.metrics.set_monitored_containers(0, host=self.host_name)
        self._discover_existing_containers()

        self._events_thread = threading.Thread(
            target=self._run_events_loop,
            daemon=True,
            name=f"docker-events-{self.host_name[:16]}",
        )
        self._events_thread.start()

        self._reconcile_thread = threading.Thread(
            target=self._run_reconcile_loop,
            daemon=True,
            name=f"docker-reconcile-{self.host_name[:12]}",
        )
        self._reconcile_thread.start()

        self._flush_thread = threading.Thread(
            target=self._run_multiline_flusher,
            daemon=True,
            name=f"multiline-flusher-{self.host_name[:12]}",
        )
        self._flush_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._close_events_stream()
        with self._workers_lock:
            workers = list(self._workers.items())
            self._workers.clear()
            self._container_meta.clear()
            self.metrics.set_monitored_containers(0, host=self.host_name)

        for cid, (stop_ev, thread) in workers:
            stop_ev.set()
            thread.join(timeout=2.0)

        if self._events_thread is not None:
            self._events_thread.join(timeout=2.0)
        if self._reconcile_thread is not None:
            self._reconcile_thread.join(timeout=2.0)
        if self._flush_thread is not None:
            self._flush_thread.join(timeout=2.0)

        with self._multiline_lock:
            remaining = self.multiline.flush_all()
        for ev in remaining:
            self._process_consolidated_event(ev.container_name, ev)

        self._reset_client()

    def _run_reconcile_loop(self) -> None:
        interval = max(10, int(self.config.reconcile_interval_seconds))
        while not self._stop_event.wait(interval):
            try:
                self.reconcile_containers(from_boot=True)
            except Exception as exc:
                if not self._stop_event.is_set():
                    _stderr(f"Erro na reconciliação do host {self.host_name}: {exc}")

    def reconcile_containers(
        self,
        from_boot: bool = True,
        now_mono: Optional[float] = None,
        now_utc: Optional[datetime] = None,
    ) -> bool:
        with self._host_lock:
            was_online = self._online

        try:
            client = self._get_client()
            self._ping_client(client)
            containers = client.containers.list()
        except Exception as exc:
            _stderr(f"Falha ao reconciliar containers no host {self.host_name}: {exc}")
            self._mark_host_offline(str(exc), now_mono=now_mono, now_utc=now_utc)
            self._reset_client()
            return False

        self._mark_host_online(now_mono=now_mono, now_utc=now_utc)

        running_ids: Set[str] = set()
        for container in containers:
            cid = getattr(container, "id", "")
            if cid:
                running_ids.add(cid)

        with self._workers_lock:
            prev_count = len(self._workers)
            orphan_cids = [
                cid
                for cid, (_, thread) in self._workers.items()
                if cid not in running_ids or not thread.is_alive()
            ]

        for cid in orphan_cids:
            self._detach_container(cid)

        attached = 0
        for container in containers:
            cid = getattr(container, "id", "")
            with self._workers_lock:
                already_watched = bool(cid and cid in self._workers)
            if not already_watched:
                if self._attach_container(container, from_boot=from_boot):
                    attached += 1

        if not self.is_local and (not was_online or (prev_count == 0 and attached > 0)):
            self._close_events_stream()

        return True

    def _discover_existing_containers(self, from_boot: bool = True) -> bool:
        return self.reconcile_containers(from_boot=from_boot)

    def _attach_container(self, container, from_boot: bool = False) -> bool:
        cid = getattr(container, "id", "")
        attrs = getattr(container, "attrs", {}) or {}
        config_block = attrs.get("Config") or {}
        labels = getattr(container, "labels", None) or config_block.get("Labels") or {}
        cname = (getattr(container, "name", None) or attrs.get("Name") or cid[:12]).lstrip("/")

        if not should_monitor_container(
            container_id=cid,
            container_name=cname,
            labels=labels,
            self_ids=self.self_ids,
            opt_out_label=self.config.opt_out_label,
            exclude_patterns=self.config.exclude_containers,
            is_local=self.is_local,
        ):
            return False

        default_app = resolve_container_service_name(cname, labels)
        anom_val = str(labels.get("logmonitor.anomaly", "")).strip().lower()
        anomaly_opt_out = anom_val in {"false", "0", "no", "off"}
        watch_http_val = str(labels.get("logmonitor.watch_http", "")).strip().lower()
        watch_http = watch_http_val not in {"false", "0", "no", "off"}
        silence_val = str(labels.get("logmonitor.watch_silence", "")).strip().lower()
        watch_silence = silence_val in {"true", "1", "yes", "on"}
        silence_minutes = None
        raw_silence_min = labels.get("logmonitor.silence_minutes")
        if raw_silence_min is not None:
            try:
                parsed_min = int(str(raw_silence_min).strip())
                if parsed_min > 0:
                    silence_minutes = parsed_min
            except (TypeError, ValueError):
                silence_minutes = None

        with self._workers_lock:
            if cid in self._workers:
                return False
            c_stop = threading.Event()
            t = threading.Thread(
                target=self._watch_container_logs,
                args=(container, cid, cname, default_app, from_boot, c_stop),
                daemon=True,
                name=f"log-{self.host_name[:8]}-{cname[:16]}",
            )
            self._workers[cid] = (c_stop, t)
            self._container_app_map[cid] = default_app
            self._container_meta[cid] = {
                "host_name": self.host_name,
                "container_id": cid,
                "container_name": cname,
                "service_name": default_app,
                "app_name": default_app,
                "attached_at": datetime.now(timezone.utc),
                "anomaly_opt_out": anomaly_opt_out,
                "watch_http": watch_http,
                "watch_silence": watch_silence,
                "silence_minutes": silence_minutes,
            }
            self.metrics.set_monitored_containers(len(self._workers), host=self.host_name)
            t.start()
            return True

    def _detach_container(self, cid: str) -> None:
        with self._workers_lock:
            item = self._workers.pop(cid, None)
            self._container_meta.pop(cid, None)
            self.metrics.set_monitored_containers(len(self._workers), host=self.host_name)
        if item is not None:
            stop_ev, _ = item
            stop_ev.set()

    def _resolve_since_and_checkpoint(
        self, cid: str, from_boot: bool
    ) -> Tuple[int, int]:
        checkpoint_ns = self.storage.get_checkpoint(cid, host_name=self.host_name) or 0
        if from_boot and checkpoint_ns > 0 and self.config.max_backfill_hours > 0:
            min_ts = self.boot_ts - timedelta(hours=self.config.max_backfill_hours)
            min_ns = int(min_ts.timestamp() * 1_000_000_000)
            effective_ns = max(checkpoint_ns, min_ns)
            since_sec = max(0, int(effective_ns // 1_000_000_000))
            return since_sec, checkpoint_ns

        if from_boot:
            return int(self.boot_ts.timestamp()), checkpoint_ns
        return int(datetime.now(timezone.utc).timestamp()), checkpoint_ns

    def _watch_container_logs(
        self,
        container,
        cid: str,
        cname: str,
        default_app: str,
        from_boot: bool,
        c_stop: threading.Event,
    ) -> None:
        since_sec, checkpoint_ns = self._resolve_since_and_checkpoint(cid, from_boot)
        try:
            self.consume_container_stream(
                container=container,
                cid=cid,
                cname=cname,
                default_app=default_app,
                since_sec=since_sec,
                checkpoint_ns=checkpoint_ns,
                c_stop=c_stop,
            )
        except Exception as exc:
            if not self._stop_event.is_set() and not c_stop.is_set():
                _stderr(f"Stream encerrado para {cname}: {exc}")
        finally:
            with self._multiline_lock:
                leftover = self.multiline.flush_container(cid)
            if leftover is not None:
                self._process_consolidated_event(cid, leftover)
            with self._workers_lock:
                current = self._workers.get(cid)
                if current is not None and current[0] is c_stop:
                    self._workers.pop(cid, None)
                    self._container_meta.pop(cid, None)
                    self.metrics.set_monitored_containers(len(self._workers), host=self.host_name)

    def consume_container_stream(
        self,
        container,
        cid: str,
        cname: str,
        default_app: str,
        since_sec: int,
        checkpoint_ns: int,
        c_stop: Optional[threading.Event] = None,
    ) -> None:
        stream = container.logs(
            stream=True,
            follow=True,
            stdout=True,
            stderr=True,
            timestamps=True,
            since=since_sec,
        )
        buffers = {"stdout": "", "stderr": ""}

        for chunk in stream:
            if self._stop_event.is_set() or (c_stop is not None and c_stop.is_set()):
                break

            if isinstance(chunk, tuple):
                pairs = (("stdout", chunk[0]), ("stderr", chunk[1]))
            else:
                pairs = (("stdout", chunk),)

            for stream_name, raw_bytes in pairs:
                if not raw_bytes:
                    continue
                text = (
                    raw_bytes.decode("utf-8", errors="replace")
                    if isinstance(raw_bytes, (bytes, bytearray))
                    else str(raw_bytes)
                )
                combined = buffers[stream_name] + text
                lines = combined.split("\n")
                buffers[stream_name] = lines.pop()

                for line in lines:
                    clean = line.rstrip("\r")
                    if not clean:
                        continue
                    self._handle_raw_line(
                        cid=cid,
                        cname=cname,
                        default_app=default_app,
                        raw_line=clean,
                        checkpoint_ns=checkpoint_ns,
                    )

        for stream_name, leftover in buffers.items():
            clean = leftover.rstrip("\r")
            if clean:
                self._handle_raw_line(
                    cid=cid,
                    cname=cname,
                    default_app=default_app,
                    raw_line=clean,
                    checkpoint_ns=checkpoint_ns,
                )

    def _handle_raw_line(
        self,
        cid: str,
        cname: str,
        default_app: str,
        raw_line: str,
        checkpoint_ns: int,
    ) -> None:
        parsed, is_json = parse_log_line(
            raw_line,
            default_app,
            cname,
            service_name=default_app,
            http_5xx_as_error=self.config.http_5xx_as_error,
        )
        if checkpoint_ns > 0 and parsed.ts_ns <= checkpoint_ns:
            return

        with self._workers_lock:
            self._container_app_map[cid] = parsed.app_name
            if cid in self._container_meta:
                self._container_meta[cid]["app_name"] = parsed.app_name

        with self._multiline_lock:
            ready_events = self.multiline.feed(cid, parsed, is_json)

        for ev in ready_events:
            self._process_consolidated_event(cid, ev)

    def _process_consolidated_event(self, cid: str, ev: ParsedLogEvent) -> None:
        svc = ev.service_name or ev.app_name
        self.storage.record_log(
            ev.ts, ev.app_name, ev.container_name, ev.level, service_name=svc, host_name=self.host_name
        )
        self.storage.update_checkpoint(
            cid, ev.container_name, ev.app_name, ev.ts_ns, service_name=svc, host_name=self.host_name
        )
        if ev.http_metric is not None:
            self.storage.record_http(
                ev.ts, ev.app_name, ev.http_metric, service_name=svc, host_name=self.host_name
            )

        is_error = ev.level in {"ERROR", "CRITICAL"}
        fp = ""
        sanitized_sample = ""
        if is_error:
            sanitized_sample = sanitize_sensitive_data(ev.message)
            fp = compute_fingerprint(sanitized_sample)
            self.storage.record_error(
                fingerprint=fp,
                app_name=ev.app_name,
                level=ev.level,
                ts=ev.ts,
                sample=sanitized_sample,
                service_name=svc,
                host_name=self.host_name,
            )

        # Real-time Prometheus counters/histograms and Telegram alerts apply only from boot_ts onward
        if ev.ts < self.boot_ts:
            return

        self.metrics.record_log(
            ev.app_name, ev.container_name, ev.level, service=svc, host=self.host_name
        )
        if ev.http_metric is not None:
            self.metrics.record_http(ev.app_name, ev.http_metric, service=svc, host=self.host_name)

        if is_error:
            self.alert_engine.handle_alert(
                app_name=ev.app_name,
                container_name=ev.container_name,
                fingerprint=fp,
                level=ev.level,
                raw_message=sanitized_sample,
                service_name=svc,
                host_name=self.host_name,
            )

    def _run_multiline_flusher(self) -> None:
        interval = max(0.05, self.config.multiline_timeout_ms / 2000.0)
        while not self._stop_event.wait(interval):
            with self._multiline_lock:
                expired = self.multiline.flush_expired()
            for ev in expired:
                # Find container id by name fallback if needed; checkpoint key still safe
                cid = self._find_cid_by_container_name(ev.container_name)
                self._process_consolidated_event(cid, ev)

    def _find_cid_by_container_name(self, cname: str) -> str:
        with self._workers_lock:
            for cid, _ in self._workers.items():
                if cid.startswith(cname):
                    return cid
        return cname

    def _run_events_loop(self) -> None:
        since_ts = int(self.boot_ts.timestamp())
        backoff = 5.0
        first_iter = True
        while not self._stop_event.is_set():
            events = None
            try:
                if not first_iter:
                    if not self._discover_existing_containers(from_boot=True):
                        self._stop_event.wait(backoff)
                        backoff = min(30.0, backoff * 2.0)
                        continue
                first_iter = False
                client = self._get_client()
                events = client.events(
                    since=since_ts,
                    decode=True,
                    filters={"type": "container"},
                )
                with self._events_stream_lock:
                    self._active_events_stream = events
                self._mark_host_online()
                backoff = 5.0
                for event in events:
                    if self._stop_event.is_set():
                        break
                    with self._host_lock:
                        self._last_seen_utc = datetime.now(timezone.utc)
                    self.handle_docker_event(event)
                    ev_time = event.get("time")
                    if isinstance(ev_time, (int, float)) and ev_time > since_ts:
                        since_ts = int(ev_time)
                if not self._stop_event.is_set():
                    with self._host_lock:
                        is_online = self._online
                    self._stop_event.wait(1.0 if is_online else backoff)
            except Exception as exc:
                if not self._stop_event.is_set():
                    _stderr(f"Reconectando listener de eventos Docker ({self.host_name}): {exc}")
                    self._mark_host_offline(str(exc))
                    self._reset_client()
                    self._stop_event.wait(backoff)
                    backoff = min(30.0, backoff * 2.0)
            finally:
                with self._events_stream_lock:
                    if self._active_events_stream is events:
                        self._active_events_stream = None
                if events is not None and hasattr(events, "close"):
                    try:
                        events.close()
                    except Exception:
                        pass

    def inspect_container(self, container_ref: str) -> Optional[dict]:
        ref = (container_ref or "").strip()
        if not ref:
            return None
        client = self._get_client()
        try:
            container = client.containers.get(ref)
        except docker.errors.NotFound:
            return None
        attrs = getattr(container, "attrs", None)
        if not isinstance(attrs, dict):
            attrs = {}
        return sanitize_container_inspect(attrs, host_name=self.host_name)

    def handle_docker_event(self, event: dict) -> None:
        if not isinstance(event, dict):
            return
        if event.get("Type") not in (None, "container"):
            return

        action_raw = str(event.get("Action") or event.get("status") or "").strip()
        base_action = action_raw.split(":", 1)[0].lower()
        if base_action not in _TRACKED_DOCKER_EVENTS:
            return

        actor = event.get("Actor") or {}
        attrs = actor.get("Attributes") or {}
        cid = str(actor.get("ID") or event.get("id") or "")
        cname = str(attrs.get("name") or cid[:12] or "unknown").lstrip("/")

        if not should_monitor_container(
            container_id=cid,
            container_name=cname,
            labels=attrs,
            self_ids=self.self_ids,
            opt_out_label=self.config.opt_out_label,
            exclude_patterns=self.config.exclude_containers,
            is_local=self.is_local,
        ):
            return

        service_name = resolve_container_service_name(cname, attrs)
        with self._workers_lock:
            app_name = self._container_app_map.get(cid) or service_name

        ev_time = event.get("time")
        ts = (
            datetime.fromtimestamp(ev_time, tz=timezone.utc)
            if isinstance(ev_time, (int, float))
            else datetime.now(timezone.utc)
        )
        exit_code = str(attrs.get("exitCode", "")).strip()
        is_crit, reason_txt = is_critical_docker_event(
            action_raw, attrs, language=self.config.language
        )

        self.storage.record_docker_event(
            ts=ts,
            app_name=app_name,
            container_name=cname,
            event_type=base_action,
            exit_code=exit_code,
            details=reason_txt or action_raw,
            service_name=service_name,
            host_name=self.host_name,
        )
        if ts >= self.boot_ts:
            self.metrics.record_docker_event(
                app_name, cname, base_action, service=service_name, host=self.host_name
            )

        if base_action == "start":
            try:
                container = self._get_client().containers.get(cid)
                self._attach_container(container, from_boot=False)
            except Exception as exc:
                _stderr(f"Não foi possível anexar container recém-iniciado {cname}: {exc}")
        elif base_action in {"die", "destroy"}:
            self._detach_container(cid)

        if is_crit and ts >= self.boot_ts:
            fp = compute_docker_event_fingerprint(base_action, exit_code)
            ev_lbl = "Docker Event" if is_english(self.config.language) else "Evento Docker"
            alert_msg = f"{ev_lbl}: {action_raw}\n{reason_txt}"
            self.storage.record_error(
                fingerprint=fp,
                app_name=app_name,
                level="CRITICAL",
                ts=ts,
                sample=alert_msg,
                service_name=service_name,
                host_name=self.host_name,
            )
            self.alert_engine.handle_alert(
                app_name=app_name,
                container_name=cname,
                fingerprint=fp,
                level="CRITICAL",
                raw_message=alert_msg,
                service_name=service_name,
                host_name=self.host_name,
                immediate_critical=True,
            )


class MultiHostDockerWatcher:
    """Coordinates one DockerWatcher per configured local/remote Docker host."""

    def __init__(
        self,
        config: MonitorConfig,
        storage: MonitorStorage,
        metrics: MonitorMetrics,
        alert_engine: AlertEngine,
        docker_client=None,
        boot_ts: Optional[datetime] = None,
    ):
        self.config = config
        self.boot_ts = boot_ts or datetime.now(timezone.utc)
        if self.boot_ts.tzinfo is None:
            self.boot_ts = self.boot_ts.replace(tzinfo=timezone.utc)

        self.watchers: List[DockerWatcher] = []
        for idx, (h_name, h_url, is_local) in enumerate(config.get_docker_hosts()):
            injected_client = docker_client if (is_local or idx == 0) and docker_client is not None else None
            self.watchers.append(
                DockerWatcher(
                    config=config,
                    storage=storage,
                    metrics=metrics,
                    alert_engine=alert_engine,
                    docker_client=injected_client,
                    boot_ts=self.boot_ts,
                    host_name=h_name,
                    docker_url=h_url,
                    is_local=is_local,
                )
            )

    def start(self) -> None:
        for w in self.watchers:
            w.start()

    def stop(self) -> None:
        for w in self.watchers:
            w.stop()

    def get_monitored_count(self) -> int:
        return sum(w.get_monitored_count() for w in self.watchers)

    def get_monitored_containers_info(self) -> List[dict]:
        items: List[dict] = []
        for w in self.watchers:
            items.extend(w.get_monitored_containers_info())
        return items

    def get_hosts_status(self) -> List[dict]:
        return [w.get_host_status() for w in self.watchers]

    def inspect_container(
        self, container_ref: str, host_name: Optional[str] = None
    ) -> Tuple[Optional[dict], Optional[str], int]:
        ref = (container_ref or "").strip()
        if not ref:
            return None, "Container name or ID is required", 400

        target_host = (host_name or "").strip()
        if target_host:
            matched_watchers = [
                w for w in self.watchers if w.host_name.lower() == target_host.lower()
            ]
            if not matched_watchers:
                return None, f"Host '{target_host}' not found", 404
            watcher = matched_watchers[0]
            try:
                info = watcher.inspect_container(ref)
            except Exception as exc:
                return (
                    None,
                    f"Failed to inspect container on host '{watcher.host_name}': {exc}",
                    502,
                )
            if info is None:
                return (
                    None,
                    f"Container '{ref}' not found on host '{watcher.host_name}'",
                    404,
                )
            return info, None, 200

        matches: List[dict] = []
        errors: List[str] = []
        for w in self.watchers:
            try:
                info = w.inspect_container(ref)
                if info is not None:
                    matches.append(info)
            except Exception as exc:
                errors.append(f"{w.host_name}: {exc}")

        if len(matches) == 1:
            return matches[0], None, 200
        if len(matches) > 1:
            hosts_txt = ", ".join(m["host_name"] for m in matches)
            return (
                None,
                f"Container '{ref}' found on multiple hosts ({hosts_txt}); specify ?host=<host_name>",
                409,
            )
        if errors and len(errors) == len(self.watchers):
            return None, f"Failed to inspect container across hosts: {'; '.join(errors)}", 502
        return None, f"Container '{ref}' not found", 404
