from datetime import datetime, timedelta, timezone
import fnmatch
import os
import re
import sys
import threading
import time
from typing import Dict, List, Optional, Set, Tuple

import docker

from monitor.alert_engine import AlertEngine
from monitor.config import MonitorConfig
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
    if clean_name in {"csctracker-monitor"}:
        return False

    for pattern in exclude_patterns:
        if fnmatch.fnmatch(clean_name, pattern) or fnmatch.fnmatch(svc_name, pattern):
            return False

    return True


def is_critical_docker_event(action: str, attributes: Optional[dict]) -> Tuple[bool, str]:
    act = (action or "").strip().lower()
    attrs = attributes or {}
    if act == "oom":
        return True, "Container sofreu OOMKilled (falta de memória)"
    if act == "die":
        exit_code = str(attrs.get("exitCode", "")).strip()
        if exit_code and exit_code != "0":
            return True, f"Container encerrou inesperadamente (exitCode={exit_code})"
    if act == "health_status" or act.startswith("health_status:"):
        status_val = str(attrs.get("health_status", "")).strip().lower()
        if "unhealthy" in act or "unhealthy" in status_val:
            return True, "Healthcheck do container reportou unhealthy"
    return False, ""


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
    """Streams logs and lifecycle events from Docker containers via docker.sock."""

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
        self.storage = storage
        self.metrics = metrics
        self.alert_engine = alert_engine
        self._external_client = docker_client
        self._client = docker_client
        self.boot_ts = boot_ts or datetime.now(timezone.utc)
        if self.boot_ts.tzinfo is None:
            self.boot_ts = self.boot_ts.replace(tzinfo=timezone.utc)

        self.self_ids = detect_self_container_ids()
        self.multiline = MultilineBuffer(timeout_ms=config.multiline_timeout_ms)
        self._multiline_lock = threading.Lock()
        self._workers_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._workers: Dict[str, Tuple[threading.Event, threading.Thread]] = {}
        self._container_app_map: Dict[str, str] = {}
        self._container_meta: Dict[str, dict] = {}
        self._events_thread: Optional[threading.Thread] = None
        self._flush_thread: Optional[threading.Thread] = None

    def _get_client(self):
        if self._client is None:
            self._client = docker.DockerClient(base_url=self.config.docker_socket_url)
        return self._client

    def get_monitored_count(self) -> int:
        with self._workers_lock:
            return len(self._workers)

    def get_monitored_containers_info(self) -> List[dict]:
        with self._workers_lock:
            return [dict(meta) for meta in self._container_meta.values()]

    def start(self) -> None:
        self._stop_event.clear()
        self._discover_existing_containers()

        self._events_thread = threading.Thread(
            target=self._run_events_loop,
            daemon=True,
            name="docker-events-watcher",
        )
        self._events_thread.start()

        self._flush_thread = threading.Thread(
            target=self._run_multiline_flusher,
            daemon=True,
            name="multiline-flusher",
        )
        self._flush_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        with self._workers_lock:
            workers = list(self._workers.items())
            self._workers.clear()
            self._container_meta.clear()
            self.metrics.set_monitored_containers(0)

        for cid, (stop_ev, thread) in workers:
            stop_ev.set()
            thread.join(timeout=2.0)

        if self._events_thread is not None:
            self._events_thread.join(timeout=2.0)
        if self._flush_thread is not None:
            self._flush_thread.join(timeout=2.0)

        with self._multiline_lock:
            remaining = self.multiline.flush_all()
        for ev in remaining:
            self._process_consolidated_event(ev.container_name, ev)

        if self._client is not None and self._external_client is None:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None

    def _discover_existing_containers(self) -> None:
        try:
            containers = self._get_client().containers.list()
        except Exception as exc:
            _stderr(f"Falha ao listar containers no boot: {exc}")
            return

        for container in containers:
            self._attach_container(container, from_boot=True)

    def _attach_container(self, container, from_boot: bool = False) -> None:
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
        ):
            return

        default_app = resolve_container_service_name(cname, labels)
        anom_val = str(labels.get("logmonitor.anomaly", "")).strip().lower()
        anomaly_opt_out = anom_val in {"false", "0", "no", "off"}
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
                return
            c_stop = threading.Event()
            t = threading.Thread(
                target=self._watch_container_logs,
                args=(container, cid, cname, default_app, from_boot, c_stop),
                daemon=True,
                name=f"log-stream-{cname[:24]}",
            )
            self._workers[cid] = (c_stop, t)
            self._container_app_map[cid] = default_app
            self._container_meta[cid] = {
                "container_id": cid,
                "container_name": cname,
                "service_name": default_app,
                "app_name": default_app,
                "attached_at": datetime.now(timezone.utc),
                "anomaly_opt_out": anomaly_opt_out,
                "watch_silence": watch_silence,
                "silence_minutes": silence_minutes,
            }
            self.metrics.set_monitored_containers(len(self._workers))
            t.start()

    def _detach_container(self, cid: str) -> None:
        with self._workers_lock:
            item = self._workers.pop(cid, None)
            self._container_meta.pop(cid, None)
            self.metrics.set_monitored_containers(len(self._workers))
        if item is not None:
            stop_ev, _ = item
            stop_ev.set()

    def _resolve_since_and_checkpoint(
        self, cid: str, from_boot: bool
    ) -> Tuple[int, int]:
        checkpoint_ns = self.storage.get_checkpoint(cid) or 0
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
                self._workers.pop(cid, None)
                self._container_meta.pop(cid, None)
                self.metrics.set_monitored_containers(len(self._workers))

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
            ev.ts, ev.app_name, ev.container_name, ev.level, service_name=svc
        )
        self.storage.update_checkpoint(
            cid, ev.container_name, ev.app_name, ev.ts_ns, service_name=svc
        )
        if ev.http_metric is not None:
            self.storage.record_http(
                ev.ts, ev.app_name, ev.http_metric, service_name=svc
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
            )

        # Real-time Prometheus counters/histograms and Telegram alerts apply only from boot_ts onward
        if ev.ts < self.boot_ts:
            return

        self.metrics.record_log(
            ev.app_name, ev.container_name, ev.level, service=svc
        )
        if ev.http_metric is not None:
            self.metrics.record_http(ev.app_name, ev.http_metric, service=svc)

        if is_error:
            self.alert_engine.handle_alert(
                app_name=ev.app_name,
                container_name=ev.container_name,
                fingerprint=fp,
                level=ev.level,
                raw_message=sanitized_sample,
                service_name=svc,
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
        while not self._stop_event.is_set():
            try:
                client = self._get_client()
                events = client.events(
                    since=since_ts,
                    decode=True,
                    filters={"type": "container"},
                )
                for event in events:
                    if self._stop_event.is_set():
                        break
                    self.handle_docker_event(event)
                    ev_time = event.get("time")
                    if isinstance(ev_time, (int, float)) and ev_time > since_ts:
                        since_ts = int(ev_time)
            except Exception as exc:
                if not self._stop_event.is_set():
                    _stderr(f"Reconectando listener de eventos Docker: {exc}")
                    self._stop_event.wait(2.0)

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
        is_crit, reason_txt = is_critical_docker_event(action_raw, attrs)

        self.storage.record_docker_event(
            ts=ts,
            app_name=app_name,
            container_name=cname,
            event_type=base_action,
            exit_code=exit_code,
            details=reason_txt or action_raw,
            service_name=service_name,
        )
        if ts >= self.boot_ts:
            self.metrics.record_docker_event(
                app_name, cname, base_action, service=service_name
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
            alert_msg = f"Evento Docker: {action_raw}\n{reason_txt}"
            self.storage.record_error(
                fingerprint=fp,
                app_name=app_name,
                level="CRITICAL",
                ts=ts,
                sample=alert_msg,
                service_name=service_name,
            )
            self.alert_engine.handle_alert(
                app_name=app_name,
                container_name=cname,
                fingerprint=fp,
                level="CRITICAL",
                raw_message=alert_msg,
                service_name=service_name,
            )
