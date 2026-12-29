from collections import deque
from datetime import datetime, timedelta, timezone
import hashlib
import sys
import threading
import time
from typing import Callable, Dict, List, Optional, Tuple

from monitor.alert_engine import AlertEngine
from monitor.config import MonitorConfig
from monitor.i18n import is_english
from monitor.metrics import MonitorMetrics
from monitor.storage import MonitorStorage


def _stderr(msg: str) -> None:
    try:
        sys.stderr.write(f"[AnomalyDetector] {msg}\n")
    except Exception:
        pass


def compute_anomaly_fingerprint(
    anomaly_type: str, app_name: str, service_name: str = "", extra: str = ""
) -> str:
    svc = (service_name or app_name).strip()
    key = f"anomalia:{anomaly_type}:{app_name}:{svc}"
    if extra:
        key = f"{key}:{extra}"
    digest = hashlib.sha256(key.encode("utf-8", errors="replace")).hexdigest()[:12]
    return f"fp:{digest}"


class AnomalyDetector:
    """Periodic behavioral anomaly detector running over SQLite WAL buckets."""

    def __init__(
        self,
        config: MonitorConfig,
        storage: MonitorStorage,
        alert_engine: AlertEngine,
        metrics: Optional[MonitorMetrics] = None,
        get_containers_info: Optional[Callable[[], List[dict]]] = None,
        boot_ts: Optional[datetime] = None,
    ):
        self.config = config
        self.storage = storage
        self.alert_engine = alert_engine
        self.metrics = metrics
        self.get_containers_info = get_containers_info or (lambda: [])
        dt_boot = boot_ts or datetime.now(timezone.utc)
        if dt_boot.tzinfo is None:
            dt_boot = dt_boot.replace(tzinfo=timezone.utc)
        self.boot_ts = dt_boot.astimezone(timezone.utc)

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._recent_anomalies: deque = deque(maxlen=50)
        self._metric_cooldown_until: Dict[Tuple[str, str, str, str], float] = {}
        self._log_spike_streaks: Dict[Tuple[str, str, str], int] = {}
        self._log_spike_severe_streaks: Dict[Tuple[str, str, str], int] = {}
        self._http_vol_spike_streaks: Dict[Tuple[str, str, str], int] = {}
        self._http_vol_spike_severe_streaks: Dict[Tuple[str, str, str], int] = {}
        self._http_vol_drop_streaks: Dict[Tuple[str, str, str], int] = {}
        self._http_vol_drop_severe_streaks: Dict[Tuple[str, str, str], int] = {}

    def get_recent_anomalies(self) -> List[dict]:
        with self._lock:
            return list(reversed(self._recent_anomalies))

    def start(self) -> None:
        if not self.config.anomaly_enabled or self._thread is not None:
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop,
            daemon=True,
            name="anomaly-detector",
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def _run_loop(self) -> None:
        interval = max(15, self.config.anomaly_check_interval_seconds)
        while not self._stop_event.wait(interval):
            try:
                self.evaluate_once()
            except Exception as exc:
                _stderr(f"Erro ao avaliar anomalias: {exc}")

    def _emit_anomaly(
        self,
        app_name: str,
        service_name: str,
        anomaly_type: str,
        title: str,
        summary_text: str,
        level: str,
        now_utc: datetime,
        now_mono: float,
        container_name: str = "",
        host_name: str = "",
        fp_extra: str = "",
    ) -> Optional[dict]:
        host = (host_name or self.config.host_name or "VPS").strip()
        svc = (service_name or app_name).strip()
        fp = compute_anomaly_fingerprint(anomaly_type, app_name, svc, extra=fp_extra)

        alerted = self.alert_engine.handle_anomaly_alert(
            app_name=app_name,
            service_name=svc,
            anomaly_type=anomaly_type,
            title=title,
            fingerprint=fp,
            summary_text=summary_text,
            level=level,
            container_name=container_name,
            now_mono=now_mono,
            now_utc=now_utc,
            host_name=host,
        )

        # Keep Prometheus/stats aligned even when Telegram is disabled
        should_record = alerted
        if not self.alert_engine.telegram_enabled and not self.alert_engine.noise_telegram_enabled:
            rule = self.storage.get_effective_rule(
                app_name, fp, now_utc=now_utc, service_name=svc, host_name=host
            )
            if rule is not None and rule["action"] in {"ignore", "snooze"}:
                should_record = False
            else:
                cd_key = (host, app_name, svc, fp)
                with self._lock:
                    if now_mono >= self._metric_cooldown_until.get(cd_key, 0.0):
                        self._metric_cooldown_until[cd_key] = (
                            now_mono + self.config.anomaly_cooldown_minutes * 60.0
                        )
                        should_record = True

        if not should_record:
            return None

        if self.metrics is not None:
            self.metrics.record_anomaly(app_name, anomaly_type, service=svc, host=host)

        record = {
            "ts": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "type": anomaly_type,
            "host_name": host,
            "app_name": app_name,
            "service_name": svc,
            "level": level,
            "fingerprint": fp,
            "summary": summary_text,
        }
        with self._lock:
            self._recent_anomalies.append(record)
        return record

    def evaluate_once(
        self,
        now_utc: Optional[datetime] = None,
        now_mono: Optional[float] = None,
    ) -> List[dict]:
        if not self.config.anomaly_enabled:
            return []

        now = now_utc or datetime.now(timezone.utc)
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        now = now.astimezone(timezone.utc)
        mono = time.monotonic() if now_mono is None else now_mono

        self.storage.flush()

        default_host = (self.config.host_name or "VPS").strip()
        containers = self.get_containers_info() or []
        opt_out_keys = set()
        http_opt_out_keys = set()
        for c in containers:
            h_low = str(c.get("host_name") or default_host).strip().lower()
            if c.get("anomaly_opt_out"):
                for k in (c.get("service_name"), c.get("app_name"), c.get("container_name")):
                    if k:
                        opt_out_keys.add((h_low, str(k).strip().lower()))
            if c.get("watch_http") is False:
                for k in (c.get("service_name"), c.get("app_name"), c.get("container_name")):
                    if k:
                        http_opt_out_keys.add((h_low, str(k).strip().lower()))

        def _is_opted_out(host_n: str, app_n: str, svc_n: str) -> bool:
            h_low = (host_n or default_host).strip().lower()
            return (
                (h_low, app_n.strip().lower()) in opt_out_keys
                or (h_low, svc_n.strip().lower()) in opt_out_keys
            )

        def _is_http_opted_out(host_n: str, app_n: str, svc_n: str) -> bool:
            h_low = (host_n or default_host).strip().lower()
            return (
                (h_low, app_n.strip().lower()) in http_opt_out_keys
                or (h_low, svc_n.strip().lower()) in http_opt_out_keys
            )

        oldest = self.storage.get_oldest_log_bucket_ts()
        warmed_up = (
            self.config.anomaly_warmup_hours == 0
            or (
                oldest is not None
                and (now - oldest) >= timedelta(hours=self.config.anomaly_warmup_hours)
            )
        )

        emitted: List[dict] = []
        win_min = self.config.anomaly_window_minutes
        en = is_english(self.config.language)

        # 1 & 2. Log & Error Spikes (time-of-day baseline + historical p99 + floor + warm-up)
        if warmed_up:
            baseline_mins, log_rows = self.storage.get_log_window_and_baseline(
                now_utc=now,
                window_minutes=win_min,
                baseline_days=self.config.anomaly_baseline_days,
            )
            seen_log_keys = set()
            if baseline_mins >= max(30, win_min):
                consec_req = max(1, self.config.anomaly_log_spike_consecutive)
                esc_factor = self.config.anomaly_escalation_factor
                peak_factor = self.config.anomaly_peak_factor
                for row in log_rows:
                    h_name = str(row.get("host_name") or default_host)
                    app = row["app_name"]
                    svc = row["service_name"]
                    if _is_opted_out(h_name, app, svc):
                        continue

                    s_key = (h_name, app, svc)
                    seen_log_keys.add(s_key)

                    rec_total = row["recent_total"]
                    base_total = row["baseline_total"]
                    p99_total = float(row.get("p99_total", 0.0) or 0.0)
                    log_limit = max(
                        float(self.config.anomaly_log_floor),
                        base_total * self.config.anomaly_log_factor,
                        p99_total * peak_factor,
                    )
                    if rec_total >= log_limit:
                        streak = self._log_spike_streaks.get(s_key, 0) + 1
                        self._log_spike_streaks[s_key] = streak
                    else:
                        streak = 0
                        self._log_spike_streaks.pop(s_key, None)

                    severe_log_limit = log_limit * esc_factor
                    if rec_total >= severe_log_limit:
                        sev_streak = self._log_spike_severe_streaks.get(s_key, 0) + 1
                        self._log_spike_severe_streaks[s_key] = sev_streak
                    else:
                        sev_streak = 0
                        self._log_spike_severe_streaks.pop(s_key, None)

                    peak_note = f", p99={p99_total:.0f}" if p99_total > 0 else ""
                    if sev_streak >= consec_req:
                        summary = (
                            f"Severe log volume ({sev_streak} cycles) in {win_min}m: "
                            f"current={rec_total} logs | hourly baseline={base_total:.1f}"
                            f"{peak_note} (limit={log_limit:.0f}, severe={severe_log_limit:.0f})"
                            if en
                            else f"Volume severo de logs ({sev_streak} ciclos) em {win_min}m: "
                            f"atual={rec_total} logs | baseline faixa horária={base_total:.1f}"
                            f"{peak_note} (limite={log_limit:.0f}, severo={severe_log_limit:.0f})"
                        )
                        rec = self._emit_anomaly(
                            app_name=app,
                            service_name=svc,
                            anomaly_type="log_spike_severe",
                            title="🔥 SEVERE LOOP/SPIKE [log_spike 5x]" if en else "🔥 LOOP/SPIKE SEVERO [log_spike 5x]",
                            summary_text=summary,
                            level="ERROR",
                            now_utc=now,
                            now_mono=mono,
                            host_name=h_name,
                        )
                        if rec is not None:
                            emitted.append(rec)
                    elif streak >= consec_req:
                        summary = (
                            f"Log volume in {win_min}m ({streak} cycles): current={rec_total} logs | "
                            f"hourly baseline={base_total:.1f}{peak_note} (limit={log_limit:.0f})"
                            if en
                            else f"Volume de logs em {win_min}m ({streak} ciclos): atual={rec_total} logs | "
                            f"baseline faixa horária={base_total:.1f}{peak_note} "
                            f"(limite={log_limit:.0f})"
                        )
                        rec = self._emit_anomaly(
                            app_name=app,
                            service_name=svc,
                            anomaly_type="log_spike",
                            title="📈 ANOMALY [log_spike]" if en else "📈 ANOMALIA [log_spike]",
                            summary_text=summary,
                            level="WARNING",
                            now_utc=now,
                            now_mono=mono,
                            host_name=h_name,
                        )
                        if rec is not None:
                            emitted.append(rec)

                    rec_err = row["recent_errors"]
                    base_err = row["baseline_errors"]
                    p99_err = float(row.get("p99_errors", 0.0) or 0.0)
                    err_limit = max(
                        float(self.config.anomaly_error_floor),
                        base_err * self.config.anomaly_error_factor,
                        p99_err * peak_factor,
                    )
                    if rec_err >= err_limit:
                        err_peak_note = f", p99={p99_err:.0f}" if p99_err > 0 else ""
                        summary = (
                            f"Errors (ERROR+CRITICAL) in {win_min}m: current={rec_err} | "
                            f"hourly baseline={base_err:.1f}{err_peak_note} (limit={err_limit:.0f})"
                            if en
                            else f"Erros (ERROR+CRITICAL) em {win_min}m: atual={rec_err} | "
                            f"baseline faixa horária={base_err:.1f}{err_peak_note} "
                            f"(limite={err_limit:.0f})"
                        )
                        rec = self._emit_anomaly(
                            app_name=app,
                            service_name=svc,
                            anomaly_type="error_spike",
                            title="🔥 ANOMALY [error_spike]" if en else "🔥 ANOMALIA [error_spike]",
                            summary_text=summary,
                            level="ERROR",
                            now_utc=now,
                            now_mono=mono,
                            host_name=h_name,
                        )
                        if rec is not None:
                            emitted.append(rec)

            for k in list(self._log_spike_streaks.keys()):
                if k not in seen_log_keys:
                    self._log_spike_streaks.pop(k, None)
                    self._log_spike_severe_streaks.pop(k, None)

        # 3. HTTP Volume Spikes, Latency & Error Rate Degradation
        http_rows = self.storage.get_http_window_and_baseline(
            now_utc=now,
            window_minutes=win_min,
            baseline_days=self.config.anomaly_baseline_days,
        )
        min_reqs = self.config.anomaly_http_min_requests
        esc_factor = self.config.anomaly_escalation_factor
        peak_factor = self.config.anomaly_peak_factor
        vol_consec_req = max(1, self.config.anomaly_http_volume_consecutive)
        seen_http_vol_keys = set()
        service_latency_level: Dict[Tuple[str, str, str], str] = {}

        for row in http_rows:
            h_name = str(row.get("host_name") or default_host)
            app = row["app_name"]
            svc = row["service_name"]
            if _is_opted_out(h_name, app, svc) or _is_http_opted_out(h_name, app, svc):
                continue

            reqs = row["recent_reqs"]

            if warmed_up and int(row.get("baseline_minutes", 0) or 0) >= max(30, win_min):
                s_key = (h_name, app, svc)
                seen_http_vol_keys.add(s_key)
                base_reqs = float(row.get("baseline_reqs", 0.0) or 0.0)
                p99_reqs = float(row.get("p99_reqs", 0.0) or 0.0)
                vol_limit = max(
                    float(self.config.anomaly_http_volume_floor),
                    base_reqs * self.config.anomaly_http_volume_factor,
                    p99_reqs * peak_factor,
                )
                severe_vol_limit = vol_limit * esc_factor

                if reqs >= vol_limit:
                    v_streak = self._http_vol_spike_streaks.get(s_key, 0) + 1
                    self._http_vol_spike_streaks[s_key] = v_streak
                else:
                    v_streak = 0
                    self._http_vol_spike_streaks.pop(s_key, None)

                if reqs >= severe_vol_limit:
                    v_sev_streak = self._http_vol_spike_severe_streaks.get(s_key, 0) + 1
                    self._http_vol_spike_severe_streaks[s_key] = v_sev_streak
                else:
                    v_sev_streak = 0
                    self._http_vol_spike_severe_streaks.pop(s_key, None)

                top_ep_lbl = "top endpoint" if en else "endpoint mais acessado"
                top_ep_note = (
                    f" | {top_ep_lbl}: {row['top_method']} {row['top_path']} "
                    f"({row['top_reqs']} reqs)"
                    if row.get("top_path")
                    else ""
                )
                vol_p99_note = f", p99={p99_reqs:.0f}" if p99_reqs > 0 else ""
                if v_sev_streak >= vol_consec_req:
                    summary = (
                        f"Severe HTTP volume ({v_sev_streak} cycles) in {win_min}m: "
                        f"current={reqs} reqs | hourly baseline={base_reqs:.1f}"
                        f"{vol_p99_note} (limit={vol_limit:.0f}, severe={severe_vol_limit:.0f})"
                        f"{top_ep_note}"
                        if en
                        else f"Volume severo HTTP ({v_sev_streak} ciclos) em {win_min}m: "
                        f"atual={reqs} reqs | baseline faixa horária={base_reqs:.1f}"
                        f"{vol_p99_note} (limite={vol_limit:.0f}, severo={severe_vol_limit:.0f})"
                        f"{top_ep_note}"
                    )
                    rec = self._emit_anomaly(
                        app_name=app,
                        service_name=svc,
                        anomaly_type="http_volume_spike_severe",
                        title="🔥 SEVERE HTTP SPIKE [volume 5x]" if en else "🔥 PICO SEVERO HTTP [volume 5x]",
                        summary_text=summary,
                        level="ERROR",
                        now_utc=now,
                        now_mono=mono,
                        host_name=h_name,
                    )
                    if rec is not None:
                        emitted.append(rec)
                elif v_streak >= vol_consec_req:
                    summary = (
                        f"HTTP volume in {win_min}m ({v_streak} cycles): current={reqs} reqs | "
                        f"hourly baseline={base_reqs:.1f}{vol_p99_note} "
                        f"(limit={vol_limit:.0f}){top_ep_note}"
                        if en
                        else f"Volume HTTP em {win_min}m ({v_streak} ciclos): atual={reqs} reqs | "
                        f"baseline faixa horária={base_reqs:.1f}{vol_p99_note} "
                        f"(limite={vol_limit:.0f}){top_ep_note}"
                    )
                    rec = self._emit_anomaly(
                        app_name=app,
                        service_name=svc,
                        anomaly_type="http_volume_spike",
                        title="📈 HTTP ANOMALY [volume]" if en else "📈 ANOMALIA HTTP [volume]",
                        summary_text=summary,
                        level="WARNING",
                        now_utc=now,
                        now_mono=mono,
                        host_name=h_name,
                    )
                    if rec is not None:
                        emitted.append(rec)

            if reqs < min_reqs:
                continue

            worst_ep_lbl = "worst endpoint" if en else "pior endpoint"
            ep_note = (
                f" | {worst_ep_lbl}: {row['worst_method']} {row['worst_path']} "
                f"({row['worst_avg_sec']:.2f}s)"
                if row.get("worst_path")
                else ""
            )

            if warmed_up and row["hist_reqs"] >= 10:
                p99_lat = float(row.get("p99_avg_sec", 0.0) or 0.0)
                lat_limit = max(
                    self.config.anomaly_latency_floor_seconds,
                    row["hist_avg_sec"] * self.config.anomaly_latency_factor,
                    p99_lat * peak_factor,
                )
                lat_peak_note = f", p99={p99_lat:.2f}s" if p99_lat > 0 else ""
                if row["recent_avg_sec"] >= lat_limit * esc_factor:
                    service_latency_level[(h_name, app, svc)] = "ERROR"
                    summary = (
                        f"Severe HTTP latency in {win_min}m: {row['recent_avg_sec']:.2f}s | "
                        f"baseline={row['hist_avg_sec']:.2f}s{lat_peak_note} "
                        f"(limit={lat_limit:.2f}s, severe={lat_limit * esc_factor:.2f}s, reqs={reqs}){ep_note}"
                        if en
                        else f"Latência HTTP severa em {win_min}m: {row['recent_avg_sec']:.2f}s | "
                        f"baseline={row['hist_avg_sec']:.2f}s{lat_peak_note} "
                        f"(limite={lat_limit:.2f}s, severo={lat_limit * esc_factor:.2f}s, reqs={reqs}){ep_note}"
                    )
                    rec = self._emit_anomaly(
                        app_name=app,
                        service_name=svc,
                        anomaly_type="http_latency_severe",
                        title="🚨 SEVERE HTTP DEGRADATION [latency 5x]" if en else "🚨 DEGRADAÇÃO SEVERA HTTP [latência 5x]",
                        summary_text=summary,
                        level="ERROR",
                        now_utc=now,
                        now_mono=mono,
                        host_name=h_name,
                    )
                    if rec is not None:
                        emitted.append(rec)
                elif row["recent_avg_sec"] >= lat_limit:
                    service_latency_level[(h_name, app, svc)] = "WARNING"
                    summary = (
                        f"Average HTTP latency in {win_min}m: {row['recent_avg_sec']:.2f}s | "
                        f"baseline={row['hist_avg_sec']:.2f}s{lat_peak_note} "
                        f"(limit={lat_limit:.2f}s, reqs={reqs}){ep_note}"
                        if en
                        else f"Latência HTTP média em {win_min}m: {row['recent_avg_sec']:.2f}s | "
                        f"baseline={row['hist_avg_sec']:.2f}s{lat_peak_note} "
                        f"(limite={lat_limit:.2f}s, reqs={reqs}){ep_note}"
                    )
                    rec = self._emit_anomaly(
                        app_name=app,
                        service_name=svc,
                        anomaly_type="http_latency",
                        title="🐢 HTTP DEGRADATION [latency]" if en else "🐢 DEGRADAÇÃO HTTP [latência]",
                        summary_text=summary,
                        level="WARNING",
                        now_utc=now,
                        now_mono=mono,
                        host_name=h_name,
                    )
                    if rec is not None:
                        emitted.append(rec)

            pct_5xx = (100.0 * row["recent_5xx"]) / reqs
            if row["recent_5xx"] >= 3 and pct_5xx >= self.config.anomaly_http_5xx_pct:
                summary = (
                    f"HTTP 5xx rate in {win_min}m: {pct_5xx:.1f}% ({row['recent_5xx']}/{reqs} reqs){ep_note}"
                    if en
                    else f"Taxa HTTP 5xx em {win_min}m: {pct_5xx:.1f}% "
                    f"({row['recent_5xx']}/{reqs} reqs){ep_note}"
                )
                rec = self._emit_anomaly(
                    app_name=app,
                    service_name=svc,
                    anomaly_type="http_5xx_spike",
                    title="🚨 HTTP DEGRADATION [5xx]" if en else "🚨 DEGRADAÇÃO HTTP [5xx]",
                    summary_text=summary,
                    level="ERROR",
                    now_utc=now,
                    now_mono=mono,
                    host_name=h_name,
                )
                if rec is not None:
                    emitted.append(rec)

            if warmed_up and row["hist_reqs"] >= 10:
                pct_4xx = (100.0 * row["recent_4xx"]) / reqs
                base_4xx_pct = (100.0 * row["hist_4xx"]) / row["hist_reqs"]
                limit_4xx = max(self.config.anomaly_http_4xx_pct, base_4xx_pct * 3.0)
                if row["recent_4xx"] >= 10 and pct_4xx >= limit_4xx:
                    severe_4xx_pct = min(90.0, max(limit_4xx * 2.0, 80.0))
                    if row["recent_4xx"] >= 50 and pct_4xx >= severe_4xx_pct:
                        summary = (
                            f"Severe HTTP 4xx rate in {win_min}m: {pct_4xx:.1f}% "
                            f"({row['recent_4xx']}/{reqs} reqs) | baseline={base_4xx_pct:.1f}%{ep_note}"
                            if en
                            else f"Taxa HTTP 4xx severa em {win_min}m: {pct_4xx:.1f}% "
                            f"({row['recent_4xx']}/{reqs} reqs) | baseline={base_4xx_pct:.1f}%{ep_note}"
                        )
                        rec = self._emit_anomaly(
                            app_name=app,
                            service_name=svc,
                            anomaly_type="http_4xx_spike_severe",
                            title="🚨 SEVERE HTTP DEGRADATION [4xx]" if en else "🚨 DEGRADAÇÃO SEVERA HTTP [4xx]",
                            summary_text=summary,
                            level="ERROR",
                            now_utc=now,
                            now_mono=mono,
                            host_name=h_name,
                        )
                    else:
                        summary = (
                            f"HTTP 4xx rate in {win_min}m: {pct_4xx:.1f}% "
                            f"({row['recent_4xx']}/{reqs} reqs) | baseline={base_4xx_pct:.1f}%{ep_note}"
                            if en
                            else f"Taxa HTTP 4xx em {win_min}m: {pct_4xx:.1f}% "
                            f"({row['recent_4xx']}/{reqs} reqs) | "
                            f"baseline={base_4xx_pct:.1f}%{ep_note}"
                        )
                        rec = self._emit_anomaly(
                            app_name=app,
                            service_name=svc,
                            anomaly_type="http_4xx_spike",
                            title="⚠️ HTTP DEGRADATION [4xx]" if en else "⚠️ DEGRADAÇÃO HTTP [4xx]",
                            summary_text=summary,
                            level="WARNING",
                            now_utc=now,
                            now_mono=mono,
                            host_name=h_name,
                        )
                    if rec is not None:
                        emitted.append(rec)

        for k in list(self._http_vol_spike_streaks.keys()):
            if k not in seen_http_vol_keys:
                self._http_vol_spike_streaks.pop(k, None)
                self._http_vol_spike_severe_streaks.pop(k, None)

        # 3b. Per-Endpoint HTTP Latency (anti-dilution + deduplication with service-wide alert)
        if warmed_up:
            ep_min_reqs = self.config.anomaly_http_endpoint_min_requests
            ep_rows = self.storage.get_http_endpoint_latency_and_baseline(
                now_utc=now,
                window_minutes=win_min,
                baseline_days=self.config.anomaly_baseline_days,
                min_endpoint_reqs=ep_min_reqs,
            )
            for er in ep_rows:
                h_name = str(er.get("host_name") or default_host)
                app = er["app_name"]
                svc = er["service_name"]
                if _is_opted_out(h_name, app, svc) or _is_http_opted_out(h_name, app, svc):
                    continue
                if er["hist_reqs"] < ep_min_reqs:
                    continue

                p99_ep_lat = float(er.get("p99_avg_sec", 0.0) or 0.0)
                ep_lat_limit = max(
                    self.config.anomaly_endpoint_latency_floor_seconds,
                    er["hist_avg_sec"] * self.config.anomaly_latency_factor,
                    p99_ep_lat * peak_factor,
                )
                ep_sev_limit = ep_lat_limit * esc_factor
                ep_label = f"{er['method']} {er['path']}"
                fp_extra = f"{er['method']}:{er['path']}"
                svc_lat_lvl = service_latency_level.get((h_name, app, svc))
                ep_p99_note = f", p99={p99_ep_lat:.2f}s" if p99_ep_lat > 0 else ""

                if er["recent_avg_sec"] >= ep_sev_limit and svc_lat_lvl != "ERROR":
                    summary = (
                        f"Severe latency on {ep_label} ({win_min}m): {er['recent_avg_sec']:.2f}s | "
                        f"max={er['recent_max_sec']:.2f}s, baseline={er['hist_avg_sec']:.2f}s"
                        f"{ep_p99_note} (limit={ep_lat_limit:.2f}s, severe={ep_sev_limit:.2f}s, "
                        f"reqs={er['recent_reqs']})"
                        if en
                        else f"Latência severa em {ep_label} ({win_min}m): {er['recent_avg_sec']:.2f}s | "
                        f"máx={er['recent_max_sec']:.2f}s, baseline={er['hist_avg_sec']:.2f}s"
                        f"{ep_p99_note} (limite={ep_lat_limit:.2f}s, severo={ep_sev_limit:.2f}s, "
                        f"reqs={er['recent_reqs']})"
                    )
                    rec = self._emit_anomaly(
                        app_name=app,
                        service_name=svc,
                        anomaly_type="http_endpoint_latency_severe",
                        title="🚨 SEVERE ENDPOINT DEGRADATION [latency 5x]" if en else "🚨 DEGRADAÇÃO SEVERA ENDPOINT [latência 5x]",
                        summary_text=summary,
                        level="ERROR",
                        now_utc=now,
                        now_mono=mono,
                        host_name=h_name,
                        fp_extra=fp_extra,
                    )
                    if rec is not None:
                        emitted.append(rec)
                elif er["recent_avg_sec"] >= ep_lat_limit and svc_lat_lvl not in {"WARNING", "ERROR"}:
                    summary = (
                        f"Average latency on {ep_label} ({win_min}m): {er['recent_avg_sec']:.2f}s | "
                        f"max={er['recent_max_sec']:.2f}s, baseline={er['hist_avg_sec']:.2f}s"
                        f"{ep_p99_note} (limit={ep_lat_limit:.2f}s, reqs={er['recent_reqs']})"
                        if en
                        else f"Latência média em {ep_label} ({win_min}m): {er['recent_avg_sec']:.2f}s | "
                        f"máx={er['recent_max_sec']:.2f}s, baseline={er['hist_avg_sec']:.2f}s"
                        f"{ep_p99_note} (limite={ep_lat_limit:.2f}s, reqs={er['recent_reqs']})"
                    )
                    rec = self._emit_anomaly(
                        app_name=app,
                        service_name=svc,
                        anomaly_type="http_endpoint_latency",
                        title="🐢 ENDPOINT DEGRADATION [latency]" if en else "🐢 DEGRADAÇÃO ENDPOINT [latência]",
                        summary_text=summary,
                        level="WARNING",
                        now_utc=now,
                        now_mono=mono,
                        host_name=h_name,
                        fp_extra=fp_extra,
                    )
                    if rec is not None:
                        emitted.append(rec)

        # 3c. Sudden HTTP Volume Drop (weekday vs weekend + active/online container check)
        if warmed_up:
            eligible_containers: Dict[Tuple[str, str], str] = {}
            for c in containers:
                if (
                    c.get("anomaly_opt_out")
                    or c.get("watch_http") is False
                    or c.get("host_online") is False
                ):
                    continue
                attached_at = c.get("attached_at") or self.boot_ts
                if attached_at.tzinfo is None:
                    attached_at = attached_at.replace(tzinfo=timezone.utc)
                ref_start = max(attached_at.astimezone(timezone.utc), self.boot_ts)
                if (now - ref_start) < timedelta(minutes=win_min):
                    continue
                h_low = str(c.get("host_name") or default_host).strip().lower()
                cname = str(c.get("container_name") or c.get("service_name") or "").strip()
                for k in (c.get("service_name"), c.get("app_name")):
                    if k:
                        eligible_containers.setdefault((h_low, str(k).strip().lower()), cname)

            if not eligible_containers:
                self._http_vol_drop_streaks.clear()
                self._http_vol_drop_severe_streaks.clear()
            else:
                drop_base_mins, drop_rows = self.storage.get_http_volume_drop_baseline(
                    now_utc=now,
                    window_minutes=win_min,
                    baseline_days=self.config.anomaly_baseline_days,
                    recent_days=self.config.anomaly_http_drop_recent_days,
                )
                seen_drop_keys = set()
                host_drop_candidates: Dict[str, List[dict]] = {}
                if drop_base_mins >= max(30, win_min):
                    drop_floor = float(self.config.anomaly_http_drop_baseline_floor)
                    drop_ratio = self.config.anomaly_http_drop_ratio
                    drop_sev_ratio = self.config.anomaly_http_drop_severe_ratio
                    drop_consec = max(1, self.config.anomaly_http_drop_consecutive)
                    drop_sev_consec = max(1, self.config.anomaly_http_drop_severe_consecutive)
                    p05_margin = self.config.anomaly_http_drop_p05_margin
                    for dr in drop_rows:
                        h_name = str(dr.get("host_name") or default_host)
                        app = dr["app_name"]
                        svc = dr["service_name"]
                        if _is_opted_out(h_name, app, svc) or _is_http_opted_out(h_name, app, svc):
                            continue
                        h_low = h_name.strip().lower()
                        cname = (
                            eligible_containers.get((h_low, svc.strip().lower()))
                            or eligible_containers.get((h_low, app.strip().lower()))
                        )
                        if cname is None:
                            continue

                        s_key = (h_name, app, svc)
                        seen_drop_keys.add(s_key)
                        base_reqs = float(dr.get("baseline_reqs", 0.0) or 0.0)
                        p05_reqs = float(dr.get("p05_reqs", 0.0) or 0.0)
                        rec_reqs = int(dr.get("recent_reqs", 0) or 0)
                        if base_reqs < drop_floor or p05_reqs <= 0.0:
                            self._http_vol_drop_streaks.pop(s_key, None)
                            self._http_vol_drop_severe_streaks.pop(s_key, None)
                            continue

                        p05_strict_limit = p05_reqs * (1.0 - p05_margin)
                        below_p05 = rec_reqs == 0 or rec_reqs < p05_strict_limit
                        is_drop = rec_reqs <= (base_reqs * drop_ratio) and below_p05
                        is_severe_drop = rec_reqs <= (base_reqs * drop_sev_ratio) and below_p05

                        if is_drop:
                            d_streak = self._http_vol_drop_streaks.get(s_key, 0) + 1
                            self._http_vol_drop_streaks[s_key] = d_streak
                        else:
                            d_streak = 0
                            self._http_vol_drop_streaks.pop(s_key, None)

                        if is_severe_drop:
                            d_sev_streak = self._http_vol_drop_severe_streaks.get(s_key, 0) + 1
                            self._http_vol_drop_severe_streaks[s_key] = d_sev_streak
                        else:
                            d_sev_streak = 0
                            self._http_vol_drop_severe_streaks.pop(s_key, None)

                        if en:
                            day_label = "weekend" if dr.get("is_weekend") else "weekday"
                        else:
                            day_label = "fim de semana" if dr.get("is_weekend") else "dia útil"
                        drop_pct = max(0.0, (1.0 - (rec_reqs / base_reqs)) * 100.0)
                        if d_sev_streak >= drop_sev_consec:
                            host_drop_candidates.setdefault(h_name, []).append(
                                {
                                    "is_severe": True,
                                    "app": app,
                                    "svc": svc,
                                    "cname": cname,
                                    "streak": d_sev_streak,
                                    "day_label": day_label,
                                    "rec_reqs": rec_reqs,
                                    "base_reqs": base_reqs,
                                    "p05_reqs": p05_reqs,
                                    "drop_pct": drop_pct,
                                }
                            )
                        elif d_streak >= drop_consec:
                            host_drop_candidates.setdefault(h_name, []).append(
                                {
                                    "is_severe": False,
                                    "app": app,
                                    "svc": svc,
                                    "cname": cname,
                                    "streak": d_streak,
                                    "day_label": day_label,
                                    "rec_reqs": rec_reqs,
                                    "base_reqs": base_reqs,
                                    "p05_reqs": p05_reqs,
                                    "drop_pct": drop_pct,
                                }
                            )

                for h_name, cands in host_drop_candidates.items():
                    if len(cands) == 1:
                        c = cands[0]
                        if c["is_severe"]:
                            summary = (
                                f"Severe HTTP traffic drop ({c['streak']} cycles, {c['day_label']}) in {win_min}m: "
                                f"current={c['rec_reqs']} reqs (-{c['drop_pct']:.0f}%) | baseline={c['base_reqs']:.1f}, "
                                f"p05={c['p05_reqs']:.0f}"
                                if en
                                else f"Queda severa de tráfego HTTP ({c['streak']} ciclos, {c['day_label']}) em {win_min}m: "
                                f"atual={c['rec_reqs']} reqs (-{c['drop_pct']:.0f}%) | baseline={c['base_reqs']:.1f}, "
                                f"p05={c['p05_reqs']:.0f}"
                            )
                            rec = self._emit_anomaly(
                                app_name=c["app"],
                                service_name=c["svc"],
                                anomaly_type="http_volume_drop_severe",
                                title="🚨 SEVERE HTTP DROP [volume]" if en else "🚨 QUEDA SEVERA HTTP [volume]",
                                summary_text=summary,
                                level="ERROR",
                                now_utc=now,
                                now_mono=mono,
                                container_name=c["cname"],
                                host_name=h_name,
                            )
                        else:
                            summary = (
                                f"HTTP volume drop ({c['streak']} cycles, {c['day_label']}) in {win_min}m: "
                                f"current={c['rec_reqs']} reqs (-{c['drop_pct']:.0f}%) | baseline={c['base_reqs']:.1f}, "
                                f"p05={c['p05_reqs']:.0f}"
                                if en
                                else f"Queda de volume HTTP ({c['streak']} ciclos, {c['day_label']}) em {win_min}m: "
                                f"atual={c['rec_reqs']} reqs (-{c['drop_pct']:.0f}%) | baseline={c['base_reqs']:.1f}, "
                                f"p05={c['p05_reqs']:.0f}"
                            )
                            rec = self._emit_anomaly(
                                app_name=c["app"],
                                service_name=c["svc"],
                                anomaly_type="http_volume_drop",
                                title="📉 HTTP VOLUME DROP" if en else "📉 QUEDA DE VOLUME HTTP",
                                summary_text=summary,
                                level="WARNING",
                                now_utc=now,
                                now_mono=mono,
                                container_name=c["cname"],
                                host_name=h_name,
                            )
                        if rec is not None:
                            emitted.append(rec)
                    else:
                        any_severe = any(c["is_severe"] for c in cands)
                        ordered = sorted(
                            cands,
                            key=lambda c: (not c["is_severe"], -c["drop_pct"], c["svc"]),
                        )
                        day_label = ordered[0]["day_label"]
                        svc_items = ", ".join(
                            f"{c['svc']}={c['rec_reqs']}/{c['base_reqs']:.0f} (-{c['drop_pct']:.0f}%)"
                            for c in ordered[:8]
                        )
                        if len(ordered) > 8:
                            svc_items += f" (+{len(ordered) - 8})"
                        if any_severe:
                            summary = (
                                f"Correlated severe HTTP traffic drop across {len(ordered)} services "
                                f"({day_label}, {win_min}m): {svc_items}"
                                if en
                                else f"Queda severa correlacionada de tráfego HTTP em {len(ordered)} serviços "
                                f"({day_label}, {win_min}m): {svc_items}"
                            )
                            rec = self._emit_anomaly(
                                app_name="DockerHost",
                                service_name=h_name,
                                anomaly_type="http_volume_drop_severe_correlated",
                                title=(
                                    "🚨 CORRELATED SEVERE HTTP DROP [host]"
                                    if en
                                    else "🚨 QUEDA SEVERA CORRELACIONADA HTTP [host]"
                                ),
                                summary_text=summary,
                                level="ERROR",
                                now_utc=now,
                                now_mono=mono,
                                host_name=h_name,
                            )
                        else:
                            summary = (
                                f"Correlated HTTP volume drop across {len(ordered)} services "
                                f"({day_label}, {win_min}m): {svc_items}"
                                if en
                                else f"Queda correlacionada de volume HTTP em {len(ordered)} serviços "
                                f"({day_label}, {win_min}m): {svc_items}"
                            )
                            rec = self._emit_anomaly(
                                app_name="DockerHost",
                                service_name=h_name,
                                anomaly_type="http_volume_drop_correlated",
                                title=(
                                    "📉 CORRELATED HTTP DROP [host]"
                                    if en
                                    else "📉 QUEDA CORRELACIONADA HTTP [host]"
                                ),
                                summary_text=summary,
                                level="WARNING",
                                now_utc=now,
                                now_mono=mono,
                                host_name=h_name,
                            )
                        if rec is not None:
                            emitted.append(rec)

                for k in list(self._http_vol_drop_streaks.keys()):
                    if k not in seen_drop_keys:
                        self._http_vol_drop_streaks.pop(k, None)
                        self._http_vol_drop_severe_streaks.pop(k, None)

        # 4. Crash Loop / Restart Storm (always active, independent of warm-up)
        restart_rows = self.storage.get_recent_restart_counts(
            now_utc=now, window_minutes=self.config.anomaly_restart_window_minutes
        )
        for row in restart_rows:
            h_name = str(row.get("host_name") or default_host)
            app = row["app_name"]
            svc = row["service_name"]
            if _is_opted_out(h_name, app, svc):
                continue
            eff = row["effective_restarts"]
            if eff >= self.config.anomaly_restart_threshold:
                summary = (
                    f"Container {row['container_name']} restarted {eff}x in the last "
                    f"{self.config.anomaly_restart_window_minutes}m "
                    f"(die={row['die_count']}, restart={row['restart_count']})"
                    if en
                    else f"Container {row['container_name']} reiniciou {eff}x nos últimos "
                    f"{self.config.anomaly_restart_window_minutes}m "
                    f"(die={row['die_count']}, restart={row['restart_count']})"
                )
                rec = self._emit_anomaly(
                    app_name=app,
                    service_name=svc,
                    anomaly_type="crash_loop",
                    title="🔄 CRASH LOOP",
                    summary_text=summary,
                    level="CRITICAL",
                    now_utc=now,
                    now_mono=mono,
                    container_name=row["container_name"],
                    host_name=h_name,
                )
                if rec is not None:
                    emitted.append(rec)

        # 5. Sudden Silence / Dead-Man's Switch (explicit opt-in only)
        silence_cfg_set = set(self.config.anomaly_silence_services)
        for c in containers:
            if c.get("anomaly_opt_out") or c.get("host_online") is False:
                continue
            h_name = str(c.get("host_name") or default_host).strip()
            h_low = h_name.lower()
            app = str(c.get("app_name") or c.get("service_name") or "").strip()
            svc = str(c.get("service_name") or app).strip()
            cname = str(c.get("container_name") or svc).strip()
            if not app and not svc:
                continue

            is_opt_in = bool(c.get("watch_silence")) or any(
                key in silence_cfg_set
                for key in (
                    svc.lower(),
                    app.lower(),
                    cname.lower(),
                    f"{h_low}:{svc.lower()}",
                    f"{h_low}:{app.lower()}",
                )
            )
            if not is_opt_in:
                continue

            silence_min = c.get("silence_minutes") or self.config.anomaly_silence_minutes
            attached_at = c.get("attached_at") or self.boot_ts
            if attached_at.tzinfo is None:
                attached_at = attached_at.replace(tzinfo=timezone.utc)
            ref_start = max(attached_at.astimezone(timezone.utc), self.boot_ts)
            if (now - ref_start) < timedelta(minutes=silence_min):
                continue

            watch_http = c.get("watch_http", True) is not False
            active_svcs = self.storage.get_active_services_in_window(
                now_utc=now, window_minutes=silence_min, include_http=watch_http
            )
            if (
                (h_low, svc.lower()) not in active_svcs
                and (h_low, app.lower()) not in active_svcs
                and (h_low, cname.lower()) not in active_svcs
            ):
                severe_silence_min = max(
                    silence_min + 1,
                    int(round(silence_min * self.config.anomaly_escalation_factor)),
                )
                is_severe_silence = False
                if (now - ref_start) >= timedelta(minutes=severe_silence_min):
                    severe_active = self.storage.get_active_services_in_window(
                        now_utc=now,
                        window_minutes=severe_silence_min,
                        include_http=watch_http,
                    )
                    if (
                        (h_low, svc.lower()) not in severe_active
                        and (h_low, app.lower()) not in severe_active
                        and (h_low, cname.lower()) not in severe_active
                    ):
                        is_severe_silence = True

                if is_severe_silence:
                    if watch_http:
                        summary = (
                            f"Prolonged silence (>= {severe_silence_min}m / 5x) with no logs or HTTP traffic "
                            f"even though container {cname} is running"
                            if en
                            else f"Silêncio prolongado (>= {severe_silence_min}m / 5x) sem nenhum log ou HTTP "
                            f"apesar do container {cname} estar em execução"
                        )
                    else:
                        summary = (
                            f"Prolonged silence (>= {severe_silence_min}m / 5x) with no logs "
                            f"even though container {cname} is running"
                            if en
                            else f"Silêncio prolongado (>= {severe_silence_min}m / 5x) sem nenhum log "
                            f"apesar do container {cname} estar em execução"
                        )
                    rec = self._emit_anomaly(
                        app_name=app,
                        service_name=svc,
                        anomaly_type="silence_severe",
                        title="🚨 PROLONGED SILENCE [5x]" if en else "🚨 SILÊNCIO PROLONGADO [5x]",
                        summary_text=summary,
                        level="ERROR",
                        now_utc=now,
                        now_mono=mono,
                        container_name=cname,
                        host_name=h_name,
                    )
                else:
                    if watch_http:
                        summary = (
                            f"Opt-in service with no logs or HTTP requests for >= {silence_min}m "
                            f"even though container {cname} is running"
                            if en
                            else f"Serviço opt-in sem nenhum log ou requisição HTTP há >= {silence_min}m "
                            f"apesar do container {cname} estar em execução"
                        )
                    else:
                        summary = (
                            f"Opt-in service with no logs for >= {silence_min}m "
                            f"even though container {cname} is running"
                            if en
                            else f"Serviço opt-in sem nenhum log há >= {silence_min}m "
                            f"apesar do container {cname} estar em execução"
                        )
                    rec = self._emit_anomaly(
                        app_name=app,
                        service_name=svc,
                        anomaly_type="silence",
                        title="🔇 SUDDEN SILENCE" if en else "🔇 SILÊNCIO SÚBITO",
                        summary_text=summary,
                        level="WARNING",
                        now_utc=now,
                        now_mono=mono,
                        container_name=cname,
                        host_name=h_name,
                    )
                if rec is not None:
                    emitted.append(rec)

        return emitted
