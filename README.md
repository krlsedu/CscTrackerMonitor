**English** | [Português (Brasil)](README.pt-BR.md)

# CscTrackerMonitor

[![CI](https://github.com/krlsedu/CscTrackerMonitor/actions/workflows/ci.yml/badge.svg)](https://github.com/krlsedu/CscTrackerMonitor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.11%2B%20%7C%203.15-blue.svg)](https://www.python.org/)
[![Docker Hub](https://img.shields.io/badge/Docker%20Hub-krlsedu%2Fcsctracker--monitor-2496ED?logo=docker&logoColor=white)](https://hub.docker.com/r/krlsedu/csctracker-monitor)

Lightweight, zero-coupling observability service for Docker containers (single or multi-host) via read-only `docker.sock`. It parses structured/unstructured logs and HTTP metrics in real time, persists aggregated statistics and behavioral baselines in SQLite WAL, exposes Prometheus `/metrics` (with automatic gzip compression and path cardinality protection), detects behavioral anomalies, and ships an interactive bilingual (`en` / `pt-BR`) Telegram bot with pluggable AI triage.

---

## Architecture

```mermaid
flowchart LR
    DS["/var/run/docker.sock:ro<br/>+ Remote Hosts (tcp://...)"] --> DW["MultiHostDockerWatcher<br/>Streams logs & lifecycle events"]
    DW --> P["3-Layer Parser + DLP<br/>JSON / Heuristics / Multiline<br/>+ Sensitive Data Redaction"]
    P --> DB["SQLite WAL (Batch Flush)<br/>Buckets, Errors, Rules, Checkpoints"]
    P --> PM["Prometheus /metrics<br/>Gzip + Bounded Path Cardinality"]
    P --> AE["Alert Engine<br/>Thresholds, Cooldowns, Anti-Storm<br/>+ Noise Group Routing"]
    DB --> AD["Anomaly Detector<br/>Hourly Baseline + 14d p99 + 5x Escalation"]
    AD --> AE
    AE --> AI["Pluggable AIProvider<br/>(none | csctracker)<br/>+ Anti-Loop Guard"]
    AE --> TG["Telegram Bot<br/>Commands, Alert Replies, NL Queries"]
    DB --> API["HTTP API (Waitress)<br/>/health, /stats, /metrics"]
    PM --> GR["Grafana Dashboards<br/>(EN & PT-BR)"]
```

---

## Key Features

- **Zero Coupling on Monitored Containers:** Automatically discovers containers and streams logs & Docker lifecycle events (`start`, `stop`, `restart`, `die`, `oom`, `kill`, `destroy`, `health_status`) via `/var/run/docker.sock:ro`.
- **Multi-Host Support:** Monitor local and remote Docker hosts simultaneously via `MONITOR_REMOTE_HOSTS` (`tcp://...:7007|HostName`), with `monitor_host_up` metrics and `host_offline` / `host_recovered` alerts.
- **3-Layer Log Parser & DLP Sanitization:**
  - Layer 1: Structured JSON logs (`levelname`, `type`, `level`, `severity`, `lvl`, `appName`/`app_name`, HTTP `method`, `path`, `status`, `duration`).
  - Layer 2: Text heuristics for third-party images (never classifying `stderr` as an error solely by stream, nor HTTP 200 JSON payloads containing `"error"`).
  - Layer 3: Multiline stacktrace grouping (`MultilineBuffer`).
  - Built-in DLP (`sanitize_sensitive_data`) masks passwords, tokens, JWTs, API keys, URL credentials, and `Authorization` headers before storage, Telegram alerts, or AI calls.
- **HTTP Visibility & Cardinality Protection:** Extracts `2xx`/`3xx`/`4xx`/`5xx` counts and latency histograms; normalizes dynamic path segments (`:uuid`, `:hex`, `:id`) and caps distinct paths per `(host, app, service)` (`MONITOR_MAX_PATH_CARDINALITY=80`, overflow mapped to `/:other`). Optional `HTTP_5XX_AS_ERROR=true` promotes `status >= 500` logs to `ERROR`.
- **SQLite WAL Batch Persistence & Backfill:** Accumulates counters in RAM and flushes periodically (`MONITOR_FLUSH_INTERVAL_SECONDS=30`) and on graceful shutdown. On restart, `last_ts_ns` checkpoints backfill SQLite stats (up to `MONITOR_MAX_BACKFILL_HOURS`) without re-firing old Telegram alerts or Prometheus spikes.
- **Noise Control & Anti-Storm Routing:** Default `5x/1m` threshold for `ERROR` (`ceil(eff * 0.10)` for `CRITICAL`), per-service and global anti-storm caps, and optional muted channel (`TELEGRAM_NOISE_CHAT_ID`) for 1st-ever occurrences, `WARNING` anomalies, and storm-suppressed alerts.
- **Behavioral Anomaly Detection:** Time-of-day baselines with `24h` warm-up, 14-day `p99` peak guard, `5x` severity escalation, per-endpoint latency anti-dilution, weekday/weekend HTTP volume drop detection, crash loop detection, and opt-in Dead-Man's Switch silence detection.
- **Bilingual (`en` & `pt-BR`) Experience:** Configurable via `MONITOR_LANGUAGE=en` or `pt-BR` for Telegram bot replies, alerts, anomaly summaries, and AI prompts; Telegram accepts both English and Portuguese command aliases (`/errors` or `/erros`, `/slow` or `/lentos`, `/anomalies` or `/anomalias`, `/rules` or `/regras`, `/help` or `/ajuda`), plus ready-to-import EN and PT-BR Grafana dashboards.
- **Pluggable `AIProvider`:** Run completely standalone (`AI_PROVIDER=none`) or integrate an AI gateway (`AI_PROVIDER=csctracker`, or implement your own `AIProvider` subclass) for short SRE root-cause triage, natural-language alert rule replies (`ignore`, `snooze`, `threshold`, `remove`), and free-text Q&A over SQLite snapshots.

---

## Quick Start (Docker Compose)

Ready-to-run standalone configuration using the public Docker Hub image (`AI_PROVIDER=none`, English output):

```yaml
services:
  monitor:
    image: krlsedu/csctracker-monitor:latest
    container_name: csctracker-monitor
    restart: unless-stopped
    stop_grace_period: 35s
    ports:
      - "5000:5000"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - ./data:/app/data
    environment:
      - PORT=5000
      - MONITOR_LANGUAGE=en
      - MONITOR_HOST_NAME=my-server
      - MONITOR_DB_PATH=/app/data/monitor.db
      - AI_PROVIDER=none
      - AI_ENABLED=false
      # Optional Telegram alerts & interactive bot:
      # - TELEGRAM_MONITOR_TOKEN=123456:ABC...
      # - TELEGRAM_MONITOR_CHAT_ID=-1001234567890
      # - TELEGRAM_NOISE_CHAT_ID=-1009876543210
      # - TELEGRAM_ALLOWED_USER_IDS=123456789
    labels:
      - "logmonitor.enabled=false"
```

Start the service:

```bash
docker compose up -d
```

> See [`.env.example`](.env.example) for all available environment variables and [`SECURITY.md`](SECURITY.md) for hardening recommendations when mounting `docker.sock` or connecting remote hosts.

---

## HTTP Endpoints

Served via Waitress WSGI (`csctracker-py-core` `Starter`) on `PORT` (default `5000`):

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `/health` | `GET` | Returns `{"status": "UP", "monitored_containers": <int>, "hosts": [...]}`. |
| `/metrics` | `GET` | Prometheus text exposition (supports `Accept-Encoding: gzip`). |
| `/stats` | `GET` | Flushes in-RAM SQLite buffer and returns real-time JSON summary (`summary`, `top_errors`, `slowest_endpoints`, `http_status_summary`, `http_error_endpoints`, `active_rules`, `recent_anomalies`). |
| `/events` | `GET` | Flushes buffer and lists detailed Docker lifecycle events (`ts`, `host_name`, `app_name`, `service_name`, `container_name`, `event_type`, `exit_code`, `details`) filtered by `minutes`/`hours`, `host`, `app`, `service`, `container`, `action` (or `event_type`, comma-separated), and `limit` (`1..200`, default `50`). |
| `/errors` | `GET` | Flushes buffer and returns detailed error fingerprints (`window_count`, `count`, `last_sample`, `ai_summary`) and `recent_anomalies` filtered by `minutes`/`hours`, `host`, `app`, `service`, `level` (comma-separated), and `limit` (`1..100`, default `20`). |
| `/containers/<ref>/inspect` | `GET` | Read-only sanitized container inspect (`?host=` optional). Exposes `state` (`oom_killed`, `exit_code`, `finished_at`, `health`), `restart_count`, `host_config` (`memory`, `nano_cpus`, `restart_policy`), `mounts`, `networks`, redacted `labels`, and **`env_keys` only** (never returns environment variable values). |

### `/stats` Query Parameters

| Parameter | Type / Range | Default | Description |
| :--- | :--- | :--- | :--- |
| `minutes` | `int` (`1..43200`) | `None` | Lookback window in minutes (takes precedence over `hours` when provided). |
| `hours` | `float` (`>0..720`) | `24` | Lookback window in hours (accepts fractional values, e.g. `0.5` = 30 min). |
| `limit` | `int` (`1..100`) | `10` | Max items in `top_errors`, `slowest_endpoints`, and `http_error_endpoints`. |
| `host` | `str` | `None` | Case-insensitive host filter (applies to `summary`, error/HTTP lists, and `recent_anomalies`). |
| `app` | `str` | `None` | Case-insensitive `app_name` filter (applies to `top_errors`, `slowest_endpoints`, `http_status_summary`, `http_error_endpoints`). |
| `service` | `str` | `None` | Case-insensitive Docker service filter (useful when multiple services share an `app_name`). |

> The response includes the effective `window_minutes` (and `hours`), and each item in `top_errors` exposes both `window_count` (occurrences within the requested window) and `count` (historical total since `first_seen`).

---

## Prometheus & Grafana

### Prometheus Scrape Configuration

```yaml
scrape_configs:
  - job_name: "csctracker-monitor"
    scrape_interval: 15s
    metrics_path: "/metrics"
    static_configs:
      - targets: ["csctracker-monitor:5000"]
```

### Exported Metrics (`monitor/metrics.py`)

| Metric | Type | Labels |
| :--- | :--- | :--- |
| `monitor_logs_total` | Counter | `host`, `app`, `service`, `container`, `level` |
| `monitor_http_requests_total` | Counter | `host`, `app`, `service`, `method`, `path`, `status`, `status_class` |
| `monitor_http_request_duration_seconds` | Histogram | `host`, `app`, `service`, `method`, `path` |
| `monitor_docker_events_total` | Counter | `host`, `app`, `service`, `container`, `event` |
| `monitor_alerts_sent_total` | Counter | `host`, `app`, `service`, `level`, `reason` |
| `monitor_anomalies_total` | Counter | `host`, `app`, `service`, `type` |
| `monitor_monitored_containers` | Gauge | `host` |
| `monitor_host_up` | Gauge | `host` |
| `monitor_alerts_dropped_total` | Counter | `reason` |
| `monitor_telegram_errors_total` | Counter | `operation`, `reason` |
| `monitor_flush_duration_seconds` | Histogram | *(none)* |

> External scanner probes (`.php`, `.asp`, `.env`, `/wp-*`, `/cgi-bin/*`, traversal `..`, etc.) are automatically collapsed to `/:probe` and excluded from `MONITOR_MAX_PATH_CARDINALITY` so they never push real routes into `/:other`.

### Grafana Dashboards

Import the dashboard matching your preferred language in Grafana (**Dashboards ➔ New ➔ Import**) and select your Prometheus datasource:
- **English:** [`grafana/dashboard_csctracker_monitor_en.json`](grafana/dashboard_csctracker_monitor_en.json)
- **Português (Brasil):** [`grafana/dashboard_csctracker_monitor.json`](grafana/dashboard_csctracker_monitor.json)

---

## Telegram Bot

> **Tip for Groups:** If you want the bot to receive natural-language questions and replies to alerts in a Telegram group, disable **Group Privacy Mode** in `@BotFather` (`/setprivacy` ➔ `Disable`), or promote the bot to group administrator. Always restrict interaction with `TELEGRAM_ALLOWED_USER_IDS`.

### Commands (No AI Required)

| Command (EN / PT-BR) | Description |
| :--- | :--- |
| `/help` · `/ajuda` · `/start` | Lists all available commands and interactive features. |
| `/status` | 24h summary: monitored containers, active rules, log counts by level, host status, HTTP summary, top apps, and Docker events. |
| `/errors [filter]` · `/erros [filter]` | Top error fingerprints in the last 24h (matches `app`, `service`, or `host`). |
| `/slow [filter]` · `/lentos [filter]` | Slowest HTTP endpoints (average, max, requests, 5xx, 4xx). |
| `/http [filter]` | HTTP status class/code breakdown and top `4xx`/`5xx` endpoints. |
| `/anomalies [filter]` · `/anomalias [filter]` | Behavioral anomalies detected since the last boot. |
| `/rules` · `/regras` | Active `ignore`, `snooze`, and `threshold` rules. |
| `/threshold` | Inspects current global/critical/anti-storm thresholds and overrides, or configures/resets overrides dynamically (`/threshold [global\|<service> [fp:...]] <qty> <window_min> [cooldown_min]`, `/threshold reset ...`). |

### Interactive AI Features (When `AI_PROVIDER` is Configured)
- **Reply to an Alert:** Reply to any alert message (in the main or muted group) with natural language such as `"ignore this error"`, `"snooze for 7 days"`, `"alert if 10x in 10 min"`, or `"resume alerts"` to create/remove scoped rules (`host_service`, `service`, `global`, single fingerprint or `*`).
- **Free-Text Questions:** Send a plain question in an authorized group (when `TELEGRAM_NL_ENABLED=true`) to query the last 24h SQLite snapshot.

---

## Behavioral Anomaly Detection

Evaluated periodically (`ANOMALY_CHECK_INTERVAL_SECONDS=60`) over `ANOMALY_WINDOW_MINUTES=5` buckets against a `ANOMALY_BASELINE_DAYS=14` hourly history (after `ANOMALY_WARMUP_HOURS=24` warm-up for baseline-based rules):

| Anomaly Type | Default Level | Trigger Summary |
| :--- | :--- | :--- |
| `log_spike` / `log_spike_severe` | `WARNING` / `ERROR` | Log volume exceeds `max(floor, baseline * factor, p99 * peak_factor)` for `2` consecutive cycles (`5x` limit triggers `severe`). |
| `error_spike` | `ERROR` | `ERROR + CRITICAL` volume exceeds `max(floor, baseline * factor, p99 * peak_factor)`. |
| `http_volume_spike` / `http_volume_spike_severe` | `WARNING` / `ERROR` | HTTP requests exceed `max(150, baseline * 4.0, p99 * 1.5)` for `2` consecutive cycles (`5x` triggers `severe`). |
| `http_latency` / `http_latency_severe` | `WARNING` / `ERROR` | Service average HTTP latency exceeds `max(2.0s, baseline * 3.0, p99 * 1.5)` (`5x` triggers `severe`). |
| `http_endpoint_latency` / `http_endpoint_latency_severe` | `WARNING` / `ERROR` | Individual endpoint latency exceeds `max(3.0s, baseline * 3.0, p99 * 1.5)` (min `5` reqs; deduplicated when a service-wide latency alert is active). |
| `http_5xx_spike` | `ERROR` | `>= 3` 5xx responses and `>= 5.0%` 5xx rate in window. |
| `http_4xx_spike` / `http_4xx_spike_severe` | `WARNING` / `ERROR` | `>= 10` 4xx responses and `>= max(25%, baseline * 3)` (`>= 50` and `>= min(90%, max(limit * 2, 80%))` triggers `severe`). |
| `http_volume_drop` / `http_volume_drop_severe` *(+ `*_correlated`)* | `WARNING` / `ERROR` | Traffic drops `<= 20%` of adaptive weekday/weekend hourly baseline (`min(14d, 3d)`) and strictly below `p05 * (1 - 10%)` (with `baseline >= 50`, `p05 > 0`) for `3` cycles (`<= 5%` for `10` cycles triggers `severe`). Simultaneous drops of `>= 2` services on the same host are grouped into a single correlated alert. |
| `crash_loop` | `CRITICAL` | Container restarts/unexpected exits `>= 3` times in `10m` (always active, no warm-up required). |
| `silence` / `silence_severe` | `WARNING` / `ERROR` | Opt-in running container produces zero logs and HTTP traffic for `>= 15m` (`5x` triggers `severe`). |
| `host_offline` / `host_recovered` | `CRITICAL` / `INFO` | Remote/local Docker host unreachable for `>= 3m` and recovery notification. |

---

## Docker Container Labels

| Label | Example | Description |
| :--- | :--- | :--- |
| `logmonitor.enabled` | `logmonitor.enabled=false` | Opts out a container from log/event monitoring (customizable via `MONITOR_OPT_OUT_LABEL`). |
| `logmonitor.anomaly` | `logmonitor.anomaly=false` | Disables behavioral anomaly detection for that container while keeping log collection and error alerts active. |
| `logmonitor.watch_http` | `logmonitor.watch_http=false` | Disables all HTTP anomaly detectors (`http_*`) for that container and restricts `silence` / `silence_severe` checks and messages to log activity only (default: `true`). |
| `logmonitor.watch_silence` | `logmonitor.watch_silence=true` | Enables opt-in Dead-Man's Switch sudden silence detection for the container. |
| `logmonitor.silence_minutes` | `logmonitor.silence_minutes=30` | Overrides `ANOMALY_SILENCE_MINUTES` for that specific container. |

---

## Environment Variables

<details>
<summary>Full Environment Variable Reference (<code>monitor/config.py</code>)</summary>

### Core, Docker & Storage
| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `5000` | HTTP server port (`/metrics`, `/health`, `/stats`). |
| `MONITOR_LANGUAGE` | `pt-BR` | Interface language for bot/alerts/AI prompts (`en` or `pt-BR`). |
| `MONITOR_HOST_NAME` | `VPS` | Local host label shown in alerts, metrics, and SQLite. |
| `DOCKER_SOCKET_URL` | `unix:///var/run/docker.sock` | Local Docker socket URL. |
| `MONITOR_REMOTE_HOSTS` | `""` | Comma-separated remote Docker hosts (`tcp://ip:7007\|Name` or `Name=tcp://ip:7007`). Alias: `MONITOR_DOCKER_HOSTS`. |
| `MONITOR_REMOTE_DOCKER_TIMEOUT` | `15` | Timeout in seconds for remote Docker host connections (min `3`). |
| `MONITOR_HOST_OFFLINE_MINUTES` | `3` | Unreachable duration (min) before firing `host_offline` (min `1`). |
| `MONITOR_RECONCILE_INTERVAL_SECONDS` | `60` | Periodic host ping and container watcher reconciliation interval in seconds (min `10`). |
| `MONITOR_OPT_OUT_LABEL` | `logmonitor.enabled` | Container label key used to disable monitoring (`=false`). |
| `MONITOR_EXCLUDE_CONTAINERS` | `""` | Comma-separated `fnmatch` patterns of container/service names to exclude. |
| `MONITOR_DB_PATH` | `/app/data/monitor.db` | SQLite WAL database file path. |
| `MONITOR_FLUSH_INTERVAL_SECONDS` | `30` | Periodic in-RAM to SQLite flush interval in seconds (min `5`). |
| `MONITOR_RETENTION_DAYS` | `30` | Retention period in days for SQLite buckets and events (min `1`). |
| `MONITOR_MAX_BACKFILL_HOURS` | `24` | Max hours of historical stats backfilled on startup (min `0`). |
| `MONITOR_MULTILINE_TIMEOUT_MS` | `350` | Stacktrace multiline flush timeout in milliseconds (min `50`). |
| `MONITOR_MAX_PATH_CARDINALITY` | `80` | Max distinct HTTP paths per `(host, app, service)` in Prometheus (min `10`). |
| `MONITOR_DOCKER_MAX_POOL_SIZE` | `64` | HTTP connection pool size per Docker client (min `10`). |
| `HTTP_5XX_AS_ERROR` | `false` | When `true`, promotes structured HTTP logs with `status >= 500` to `ERROR`. |

### Telegram, Alert Thresholds & AI
| Variable | Default | Description |
| :--- | :--- | :--- |
| `TELEGRAM_MONITOR_TOKEN` | `""` | Telegram Bot API token (fallback: `TELEGRAM_TOKEN`). |
| `TELEGRAM_MONITOR_CHAT_ID` | `""` | Primary Telegram chat/group ID for alerts. |
| `TELEGRAM_NOISE_CHAT_ID` | `""` | Optional muted secondary chat ID for 1st occurrences, `WARNING` anomalies, and storm overflow. |
| `TELEGRAM_ALLOWED_USER_IDS` | `""` | Comma-separated Telegram user IDs allowed to interact with the bot. |
| `TELEGRAM_NL_ENABLED` | `true` | Enables AI natural-language Q&A in authorized chats. |
| `MONITOR_NOISE_AI_ENABLED` | `true` | Enables AI triage on alerts routed to `TELEGRAM_NOISE_CHAT_ID`. |
| `MONITOR_NOISE_RATE_LIMIT_PER_MIN` | `15` | Max Telegram messages/min sent to `TELEGRAM_NOISE_CHAT_ID` (min `1`). |
| `MONITOR_ERROR_THRESHOLD` | `5` | `ERROR` occurrences in window required to alert in primary chat (alias: `MONITOR_KNOWN_THRESHOLD`). |
| `MONITOR_ERROR_WINDOW_MINUTES` | `1` | Counting window in minutes for `ERROR` threshold (alias: `MONITOR_KNOWN_WINDOW_MINUTES`). |
| `MONITOR_ERROR_COOLDOWN_MINUTES` | `30` | Cooldown in minutes per fingerprint after alerting (alias: `MONITOR_KNOWN_COOLDOWN_MINUTES`). |
| `MONITOR_CRITICAL_THRESHOLD_RATIO` | `0.10` | Ratio of `ERROR` threshold applied to `CRITICAL` (`ceil(eff * ratio)`). |
| `MONITOR_CRITICAL_COOLDOWN_MINUTES` | `15` | Cooldown in minutes for `CRITICAL` alerts. |
| `MONITOR_UNKNOWN_COOLDOWN_MINUTES` | `15` | Legacy cooldown setting retained for compatibility. |
| `MONITOR_SERVICE_RATE_LIMIT` | `3` | Max primary-channel alerts per `(host, service)` per window (`0` disables). |
| `MONITOR_SERVICE_RATE_WINDOW_MINUTES` | `10` | Per-service anti-storm window in minutes. |
| `MONITOR_GLOBAL_RATE_LIMIT` | `10` | Max global primary-channel alerts per window (`0` disables). |
| `MONITOR_GLOBAL_RATE_WINDOW_MINUTES` | `10` | Global anti-storm window in minutes. |
| `AI_PROVIDER` | `csctracker` | Pluggable AI provider (`none` or `csctracker`). |
| `AI_ENABLED` | `true` | Enables/disables AI calls globally. |
| `AI_URL` | `http://ai-processor:5000/analyze` | AI gateway endpoint URL (falls back to `${URL_BFF}/ai-processor/analyze` if `URL_BFF` is set). |
| `TOKEN_CSCTRACKER` | `""` | Bearer token for `AI_PROVIDER=csctracker` (fallback: `API_TOKEN`). |
| `AI_TIMEOUT_SECONDS` | `8.0` | HTTP timeout in seconds for AI requests (min `0.5`). |

### Behavioral Anomaly Detection
| Variable | Default | Description |
| :--- | :--- | :--- |
| `ANOMALY_ENABLED` | `true` | Enables/disables behavioral anomaly detection. |
| `ANOMALY_CHECK_INTERVAL_SECONDS` | `60` | Evaluation interval in seconds (min `15`). |
| `ANOMALY_WINDOW_MINUTES` | `5` | Evaluation window in minutes (min `1`). |
| `ANOMALY_WARMUP_HOURS` | `24` | Minimum SQLite history hours before relative baseline alerts fire. |
| `ANOMALY_COOLDOWN_MINUTES` | `30` | Cooldown in minutes per anomaly fingerprint. |
| `ANOMALY_BASELINE_DAYS` | `14` | Historical days queried for hourly baseline and `p99` (min `1`). |
| `ANOMALY_PEAK_FACTOR` | `1.5` | Multiplier over historical `p99` (min `1.0`). |
| `ANOMALY_ESCALATION_FACTOR` | `5.0` | Multiplier above normal limit to escalate `WARNING` anomalies to `ERROR` (min `1.5`). |
| `ANOMALY_LOG_FACTOR` | `4.0` | Hourly baseline multiplier for `log_spike` (min `1.1`). |
| `ANOMALY_LOG_FLOOR` | `300` | Minimum 5m log count floor for `log_spike`. |
| `ANOMALY_LOG_SPIKE_CONSECUTIVE` | `2` | Consecutive cycles required to trigger `log_spike` / `severe`. |
| `ANOMALY_ERROR_FACTOR` | `3.0` | Hourly baseline multiplier for `error_spike` (min `1.1`). |
| `ANOMALY_ERROR_FLOOR` | `15` | Minimum 5m error count floor for `error_spike`. |
| `ANOMALY_HTTP_MIN_REQUESTS` | `10` | Minimum requests in window for service latency/4xx/5xx evaluation. |
| `ANOMALY_LATENCY_FACTOR` | `3.0` | Baseline multiplier for `http_latency`. |
| `ANOMALY_LATENCY_FLOOR_SEC` | `2.0` | Minimum average latency floor (seconds) for `http_latency`. |
| `ANOMALY_HTTP_5XX_PCT` | `5.0` | Minimum 5xx percentage in window for `http_5xx_spike`. |
| `ANOMALY_HTTP_4XX_PCT` | `25.0` | Minimum 4xx percentage floor in window for `http_4xx_spike`. |
| `ANOMALY_HTTP_VOLUME_FACTOR` | `4.0` | Hourly baseline multiplier for `http_volume_spike`. |
| `ANOMALY_HTTP_VOLUME_FLOOR` | `150` | Minimum 5m request floor for `http_volume_spike`. |
| `ANOMALY_HTTP_VOLUME_CONSECUTIVE` | `2` | Consecutive cycles required for `http_volume_spike` / `severe`. |
| `ANOMALY_HTTP_ENDPOINT_MIN_REQUESTS` | `5` | Minimum requests (window & history) for `http_endpoint_latency`. |
| `ANOMALY_ENDPOINT_LATENCY_FLOOR_SEC` | `3.0` | Minimum average latency floor (s) for per-endpoint alerts (alias: `ANOMALY_ENDPOINT_LATENCY_FLOOR_SECONDS`). |
| `ANOMALY_HTTP_DROP_BASELINE_FLOOR` | `50` | Minimum hourly baseline reqs/5m required to evaluate `http_volume_drop`. |
| `ANOMALY_HTTP_DROP_RATIO` | `0.20` | Max traffic ratio vs baseline (`<= 20%`) for `http_volume_drop`. |
| `ANOMALY_HTTP_DROP_SEVERE_RATIO` | `0.05` | Max traffic ratio vs baseline (`<= 5%`) for `http_volume_drop_severe`. |
| `ANOMALY_HTTP_DROP_CONSECUTIVE` | `3` | Consecutive cycles required for `http_volume_drop` (`WARNING`). |
| `ANOMALY_HTTP_DROP_SEVERE_CONSECUTIVE` | `10` | Consecutive cycles required for `http_volume_drop_severe` (`ERROR`). |
| `ANOMALY_HTTP_DROP_P05_MARGIN` | `0.10` | Strict margin below historical `p05` (`reqs < p05 * (1 - margin)`) required for `http_volume_drop`. |
| `ANOMALY_HTTP_DROP_RECENT_DAYS` | `3` | Recent days window combined via `min(baseline_days, recent_days)` for adaptive `http_volume_drop` baseline. |
| `ANOMALY_RESTART_THRESHOLD` | `3` | Restarts/unexpected exits within window to trigger `crash_loop` (min `2`). |
| `ANOMALY_RESTART_WINDOW_MINUTES` | `10` | Window in minutes for `crash_loop` (min `1`). |
| `ANOMALY_SILENCE_MINUTES` | `15` | Inactivity minutes before firing `silence` on opt-in containers. |
| `ANOMALY_SILENCE_SERVICES` | `""` | Comma-separated opt-in service/app/container names (`svc` or `host:svc`) for silence detection. |

</details>

---

## Pluggable `AIProvider` & Anti-Loop Guard

- Set `AI_PROVIDER=none` (and `AI_ENABLED=false`) to run with zero AI dependencies.
- Set `AI_PROVIDER=csctracker` to connect to an external `/analyze` gateway, or implement your own provider by subclassing `AIProvider` in [`monitor/ai_provider.py`](monitor/ai_provider.py) (see [`CONTRIBUTING.md`](CONTRIBUTING.md#implementing-a-new-aiprovider)).
- **Cost-Efficient SRE Triage & Versioned Cache:** Before calling AI, stacktraces are pruned to the exception, final message, and last 3–5 application frames (stripping framework noise), enriched with a compact SQLite operational header (`host`, `service`, `first_seen`, `24h` vs. total count, `restarts_15m`, and `±2m` co-occurring host errors/anomalies), and routed by severity (`lite`/`minimal` for `WARNING`, `ERROR`, `first_seen_noise`, and rule/chat parsing; `flash`/`low` for `CRITICAL` on the main channel, `http_5xx_spike`, `http_volume_drop_severe`, and `crash_loop`). Summaries are cached in SQLite with `ai_prompt_version` (`PROMPT_VERSION`) for automatic lazy re-evaluation when prompts evolve without wiping fingerprint history.
- **Anti-Loop Protection:** `AlertEngine.is_ai_allowed_for_app` automatically skips AI triage for logs emitted by AI services (`CscTrackerIA`, `CscTrackerAI`, `CscTrackerAiCore`, `AiProcessor`) and `CscTrackerMonitor` itself, preventing recursive AI-error loops.

---

## Offline Unit Tests

```bash
python -B -m unittest discover -s tests -v
```

---

## Documentation (GitHub Wiki)

Extended guides are available on the **[CscTrackerMonitor Wiki](https://github.com/krlsedu/CscTrackerMonitor/wiki)**:
- [Architecture](https://github.com/krlsedu/CscTrackerMonitor/wiki/Architecture) · [Installation & Configuration](https://github.com/krlsedu/CscTrackerMonitor/wiki/Installation-and-Configuration) · [Log Parsing & Metrics](https://github.com/krlsedu/CscTrackerMonitor/wiki/Log-Parsing-and-Metrics)
- [Anomaly Detection](https://github.com/krlsedu/CscTrackerMonitor/wiki/Anomaly-Detection) · [Telegram Bot Commands](https://github.com/krlsedu/CscTrackerMonitor/wiki/Telegram-Bot-Commands) · [AI Providers](https://github.com/krlsedu/CscTrackerMonitor/wiki/AI-Providers)
- [Grafana & Prometheus](https://github.com/krlsedu/CscTrackerMonitor/wiki/Grafana-and-Prometheus) · [Security & DLP](https://github.com/krlsedu/CscTrackerMonitor/wiki/Security-and-DLP)

---

## Community & Governance

- [GitHub Wiki](https://github.com/krlsedu/CscTrackerMonitor/wiki)
- [Contributing Guide](CONTRIBUTING.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Security Policy](SECURITY.md)
- [MIT License](LICENSE)
