# CscTrackerMonitor

Serviço em Python 3.15 baseado em `csctracker-py-core` (`Starter` + Flask + Waitress + `GracefulShutdown`) para monitoramento passivo de logs e eventos de containers Docker via `/var/run/docker.sock:ro`, com métricas Prometheus (`/metrics`), fotografia de erros e estatísticas em SQLite WAL, triagem de erros via IA plugável e bot interativo no Telegram.

## Principais Recursos
- **Zero acoplamento nos containers:** descobre containers e escuta eventos Docker (`start`, `die`, `oom`, `health_status`, `restart`, etc.) diretamente pelo socket.
- **Opt-out por label:** adicione `logmonitor.enabled=false` (ou o nome definido em `MONITOR_OPT_OUT_LABEL`) no container para ignorá-lo.
- **Parser em 3 camadas:** JSON estruturado (`levelname`, `type`, `level`, `severity`, `lvl`), heurística para logs de terceiros e agrupamento multiline de stacktraces.
- **Métricas HTTP automáticas (`method`, `path`, `status`, `duration`):** normalização de paths dinâmicos (`:id`, `:uuid`, `:hex`) e proteção contra explosão de cardinalidade no Prometheus.
- **Checkpoint `last_stat`:** no restart, recompõe estatísticas no SQLite desde a última captura sem disparar alertas antigos nem picos no Prometheus.
- **Bot Telegram único:**
  - Reply em qualquer alerta para criar/remover regras (`ignore`, `snooze`, `threshold`, `remove`) via IA.
  - Comandos diretos sem IA: `/status`, `/erros [app]`, `/lentos [app]`, `/http [app]`, `/anomalias [app]`, `/regras`, `/ajuda`.
  - Perguntas em linguagem natural respondidas a partir do resumo do SQLite.
- **Detecção de Anomalias Comportamentais:** spikes de volume/erros, degradação de latência/5xx/4xx (baseline por faixa horária no SQLite com warm-up de 24h), crash loops (`restart`/`die`) e silêncio súbito via opt-in (`logmonitor.watch_silence=true` ou `ANOMALY_SILENCE_SERVICES`). Opt-out por container com `logmonitor.anomaly=false`.

## Endpoints HTTP
- `GET /metrics` — métricas no formato Prometheus (expostas nativamente pelo `Starter` via `prometheus_client.REGISTRY`, unificando métricas Flask e `monitor_*`).
- `GET /health` — status do serviço (`{"status": "UP", "monitored_containers": ...}`).
- `GET /stats` — resumo JSON do SQLite WAL (`?hours=24&app=...&service=...&limit=10`).

## Dashboard Grafana
- Importe [grafana/dashboard_csctracker_monitor.json](grafana/dashboard_csctracker_monitor.json) no Grafana (**Dashboards ➔ New ➔ Import**) e selecione seu datasource Prometheus.

## Principais Variáveis de Ambiente
| Variável | Padrão | Descrição |
| :--- | :--- | :--- |
| `PORT` | `5000` | Porta do servidor HTTP Waitress (`/metrics`, `/health`). |
| `MONITOR_HOST_NAME` | `VPS` | Nome do host local exibido nos alertas, métricas e SQLite. |
| `DOCKER_SOCKET_URL` | `unix:///var/run/docker.sock` | URL do socket Docker local. |
| `MONITOR_REMOTE_HOSTS` | `""` | Hosts remotos no padrão Dozzle (`tcp://ip:7007\|Nome,tcp://...`). |
| `MONITOR_REMOTE_DOCKER_TIMEOUT` | `15` | Timeout (s) para conexões Docker remotas via Tailscale. |
| `MONITOR_HOST_OFFLINE_MINUTES` | `3` | Minutos offline para disparar alerta `host_offline` no Telegram. |
| `MONITOR_OPT_OUT_LABEL` | `logmonitor.enabled` | Label opt-out (`<label>=false`). |
| `MONITOR_EXCLUDE_CONTAINERS` | `""` | Lista separada por vírgula de padrões/nomes ignorados. |
| `MONITOR_DB_PATH` | `/app/data/monitor.db` | Caminho do banco SQLite WAL. |
| `MONITOR_FLUSH_INTERVAL_SECONDS` | `30` | Intervalo de flush em batch para o SQLite. |
| `MONITOR_MAX_BACKFILL_HOURS` | `24` | Limite de backfill de estatísticas no boot. |
| `MONITOR_RETENTION_DAYS` | `30` | Retenção de buckets/eventos no SQLite. |
| `MONITOR_MAX_PATH_CARDINALITY` | `200` | Máximo de paths HTTP distintos por app no Prometheus. |
| `HTTP_5XX_AS_ERROR` | `false` | Se `true`, promove logs HTTP `INFO`/`DEBUG` com `status >= 500` para `ERROR`. |
| `TELEGRAM_MONITOR_TOKEN` / `TELEGRAM_TOKEN` | `""` | Token do bot Telegram. |
| `TELEGRAM_MONITOR_CHAT_ID` | `""` | ID do grupo/chat de monitoramento. |
| `TELEGRAM_ALLOWED_USER_IDS` | `""` | IDs de usuários autorizados a interagir (CSV). |
| `TELEGRAM_NL_ENABLED` | `true` | Habilita respostas em linguagem natural no grupo. |
| `AI_PROVIDER` | `csctracker` | Provedor de IA (`csctracker` ou `none`). |
| `AI_ENABLED` | `true` | Ativa/desativa chamadas à IA. |
| `AI_URL` | `http://ai-processor:5000/analyze` | URL interna ou externa do gateway de IA. |
| `TOKEN_CSCTRACKER` / `API_TOKEN` | `""` | Token Bearer enviado ao provedor de IA. |
| `ANOMALY_ENABLED` | `true` | Ativa/desativa detector comportamental de anomalias. |
| `ANOMALY_WARMUP_HOURS` | `24` | Histórico mínimo no SQLite para alertas relativos (spike/latência/4xx). |
| `ANOMALY_SILENCE_SERVICES` | `""` | Serviços opt-in (CSV) monitorados para silêncio súbito (*Dead-Man's Switch*). |

## Testes Offline
```bash
python -B -m unittest discover -s tests -v
```
