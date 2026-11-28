# CscTrackerMonitor

Serviço em Python 3.15 baseado em `csctracker-py-core` (`Starter` + Flask + Waitress + `GracefulShutdown`) para monitoramento passivo de logs e eventos de containers Docker via `/var/run/docker.sock:ro`, com métricas Prometheus (`/metrics`), fotografia de erros e estatísticas em SQLite WAL, triagem de erros via IA plugável e bot interativo no Telegram.

## Principais Recursos
- **Zero acoplamento nos containers:** descobre containers e escuta eventos Docker (`start`, `die`, `oom`, `health_status`, `restart`, etc.) diretamente pelo socket.
- **Opt-out por label:** adicione `logmonitor.enabled=false` (ou o nome definido em `MONITOR_OPT_OUT_LABEL`) no container para ignorá-lo.
- **Parser em 3 camadas:** JSON estruturado (`levelname`, `type`, `level`, `severity`, `lvl`), heurística para logs de terceiros e agrupamento multiline de stacktraces.
- **Métricas HTTP automáticas (`method`, `path`, `status`, `duration`):** normalização de paths dinâmicos (`:id`, `:uuid`, `:hex`) e proteção contra explosão de cardinalidade no Prometheus.
- **Checkpoint `last_stat`:** no restart, recompõe estatísticas no SQLite desde a última captura sem disparar alertas antigos nem picos no Prometheus.
- **Bot Telegram único:**
  - Reply em qualquer alerta (no grupo principal ou no grupo silenciado) para criar/remover regras (`ignore`, `snooze`, `threshold`, `remove`) via IA.
  - Comandos diretos sem IA: `/status`, `/erros [app]`, `/lentos [app]`, `/http [app]`, `/anomalias [app]`, `/regras`, `/threshold`, `/ajuda`.
  - Perguntas em linguagem natural respondidas a partir do resumo do SQLite.
  - Controle de ruído: padrão `5x/1m` para `ERROR` (`10%` arredondado para cima em `CRITICAL`), proteção anti-tempestade por serviço/global e 2º grupo silenciado opcional (`TELEGRAM_NOISE_CHAT_ID`) para 1º registro (`desde sempre` no SQLite) e excedentes de tempestade.
- **Detecção de Anomalias Comportamentais:** spikes de volume/erros e de requisições HTTP (`http_volume_spike`, `http_volume_drop`), degradação de latência por serviço e por endpoint isolado (`http_endpoint_latency`), taxas `5xx`/`4xx` (baseline por faixa horária no SQLite com warm-up de 24h), crash loops (`restart`/`die`) e silêncio súbito via opt-in (`logmonitor.watch_silence=true` ou `ANOMALY_SILENCE_SERVICES`). Opt-out por container com `logmonitor.anomaly=false`.

## Endpoints HTTP
- `GET /metrics` — métricas no formato Prometheus (expostas nativamente pelo `Starter` via `prometheus_client.REGISTRY`, com compressão `gzip` automática quando suportado pelo cliente).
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
| `MONITOR_MAX_PATH_CARDINALITY` | `80` | Máximo de paths HTTP distintos por app no Prometheus. |
| `MONITOR_DOCKER_MAX_POOL_SIZE` | `64` | Tamanho máximo do pool HTTP do `DockerClient` por host. |
| `HTTP_5XX_AS_ERROR` | `false` | Se `true`, promove logs HTTP `INFO`/`DEBUG` com `status >= 500` para `ERROR`. |
| `TELEGRAM_MONITOR_TOKEN` / `TELEGRAM_TOKEN` | `""` | Token do bot Telegram. |
| `TELEGRAM_MONITOR_CHAT_ID` | `""` | ID do grupo/chat principal de alertas. |
| `TELEGRAM_NOISE_CHAT_ID` | `""` | ID opcional de 2º grupo (silenciado) para 1º registro e excedentes de tempestade. |
| `MONITOR_NOISE_AI_ENABLED` | `true` | Ativa/desativa Triagem IA para mensagens enviadas ao 2º grupo silenciado. |
| `MONITOR_NOISE_RATE_LIMIT_PER_MIN` | `15` | Limite de envios por minuto ao 2º grupo (proteção anti-429). |
| `TELEGRAM_ALLOWED_USER_IDS` | `""` | IDs de usuários autorizados a interagir (CSV). |
| `TELEGRAM_NL_ENABLED` | `true` | Habilita respostas em linguagem natural no grupo. |
| `MONITOR_ERROR_THRESHOLD` | `5` | Quantidade padrão de erros `ERROR` na janela para alertar no grupo principal. |
| `MONITOR_ERROR_WINDOW_MINUTES` | `1` | Janela padrão (min) para contabilização do threshold de `ERROR`. |
| `MONITOR_ERROR_COOLDOWN_MINUTES` | `30` | Cooldown padrão (min) entre alertas de mesmo fingerprint. |
| `MONITOR_CRITICAL_THRESHOLD_RATIO` | `0.10` | Fração do threshold efetivo aplicada a `CRITICAL` (`ceil(eff * ratio)`). |
| `MONITOR_SERVICE_RATE_LIMIT` | `3` | Teto de alertas no grupo principal por serviço na janela anti-tempestade (`0` desativa). |
| `MONITOR_SERVICE_RATE_WINDOW_MINUTES` | `10` | Janela (min) do rate-limit anti-tempestade por serviço. |
| `MONITOR_GLOBAL_RATE_LIMIT` | `10` | Teto global de alertas no grupo principal na janela anti-tempestade (`0` desativa). |
| `MONITOR_GLOBAL_RATE_WINDOW_MINUTES` | `10` | Janela (min) do rate-limit anti-tempestade global. |
| `AI_PROVIDER` | `csctracker` | Provedor de IA (`csctracker` ou `none`). |
| `AI_ENABLED` | `true` | Ativa/desativa chamadas à IA. |
| `AI_URL` | `http://ai-processor:5000/analyze` | URL interna ou externa do gateway de IA. |
| `TOKEN_CSCTRACKER` / `API_TOKEN` | `""` | Token Bearer enviado ao provedor de IA. |
| `ANOMALY_ENABLED` | `true` | Ativa/desativa detector comportamental de anomalias. |
| `ANOMALY_WARMUP_HOURS` | `24` | Histórico mínimo no SQLite para alertas relativos (spike/latência/4xx). |
| `ANOMALY_BASELINE_DAYS` | `14` | Dias de histórico usados para cálculo do `p99` por `(host, serviço)`. |
| `ANOMALY_PEAK_FACTOR` | `1.5` | Multiplicador aplicado sobre o `p99` histórico de 5m (`log_spike`, `error_spike`, `http_latency`). |
| `ANOMALY_LOG_SPIKE_CONSECUTIVE` | `2` | Janelas consecutivas acima do limite exigidas para disparar `log_spike`. |
| `ANOMALY_ESCALATION_FACTOR` | `5.0` | Fator de ruptura para promover anomalias `WARNING` do grupo silenciado ao grupo principal (`ERROR`). |
| `ANOMALY_HTTP_VOLUME_FACTOR` | `4.0` | Multiplicador sobre baseline horário de requisições HTTP para `http_volume_spike`. |
| `ANOMALY_HTTP_VOLUME_FLOOR` | `150` | Piso mínimo de requisições HTTP em `5m` para `http_volume_spike`. |
| `ANOMALY_HTTP_VOLUME_CONSECUTIVE` | `2` | Janelas consecutivas exigidas para `http_volume_spike` / `severe`. |
| `ANOMALY_HTTP_ENDPOINT_MIN_REQUESTS` | `5` | Mínimo de requisições em `5m` (e histórico) para latência por endpoint. |
| `ANOMALY_ENDPOINT_LATENCY_FLOOR_SEC` | `3.0` | Piso mínimo de latência média (s) para `http_endpoint_latency`. |
| `ANOMALY_HTTP_DROP_BASELINE_FLOOR` | `50` | Baseline mínimo (reqs/`5m`) para habilitar detecção de `http_volume_drop`. |
| `ANOMALY_HTTP_DROP_RATIO` | `0.20` | Razão máxima vs baseline (`<= 20%`, queda `>= 80%`) para `http_volume_drop`. |
| `ANOMALY_HTTP_DROP_SEVERE_RATIO` | `0.05` | Razão máxima vs baseline (`<= 5%`, queda `>= 95%`) para `http_volume_drop_severe`. |
| `ANOMALY_HTTP_DROP_CONSECUTIVE` | `3` | Ciclos consecutivos exigidos para `http_volume_drop` (`WARNING`). |
| `ANOMALY_HTTP_DROP_SEVERE_CONSECUTIVE` | `10` | Ciclos consecutivos exigidos para `http_volume_drop_severe` (`ERROR`). |
| `ANOMALY_SILENCE_SERVICES` | `""` | Serviços opt-in (CSV) monitorados para silêncio súbito (*Dead-Man's Switch*). |

## Testes Offline
```bash
python -B -m unittest discover -s tests -v
```
