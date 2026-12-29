[English](README.md) | **Português (Brasil)**

# CscTrackerMonitor

[![CI](https://github.com/krlsedu/CscTrackerMonitor/actions/workflows/ci.yml/badge.svg)](https://github.com/krlsedu/CscTrackerMonitor/actions/workflows/ci.yml)
[![Licença: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.11%2B%20%7C%203.15-blue.svg)](https://www.python.org/)
[![Docker Hub](https://img.shields.io/badge/Docker%20Hub-krlsedu%2Fcsctracker--monitor-2496ED?logo=docker&logoColor=white)](https://hub.docker.com/r/krlsedu/csctracker-monitor)

Serviço leve de observabilidade sem acoplamento para containers Docker (único ou múltiplos hosts) via `docker.sock` somente leitura. Faz parsing em tempo real de logs estruturados/não estruturados e métricas HTTP, persiste estatísticas agregadas e baselines comportamentais em SQLite WAL, expõe Prometheus `/metrics` (com compressão gzip automática e proteção de cardinalidade), detecta anomalias comportamentais e opera um bot interativo bilíngue (`pt-BR` / `en`) no Telegram com triagem via IA plugável.

---

## Arquitetura

```mermaid
flowchart LR
    DS["/var/run/docker.sock:ro<br/>+ Hosts Remotos (tcp://...)"] --> DW["MultiHostDockerWatcher<br/>Stream de logs e eventos"]
    DW --> P["Parser 3 Camadas + DLP<br/>JSON / Heurística / Multiline<br/>+ Mascaramento de Segredos"]
    P --> DB["SQLite WAL (Flush em Batch)<br/>Buckets, Erros, Regras, Checkpoints"]
    P --> PM["Prometheus /metrics<br/>Gzip + Trava de Cardinalidade"]
    P --> AE["Alert Engine<br/>Thresholds, Cooldowns, Anti-Tempestade<br/>+ Grupo Silenciado"]
    DB --> AD["Detector de Anomalias<br/>Baseline Horário + p99 14d + Escalonamento 5x"]
    AD --> AE
    AE --> AI["AIProvider Plugável<br/>(none | csctracker)<br/>+ Trava Anti-Loop"]
    AE --> TG["Bot Telegram<br/>Comandos, Reply em Alertas, Chat NL"]
    DB --> API["API HTTP (Waitress)<br/>/health, /stats, /metrics"]
    PM --> GR["Dashboards Grafana<br/>(PT-BR & EN)"]
```

---

## Principais Recursos

- **Zero acoplamento nos containers monitorados:** descobre containers automaticamente e escuta logs e eventos Docker (`start`, `stop`, `restart`, `die`, `oom`, `kill`, `destroy`, `health_status`) diretamente pelo `/var/run/docker.sock:ro`.
- **Suporte Multi-Host:** monitora o host local e hosts Docker remotos via `MONITOR_REMOTE_HOSTS` (`tcp://...:7007|NomeDoHost`), com métrica `monitor_host_up` e alertas `host_offline` / `host_recovered`.
- **Parser em 3 camadas e sanitização DLP:**
  - Camada 1: Logs JSON estruturados (`levelname`, `type`, `level`, `severity`, `lvl`, `appName`/`app_name`, `method`, `path`, `status`, `duration`).
  - Camada 2: Heurística de texto para imagens de terceiros (nunca classifica `stderr` como erro apenas pelo stream, nem JSON HTTP 200 contendo `"error"`).
  - Camada 3: Agrupamento multiline de stacktraces (`MultilineBuffer`).
  - DLP nativo (`sanitize_sensitive_data`) mascara senhas, tokens, JWTs, chaves de API, credenciais em URLs e cabeçalhos `Authorization` antes de gravar no SQLite, enviar ao Telegram ou consultar a IA.
- **Visibilidade HTTP e trava de cardinalidade:** contabiliza `2xx`/`3xx`/`4xx`/`5xx` e histogramas de latência; normaliza segmentos dinâmicos (`:uuid`, `:hex`, `:id`) e limita paths distintos por `(host, app, service)` (`MONITOR_MAX_PATH_CARDINALITY=80`, excedentes em `/:other`). Com `HTTP_5XX_AS_ERROR=true`, promove logs HTTP `status >= 500` para `ERROR`.
- **SQLite WAL em batch e backfill resiliente:** acumula contadores em RAM e persiste periodicamente (`MONITOR_FLUSH_INTERVAL_SECONDS=30`) e no graceful shutdown. No restart, checkpoints `last_ts_ns` recompõem estatísticas (até `MONITOR_MAX_BACKFILL_HOURS`) sem disparar alertas antigos nem picos no Prometheus.
- **Controle de ruído e anti-tempestade:** threshold padrão `5x/1m` para `ERROR` (`ceil(eff * 0.10)` para `CRITICAL`), limites anti-tempestade por serviço e global, e 2º grupo silenciado opcional (`TELEGRAM_NOISE_CHAT_ID`) para 1º registro, anomalias `WARNING` e excedentes de tempestade.
- **Detecção de anomalias comportamentais:** baseline por faixa horária com warm-up de `24h`, guarda `p99` de 14 dias, escalonamento `5x` para `ERROR`, latência por endpoint isolado (anti-diluição), queda de volume HTTP (dia útil vs. fim de semana), crash loop e silêncio súbito opt-in (*Dead-Man's Switch*).
- **Suporte bilíngue (`pt-BR` e `en`):** configurável via `MONITOR_LANGUAGE=pt-BR` ou `en` para mensagens do bot, alertas, anomalias e prompts de IA; o bot aceita comandos em ambos os idiomas (`/erros` ou `/errors`, `/lentos` ou `/slow`, `/anomalias` ou `/anomalies`, `/regras` ou `/rules`, `/ajuda` ou `/help`) e acompanha dashboards Grafana em PT-BR e EN.
- **Interface `AIProvider` plugável:** rode de forma 100% independente (`AI_PROVIDER=none`) ou conecte um gateway de IA (`AI_PROVIDER=csctracker`, ou implemente sua subclasse de `AIProvider`) para triagem SRE curta, regras por Reply em linguagem natural (`ignore`, `snooze`, `threshold`, `remove`) e perguntas livres sobre o snapshot SQLite.

---

## Quick Start (Docker Compose)

Configuração standalone pronta para uso com a imagem pública no Docker Hub (`AI_PROVIDER=none`, idioma PT-BR):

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
      - MONITOR_LANGUAGE=pt-BR
      - MONITOR_HOST_NAME=meu-servidor
      - MONITOR_DB_PATH=/app/data/monitor.db
      - AI_PROVIDER=none
      - AI_ENABLED=false
      # Alertas e bot interativo no Telegram (opcional):
      # - TELEGRAM_MONITOR_TOKEN=123456:ABC...
      # - TELEGRAM_MONITOR_CHAT_ID=-1001234567890
      # - TELEGRAM_NOISE_CHAT_ID=-1009876543210
      # - TELEGRAM_ALLOWED_USER_IDS=123456789
    labels:
      - "logmonitor.enabled=false"
```

Suba o serviço:

```bash
docker compose up -d
```

> Consulte [`.env.example`](.env.example) para ver todas as variáveis de ambiente e [`SECURITY.md`](SECURITY.md) para recomendações de hardening ao montar `docker.sock` ou conectar hosts remotos.

---

## Endpoints HTTP

Servidos via Waitress WSGI (`Starter` do `csctracker-py-core`) na porta `PORT` (padrão `5000`):

| Endpoint | Método | Descrição |
| :--- | :--- | :--- |
| `/health` | `GET` | Retorna `{"status": "UP", "monitored_containers": <int>, "hosts": [...]}`. |
| `/metrics` | `GET` | Exposição Prometheus (suporta `Accept-Encoding: gzip`). |
| `/stats` | `GET` | Executa `storage.flush()` e retorna resumo JSON em tempo real (`summary`, `top_errors`, `slowest_endpoints`, `http_status_summary`, `http_error_endpoints`, `active_rules`, `recent_anomalies`). |
| `/events` | `GET` | Executa `storage.flush()` e lista eventos detalhados do ciclo de vida Docker (`ts`, `host_name`, `app_name`, `service_name`, `container_name`, `event_type`, `exit_code`, `details`), filtráveis por `minutes`/`hours`, `host`, `app`, `service`, `container`, `action` (ou `event_type`, aceita lista separada por vírgula) e `limit` (`1..200`, padrão `50`). |
| `/errors` | `GET` | Executa `storage.flush()` e retorna fingerprints detalhados de erros (`window_count`, `count`, `last_sample`, `ai_summary`) e `recent_anomalies`, filtráveis por `minutes`/`hours`, `host`, `app`, `service`, `level` (separado por vírgula) e `limit` (`1..100`, padrão `20`). |
| `/containers/<ref>/inspect` | `GET` | Inspeção read-only sanitizada de container (`?host=` opcional). Expõe `state` (`oom_killed`, `exit_code`, `finished_at`, `health`), `restart_count`, `host_config` (`memory`, `nano_cpus`, `restart_policy`), `mounts`, `networks`, `labels` redatadas e **somente `env_keys`** (nunca expõe valores de variáveis de ambiente). |

### Query Parameters de `/stats`

| Parâmetro | Tipo / Limite | Padrão | Descrição |
| :--- | :--- | :--- | :--- |
| `minutes` | `int` (`1..43200`) | `None` | Janela retroativa em minutos (tem precedência sobre `hours` quando informado). |
| `hours` | `float` (`>0..720`) | `24` | Janela retroativa em horas (aceita valores fracionados, ex.: `0.5` = 30 min). |
| `limit` | `int` (`1..100`) | `10` | Máximo de itens em `top_errors`, `slowest_endpoints` e `http_error_endpoints`. |
| `host` | `str` | `None` | Filtro *case-insensitive* por host (aplica em `summary`, listas de erros/HTTP e `recent_anomalies`). |
| `app` | `str` | `None` | Filtro *case-insensitive* por `app_name` (aplica em `top_errors`, `slowest_endpoints`, `http_status_summary`, `http_error_endpoints`). |
| `service` | `str` | `None` | Filtro *case-insensitive* por serviço Docker (essencial quando múltiplos serviços compartilham `app_name`). |

> O payload inclui a janela efetiva em `window_minutes` (e `hours`), e cada item de `top_errors` expõe `window_count` (ocorrências dentro da janela solicitada) além de `count` (total histórico desde `first_seen`).

---

## Prometheus e Grafana

### Configuração de Scrape no Prometheus

```yaml
scrape_configs:
  - job_name: "csctracker-monitor"
    scrape_interval: 15s
    metrics_path: "/metrics"
    static_configs:
      - targets: ["csctracker-monitor:5000"]
```

### Métricas Exportadas (`monitor/metrics.py`)

| Métrica | Tipo | Labels |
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
| `monitor_flush_duration_seconds` | Histogram | *(nenhum)* |

> Probes óbvios de scanners externos (`.php`, `.asp`, `.env`, `/wp-*`, `/cgi-bin/*`, traversal `..`, etc.) são automaticamente colapsados para `/:probe` e isentos do teto `MONITOR_MAX_PATH_CARDINALITY`, impedindo que empurrem rotas reais para `/:other`.

### Dashboards Grafana

Importe o dashboard no idioma desejado no Grafana (**Dashboards ➔ New ➔ Import**) e selecione seu datasource Prometheus:
- **Português (Brasil):** [`grafana/dashboard_csctracker_monitor.json`](grafana/dashboard_csctracker_monitor.json)
- **English:** [`grafana/dashboard_csctracker_monitor_en.json`](grafana/dashboard_csctracker_monitor_en.json)

---

## Bot Telegram

> **Dica para Grupos:** Para que o bot receba perguntas em linguagem natural e respostas (Replies) aos alertas no grupo, desative o **Group Privacy Mode** no `@BotFather` (`/setprivacy` ➔ `Disable`) ou torne o bot administrador do grupo. Sempre restrinja a interação via `TELEGRAM_ALLOWED_USER_IDS`.

### Comandos (Sem IA)

| Comando (PT-BR / EN) | Descrição |
| :--- | :--- |
| `/ajuda` · `/help` · `/start` | Lista os comandos e recursos interativos disponíveis. |
| `/status` | Resumo das últimas 24h: containers monitorados, regras ativas, logs por nível, status dos hosts, resumo HTTP, top apps e eventos Docker. |
| `/erros [filtro]` · `/errors [filtro]` | Top fingerprints de erro nas últimas 24h (filtra por `app`, `service` ou `host`). |
| `/lentos [filtro]` · `/slow [filtro]` | Endpoints HTTP com maior latência (média, máx, reqs, 5xx, 4xx). |
| `/http [filtro]` | Distribuição de status HTTP (`2xx`–`5xx`) e top endpoints com `4xx`/`5xx`. |
| `/anomalias [filtro]` · `/anomalies [filtro]` | Anomalias comportamentais detectadas desde o último boot. |
| `/regras` · `/rules` | Regras ativas de `ignore`, `snooze` e `threshold`. |
| `/threshold` | Consulta thresholds atuais ou ajusta/reseta overrides dinamicamente (`/threshold [global\|<serviço> [fp:...]] <qtd> <janela_min> [cooldown_min]`, `/threshold reset ...`). |

### Recursos Interativos com IA (Quando `AI_PROVIDER` estiver ativo)
- **Reply em um Alerta:** Responda diretamente a qualquer alerta (no grupo principal ou no grupo silenciado) com texto livre como `"ignora esse erro"`, `"silencia por 7 dias"`, `"avisa se der 10x em 10 min"` ou `"volta a avisar"` para gerenciar regras (`host_service`, `service`, `global`, fingerprint único ou `*`).
- **Perguntas em Linguagem Natural:** Envie perguntas no grupo autorizado (com `TELEGRAM_NL_ENABLED=true`) para consultar o snapshot SQLite das últimas 24h.

---

## Detecção de Anomalias Comportamentais

Avaliada periodicamente (`ANOMALY_CHECK_INTERVAL_SECONDS=60`) sobre janelas de `ANOMALY_WINDOW_MINUTES=5` comparadas ao histórico horário de `ANOMALY_BASELINE_DAYS=14` (após warm-up de `ANOMALY_WARMUP_HOURS=24` para regras relativas ao histórico):

| Tipo de Anomalia | Nível Padrão | Regra de Disparo |
| :--- | :--- | :--- |
| `log_spike` / `log_spike_severe` | `WARNING` / `ERROR` | Volume de logs acima de `max(piso, baseline * fator, p99 * peak_factor)` por `2` ciclos seguidos (`5x` dispara `severe`). |
| `error_spike` | `ERROR` | Volume `ERROR + CRITICAL` acima de `max(piso, baseline * fator, p99 * peak_factor)`. |
| `http_volume_spike` / `http_volume_spike_severe` | `WARNING` / `ERROR` | Requisições HTTP acima de `max(150, baseline * 4.0, p99 * 1.5)` por `2` ciclos (`5x` dispara `severe`). |
| `http_latency` / `http_latency_severe` | `WARNING` / `ERROR` | Latência média do serviço acima de `max(2.0s, baseline * 3.0, p99 * 1.5)` (`5x` dispara `severe`). |
| `http_endpoint_latency` / `http_endpoint_latency_severe` | `WARNING` / `ERROR` | Latência por endpoint isolado acima de `max(3.0s, baseline * 3.0, p99 * 1.5)` (mín. `5` reqs; deduplicada quando já houver alerta global do serviço). |
| `http_5xx_spike` | `ERROR` | `>= 3` respostas 5xx e taxa `>= 5.0%` na janela. |
| `http_4xx_spike` / `http_4xx_spike_severe` | `WARNING` / `ERROR` | `>= 10` respostas 4xx e taxa `>= max(25%, baseline * 3)` (`>= 50` e `>= min(90%, max(limite * 2, 80%))` dispara `severe`). |
| `http_volume_drop` / `http_volume_drop_severe` *(+ `*_correlated`)* | `WARNING` / `ERROR` | Tráfego cai para `<= 20%` do baseline horário adaptativo (`min(14d, 3d)`, dia útil vs. fim de semana) e estritamente abaixo de `p05 * (1 - 10%)` (com `baseline >= 50`, `p05 > 0`) por `3` ciclos (`<= 5%` por `10` ciclos dispara `severe`). Quedas simultâneas de `>= 2` serviços no mesmo host são agrupadas em um único alerta correlacionado. |
| `crash_loop` | `CRITICAL` | Container reinicia/encerra `>= 3x` em `10m` (sempre ativo, independe de warm-up). |
| `silence` / `silence_severe` | `WARNING` / `ERROR` | Container opt-in em execução sem nenhum log ou requisição HTTP há `>= 15m` (`5x` dispara `severe`). |
| `host_offline` / `host_recovered` | `CRITICAL` / `INFO` | Host Docker inacessível há `>= 3m` e notificação de reconexão. |

---

## Labels Docker Suportadas

| Label | Exemplo | Descrição |
| :--- | :--- | :--- |
| `logmonitor.enabled` | `logmonitor.enabled=false` | Exclui o container do monitoramento de logs e eventos (nome customizável via `MONITOR_OPT_OUT_LABEL`). |
| `logmonitor.anomaly` | `logmonitor.anomaly=false` | Desativa apenas o detector de anomalias comportamentais no container (mantendo coleta de logs e alertas de erro). |
| `logmonitor.watch_http` | `logmonitor.watch_http=false` | Desativa todos os detectores de anomalia HTTP (`http_*`) para o container e restringe a verificação e as mensagens de `silence` / `silence_severe` apenas a logs (padrão: `true`). |
| `logmonitor.watch_silence` | `logmonitor.watch_silence=true` | Ativa a detecção opt-in de silêncio súbito (*Dead-Man's Switch*) para o container. |
| `logmonitor.silence_minutes` | `logmonitor.silence_minutes=30` | Sobrescreve `ANOMALY_SILENCE_MINUTES` para esse container específico. |

---

## Variáveis de Ambiente

<details>
<summary>Referência Completa de Variáveis de Ambiente (<code>monitor/config.py</code>)</summary>

### Core, Docker & Storage
| Variável | Padrão | Descrição |
| :--- | :--- | :--- |
| `PORT` | `5000` | Porta do servidor HTTP (`/metrics`, `/health`, `/stats`). |
| `MONITOR_LANGUAGE` | `pt-BR` | Idioma do bot, alertas e prompts de IA (`pt-BR` ou `en`). |
| `MONITOR_HOST_NAME` | `VPS` | Nome do host local exibido nos alertas, métricas e SQLite. |
| `DOCKER_SOCKET_URL` | `unix:///var/run/docker.sock` | URL do socket Docker local. |
| `MONITOR_REMOTE_HOSTS` | `""` | Hosts remotos separados por vírgula (`tcp://ip:7007\|Nome` ou `Nome=tcp://ip:7007`). Alias: `MONITOR_DOCKER_HOSTS`. |
| `MONITOR_REMOTE_DOCKER_TIMEOUT` | `15` | Timeout em segundos para hosts Docker remotos (mín. `3`). |
| `MONITOR_HOST_OFFLINE_MINUTES` | `3` | Minutos offline para disparar alerta `host_offline` (mín. `1`). |
| `MONITOR_RECONCILE_INTERVAL_SECONDS` | `60` | Intervalo (s) de ping e reconciliação periódica dos watchers de containers por host (mín. `10`). |
| `MONITOR_OPT_OUT_LABEL` | `logmonitor.enabled` | Label opt-out (`<label>=false`). |
| `MONITOR_EXCLUDE_CONTAINERS` | `""` | Padrões `fnmatch` (CSV) de containers/serviços ignorados. |
| `MONITOR_DB_PATH` | `/app/data/monitor.db` | Caminho do banco SQLite WAL. |
| `MONITOR_FLUSH_INTERVAL_SECONDS` | `30` | Intervalo de flush em batch da RAM para o SQLite (mín. `5`). |
| `MONITOR_RETENTION_DAYS` | `30` | Retenção em dias dos buckets e eventos no SQLite (mín. `1`). |
| `MONITOR_MAX_BACKFILL_HOURS` | `24` | Limite máximo de backfill de estatísticas no boot (mín. `0`). |
| `MONITOR_MULTILINE_TIMEOUT_MS` | `350` | Timeout (ms) para fechamento de stacktrace multiline (mín. `50`). |
| `MONITOR_MAX_PATH_CARDINALITY` | `80` | Máximo de paths HTTP distintos por `(host, app, service)` no Prometheus (mín. `10`). |
| `MONITOR_DOCKER_MAX_POOL_SIZE` | `64` | Tamanho máximo do pool HTTP do `DockerClient` por host (mín. `10`). |
| `HTTP_5XX_AS_ERROR` | `false` | Se `true`, promove logs HTTP com `status >= 500` para `ERROR`. |

### Telegram, Thresholds & IA
| Variável | Padrão | Descrição |
| :--- | :--- | :--- |
| `TELEGRAM_MONITOR_TOKEN` | `""` | Token do bot Telegram (fallback: `TELEGRAM_TOKEN`). |
| `TELEGRAM_MONITOR_CHAT_ID` | `""` | ID do chat/grupo principal de alertas. |
| `TELEGRAM_NOISE_CHAT_ID` | `""` | ID opcional de 2º grupo silenciado para 1º registro, `WARNING` e excedentes de tempestade. |
| `TELEGRAM_ALLOWED_USER_IDS` | `""` | IDs numéricos de usuários autorizados (CSV). |
| `TELEGRAM_NL_ENABLED` | `true` | Habilita respostas em linguagem natural no grupo. |
| `MONITOR_NOISE_AI_ENABLED` | `true` | Ativa triagem IA para alertas enviados ao grupo silenciado. |
| `MONITOR_NOISE_RATE_LIMIT_PER_MIN` | `15` | Limite de envios por minuto ao grupo silenciado (mín. `1`). |
| `MONITOR_ERROR_THRESHOLD` | `5` | Ocorrências `ERROR` na janela para alertar no grupo principal (alias: `MONITOR_KNOWN_THRESHOLD`). |
| `MONITOR_ERROR_WINDOW_MINUTES` | `1` | Janela (min) de contagem do threshold de `ERROR` (alias: `MONITOR_KNOWN_WINDOW_MINUTES`). |
| `MONITOR_ERROR_COOLDOWN_MINUTES` | `30` | Cooldown (min) por fingerprint após alertar (alias: `MONITOR_KNOWN_COOLDOWN_MINUTES`). |
| `MONITOR_CRITICAL_THRESHOLD_RATIO` | `0.10` | Fração do threshold aplicada a `CRITICAL` (`ceil(eff * ratio)`). |
| `MONITOR_CRITICAL_COOLDOWN_MINUTES` | `15` | Cooldown (min) para alertas `CRITICAL`. |
| `MONITOR_UNKNOWN_COOLDOWN_MINUTES` | `15` | Parâmetro legado mantido por compatibilidade. |
| `MONITOR_SERVICE_RATE_LIMIT` | `3` | Teto de alertas no canal principal por `(host, serviço)` na janela (`0` desativa). |
| `MONITOR_SERVICE_RATE_WINDOW_MINUTES` | `10` | Janela (min) do rate-limit por serviço. |
| `MONITOR_GLOBAL_RATE_LIMIT` | `10` | Teto global de alertas no canal principal na janela (`0` desativa). |
| `MONITOR_GLOBAL_RATE_WINDOW_MINUTES` | `10` | Janela (min) do rate-limit global. |
| `AI_PROVIDER` | `csctracker` | Provedor de IA (`none` ou `csctracker`). |
| `AI_ENABLED` | `true` | Ativa/desativa chamadas à IA globalmente. |
| `AI_URL` | `http://ai-processor:5000/analyze` | URL do gateway de IA (usa `${URL_BFF}/ai-processor/analyze` se `URL_BFF` estiver definida). |
| `TOKEN_CSCTRACKER` | `""` | Token Bearer para `AI_PROVIDER=csctracker` (fallback: `API_TOKEN`). |
| `AI_TIMEOUT_SECONDS` | `8.0` | Timeout (s) das chamadas HTTP à IA (mín. `0.5`). |

### Detector de Anomalias Comportamentais
| Variável | Padrão | Descrição |
| :--- | :--- | :--- |
| `ANOMALY_ENABLED` | `true` | Ativa/desativa detector comportamental. |
| `ANOMALY_CHECK_INTERVAL_SECONDS` | `60` | Intervalo de avaliação em segundos (mín. `15`). |
| `ANOMALY_WINDOW_MINUTES` | `5` | Janela de avaliação em minutos (mín. `1`). |
| `ANOMALY_WARMUP_HOURS` | `24` | Histórico mínimo (h) no SQLite para alertas relativos ao baseline. |
| `ANOMALY_COOLDOWN_MINUTES` | `30` | Cooldown (min) por fingerprint de anomalia. |
| `ANOMALY_BASELINE_DAYS` | `14` | Dias de histórico usados para baseline horário e `p99` (mín. `1`). |
| `ANOMALY_PEAK_FACTOR` | `1.5` | Multiplicador sobre o `p99` histórico (mín. `1.0`). |
| `ANOMALY_ESCALATION_FACTOR` | `5.0` | Fator de ruptura para promover anomalias `WARNING` a `ERROR` (mín. `1.5`). |
| `ANOMALY_LOG_FACTOR` | `4.0` | Multiplicador do baseline horário para `log_spike` (mín. `1.1`). |
| `ANOMALY_LOG_FLOOR` | `300` | Piso mínimo de logs em 5m para `log_spike`. |
| `ANOMALY_LOG_SPIKE_CONSECUTIVE` | `2` | Ciclos consecutivos exigidos para `log_spike` / `severe`. |
| `ANOMALY_ERROR_FACTOR` | `3.0` | Multiplicador do baseline horário para `error_spike` (mín. `1.1`). |
| `ANOMALY_ERROR_FLOOR` | `15` | Piso mínimo de erros em 5m para `error_spike`. |
| `ANOMALY_HTTP_MIN_REQUESTS` | `10` | Mínimo de requisições na janela para latência/4xx/5xx do serviço. |
| `ANOMALY_LATENCY_FACTOR` | `3.0` | Multiplicador sobre baseline para `http_latency`. |
| `ANOMALY_LATENCY_FLOOR_SEC` | `2.0` | Piso mínimo de latência média (s) para `http_latency`. |
| `ANOMALY_HTTP_5XX_PCT` | `5.0` | Percentual mínimo de 5xx na janela para `http_5xx_spike`. |
| `ANOMALY_HTTP_4XX_PCT` | `25.0` | Piso percentual de 4xx na janela para `http_4xx_spike`. |
| `ANOMALY_HTTP_VOLUME_FACTOR` | `4.0` | Multiplicador do baseline horário para `http_volume_spike`. |
| `ANOMALY_HTTP_VOLUME_FLOOR` | `150` | Piso mínimo de requisições em 5m para `http_volume_spike`. |
| `ANOMALY_HTTP_VOLUME_CONSECUTIVE` | `2` | Ciclos consecutivos para `http_volume_spike` / `severe`. |
| `ANOMALY_HTTP_ENDPOINT_MIN_REQUESTS` | `5` | Mínimo de requisições (janela e histórico) para `http_endpoint_latency`. |
| `ANOMALY_ENDPOINT_LATENCY_FLOOR_SEC` | `3.0` | Piso mínimo de latência média (s) por endpoint (alias: `ANOMALY_ENDPOINT_LATENCY_FLOOR_SECONDS`). |
| `ANOMALY_HTTP_DROP_BASELINE_FLOOR` | `50` | Baseline mínimo (reqs/5m) para habilitar `http_volume_drop`. |
| `ANOMALY_HTTP_DROP_RATIO` | `0.20` | Razão máxima vs baseline (`<= 20%`) para `http_volume_drop`. |
| `ANOMALY_HTTP_DROP_SEVERE_RATIO` | `0.05` | Razão máxima vs baseline (`<= 5%`) para `http_volume_drop_severe`. |
| `ANOMALY_HTTP_DROP_CONSECUTIVE` | `3` | Ciclos consecutivos para `http_volume_drop` (`WARNING`). |
| `ANOMALY_HTTP_DROP_SEVERE_CONSECUTIVE` | `10` | Ciclos consecutivos para `http_volume_drop_severe` (`ERROR`). |
| `ANOMALY_HTTP_DROP_P05_MARGIN` | `0.10` | Margem estrita abaixo do `p05` histórico (`reqs < p05 * (1 - margem)`) exigida para `http_volume_drop`. |
| `ANOMALY_HTTP_DROP_RECENT_DAYS` | `3` | Janela recente em dias combinada via `min(baseline_days, recent_days)` para baseline adaptativo do `http_volume_drop`. |
| `ANOMALY_RESTART_THRESHOLD` | `3` | Reinícios/quedas na janela para `crash_loop` (mín. `2`). |
| `ANOMALY_RESTART_WINDOW_MINUTES` | `10` | Janela (min) para `crash_loop` (mín. `1`). |
| `ANOMALY_SILENCE_MINUTES` | `15` | Minutos sem atividade para disparar `silence` em containers opt-in. |
| `ANOMALY_SILENCE_SERVICES` | `""` | Nomes de serviços/apps/containers opt-in (CSV, `svc` ou `host:svc`) para detecção de silêncio. |

</details>

---

## `AIProvider` Plugável e Trava Anti-Loop

- Use `AI_PROVIDER=none` (e `AI_ENABLED=false`) para operar sem dependências externas de IA.
- Use `AI_PROVIDER=csctracker` para integrar com um gateway `/analyze`, ou crie seu próprio provedor herdando `AIProvider` em [`monitor/ai_provider.py`](monitor/ai_provider.py) (veja [`CONTRIBUTING.md`](CONTRIBUTING.md#implementing-a-new-aiprovider)).
- **Triagem SRE Enxuta e Cache Versionado:** Antes da chamada à IA, stacktraces são podados mantendo exceção, mensagem final e últimos 3–5 frames da aplicação (removendo ruído de frameworks), enriquecidos com cabeçalho operacional compacto do SQLite (`host`, `service`, `first_seen`, contagem `24h` vs. total, `restarts_15m` e erros/anomalias simultâneos no mesmo host em `±2m`) e roteados por severidade (`lite`/`minimal` para `WARNING`, `ERROR`, `first_seen_noise`, parse de regras e chat; `flash`/`low` para `CRITICAL` no canal principal, `http_5xx_spike`, `http_volume_drop_severe` e `crash_loop`). Os resumos são versionados por `ai_prompt_version` (`PROMPT_VERSION`) para reavaliação *lazy* sem apagar o histórico de `error_fingerprints`.
- **Trava Anti-Loop:** `AlertEngine.is_ai_allowed_for_app` bloqueia automaticamente triagem por IA para logs originados de serviços de IA (`CscTrackerIA`, `CscTrackerAI`, `CscTrackerAiCore`, `AiProcessor`) e do próprio `CscTrackerMonitor`.

---

## Testes Unitários Offline

```bash
python -B -m unittest discover -s tests -v
```

---

## Documentação Estendida (GitHub Wiki)

Guias detalhados estão disponíveis na **[Wiki do CscTrackerMonitor](https://github.com/krlsedu/CscTrackerMonitor/wiki)** *(em inglês)*:
- [Architecture](https://github.com/krlsedu/CscTrackerMonitor/wiki/Architecture) · [Installation & Configuration](https://github.com/krlsedu/CscTrackerMonitor/wiki/Installation-and-Configuration) · [Log Parsing & Metrics](https://github.com/krlsedu/CscTrackerMonitor/wiki/Log-Parsing-and-Metrics)
- [Anomaly Detection](https://github.com/krlsedu/CscTrackerMonitor/wiki/Anomaly-Detection) · [Telegram Bot Commands](https://github.com/krlsedu/CscTrackerMonitor/wiki/Telegram-Bot-Commands) · [AI Providers](https://github.com/krlsedu/CscTrackerMonitor/wiki/AI-Providers)
- [Grafana & Prometheus](https://github.com/krlsedu/CscTrackerMonitor/wiki/Grafana-and-Prometheus) · [Security & DLP](https://github.com/krlsedu/CscTrackerMonitor/wiki/Security-and-DLP)

---

## Comunidade e Governança

- [GitHub Wiki](https://github.com/krlsedu/CscTrackerMonitor/wiki)
- [Guia de Contribuição (`CONTRIBUTING.md`)](CONTRIBUTING.md)
- [Código de Conduta (`CODE_OF_CONDUCT.md`)](CODE_OF_CONDUCT.md)
- [Política de Segurança (`SECURITY.md`)](SECURITY.md)
- [Licença MIT (`LICENSE`)](LICENSE)
