---
project: CscTrackerMonitor
kind: handoff
tier: working
updated_at: 2026-12-20
---

# 🤝 Handoff Ativo — `CscTrackerMonitor`

> **Escopo do Projeto:** Serviço standalone em Python 3.15 que monitora logs e eventos de containers Docker via `/var/run/docker.sock:ro`, expõe métricas Prometheus (`/metrics`), mantém fotografia de erros/estatísticas e regras em SQLite WAL e opera bot interativo bilíngue (`pt-BR` / `en`) no Telegram com triagem e interpretação de comandos/perguntas via IA plugável.

## 1. Onde Paramos / Contexto Atual (`WIP`)
- **[2026-12-20] Tasks #173 e #129 (`v26.51.001`, commits `d2b7fba`, `c2abd2c`, release `6f7f2a5` em `Em Homologação`, `57/57` testes OK em Python 3.15):**
  - **Task #173:** Adicionado TCP keepalive (`_TCPKeepAliveHTTPAdapter`) em clientes Docker remotos (`tcp://`/`http://`/`https://`), loop periódico de reconciliação/ping (`MONITOR_RECONCILE_INTERVAL_SECONDS=60`) com atualização contínua de `last_seen`, limpeza de watchers órfãos/mortos, reanexo automático e cancelamento de streams `/events` *half-open* após falha ou queda silenciosa em massa.
  - **Task #129:** Adicionado suporte a `minutes` (`1..43200`) e `hours` fracionado (`>0..720`) no `/stats` com retorno de `window_minutes`, além da tabela `error_fingerprint_buckets` em batch flush + retenção automática expondo `window_count` em `top_errors` (mantendo `count` histórico e compatibilidade com Telegram).
- **[2026-12-17] Tasks #140 (`v26.49.001` validada em produção no Portainer) e #133 promovidas a `Concluída` (`52/52` testes OK em Python 3.15):**
  - **Task #140:** Adicionada label Docker `logmonitor.watch_http` (`{"false", "0", "no", "off"}`) em `monitor/docker_watcher.py`, supressão de detectores HTTP (`#3`, `#3b`, `#3c`) em `monitor/anomaly_detector.py`, `include_http` em `MonitorStorage.get_active_services_in_window` (`monitor/storage.py`) e textos bilíngues de `silence`/`silence_severe` sem menção HTTP, documentada em `README.md`/`README.pt-BR.md`.
  - **Task #133:** Anomalias de volume HTTP (`http_volume_spike`/`severe`), latência por endpoint isolado (`http_endpoint_latency`/`severe`) e queda brusca de tráfego HTTP (`http_volume_drop`/`severe`).
- **[2026-11-28] Task #115 (`Concluída` — repositório `PUBLIC`, 10 páginas na GitHub Wiki publicadas e `49/49` testes OK):**
  - `.dockerignore` em whitelist mínima, `csctracker-py-core==26.48.4`, suporte bilíngue (`MONITOR_LANGUAGE=pt-BR|en`), `LICENSE` (MIT), docs open-source, Wiki de 10 páginas e `projects/AI_specs/CscTrackerMonitor.md`.
- **[2026-11-26] Tasks #110, #117, #118, #119 e #122 (`Concluída` / `Em produção`):** Suporte multi-host, controle de ruído `5x/1m`, `/metrics` gzip + cardinalidade `80`, legenda Grafana padronizada e `p99` + escalonamento `5x` com roteamento `WARNING` para `TELEGRAM_NOISE_CHAT_ID`.

## 2. Tentativas Descartadas / O que Falhou (`Failed Approaches`)
- Arquitetura anterior da Task #108 acoplada em `CscTrackerPyCore` + `CscTrackerSchedule` + `Mosquitto` foi descartada e integralmente revertida antes do commit, substituída por este serviço dedicado.

## 3. Estado dos Arquivos / Branch / Build
- **Repositório GitHub:** `krlsedu/CscTrackerMonitor` (público `PUBLIC`, `hasWikiEnabled=true`, branch `master`, `.agents/` mantido apenas localmente via `.gitignore`).
- **Testes:** `python -B -m unittest discover -s tests -v` (`57/57` passando em Python 3.15).

## 4. Próximos Passos / Pendências Abertas
- **Tasks #173 e #129 (`Em Homologação` em `v26.51.001`):** validar reconexão/reconciliação contínua de hosts remotos e contagens `window_count` / `minutes` em produção antes de promover para `Concluída`.
