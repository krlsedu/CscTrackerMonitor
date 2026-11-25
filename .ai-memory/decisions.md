---
project: CscTrackerMonitor
kind: decisions
tier: semantic
pinned: true
updated_at: 2026-11-25
---

# 🏛️ Decisões Arquiteturais — `CscTrackerMonitor`

## Cláusulas Pétreas `[PINNED]`
- **Via Única de Inicialização (`Starter` do `csctracker-py-core==26.48.1`):** `app.py` instancia obrigatoriamente `starter = Starter(save_request=False)` e `app = starter.get_app()`, delegando Flask, servidor WSGI Waitress, `GracefulShutdown` (com `register_shutdown_hook`), logging JSON e exposição unificada de `/metrics` via `prometheus_client.REGISTRY` (sem duplicar rota `/metrics`).
- **Leitura Passiva e Read-Only via `docker.sock`:** O serviço lê logs e eventos Docker exclusivamente via `/var/run/docker.sock:ro` (sem acoplar bibliotecas nos containers monitorados). Auto-exclusão obrigatória do próprio container + opt-out via label genérica `logmonitor.enabled=false` (configurável por `MONITOR_OPT_OUT_LABEL`).
- **Resolução Canônica de `app_name`:** Sempre priorizar `appName` / `app_name` do payload JSON estruturado (unindo serviços em linguagens distintas sob o mesmo app), com fallback para o nome do serviço Docker (`com.docker.compose.service` / `com.docker.swarm.service.name`) e por último `container_name` normalizado.
- **SQLite WAL com Flush em Batch (Zero Write Linha a Linha):** Nunca gravar linha a linha de log em disco. Contadores, endpoints HTTP, checkpoints (`last_ts_ns`), eventos Docker e fingerprints acumulam em RAM e são persistidos em transação única periódica (`MONITOR_FLUSH_INTERVAL_SECONDS`) e no graceful shutdown em `/app/data/monitor.db`.
- **Proteção de Cardinalidade no Prometheus (`/metrics`):** Todo `path` HTTP deve ser normalizado (`:uuid`, `:hex`, `:id`) antes de virar label Prometheus, com teto `MONITOR_MAX_PATH_CARDINALITY` por `app` redirecionando excedentes para `/:other`.
- **Backfill Pós-Reboot Sem Tempestade de Alertas:** No boot, logs entre `last_ts_ns` (até `MONITOR_MAX_BACKFILL_HOURS`) e `boot_ts` alimentam **apenas** estatísticas no SQLite (descartando `ts_ns <= last_ts_ns`). Alertas Telegram e métricas em tempo real Prometheus processam somente `event.ts >= boot_ts`.
- **Provedor de IA Plugável e Trava Anti-Loop:** Usar `AIProvider` desacoplado (`AI_PROVIDER=csctracker` padrão com `AI_URL` configurável). Nunca disparar triagem IA para logs originados de `CscTrackerIA`, `CscTrackerAI`, `CscTrackerAiCore`, `AiProcessor` ou do próprio `CscTrackerMonitor`.
- **Testes Locais Offline:** Executar sempre via `python -B -m unittest discover -s tests -v` com mocks de Docker SDK, IA e Telegram (sem depender de daemon Docker local nem rede).
