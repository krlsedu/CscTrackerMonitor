---
project: CscTrackerMonitor
kind: decisions
tier: semantic
pinned: true
updated_at: 2026-11-28
---

# 🏛️ Decisões Arquiteturais — `CscTrackerMonitor`

## Cláusulas Pétreas `[PINNED]`
- **Via Única de Inicialização (`Starter` do `csctracker-py-core==26.48.4`):** `app.py` instancia obrigatoriamente `starter = Starter(save_request=False)` e `app = starter.get_app()`, delegando Flask, servidor WSGI Waitress, `GracefulShutdown` (com `register_shutdown_hook`), logging JSON e exposição unificada de `/metrics` via `prometheus_client.REGISTRY` (sem duplicar rota `/metrics`).
- **Leitura Passiva e Read-Only via `docker.sock`:** O serviço lê logs e eventos Docker exclusivamente via `/var/run/docker.sock:ro` (sem acoplar bibliotecas nos containers monitorados). Auto-exclusão obrigatória do próprio container + opt-out via label genérica `logmonitor.enabled=false` (configurável por `MONITOR_OPT_OUT_LABEL`).
- **Resolução Canônica de `app_name`:** Sempre priorizar `appName` / `app_name` do payload JSON estruturado (unindo serviços em linguagens distintas sob o mesmo app), com fallback para o nome do serviço Docker (`com.docker.compose.service` / `com.docker.swarm.service.name`) e por último `container_name` normalizado.
- **SQLite WAL com Flush em Batch (Zero Write Linha a Linha):** Nunca gravar linha a linha de log em disco. Contadores, endpoints HTTP, checkpoints (`last_ts_ns`), eventos Docker e fingerprints acumulam em RAM e são persistidos em transação única periódica (`MONITOR_FLUSH_INTERVAL_SECONDS`) e no graceful shutdown em `/app/data/monitor.db`.
- **Proteção de Cardinalidade no Prometheus (`/metrics`):** Todo `path` HTTP deve ser normalizado (`:uuid`, `:hex`, `:id`) antes de virar label Prometheus, com teto `MONITOR_MAX_PATH_CARDINALITY` por `app` redirecionando excedentes para `/:other`.
- **Backfill Pós-Reboot Sem Tempestade de Alertas:** No boot, logs entre `last_ts_ns` (até `MONITOR_MAX_BACKFILL_HOURS`) e `boot_ts` alimentam **apenas** estatísticas no SQLite (descartando `ts_ns <= last_ts_ns`). Alertas Telegram e métricas em tempo real Prometheus processam somente `event.ts >= boot_ts`.
- **Provedor de IA Plugável e Trava Anti-Loop:** Usar `AIProvider` desacoplado (`AI_PROVIDER=csctracker` padrão com `AI_URL` configurável, ou `none` em deploys standalone). Nunca disparar triagem IA para logs originados de `CscTrackerIA`, `CscTrackerAI`, `CscTrackerAiCore`, `AiProcessor` ou do próprio `CscTrackerMonitor`.
- **Suporte Bilíngue (`pt-BR` e `en`):** Configurado via `MONITOR_LANGUAGE` (`pt-BR` padrão; `en` para inglês) nos textos do bot, alertas, detector de anomalias e prompts de IA; comandos Telegram aceitam aliases em ambos os idiomas e há dashboards Grafana em ambos os idiomas (`grafana/dashboard_csctracker_monitor.json` e `grafana/dashboard_csctracker_monitor_en.json`), mantendo o rodapé `🔖 fp:... | svc:... | host:...` invariante.
- **`.dockerignore` em Whitelist Mínima & `.ai-memory/` Compartilhada:** Manter `.dockerignore` em modo whitelist contendo estritamente os arquivos necessários em runtime (`app.py`, `requirements.txt`, `app_name.txt`, `version.txt`, `monitor/**/*.py`); manter `.ai-memory/` livre de segredos, tokens ou IPs privados para poder ser compartilhada com contribuidores. **Exceção Open-Source (`.agents/` Local):** Por ser repositório público open-source, `.agents/` fica listado em `.gitignore` (não rastreado no Git, mantido apenas localmente).
- **Auditoria Obrigatória de Dados Sensíveis (Repositório & Imagem Públicos):** Como `krlsedu/CscTrackerMonitor` e sua imagem Docker são públicos, é obrigatório auditar `git diff --staged`, `.ai-memory/`, `README*`, `.env.example`, `grafana/`, workflows e GitHub Wiki antes de qualquer commit/push/publicação para garantir ausência absoluta de IPs privados/Tailscale, IDs do Google Drive, caminhos locais (`G:\...`, `D:\...`), credenciais, tokens ou URLs internas sensíveis.
- **Sincronia Obrigatória de Documentação na Revisão e Pré-Commit:** Em toda intervenção no `CscTrackerMonitor`, durante a revisão conjunta e antes do commit, verificar se houve mudança em variáveis de ambiente, endpoints HTTP, comandos do bot Telegram, labels Docker, tipos de anomalia, métricas Prometheus ou painéis Grafana e atualizar `README.md`, `README.pt-BR.md`, `.env.example` (e a Wiki quando habilitada) se necessário.
- **Testes Locais Offline:** Executar sempre via `python -B -m unittest discover -s tests -v` com mocks de Docker SDK, IA e Telegram (sem depender de daemon Docker local nem rede).
