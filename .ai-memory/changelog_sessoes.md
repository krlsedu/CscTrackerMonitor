---
project: CscTrackerMonitor
kind: changelog
tier: working
updated_at: 2026-12-20
---

# 📜 Changelog de Sessões — `CscTrackerMonitor`

- **2026-12-20 — Tasks #173 e #129 (`v26.51.001` em Homologação):** Adicionados TCP keepalive em clientes Docker remotos, reconciliação periódica com ping e quebra de stream `/events` *half-open* (`MONITOR_RECONCILE_INTERVAL_SECONDS=60`), suporte a `minutes` e `hours` fracionado no `/stats` (`window_minutes`) e tabela `error_fingerprint_buckets` em batch flush com retenção e `window_count` em `top_errors`, com docs bilíngues atualizados e `57/57` testes offline OK.

- **2026-12-17 — Consolidação de Produção (`#133` e `#140`):** Validada versão **`v26.49.001`** em execução no Portainer e promovidas a **`Concluída`** as **Tasks #133 e #140**.

- **2026-12-02 — Task #140 (Label `logmonitor.watch_http=false`):** Adicionado suporte à label `logmonitor.watch_http=false` para desativar detectores HTTP (`http_*`) por container e restringir verificação/mensagens de `silence` e `silence_severe` (`pt-BR` e `en`) apenas a logs, com documentação bilíngue nos READMEs e `52/52` testes offline passando.
- **2026-11-28 — Task #115 (Go-Live Open-Source, Wiki & Bilíngue):** Adicionados `.dockerignore` em whitelist mínima, upgrade `csctracker-py-core==26.48.4`, i18n completo `pt-BR`/`en` (bot, alertas, anomalias, prompts IA e dashboard Grafana EN), `LICENSE` (MIT), `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, `SECURITY.md`, `.env.example`, `README.md`, `README.pt-BR.md`, templates `.github/`, workflow `ci.yml` (`python:3.15-slim`), regra `[PINNED]` de sincronia documental, `.agents/` local-only, abertura pública (`PUBLIC`) e publicação de 10 páginas na GitHub Wiki.
- **2026-11-28 — Task #133 (Anomalias de Volume HTTP e Latência por Endpoint):** Adicionadas anomalias `http_volume_spike`/`severe`, `http_endpoint_latency`/`severe` (anti-diluição com fingerprint por rota) e `http_volume_drop`/`severe` (baseline horário + dia útil vs. fim de semana e guarda `p05 > 0`), com 45/45 testes offline passando.
- **2026-11-25 — Task #108 (Criação v1):** Repositório inicializado, arquitetura `docker.sock` + Prometheus + SQLite WAL + Alertas/Bot Telegram implementada e validada offline.
