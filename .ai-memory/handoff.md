---
project: CscTrackerMonitor
kind: handoff
tier: working
updated_at: 2026-11-28
---

# 🤝 Handoff Ativo — `CscTrackerMonitor`

> **Escopo do Projeto:** Serviço standalone em Python 3.15 que monitora logs e eventos de containers Docker via `/var/run/docker.sock:ro`, expõe métricas Prometheus (`/metrics`), mantém fotografia de erros/estatísticas e regras em SQLite WAL e opera bot interativo bilíngue (`pt-BR` / `en`) no Telegram com triagem e interpretação de comandos/perguntas via IA plugável.

## 1. Onde Paramos / Contexto Atual (`WIP`)
- **[2026-11-28] Task #115 (`Em Andamento` — entrega base commitada, `49/49` testes OK):**
  - Criado `.dockerignore` em whitelist estrita (`app.py`, `requirements.txt`, `app_name.txt`, `version.txt`, `monitor/**/*.py`).
  - Atualizado `csctracker-py-core` para `26.48.4` em `requirements.txt` e `.venv`.
  - Implementado suporte bilíngue (`MONITOR_LANGUAGE=pt-BR|en`) via `monitor/i18n.py` em `config.py`, `ai_provider.py`, `alert_engine.py`, `anomaly_detector.py`, `docker_watcher.py`, `telegram_bot.py` (com aliases `/errors`, `/slow`, `/anomalies`, `/rules`, `/help`) e `grafana/dashboard_csctracker_monitor_en.json`.
  - Criados `LICENSE` (MIT), `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, `SECURITY.md`, `.env.example`, `README.md` (EN), `README.pt-BR.md` (PT-BR), `.github/ISSUE_TEMPLATE/*`, `.github/PULL_REQUEST_TEMPLATE.md` e `.github/workflows/ci.yml` (`container: python:3.15-slim`).
  - Atualizada regra `[PINNED]` em `decisions.md` para sincronia de documentação na revisão/pré-commit e criada especificação `projects/AI_specs/CscTrackerMonitor.md` no Drive.
  - **Pendente propositalmente:** GitHub Wiki e transição do repositório `krlsedu/CscTrackerMonitor` para `PUBLIC` (permanece `PRIVATE` mesmo após o commit).
- **[2026-11-28] Task #133 (`Em Homologação` — `45/45` testes OK em Python 3.15):** Implementadas anomalias de volume HTTP (`http_volume_spike`/`severe`), latência por endpoint isolado (`http_endpoint_latency`/`severe`) e queda brusca de tráfego HTTP (`http_volume_drop`/`severe`).
- **[2026-11-26] Tasks #110, #117, #118, #119 e #122 (`Concluída` / `Em produção`):** Suporte multi-host, controle de ruído `5x/1m`, `/metrics` gzip + cardinalidade `80`, legenda Grafana padronizada e `p99` + escalonamento `5x` com roteamento `WARNING` para `TELEGRAM_NOISE_CHAT_ID`.

## 2. Tentativas Descartadas / O que Falhou (`Failed Approaches`)
- Arquitetura anterior da Task #108 acoplada em `CscTrackerPyCore` + `CscTrackerSchedule` + `Mosquitto` foi descartada e integralmente revertida antes do commit, substituída por este serviço dedicado.

## 3. Estado dos Arquivos / Branch / Build
- **Repositório GitHub:** `krlsedu/CscTrackerMonitor` (privado, branch `master`).
- **Testes:** `python -B -m unittest discover -s tests -v` (suíte offline em Python 3.15).

## 4. Próximos Passos / Pendências Abertas
- Publicar build das Tasks #133 + #115 no `CscTrackerCicd` e validar comportamento em produção.
- **Task #129 (`Nova`):** janela fracionada (`minutes`) no `/stats` e contagem `window_count` em `top_errors`.
- **Task #115 (`Em Andamento`):** habilitar e publicar GitHub Wiki e abrir visibilidade pública quando o desenvolvedor autorizar (repositório mantido `PRIVATE` após o commit).
