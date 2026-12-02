---
project: CscTrackerMonitor
kind: handoff
tier: working
updated_at: 2026-12-02
---

# 🤝 Handoff Ativo — `CscTrackerMonitor`

> **Escopo do Projeto:** Serviço standalone em Python 3.15 que monitora logs e eventos de containers Docker via `/var/run/docker.sock:ro`, expõe métricas Prometheus (`/metrics`), mantém fotografia de erros/estatísticas e regras em SQLite WAL e opera bot interativo bilíngue (`pt-BR` / `en`) no Telegram com triagem e interpretação de comandos/perguntas via IA plugável.

## 1. Onde Paramos / Contexto Atual (`WIP`)
- **[2026-12-02] Task #140 (`Por Publicar` — `52/52` testes OK):**
  - Adicionada label Docker `logmonitor.watch_http` (padrão `True`; falsy em `{"false", "0", "no", "off"}`) em `monitor/docker_watcher.py`.
  - Suprimidos todos os detectores HTTP (`#3`, `#3b`, `#3c`) para containers com `watch_http=False` em `monitor/anomaly_detector.py`, mantendo `log_spike`, `error_spike` e `crash_loop` ativos.
  - Adicionado parâmetro `include_http: bool = True` em `MonitorStorage.get_active_services_in_window` (`monitor/storage.py`) e ajustados os textos `pt-BR` e `en` de `silence` / `silence_severe` para não mencionar HTTP quando `watch_http=False`.
  - Documentada a label em `README.md` e `README.pt-BR.md` e adicionados 3 testes unitários offline em `tests/test_docker_watcher.py` e `tests/test_anomaly_detector.py`.
- **[2026-11-28] Task #115 (`Concluída` — repositório `PUBLIC`, 10 páginas na GitHub Wiki publicadas e `49/49` testes OK):**
  - Criado `.dockerignore` em whitelist mínima (`app.py`, `requirements.txt`, `app_name.txt`, `version.txt`, `monitor/**/*.py`).
  - Atualizado `csctracker-py-core` para `26.48.4` em `requirements.txt` e `.venv`.
  - Implementado suporte bilíngue (`MONITOR_LANGUAGE=pt-BR|en`) via `monitor/i18n.py` em `config.py`, `ai_provider.py`, `alert_engine.py`, `anomaly_detector.py`, `docker_watcher.py`, `telegram_bot.py` (com aliases `/errors`, `/slow`, `/anomalies`, `/rules`, `/help`) e `grafana/dashboard_csctracker_monitor_en.json`.
  - Criados `LICENSE` (MIT), `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, `SECURITY.md`, `.env.example`, `README.md` (EN), `README.pt-BR.md` (PT-BR), `.github/ISSUE_TEMPLATE/*`, `.github/PULL_REQUEST_TEMPLATE.md` e `.github/workflows/ci.yml` (`container: python:3.15-slim`).
  - Removido `.agents/` do rastreamento Git (`.gitignore`, mantido apenas localmente), protegido `notify-cicd.yml` (`if: github.repository == 'krlsedu/CscTrackerMonitor'`), aberto repositório como `PUBLIC` com `topics`, publicadas 10 páginas na GitHub Wiki (`krlsedu/CscTrackerMonitor.wiki.git`) com links diretos nos READMEs, atualizada regra `[PINNED]` em `decisions.md` e criada especificação `projects/AI_specs/CscTrackerMonitor.md` no Drive.
- **[2026-11-28] Task #133 (`Em Homologação` — `45/45` testes OK em Python 3.15):** Implementadas anomalias de volume HTTP (`http_volume_spike`/`severe`), latência por endpoint isolado (`http_endpoint_latency`/`severe`) e queda brusca de tráfego HTTP (`http_volume_drop`/`severe`).
- **[2026-11-26] Tasks #110, #117, #118, #119 e #122 (`Concluída` / `Em produção`):** Suporte multi-host, controle de ruído `5x/1m`, `/metrics` gzip + cardinalidade `80`, legenda Grafana padronizada e `p99` + escalonamento `5x` com roteamento `WARNING` para `TELEGRAM_NOISE_CHAT_ID`.

## 2. Tentativas Descartadas / O que Falhou (`Failed Approaches`)
- Arquitetura anterior da Task #108 acoplada em `CscTrackerPyCore` + `CscTrackerSchedule` + `Mosquitto` foi descartada e integralmente revertida antes do commit, substituída por este serviço dedicado.

## 3. Estado dos Arquivos / Branch / Build
- **Repositório GitHub:** `krlsedu/CscTrackerMonitor` (público `PUBLIC`, `hasWikiEnabled=true`, branch `master`, `.agents/` mantido apenas localmente via `.gitignore`).
- **Testes:** `python -B -m unittest discover -s tests -v` (`52/52` passando em Python 3.15).

## 4. Próximos Passos / Pendências Abertas
- Publicar build da Task #140 (`logmonitor.watch_http=false`) e validar comportamento em produção.
- **Task #129 (`Nova`):** janela fracionada (`minutes`) no `/stats` e contagem `window_count` em `top_errors`.
