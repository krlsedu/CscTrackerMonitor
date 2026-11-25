---
project: CscTrackerMonitor
kind: handoff
tier: working
updated_at: 2026-11-25
---

# 🤝 Handoff Ativo — `CscTrackerMonitor`

> **Escopo do Projeto:** Serviço standalone em Python 3.15 que monitora logs e eventos de containers Docker via `/var/run/docker.sock:ro`, expõe métricas Prometheus (`/metrics`), mantém fotografia de erros/estatísticas e regras em SQLite WAL e opera bot interativo no Telegram com triagem e interpretação de comandos/perguntas via IA plugável.

## 1. Onde Paramos / Contexto Atual (`WIP`)
- **[2026-11-25] Task #108 (`Por Publicar` — 18/18 testes OK em Python 3.15):** Implementação completa da v1 single-host sobre `Starter` (`csctracker-py-core==26.48.1`, Waitress WSGI + `/metrics` unificado via `prometheus_client.REGISTRY` + `/health`), leitura `docker.sock` estilo Dozzle, parser JSON + heurística + multiline, métricas HTTP/Prometheus com trava de cardinalidade, SQLite WAL com batch flush e checkpoint `last_stat`, `AlertEngine` + DLP, `AIProvider` plugável e `TelegramBot` único (Reply + comandos + linguagem natural), com coleta normal mesmo sem token Telegram.

## 2. Tentativas Descartadas / O que Falhou (`Failed Approaches`)
- Arquitetura anterior da Task #108 acoplada em `CscTrackerPyCore` + `CscTrackerSchedule` + `Mosquitto` foi descartada e integralmente revertida antes do commit, substituída por este serviço dedicado.

## 3. Estado dos Arquivos / Branch / Build
- **Repositório GitHub:** `krlsedu/CscTrackerMonitor` (privado, branch `master`).
- **Testes:** `python -B -m unittest discover -s tests -v` (`18/18` passando em Python 3.15).

## 4. Próximos Passos / Pendências Abertas
- Provisionar serviço `monitor` em `composes/vps/` e configurar scrape no Prometheus/Grafana.
- Evolução futura para **Multi-Host** registrada na **Task #110**.
