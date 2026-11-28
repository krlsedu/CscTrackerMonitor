---
project: CscTrackerMonitor
kind: handoff
tier: working
updated_at: 2026-11-28
---

# 🤝 Handoff Ativo — `CscTrackerMonitor`

> **Escopo do Projeto:** Serviço standalone em Python 3.15 que monitora logs e eventos de containers Docker via `/var/run/docker.sock:ro`, expõe métricas Prometheus (`/metrics`), mantém fotografia de erros/estatísticas e regras em SQLite WAL e opera bot interativo no Telegram com triagem e interpretação de comandos/perguntas via IA plugável.

## 1. Onde Paramos / Contexto Atual (`WIP`)
- **[2026-11-28] Task #133 (`Por Publicar` — `45/45` testes OK em Python 3.15):** Implementadas anomalias de **volume HTTP** (`http_volume_spike` / `http_volume_spike_severe`, piso `150`, baseline horário + `p99`, 2 ciclos), **latência por endpoint isolado** (`http_endpoint_latency` / `http_endpoint_latency_severe`, piso `3.0s`, min `5` reqs, anti-duplicação frente ao alerta do serviço, fingerprint por rota) e **queda brusca de tráfego HTTP** (`http_volume_drop` / `http_volume_drop_severe`, baseline horário + dia útil vs. fim de semana, guarda `p05 > 0`, piso baseline `50`, 3 vs. 10 ciclos em containers ativos/online).
- **[2026-11-26] Tasks #110, #117, #118, #119 e #122 (`Concluída` / `Em produção`):** Suporte multi-host, controle de ruído `5x/1m`, `/metrics` gzip + cardinalidade `80`, legenda Grafana padronizada e `p99` + escalonamento `5x` com roteamento `WARNING` para `TELEGRAM_NOISE_CHAT_ID`.

## 2. Tentativas Descartadas / O que Falhou (`Failed Approaches`)
- Arquitetura anterior da Task #108 acoplada em `CscTrackerPyCore` + `CscTrackerSchedule` + `Mosquitto` foi descartada e integralmente revertida antes do commit, substituída por este serviço dedicado.

## 3. Estado dos Arquivos / Branch / Build
- **Repositório GitHub:** `krlsedu/CscTrackerMonitor` (privado, branch `master`).
- **Testes:** `python -B -m unittest discover -s tests -v` (`45/45` passando em Python 3.15).

## 4. Próximos Passos / Pendências Abertas
- Publicar build da Task #133 no `CscTrackerCicd` e validar comportamento em produção.
- **Task #129 (`Nova`):** janela fracionada (`minutes`) no `/stats` e contagem `window_count` em `top_errors`.
- **Task #115 (`Nova`):** preparação open-source MIT (README EN + PT-BR, GitHub Wiki, Community Health, CI público e imagem pública; manter repo `PRIVATE` até estabilizar) — ver `projects/tasks/115.md`.
