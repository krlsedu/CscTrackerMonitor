---
project: CscTrackerMonitor
kind: gotchas
tier: semantic
updated_at: 2026-11-25
---

# ⚠️ Armadilhas Conhecidas (`Gotchas`) — `CscTrackerMonitor`

- **`ContainerApiMixin.logs()` não aceita `demux=True` e pode entregar chunks parciais:** No `docker-py`, `container.logs(stream=True, ...)` já realiza o demux do cabeçalho de 8 bytes internamente e entrega chunks `bytes` (que podem conter múltiplas linhas ou cortar uma linha entre dois chunks). Nunca passar `demux=True` e sempre manter buffer incremental processando ao encontrar `\n`.
- **Duplicação no `since` por granularidade de segundos:** A API Docker recebe `since` com precisão em segundos; ao retomar de um checkpoint `last_ts_ns`, descartar linhas com `ts_ns <= checkpoint_ns`.
- **`stderr` não significa erro automaticamente:** Muitas imagens de terceiros escrevem logs `INFO` em `stderr`. Classificar sempre pelo conteúdo (JSON ou heurística), nunca apenas pelo stream `stderr`.
- **Não confundir payload JSON HTTP 200 contendo a palavra `"error"` com erro:** Em heurísticas de texto/terceiros, evitar falso positivo quando o log for um JSON válido com nível `INFO` ou `status: 200`.
