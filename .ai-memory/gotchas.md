---
project: CscTrackerMonitor
kind: gotchas
tier: semantic
updated_at: 2026-11-25
---

# ⚠️ Armadilhas Conhecidas (`Gotchas`) — `CscTrackerMonitor`

- **Chunks parciais no `container.logs(stream=True, demux=True)`:** O SDK Docker pode entregar múltiplas linhas em um único chunk ou cortar uma linha no meio de dois chunks. Manter buffer incremental separado para `stdout` e `stderr`, processando apenas ao encontrar `\n`.
- **Duplicação no `since` por granularidade de segundos:** A API Docker recebe `since` com precisão em segundos; ao retomar de um checkpoint `last_ts_ns`, descartar linhas com `ts_ns <= checkpoint_ns`.
- **`stderr` não significa erro automaticamente:** Muitas imagens de terceiros escrevem logs `INFO` em `stderr`. Classificar sempre pelo conteúdo (JSON ou heurística), nunca apenas pelo stream `stderr`.
- **Não confundir payload JSON HTTP 200 contendo a palavra `"error"` com erro:** Em heurísticas de texto/terceiros, evitar falso positivo quando o log for um JSON válido com nível `INFO` ou `status: 200`.
