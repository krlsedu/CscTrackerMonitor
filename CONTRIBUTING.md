# Contributing to CscTrackerMonitor

Thank you for your interest in contributing to **CscTrackerMonitor**!

## Development Setup

### Prerequisites
- Python **3.11+** (production container runs **Python 3.15**)
- Git

### Local Environment
```bash
git clone https://github.com/krlsedu/CscTrackerMonitor.git
cd CscTrackerMonitor
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### Running Offline Tests
All unit tests are strictly offline (using temporary SQLite databases and mocks for Docker SDK, Telegram, and AI providers):

```bash
python -B -m unittest discover -s tests -v
```

> **Note:** Make sure all existing and new tests pass before opening a pull request.

## Architecture & Shared AI Memory

Before making structural changes, check the architectural invariants and known pitfalls documented in this repository:
- [`.ai-memory/decisions.md`](.ai-memory/decisions.md) — Core architectural invariants (`Starter` initialization, read-only `docker.sock`, SQLite WAL batch flushing, Prometheus path cardinality bounds, backfill behavior, and anti-loop AI guards).
- [`.ai-memory/gotchas.md`](.ai-memory/gotchas.md) — Known pitfalls (Docker streaming chunk boundaries, `since` timestamp deduplication, `stderr` vs error classification, and HTTP 200 JSON payloads containing `"error"`).

## Implementing a New `AIProvider`

AI integration is decoupled through the `AIProvider` abstract base class in [`monitor/ai_provider.py`](monitor/ai_provider.py).

1. **Create a subclass of `AIProvider`** in `monitor/ai_provider.py` (or a dedicated module under `monitor/`) implementing the four methods:
   - `triage_error(app_name: str, level: str, sanitized_text: str) -> Optional[str]`
   - `parse_rule_command(alert_text: str, user_reply: str) -> Optional[dict]` (return the dict through `validate_rule_payload(...)`)
   - `answer_stats_question(question: str, stats_snapshot: str) -> Optional[str]`
   - `analyze_anomaly(app_name: str, service_name: str, anomaly_type: str, summary_text: str) -> Optional[str]`
2. **Respect language and safety rules:**
   - Honor `config.language` (`en` or `pt-BR`) in prompts when applicable.
   - Never bypass `sanitize_sensitive_data(...)` or the anti-loop guard (`AlertEngine.is_ai_allowed_for_app`).
   - Return `None` gracefully on network/API failures so alerts are still dispatched without blocking.
3. **Add configuration fields** in `MonitorConfig` ([`monitor/config.py`](monitor/config.py)) if your provider needs new environment variables (e.g., `OPENAI_API_KEY`, `GEMINI_API_KEY`, model name).
4. **Register the provider** in `build_ai_provider(config: MonitorConfig)` in `monitor/ai_provider.py`.
5. **Add offline unit tests** under `tests/` mocking HTTP/SDK calls, and document the new environment variables in `.env.example`, `README.md`, and `README.pt-BR.md`.

## Pull Request & Commit Guidelines

- Keep changes focused and minimal (KISS).
- Add regression tests for bug fixes and behavioral tests for new features or parsers.
- Do not include real tokens, passwords, internal IPs, or `.env` files.
- Keep documentation synchronized whenever you change environment variables, HTTP endpoints, Telegram commands, Docker labels, anomaly types, Prometheus metrics, or Grafana dashboards (`README.md`, `README.pt-BR.md`, `.env.example`, and `grafana/`).
- Keep `.dockerignore` strictly whitelisted to runtime files only.
