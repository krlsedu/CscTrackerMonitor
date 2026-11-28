# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **CscTrackerMonitor**, please report it responsibly instead of opening a public issue:

- **Email:** `krlsedu@gmail.com`
- **GitHub Security Advisories:** Use the repository's *Security -> Advisories* tab (when publicly available).

Please include:
- A clear description of the issue and affected component(s)
- Steps to reproduce or proof of concept
- Potential impact and any suggested mitigation

## Deployment Hardening Recommendations

### 1. Read-Only Docker Socket (`docker.sock:ro`)
- Always mount the local Docker socket as read-only: `/var/run/docker.sock:/var/run/docker.sock:ro`.
- For stricter multi-tenant or high-security environments, place a read-only Docker socket proxy (allowing only `/containers`, `/events`, `/version`, `/_ping`) in front of `CscTrackerMonitor` and point `DOCKER_SOCKET_URL` to it.

### 2. Remote Docker Hosts (`MONITOR_REMOTE_HOSTS`)
- **Never** expose an unauthenticated Docker TCP socket (`tcp://...:2375` or `:7007`) to the public internet.
- Always restrict remote Docker daemon / socket-proxy endpoints to a private overlay network (e.g., WireGuard / Tailscale) or mutual TLS (`https://`).

### 3. Telegram Access Control
- Always set `TELEGRAM_ALLOWED_USER_IDS` with the numeric Telegram user IDs authorized to execute bot commands, reply with alert rules, or ask natural-language questions.
- The bot already rejects messages coming from any chat other than `TELEGRAM_MONITOR_CHAT_ID` or `TELEGRAM_NOISE_CHAT_ID`.

### 4. Built-in DLP (Data Loss Prevention) Sanitization
Before storing error samples in SQLite, dispatching alerts to Telegram, or sending snippets to an `AIProvider`, `monitor/parser.py` (`sanitize_sensitive_data`) automatically masks common sensitive patterns, including:
- Basic/credential URLs (`scheme://user:pass@host`)
- Telegram bot token URLs (`https://api.telegram.org/bot<TOKEN>`)
- `Authorization` headers (`Bearer`, `Basic`, `Token`) and standalone `Bearer` tokens
- Google API keys (`AIza...`), OpenAI/Stripe keys (`sk-...`), GitHub PATs (`ghp_...`, `github_pat_...`), Tailscale keys (`tskey-...`), PyPI tokens (`pypi-...`), Slack tokens (`xox...`), and JWTs (`eyJ...`)
- Key/value secrets matching `password`, `passwd`, `pwd`, `secret`, `token`, `api_key`, `apikey`, `access_token`, `refresh_token`, `client_secret`, and `private_key`

### 5. Minimal Runtime Docker Image
- `.dockerignore` uses a strict runtime whitelist so repository governance files, tests, `.env` files, and `.git` metadata are excluded from the container image.
