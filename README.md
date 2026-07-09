# WIRI — Wazuh IP Reputation Intel

A self-hosted security-orchestration tool that continuously pulls alerts from a
**Wazuh Indexer**, extracts external source/destination IPs, scores them against
**AbuseIPDB**, tracks state in **SQLite**, and presents everything in a modern
**React** dashboard served over **HTTPS** — all containerized with Docker.

Built to turn the firehose of Wazuh alerts into a short, actionable list of
IPs worth caring about, without burning your AbuseIPDB API quota.

---

## Features

- 🔎 **Pulls alerts** from a Wazuh Indexer (Elasticsearch-compatible `_search`).
- 🧹 **Filters noise** — RFC1918 private ranges (`10/8`, `172.16/12`,
  `192.168/16`) and loopback are dropped before any lookup.
- 🎚️ **Severity gate** — only alerts with `rule.level >= N` are processed.
- 🛡️ **AbuseIPDB scoring** with a configurable malicious threshold.
- 💾 **Smart caching** to minimize API calls:
  - Known IPs with a stored verdict are **not** re-queried.
  - IPs flagged **Safe** in the UI are permanently whitelisted locally.
  - Known-malicious IPs seen again are flagged **Repetitive Malicious**
    (occurrence incremented, API bypassed).
  - **Aging** — benign (non-malicious, non-Safe) IPs are automatically
    re-checked every `abuseipdb.recheck_days`, catching IPs that turned
    malicious after they were first seen.
- ⏱️ **Efficient scheduling** — the first scan seeds the full lookback window,
  then subsequent scans only look back one interval (+overlap), so the whole
  history isn't re-queried every tick.
- 🖥️ **Dashboard** — sortable/filterable table of flagged IPs with AbuseIPDB
  score, occurrence count, first/last seen, and disposition.
- 🎯 **One-click actions** — mark an IP **Blocked** / **Not Blocked** / **Safe**.
- 🔗 **VirusTotal pivot** — jump to the VT report for any IP.
- 📤 **CSV export** of the current view.
- 🔐 **Shared-secret auth** (no username) gating the UI and API.
- 🐳 **Production deploy** — multi-stage Docker builds + Nginx reverse proxy with
  self-signed TLS.

---

## Architecture

```
Browser ──HTTPS(443)──▶ Nginx (frontend container)
                          ├─ serves the React static build (/)
                          └─ reverse-proxies /api ──▶ Go/Gin backend (:8080)
                                                        ├─ scheduler goroutine (ticker)
                                                        ├─ Wazuh client (ES _search)
                                                        ├─ AbuseIPDB client
                                                        └─ SQLite (wiri.db, on a volume)
```

- **Backend:** Go + Gin. Pure-Go SQLite (`modernc.org/sqlite`, CGO-free) → small
  static container.
- **Frontend:** React + TypeScript + Vite + Tailwind CSS.
- **Config:** YAML file with environment-variable overrides (env wins).

---

## Quick start

```bash
# 1. Configure (config.yaml is git-ignored — never commit secrets)
cp config.example.yaml config.yaml
#   edit non-secret values (wazuh.url, index, thresholds …)

# 2. Provide secrets via .env (docker-compose auto-loads it)
cp .env.example .env
#   set WIRI_ABUSEIPDB_API_KEY, WIRI_WAZUH_PASSWORD, WIRI_SERVER_AUTH_SECRET

# 3. Build & run
docker compose up --build

# 4. Open the dashboard (self-signed cert → accept the warning)
#    https://localhost:8080
```

Generate a strong access secret:

```bash
openssl rand -base64 24
```

> The dashboard is published on host port **8080 → Nginx 443** by default. Change
> the mapping in `docker-compose.yml` if you prefer another port.

### Reaching a Wazuh Indexer that runs on the Docker host

If the Indexer runs on the same host as the containers, point `wazuh.url` at
`https://host.docker.internal:9200` — the compose file already adds the
`host-gateway` mapping so the backend can reach it.

---

## Configuration

All settings live in [`config.example.yaml`](config.example.yaml). Any value can
be overridden by an environment variable named `WIRI_<SECTION>_<KEY>` (upper
snake case) — env always wins over the file, so keep secrets in the environment.

| Key | Meaning |
|-----|---------|
| `wazuh.url` / `username` / `password` / `index` | Indexer connection |
| `wazuh.verify_tls` | `false` skips cert verification (self-signed indexers) |
| `wazuh.min_rule_level` | process only alerts with `rule.level >= N` (`0` = all) |
| `abuseipdb.api_key` | AbuseIPDB API key |
| `abuseipdb.score_threshold` | `abuseConfidenceScore >` this ⇒ malicious |
| `abuseipdb.recheck_days` | re-check benign IPs older than N days (`0` = off) |
| `scheduler.interval_minutes` | how often the background scan runs |
| `scheduler.lookback_hours` | initial (seed) lookback window |
| `server.auth_secret` | shared secret for UI/API (blank = auth disabled) |

Common secret env vars: `WIRI_ABUSEIPDB_API_KEY`, `WIRI_WAZUH_PASSWORD`,
`WIRI_SERVER_AUTH_SECRET`.

---

## API

| Method | Path | Purpose |
|--------|------|---------|
| GET  | `/api/health` | health + last scan summary (public) |
| GET  | `/api/ips` | list tracked IPs (`since`, `sort`, `order`) |
| POST | `/api/ips/:ip/status` | set `Blocked` / `Not Blocked` / `Safe` |
| POST | `/api/scan/run` | trigger a scan on demand |
| GET  | `/api/export` | download the current view as CSV |

All endpoints except `/api/health` require the shared secret when it is set:
send it in the `Authorization: Bearer <secret>` header (header-only — never a
query parameter, to keep it out of logs).

---

## Development

**Backend:**

```bash
cd backend
go test ./...
go run ./cmd/wiri --config ../config.yaml
```

**Frontend** (Vite dev server proxies `/api` to `localhost:8080`):

```bash
cd frontend
npm install
npm run dev
```

---

## How the caching logic works

For each external IP seen in a scan:

1. `Safe` (user-whitelisted) → touch last-seen, **never** call the API.
2. Known & malicious → **Repetitive Malicious**: increment occurrence, bypass API.
3. Known with a stored score → cache hit, bypass API.
4. New/unknown → single AbuseIPDB lookup, store the verdict as `Pending`.

Each scan writes an audit row (IPs seen, API calls, cache hits) so you can see
exactly how much quota each run consumed.

---

## Data model

`tracked_ips` — one row per external IP: `ip` (PK), `abuse_score`,
`is_malicious`, `user_status` (`Pending`/`Blocked`/`Not Blocked`/`Safe`),
`first_seen`, `last_seen`, `occurrence_count`.

`config_audit` — one row per scan run: timings and IPs-seen / API-calls /
cache-hits counters.

---

## Security notes

- Secrets belong in `.env` / environment variables, **never** in `config.yaml`
  (which is git-ignored for this reason).
- Auth is a single shared secret by design (no user accounts). For multi-analyst
  use, put it behind SSO / a reverse proxy or add real user auth.
- TLS is self-signed out of the box — front it with a real certificate
  (Let's Encrypt / your CA) for anything beyond a lab.
- Marking an IP **Blocked** records disposition only; it does not push a
  firewall/active-response rule (a deliberate, safe default).

---

## License

[MIT](LICENSE)

---

## Disclaimer

Provided as-is for defensive security use. You are responsible for how you deploy
it and for complying with the terms of any third-party API (e.g. AbuseIPDB) and
your organization's policies.
