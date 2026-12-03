# EDR Logs Graph Analyzer

A web application for analyzing **Microsoft Defender** and **CrowdStrike Falcon** telemetry as an interactive attack graph. Processes are the central actors, connected to spawned children and surrounding artifacts (files, network connections, registry keys, command lines, loaded modules, and alerts).

## Features

- **Flexible Ingestion & Export:** Upload `.csv`, `.json`, or `.jsonl` exports (with configurable CSV timestamp timezone), fetch events directly from **Microsoft Defender XDR Advanced Hunting** (OAuth refresh token or `ESTSAUTHPERSISTENT` cookie), or query **CrowdStrike Falcon NGSIEM / LogScale** (with reusable named Client ID + cloud region profiles; Client Secret is always requested per fetch). Any dataset can also be downloaded back as `.jsonl`, `.json`, or `.csv`.
- **Automatic Vendor Detection:** Detects Microsoft Defender (`Type` / `ActionType`) and CrowdStrike Falcon (`#event_simpleName`) per event, allowing mixed exports in the same dataset.
- **Interactive Graph View:** Explore process trees and artifacts with Force-directed, Tree, and Centered layouts, time-window filtering, global search, per-event-type/user/PID filters, on-demand `+N` cluster expansion, saved layouts/views, and lazy-loaded raw JSON evidence.
- **Timeline & Playback:** Step through mapped events chronologically with play/pause, speed controls, and synchronized graph highlighting.
- **Hunt Tab (Subgraph Drawer):** Paste one or more strings or regular expressions (OR / AND) to extract and highlight the causal process tree (parent ancestry, child processes, and 0–3 context hops) across the entire dataset—including collapsed clusters.
- **Built-in Auth & Security:** Session-cookie authentication with Argon2id password hashing, CSRF protection, and explicit CORS allowlisting.

## Quickstart

### Prerequisites

- Docker & Docker Compose

### 1. Configure environment

```bash
cp .env.example .env
```

Edit `.env` and set strong, unique values for `POSTGRES_PASSWORD` and `SECRET_KEY`.

| Key Variable | Default | Purpose |
| --- | --- | --- |
| `POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` | *(required)* | Database credentials; also used as the default app admin login |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | `POSTGRES_*` | Optional override for the app admin login |
| `SECRET_KEY` | *(ephemeral)* | Signs session cookies (set a random secret to persist sessions) |
| `CORS_ORIGINS` | `http://localhost:5173` | Comma-separated allowed browser origins |
| `MAX_UPLOAD_SIZE_MB` | `200` | Maximum upload file size in MB |

### 2. Start the stack

```bash
docker compose up -d --build
```

Database migrations run automatically on startup.

- **Web App:** http://localhost:5173
- **API Docs:** http://localhost:8000/docs

### 3. Stop

```bash
docker compose down
```

*(Uploaded datasets persist in the `postgres_data` volume.)*

## How to Use

1. **Sign in** using the admin credentials configured in `.env` (`POSTGRES_USER` / `POSTGRES_PASSWORD`, or `ADMIN_*`).
2. **Import telemetry** from the sidebar:
   - **Upload a file:** Choose a CSV timestamp timezone if needed, then upload a `.csv`, `.json`, or `.jsonl` export.
   - **Fetch from Defender XDR:** Click **Fetch from Defender XDR**, enter a device name, start/end date & time, Tenant ID, and either an OAuth refresh token or `ESTSAUTHPERSISTENT` cookie (credentials are used only for the live query and never stored).
   - **Fetch from CrowdStrike Falcon:** Click **Fetch from CrowdStrike Falcon**, enter your Client ID, cloud region (`us1`, `us2`, `eu1`, `usgov1`, `usgov2`), device name, and start/end date & time. Optionally save the Client ID and region under a named profile for reuse—the Client Secret is always requested per fetch and never stored.
3. **Investigate across tabs:**
   - **Graph:** Filter by time range, search terms, event type, user, or PID; click any node or edge to inspect metadata and raw JSON logs; expand `+N` clusters; save your view/layout.
   - **Timeline:** Replay events chronologically while watching each step highlight on the graph above.
   - **Hunt:** Paste suspicious commands, IOCs, or regex patterns (one per line) to draw only the matching seeds and their causal process chain.

### How to obtain an ESTSAUTHPERSISTENT Cookie

1. Open a new InPrivate / Incognito window in Edge or Chrome.
2. Sign into `https://security.microsoft.com` and click "Yes" at the "Stay signed in?" prompt.
3. Before closing the tab, open DevTools (F12) → Application → Cookies (or check a `login.microsoftonline.com` request in the Network tab if you kept DevTools open with Preserve log during sign-in, or navigate to `https://login.microsoftonline.com` in a second tab of that same InPrivate window) and copy the full ESTSAUTHPERSISTENT value.

## Development

```bash
# Backend tests & lint
cd backend && pip install -r requirements-dev.txt && ruff check . && python -m pytest -q

# Frontend tests, lint & build
cd frontend && npm ci && npm run test && npm run lint && npm run build
```
