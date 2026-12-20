# SiteScope

Website, Domain & Security Intelligence.

SiteScope is a web-based tool for checking website health, DNS, SSL/TLS,
domain information, email security, and other publicly observable website
configuration details. Anonymous scanning is free; optional Google sign-in
(via Supabase) unlocks saving monitoring preferences.

## Project Status

Active development — V2 UI refresh with authentication foundation.

## Architecture

Single repository with two services:

| Component | Location | Stack | Port |
|-----------|----------|-------|------|
| Frontend  | `frontend/` | Vite (vanilla JS module `app.js`, styles in `style.css` + `visual-refresh.css`) | **5174** |
| Backend   | `backend/`  | Node.js + Express (`server.js`) | **5000** |

Root scripts orchestrate both services. The frontend talks to the backend at
`http://localhost:5000/api`.

> **Port note:** Uptime+ uses port 5173. SiteScope's frontend is pinned to
> **5174** with Vite `strictPort`, so the two projects can run side by side
> without colliding.

## Requirements

- Node.js 20+ and npm (run inside WSL/Linux for the included scripts)
- `nc` (netcat) used by `start.sh` health checks

## Getting Started

```bash
# Start backend + frontend (prints the correct URLs when ready)
bash start.sh
# or: npm start

# Stop both services (only stops SiteScope PID files — safe alongside Uptime+)
bash stop.sh
# or: npm stop
```

Then open:

- Frontend: http://localhost:5174
- Backend API: http://localhost:5000

### Environment variables

- `backend/.env` — optional; see `backend/.env.example`
  (`GOOGLE_SAFE_BROWSING_KEY` enables real reputation checks).
- `frontend/.env.local` — optional; see `frontend/.env.example`
  (`VITE_SUPABASE_URL`, `VITE_SUPABASE_PUBLISHABLE_KEY` enable Google sign-in).
  Copy `.env.example` to `.env.local`; never commit real values.

## Features (implemented)

- **Website analysis** — reachability, HTTP status, response time, redirects,
  server header, HTTPS check (`POST /api/check`).
- **Overview dashboard** — summary cards for Website, SSL/TLS, DNS, Domain,
  Email Security, IP/Hosting, Technology, and Reputation, plus a Health Score.
- **Security Assessment** — separate view that scores risk from scan results and
  user-selected business/data profile.
- **DNS Propagation Checker** — custom hostname input, record types
  A / AAAA / CNAME / MX / NS / TXT, queried across 10 public DoH resolvers with
  match statistics and per-resolver details. TXT values render as readable
  blocks with copy buttons; backend validates hostnames and rejects URLs,
  paths, ports and queries.
- **Domain details** — RDAP lookup rendered as formatted Domain Status badges,
  registrar, dates, nameservers and privacy notice.
- **Monitoring UI** — configure checks (availability, SSL expiry, domain expiry,
  DNS changes) and frequency; Google sign-in is required to save settings.
- **Authentication** — Supabase Google OAuth (PKCE flow), session persistence,
  sign-out, automatic account creation for first-time Google users, and
  restoration of saved monitoring settings after the OAuth redirect.
  Anonymous scanning works without an account.
- **Theming** — light mode (pale blue-gray, default for new visitors) and deep
  teal dark mode, toggle beside the search bar, preference persisted in
  `localStorage` (`sitescope:theme`).
- **Visual design** — Manrope typography, animated SiteScope "ite"/"cope"
  wordmark and three-square logo, background globe with continents, satellite
  nodes and orbital animations, responsive header and detail sections.

## Known limitations

- Monitoring is **configuration only**: there is no scheduler, no persisted
  server-side monitoring state, and **no email alerts** yet.
- Reputation checks require `GOOGLE_SAFE_BROWSING_KEY`; otherwise the panel
  reports the check as unavailable.
- DNS propagation results are point-in-time queries across public resolvers,
  not a guarantee of propagation state.
- Authentication requires a configured Supabase project with Google OAuth
  enabled; without env vars the UI shows a "not configured" message.

## Planned features

- Real scheduled monitoring behind the existing Monitoring UI.
- Alerting (e.g. email) for monitoring events.
- Reverse DNS lookup.
- Persisted monitoring configurations server-side (Supabase tables + RLS).

## Development rules

- Preserve anonymous scanning; never require sign-in for basic checks.
- Do not fabricate data — show checks as unavailable when data is missing.
- Keep UI compact and professional; no emoji; respect `prefers-reduced-motion`.
- Never commit secrets: `.env`, `.env.local`, service-role keys, OAuth client
  secrets. Only `.env.example` placeholders may be committed.
- Inspect existing code before changing it; test real browser behavior.
- SiteScope frontend stays on port **5174** (strict); backend stays on **5000**;
  do not touch the separate Uptime+ project on port 5173.
