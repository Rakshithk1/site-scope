# SiteScope Project Guide

## Purpose

SiteScope is a website, domain, and security intelligence tool. It presents
publicly observable website configuration details to help users understand a
site's health, DNS, SSL/TLS, domain, email-security, and related security
posture.

Anonymous scanning remains free and does not require an account.

## Repository

- GitHub: `git@github.com:Rakshithk1/site-scope.git`
- Primary branch: `main`

## Current Architecture

Single repository, two local services:

- **Frontend** — `frontend/`: Vite dev server serving `index.html` with
  `app.js` (vanilla JS module) and `style.css` + `visual-refresh.css`.
  Supabase browser client lives in `frontend/supabase.js` and reads
  `VITE_SUPABASE_URL` / `VITE_SUPABASE_PUBLISHABLE_KEY` from
  `frontend/.env.local` (git-ignored; see `frontend/.env.example`).
- **Backend** — `backend/server.js`: Node.js + Express API on port **5000**
  (`PORT` env override supported). Endpoints include `/api/check`,
  `/api/dns-propagation`, and related lookups (DNS, RDAP, SSL, security
  headers, technology detection, reputation).
- **Root scripts** — `start.sh` / `stop.sh` start and stop both services via
  PID files and wait on the correct ports.

### Ports

| Service | Port | Notes |
|---------|------|-------|
| Frontend (Vite) | **5174** | `strictPort: true` in `frontend/vite.config.ts`; must not move |
| Backend (Express) | **5000** | `process.env.PORT \|\| 5000` |

Uptime+ is a separate project using port **5173**. SiteScope must not use
5173 and `stop.sh` must never kill Uptime+ processes (it only kills the PIDs
recorded in SiteScope's own `*.pid` files).

## Implemented Features

- Website analysis: reachability, HTTP status, response time, redirects,
  server/CDN detection, HTTPS check.
- Overview dashboard: summary cards (Website, SSL, DNS, Domain, Email
  Security, IP/Hosting, Technology, Reputation) and Health Score.
- Security Assessment view: risk scoring from scan data plus user-selected
  business size / data-handled profile.
- DNS Propagation Checker: custom hostname input (validates and rejects
  URLs/paths/ports), record types A, AAAA, CNAME, MX, NS, TXT; queries 10
  public DNS-over-HTTPS resolvers; TXT values rendered readably with copy
  buttons; RDAP Domain Status rendered as badges.
- Domain details via RDAP: registrar, created/updated/expiry dates,
  nameservers, status chips, privacy notice.
- Monitoring UI: check selection (availability, SSL expiry, domain expiry,
  DNS changes) and frequency picker. **UI/configuration only — no scheduler,
  no persistence server-side, no alerts.**
- Authentication: Supabase Google OAuth (PKCE), session persistence,
  sign-out, auto account creation for first-time Google users, monitoring
  config preserved through the OAuth redirect via `sessionStorage`. Requires
  Supabase env vars; without them the UI reports sign-in as not configured.
- Theming: light mode (pale blue-gray palette, default for new visitors) and
  deep teal dark mode; toggle beside the header search; preference saved in
  `localStorage` under `sitescope:theme`.
- Visual design: Manrope font, animated three-square logo, simultaneous
  "ite"/"cope" wordmark animation, background globe with continents,
  satellite nodes and orbital animations; responsive header and details.

## Known Limitations

- No real scheduled monitoring, no server-side monitoring state, no email
  alerts.
- Reputation check needs `GOOGLE_SAFE_BROWSING_KEY` in `backend/.env`;
  otherwise it reports "unavailable" rather than failing.
- DNS propagation is a point-in-time comparison across public resolvers.
- `frontend/src/` contains an unused React/TS scaffold; the live app is the
  vanilla `app.js` module at `frontend/` root.

## Planned Features

- Real monitoring scheduler behind the existing Monitoring UI.
- Alerting (email/other channels) for monitoring events.
- Reverse DNS lookup.
- Server-side persistence of monitoring configs (Supabase + RLS).

## Development Rules

- Inspect existing code before making changes; preserve working behavior.
- Test actual browser behavior; do not claim tests that were not run.
- Do not fabricate data; render unavailable checks as unavailable.
- Keep UI compact and professional; no emoji; respect
  `prefers-reduced-motion`.
- Never commit secrets or real env files (`.env`, `.env.local`, keys).
  Only `.env.example` placeholders may be committed.
- Frontend stays on port 5174 (strict), backend on 5000; do not modify the
  separate Uptime+ project.
- Commit/push only when explicitly requested; no force pushes.
