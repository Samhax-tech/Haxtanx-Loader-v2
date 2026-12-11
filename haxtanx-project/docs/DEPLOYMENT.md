# Haxtanx V2 — Deployment Guide (Vercel + Oracle Cloud VM)

> **Deployment Readiness Notice:** Phase 2A/2A.1 authentication and Phase 2B RBAC, rate-limiting, audit, and WebSocket security controls are complete. Phase 2C+ product UIs, billing, and WhatsApp runtime remain future phases; do not expose unfinished product routes publicly without review.

---

## 1. Frontend Deployments on Vercel

Both frontend apps (`apps/billing` and `apps/bot-panel`) are independent Vite + React 19 SPAs with `vercel.json` SPA rewrites and depend only on `@haxtanx/shared`.

### Project A: Billing Portal (`@haxtanx/billing`)
- **Repository:** Connect the GitHub monorepo.
- **Root Directory:** `haxtanx-project/apps/billing` *(or `apps/billing` if `haxtanx-project/` is moved to repo root later)*
- **Framework Preset:** `Vite`
- **Install Command:** `pnpm install --frozen-lockfile`
- **Build Command:** `pnpm --filter @haxtanx/shared build && pnpm --filter @haxtanx/billing build`
- **Output Directory:** `dist`
- **Node.js Version:** `22.x`
- **Environment Variables:**
  - `VITE_API_BASE_URL=https://api.yourdomain.com`

### Project B: Bot Panel (`@haxtanx/bot-panel`)
- **Repository:** Connect the GitHub monorepo.
- **Root Directory:** `haxtanx-project/apps/bot-panel` *(or `apps/bot-panel` if `haxtanx-project/` is moved to repo root later)*
- **Framework Preset:** `Vite`
- **Install Command:** `pnpm install --frozen-lockfile`
- **Build Command:** `pnpm --filter @haxtanx/shared build && pnpm --filter @haxtanx/bot-panel build`
- **Output Directory:** `dist`
- **Node.js Version:** `22.x`
- **Environment Variables:**
  - `VITE_API_BASE_URL=https://api.yourdomain.com`
  - `VITE_WS_BASE_URL=wss://api.yourdomain.com`

> **Important:** Never deploy `apps/backend/bot-worker` or the stateful WebSocket control plane to Vercel. Persistent WhatsApp sockets, Redis Pub/Sub subscribers, PG `LISTEN` clients, and BullMQ workers require a long-running container host (Oracle Cloud VM).

---

## 2. Backend & Infrastructure on Oracle Cloud VM (Docker Compose)

1. Provision an Oracle Cloud Linux VM (Ubuntu 22.04/24.04 ARM64 or x86_64) with Docker Engine and Docker Compose plugin.
2. Clone the repository and enter `haxtanx-project/`.
3. Copy `.env.example` to `.env` and populate strong random values (`openssl rand -base64 48`) for:
   - `NODE_ENV=production`
   - `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, `DATABASE_URL`
   - `REDIS_PASSWORD`, `REDIS_URL`
   - `ACCESS_TOKEN_SECRET`, `ACCESS_TOKEN_KID=v1`
   - `TOKEN_HASH_SECRET` (**must** be distinct from `ACCESS_TOKEN_SECRET`, `>= 32` characters)
   - `AUTH_ALLOWED_ORIGINS` (explicit comma-separated `https://` frontend origins; required in `staging` and `production`, no wildcards)
   - `CORS_ORIGINS` (explicit comma-separated non-auth API origins)
   - `TRUST_PROXY` (`false` when directly exposed, `1` behind a single trusted Nginx reverse proxy, or `2` behind Cloudflare + Nginx when Nginx strips untrusted client `X-Forwarded-For`; boolean `"true"` is rejected at startup)
   - Leave `AUTH_COOKIE_DOMAIN` empty so refresh cookies remain host-only on `api.yourdomain.com` (`AUTH_COOKIE_SECURE=true` is enforced automatically in `staging`/`production`).
4. Start PostgreSQL, Redis, API, and Bot Worker:
   ```bash
   pnpm docker:up
   ```
5. Run database migrations (`0000`–`0004`) and verify roles:
   ```bash
   pnpm db:migrate
   ```
6. Configure Caddy or Nginx TLS reverse proxy in front of `127.0.0.1:4000` for `api.yourdomain.com`:
   - Forward WebSocket upgrades on `/ws/v2` (`Upgrade`, `Connection`, and browser `Origin` header preserved intact).
   - Overwrite/append `X-Forwarded-For` cleanly matching `TRUST_PROXY` hop count so attackers cannot spoof IP rate-limit or WS lease buckets.

---

## 3. Infrastructure Requirements & Operational Caveats

- **Redis Topology (Critical):**
  - **Supported:** **Redis Standalone** and **Redis Sentinel** (single logical keyspace).
  - **NOT Supported:** **Redis Cluster** is NOT supported. Phase 2B WebSocket connection leases execute multi-key atomic Lua scripts (`{ws-leases}:global`, IP, and user ZSETs) and cross-replica invalidation relies on standard Redis Pub/Sub channels (`haxtanx:v2:ws:control` / `WS_CONTROL_CHANNEL`, `haxtanx:v2:ws:events` / `WS_EVENTS_CHANNEL`).
  - **Redis Version:** Redis `>= 6.2` is recommended so `RedisWsTicketStore` uses native atomic `GETDEL`. On Redis `< 6.2`, `RedisWsTicketStore` detects `ERR unknown command 'GETDEL'` automatically (or via `WS_TICKET_USE_LUA_CONSUME=true`) and switches to the atomic Lua `GET`-and-`DEL` fallback.
- **PostgreSQL `audit_logs` Role Hardening:**
  - Create or configure a least-privilege application runtime database role restricted to `SELECT, INSERT` on `audit_logs` (explicitly revoking `UPDATE`, `DELETE`, `TRUNCATE`) and stream audit entries to immutable external log storage in production.
- **Multi-Replica Synchronization:**
  - All API replicas MUST share the same `TOKEN_HASH_SECRET` (and optional `TOKEN_HASH_SECRET_PREVIOUS`), PostgreSQL database, and Redis instance/Sentinel deployment so `PgRevocationListener`, `WsPubSubBus`, `RedisWsTicketStore`, and `WsConnectionLeaseStore` coordinate consistently across instances.
