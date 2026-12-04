# Haxtanx V2 — Deployment Guide (Vercel + Oracle Cloud VM)

> **Phase 1 Notice:** Do not deploy to production yet. This guide documents how each service is structured so Phase 2+ deployments work without restructuring the monorepo.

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

> **Important:** Never deploy `apps/backend/bot-worker` to Vercel. Persistent WhatsApp sockets and BullMQ workers require a long-running container host (Oracle Cloud VM).

---

## 2. Backend & Infrastructure on Oracle Cloud VM (Docker Compose)

1. Provision an Oracle Cloud Linux VM (Ubuntu 22.04/24.04 ARM64 or x86_64) with Docker Engine and Docker Compose plugin.
2. Clone the repository and enter `haxtanx-project/`.
3. Copy `.env.example` to `.env` and populate strong random values for:
   - `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`
   - `REDIS_PASSWORD`
   - `JWT_SECRET` (at least 32 cryptographically random characters)
   - `CORS_ORIGINS` (your Vercel frontend domains)
   - `NODE_ENV=production`
4. Start the backend stack:
   ```bash
   pnpm docker:up
   ```
5. Run database migrations:
   ```bash
   pnpm db:migrate
   ```
6. Put Caddy or Nginx in front of `127.0.0.1:4000` with TLS certificates for `api.yourdomain.com`.
