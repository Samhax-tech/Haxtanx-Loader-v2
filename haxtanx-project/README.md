# Haxtanx V2 Monorepo

Haxtanx V2 is a multi-tenant TypeScript monorepo built with **pnpm workspaces**, **PostgreSQL (Drizzle ORM)**, **Redis (BullMQ)**, **Express**, and **React 19 + Vite**.

> **Current Stage:** Phase 1 — Monorepo Foundation & Development Environment. Business logic (authentication, billing, WhatsApp pairing, Baileys migration, admin features) is intentionally excluded until Phase 2+.

---

## Workspace Structure

- `apps/billing` (`@haxtanx/billing`) — Independent Billing Portal frontend (Vercel)
- `apps/bot-panel` (`@haxtanx/bot-panel`) — Independent Bot Panel frontend (Vercel)
- `apps/backend/api` (`@haxtanx/api`) — Backend HTTP API service (Oracle Cloud Docker)
- `apps/backend/bot-worker` (`@haxtanx/bot-worker`) — Persistent worker process (Oracle Cloud Docker)
- `apps/backend/admin` (`@haxtanx/admin`) — Admin backend module skeleton
- `packages/shared` (`@haxtanx/shared`) — Shared TypeScript types & Zod validators
- `packages/config` (`@haxtanx/config`) — Startup environment validation
- `packages/logger` (`@haxtanx/logger`) — Pino structured logging with secret redaction
- `packages/database` (`@haxtanx/database`) — PostgreSQL pool, Drizzle ORM & SQL migrations
- `packages/queue` (`@haxtanx/queue`) — Redis (`ioredis`) & BullMQ queue initialization

---

## Prerequisites

- **Node.js 22 LTS** (`corepack enable`)
- **pnpm** (`>= 9`)
- **Docker & Docker Compose** (for local PostgreSQL, Redis, API, and Bot Worker containers)

---

## Local Setup

1. Enter the monorepo and install dependencies:
   ```bash
   cd haxtanx-project
   pnpm install
   ```
2. Create your local environment file from the template and fill in non-placeholder values:
   ```bash
   cp .env.example .env
   ```
3. Start PostgreSQL, Redis, API, and Bot Worker via Docker Compose:
   ```bash
   pnpm docker:up
   ```
4. Apply database migrations:
   ```bash
   pnpm db:migrate
   ```
5. Run frontend apps locally via pnpm:
   ```bash
   pnpm dev:frontend
   ```
   - Billing Portal: `http://localhost:5173`
   - Bot Panel: `http://localhost:5174`
   - Backend API health: `http://localhost:4000/health` and `http://localhost:4000/health/ready`

---

## Root Commands

| Command | Description |
|---|---|
| `pnpm install` | Install all workspace dependencies |
| `pnpm dev` | Run API, Bot Worker, Billing, and Bot Panel concurrently |
| `pnpm dev:backend` | Run API and Bot Worker locally with hot reload (`tsx watch`) |
| `pnpm dev:frontend` | Run Billing Portal and Bot Panel Vite dev servers |
| `pnpm build` | Build all packages and applications in topological order |
| `pnpm lint` | Run ESLint across all packages and apps |
| `pnpm typecheck` | Build internal packages and run strict `tsc --noEmit` across workspace |
| `pnpm test` | Run Vitest unit & integration test suite |
| `pnpm docker:up` | Build and start PostgreSQL, Redis, API, and Bot Worker containers |
| `pnpm docker:down` | Stop and remove Docker Compose containers |
| `pnpm docker:logs` | Follow logs for Docker Compose services |
| `pnpm db:generate` | Generate Drizzle SQL migrations from `packages/database/src/schema` |
| `pnpm db:migrate` | Apply pending PostgreSQL Drizzle migrations |

---

## Documentation

- [Architecture & ORM Decision](./docs/ARCHITECTURE.md)
- [Vercel & Oracle Cloud Deployment Guide](./docs/DEPLOYMENT.md)
- [Database Package Notes](./packages/database/README.md)
