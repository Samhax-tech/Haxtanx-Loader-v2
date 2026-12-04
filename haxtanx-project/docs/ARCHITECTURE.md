# Haxtanx V2 — Architecture Notes (Phase 1)

## Monorepo Layout

Haxtanx V2 uses a **pnpm workspaces** TypeScript monorepo (`haxtanx-project/`) positioned alongside the preserved V1 source files at the repository root.

```text
haxtanx-project/
├── apps/
│   ├── billing/                 # Independent Vite + React 19 SPA (Vercel)
│   ├── bot-panel/               # Independent Vite + React 19 SPA (Vercel)
│   └── backend/
│       ├── api/                 # Express REST/Health API service (Oracle Cloud VM Docker)
│       ├── bot-worker/          # Persistent background & Baileys worker (Oracle Cloud VM Docker)
│       └── admin/               # Admin backend module skeleton (mounted in API; split-ready)
├── packages/
│   ├── shared/                  # Shared TS types & Zod validation utilities
│   ├── config/                  # Strict startup env validation (Zod + dotenv)
│   ├── logger/                  # Structured Pino logger with automatic secret redaction
│   ├── database/                # PostgreSQL Pool + Drizzle ORM + SQL migrations
│   └── queue/                   # BullMQ + ioredis connection & queue primitives
├── docker/                      # Multi-stage Dockerfiles & PostgreSQL init SQL
├── docs/                        # V2 architecture & deployment docs
├── scripts/                     # Real operational scripts (Docker & DB migrations)
└── .github/workflows/ci.yml     # Automated lint, typecheck, build, test, compose validation
```

## Key Technical Decisions

### 1. Drizzle ORM over Prisma (`@haxtanx/database`)
- **Zero native engines:** Pure TypeScript on `pg`, avoiding Prisma binary/OpenSSL friction on Oracle Cloud VM ARM64/x86_64 Alpine containers.
- **High-throughput control:** Direct access to PostgreSQL connection pooling, batched SQL queries, `JSONB`, advisory locks, and transactions needed for multi-tenant WhatsApp Signal key storage in later phases.
- **Inspectable migrations:** Standard `.sql` migration artifacts generated via `drizzle-kit generate` and applied via `pnpm db:migrate`.

### 2. Separate API and Bot Worker Processes
- `@haxtanx/api` handles stateless HTTP requests and health probes behind a reverse proxy on Oracle Cloud VM.
- `@haxtanx/bot-worker` runs as an isolated long-lived Node.js process inside Docker (never Vercel serverless) so persistent WhatsApp sockets and BullMQ consumers remain resilient to API restarts.

### 3. Security-First Logging & Configuration
- `@haxtanx/config` fails fast on missing or weak environment variables (`DATABASE_URL`, `REDIS_URL`, `JWT_SECRET`, `CORS_ORIGINS`).
- `@haxtanx/logger` automatically redacts passwords, tokens, authorization headers, cookies, and cryptographic keys from structured JSON logs.
- `docker-compose.yml` contains zero hardcoded passwords and enforces `${VAR:?...}` required substitution from `.env`.
