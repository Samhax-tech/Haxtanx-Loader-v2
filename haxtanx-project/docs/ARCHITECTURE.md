# Haxtanx V2 — Architecture Notes

## Monorepo Layout

Haxtanx V2 uses a **pnpm workspaces** TypeScript monorepo (`haxtanx-project/`) positioned alongside the preserved V1 source files at the repository root.

```text
haxtanx-project/
├── apps/
│   ├── billing/                 # Independent Vite + React 19 SPA (Vercel)
│   ├── bot-panel/               # Independent Vite + React 19 SPA (Vercel)
│   └── backend/
│       ├── api/                 # Express REST/Health API + /ws/v2 WebSocket Gateway (Oracle Cloud Docker)
│       ├── bot-worker/          # Persistent background & Baileys worker (Oracle Cloud Docker)
│       └── admin/               # Admin backend module foundation (mounted in API)
├── packages/
│   ├── shared/                  # Shared TS types, RBAC matrix, Zod validators & canonical metadata sanitization
│   ├── config/                  # Strict startup env validation (Zod + dotenv)
│   ├── logger/                  # Structured Pino logger with automatic secret redaction
│   ├── database/                # PostgreSQL Pool + Drizzle ORM + SQL migrations (0000-0004)
│   └── queue/                   # BullMQ + ioredis connections (standard, fail-fast security, Pub/Sub subscriber)
├── docker/                      # Multi-stage Dockerfiles & PostgreSQL init SQL
├── docs/                        # V2 architecture, security & deployment docs
├── scripts/                     # Real operational scripts (Docker, DB migrations & owner bootstrap)
└── .github/workflows/ci.yml     # Automated lint, typecheck, build, test, compose validation
```

## Key Technical Decisions

### 1. Drizzle ORM over Prisma (`@haxtanx/database`)
- **Zero native engines:** Pure TypeScript on `pg`, avoiding Prisma binary/OpenSSL friction on Oracle Cloud VM ARM64/x86_64 Alpine containers.
- **High-throughput control:** Direct access to PostgreSQL connection pooling, `SELECT ... FOR UPDATE` row locks, `pg_advisory_xact_lock`, transactional `pg_notify` revocation emitters, and `JSONB` audit records.
- **Inspectable migrations:** Standard `.sql` migration artifacts (`0000`–`0004`) applied via `pnpm db:migrate`.

### 2. Separate API and Bot Worker Processes
- `@haxtanx/api` handles stateless REST API endpoints (`/api/v2/auth`, `/api/v2/bots`, `/api/v2/admin`) and the authenticated real-time WebSocket gateway (`/ws/v2`) behind an explicit reverse-proxy trust boundary on Oracle Cloud VM.
- `@haxtanx/bot-worker` runs as an isolated long-lived Node.js process inside Docker (never Vercel serverless) so persistent WhatsApp sockets and BullMQ consumers remain resilient to API restarts.

### 3. Security-First Configuration, Rate Limiting & Logging
- `@haxtanx/config` fails fast on missing or weak environment variables (`DATABASE_URL`, `REDIS_URL`, distinct high-entropy `ACCESS_TOKEN_SECRET` & `TOKEN_HASH_SECRET`, non-wildcard `AUTH_ALLOWED_ORIGINS` & `CORS_ORIGINS`, and strict `TRUST_PROXY` validated as `"false"` or integer hops `"0".."5"`).
- `@haxtanx/shared` exports `sanitizeSecurityMetadata` and `sanitizeFreeText` for recursive secret stripping, binary redaction, prototype-pollution protection, cycle/depth caps, and CRLF/Bearer/JWT scrubbing across audit logs and outbound WebSocket frames.
- `@haxtanx/logger` automatically redacts passwords, `confirmPassword`, tokens, authorization headers, cookies, and cryptographic keys from structured JSON logs, while HTTP logging records `req.path` only (never `req.originalUrl`).
- `docker-compose.yml` contains zero hardcoded passwords and enforces `${VAR:?...}` required substitution from `.env`.

### 4. Dual-Transport Real-Time Control Plane & Topology Constraints
- **Dedicated Connections:** `@haxtanx/api` separates BullMQ/auth Redis (`redis`), fail-fast security Redis (`securityRedis` with `enableOfflineQueue: false`, `maxRetriesPerRequest: 0`), dedicated Redis Pub/Sub subscriber (`wsSubRedis` with `enableOfflineQueue: false` and no idle `commandTimeout`), and a dedicated PostgreSQL `LISTEN` client (`PgRevocationListener`).
- **Cryptographic Domain Separation:** `TOKEN_HASH_SECRET` derives independent HKDF-SHA-256 keys per subsystem (`refresh-token-hmac`, `email-verification-hmac`, `refresh-grace-cache-aead`, `phase2b-rate-limit-key`, `ws-ticket-hmac`, `ws-lease-ip-key`, `ws-pubsub-hmac`, `pg-notify-hmac`), supporting zero-downtime key rotation via `TOKEN_HASH_SECRET_PREVIOUS`.
- **Fail-Closed Availability:** Missing or degraded Redis/PostgreSQL control-plane health closes active sockets (`4503 CONTROL_PLANE_UNAVAILABLE`), blocks `/ws/v2` upgrades (`503`), and rejects `/bots/*`, `/admin/*`, and `/ws-ticket` (`503`) rather than falling back to insecure local state.
- **Supported Redis Topologies:** **Redis Standalone** and **Redis Sentinel** (single logical keyspace) are supported. **Redis Cluster is NOT supported** because Phase 2B distributed connection leases execute multi-key atomic Lua scripts (`WsConnectionLeaseStore` spanning global, IP, and user ZSET keys) and cross-replica revocation relies on non-sharded Redis Pub/Sub channels.
