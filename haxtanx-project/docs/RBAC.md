# Haxtanx V2 — RBAC, Multi-Tenant Bot Isolation & Account Policy (Phase 2B)

## 1. Deny-by-Default Authorization Model

Every protected API endpoint under `/api/v2/bots/*` and `/api/v2/admin/*` and every WebSocket upgrade under `/ws/v2` is **deny-by-default**:

1. Authentication (`createRequireAuthMiddleware`) verifies the signed JWT access token **and** re-checks active session status, user account status (`account_status = 'active'`), and current active roles from PostgreSQL (`roles` + `user_roles WHERE revoked_at IS NULL`).
2. Client-supplied headers (`X-Role`, `X-User-Id`), query parameters (`ownerId`, `ownerUserId`), and request body claims (`role`, `ownerId`) are **never trusted** for authorization.
3. Permission checks evaluate server-side role mappings defined in `packages/shared/src/rbac.ts`.

---

## 2. System Roles & Permission Matrix

| Permission | `customer` | `full_owner` |
| --- | :---: | :---: |
| `bots:create:own` | Yes | Yes |
| `bots:read:own` | Yes | Yes |
| `bots:update:own` | Yes | Yes |
| `bots:delete:own` | Yes | Yes |
| `bots:lifecycle:own` | Yes | Yes |
| `bots:config:own` | Yes | Yes |
| `bots:session:own` | Yes | Yes |
| `bots:telemetry:own` | Yes | Yes |
| `ws:subscribe:own_bot` | Yes | Yes |
| `bots:read:any` | No | Yes |
| `bots:create:any` | No | Yes |
| `bots:update:any` | No | Yes |
| `bots:delete:any` | No | Yes |
| `bots:lifecycle:any` | No | Yes |
| `bots:config:any` | No | Yes |
| `bots:session:any` | No | Yes |
| `bots:telemetry:any` | No | Yes |
| `bots:transfer_ownership` | No | Yes |
| `users:read:any` | No | Yes |
| `users:status:manage` | No | Yes |
| `roles:full_owner:grant` | No | Yes |
| `roles:full_owner:revoke` | No | Yes |
| `audit_logs:read:any` | No | Yes |
| `ws:subscribe:any_bot` | No | Yes |
| `ws:subscribe:admin` | No | Yes |

---

## 3. Full Owner Management & Last-Owner Protection

Full Owner management endpoints live under `/api/v2/admin/*` and require active fail-closed IP rate limiting (before auth), active authentication, per-user rate limiting (before `requireRole` to prevent audit-log amplification), and the `full_owner` role:

- `GET /api/v2/admin/status` — Admin module status and unverified WhatsApp metadata indicator.
- `GET /api/v2/admin/users` — Paginated list of all users (filterable by `status` and `role`).
- `GET /api/v2/admin/users/:userId` — Inspect a single user account.
- `PATCH /api/v2/admin/users/:userId/status` — Change user account status (`active`, `suspended`, `disabled`); revokes active sessions, emits post-commit PostgreSQL `pg_notify` + Redis Pub/Sub revocations, and disconnects active WebSockets (`4403 ACCOUNT_UNAVAILABLE`) when suspending/disabling.
- `POST /api/v2/admin/roles/full-owner/grant` — Grant `full_owner` to an existing active user (`409` / `400` if target account is inactive).
- `POST /api/v2/admin/roles/full-owner/revoke` — Revoke `full_owner` from an existing user; emits post-commit `pg_notify` + Redis Pub/Sub revocations and forces immediate revalidation / termination (`4401 ROLE_REVOKED`) of affected WebSocket sessions.
- `GET /api/v2/admin/bots` — List all bots across all customers.
- `PATCH /api/v2/admin/bots/:botId/status` — Override bot status across any customer.
- `POST /api/v2/admin/bots/:botId/transfer-ownership` — Transfer bot ownership to another active user; emits `pg_notify` + Redis Pub/Sub revocations and immediately revokes previous non-owner WebSocket subscriptions (`subscription_revoked`).
- `GET /api/v2/admin/audit-logs` — Strictly read-only paginated audit log viewer (`POST`/`PUT`/`PATCH`/`DELETE` return `405 AUDIT_LOGS_IMMUTABLE`).

### Concurrency & Last Active Full Owner Guarantee

All Full Owner role grants, revocations, and user account status mutations execute inside serialized PostgreSQL transactions guarded by:

1. `SELECT pg_advisory_xact_lock(hashtext('haxtanx:full_owner_role_mutation'))`
2. Row-level locking (`FOR UPDATE`) on the target user and active `full_owner` `user_roles` rows joined with active `users`.

This prevents:
- Removing `full_owner` from the last active Full Owner (`409 LAST_FULL_OWNER_PROTECTED`).
- Suspending or disabling the last active Full Owner (`409 LAST_FULL_OWNER_PROTECTED`).
- Two Full Owners simultaneously revoking each other down to zero active Full Owners.
- Duplicate active `full_owner` rows under concurrent grants (reinforced by the partial unique index `user_roles_active_user_role_unique_idx`).

Transactional mutations in `PostgresAuthRepository`, `PostgresBotsRepository`, and `PostgresAdminRepository` also invoke `PgPostCommitRevocationEmitter` **strictly after transaction commit** (`pg_notify('haxtanx_v2_security_revocations', signedEnvelope)`) alongside `WsPubSubBus` control messages for cross-replica WebSocket invalidation.

The Phase 2A CLI bootstrap (`packages/database/src/bootstrapOwner.ts`) remains intact for initial owner creation.

---

## 4. Multi-Tenant Bot Isolation (`/api/v2/bots/*`)

Every `:botId` route uses `requireBotAccess` (`apps/backend/api/src/rbac/middleware.ts`):

- **Uniform Anti-Enumeration Policy (`404 BOT_NOT_FOUND`):** Cross-customer access attempts against an existing bot UUID belonging to another customer return the exact same `404 BOT_NOT_FOUND` (`"Bot not found"`) response as a nonexistent bot UUID, preventing cross-tenant UUID existence probing while still recording `security.unauthorized_bot_access` in `audit_logs`.
- `GET /api/v2/bots` — Customers see only their own bots; supplying another user's `ownerUserId`/`ownerId` returns `403` and audits `security.ownership_override_attempt`.
- `POST /api/v2/bots` — Customers automatically become the owner; attempting to pass `ownerId`/`ownerUserId` returns `403` and audits `security.ownership_override_attempt`. Full Owners may optionally assign a bot to an existing active user.
- `GET /api/v2/bots/:botId`, `PATCH /api/v2/bots/:botId`, `DELETE /api/v2/bots/:botId` — Accessible only to the verified bot owner or a Full Owner. Cross-customer attempts return `404 BOT_NOT_FOUND` and audit `security.unauthorized_bot_access`. (`DELETE` revokes bot WebSocket subscriptions locally and across replicas.)
- `POST /api/v2/bots/:botId/lifecycle` — Supports `deactivate` (`inactive`) and `archive` (`archived`) for owners, plus `suspend` for Full Owners. Live WhatsApp runtime lifecycle actions (`start`, `restart`, `connect`) pass ownership checks first and return `501 RUNTIME_DEFERRED` (cross-customer calls return `404 BOT_NOT_FOUND`).
- `GET /api/v2/bots/:botId/config` & `GET /api/v2/bots/:botId/session` — Protected by ownership checks now (`404 BOT_NOT_FOUND` for cross-customer callers); return `501` until WhatsApp/Baileys runtime phases are implemented.
- `GET /api/v2/bots/:botId/logs` & `GET /api/v2/bots/:botId/analytics` — Protected telemetry foundation returning `200` scoped to authorized owners/Full Owners and `404 BOT_NOT_FOUND` + audit to cross-customer callers.

---

## 5. Fail-Closed Rate Limiting (`/api/v2/bots/*` & `/api/v2/admin/*`)

Implemented in `apps/backend/api/src/rbac/rateLimiter.ts` (`FailClosedRedisRateLimitStore`) using HKDF-hashed IP and user keys (`info: "phase2b-rate-limit-key"`), IPv4-mapped IPv6 normalization (`::ffff:` stripped so IPv4 and `::ffff:` share one bucket), and atomic single-key Lua fixed-window counters backed by the dedicated fail-fast `securityRedis` client (`enableOfflineQueue: false`, `maxRetriesPerRequest: 0`):

- **`/api/v2/bots/*`**:
  - `bots:ip` (`BOTS_RATE_LIMIT_IP_MAX`, default `180 / 60s`) runs **before** `requireAuth`.
  - Per-user route limiters: `bots:user:read` (`120 / 60s`), `bots:user:write` (`30 / 60s`), `bots:user:mutate` (`15 / 900s`).
- **`/api/v2/admin/*`**:
  - `admin:ip` (`ADMIN_RATE_LIMIT_IP_MAX`, default `60 / 60s`) runs **before** `requireAuth`.
  - `admin:user:read` (`60 / 60s`) and `admin:user:write` (`20 / 60s`) run **after** `requireAuth` and **before** `requireRole` so repeated unauthorized customer probes are rate-limited before triggering `audit_logs` writes.
- **Fail-Closed Outage Behavior:** If Redis is unconfigured, disconnected, times out, or errors, Phase 2B limiters reject with HTTP `503 RATE_LIMITER_UNAVAILABLE` + `Retry-After` (never falling back to local memory). Quota exhaustion returns `429 RATE_LIMITED` with `Retry-After` and `RateLimit-*` headers.

---

## 6. Account & Contact Verification Policy

Preserving Phase 2A.1 registration rules:
- Users register with `name`, `username`, `password`, `confirmPassword`, and **at least one** of `email` or `phoneNumber` (both allowed).
- Users may log in with `email`, `phoneNumber`, or `username` + password.
- No OTP, SMS login, social login, or magic-link login exists.
- **Phone-only customers are NOT locked out** of their own bot operations (`POST /api/v2/bots`, `GET /api/v2/bots`, updates, telemetry, and WebSocket subscriptions) because email verification is only applicable to accounts that provided an email address.
- Suspended or disabled accounts (`account_status != 'active'`) are blocked from login, token refresh, API access, and WebSocket access.

---

## 7. Main Owner WhatsApp Identity Metadata

`MAIN_OWNER_WHATSAPP_IDENTITY` (e.g., `923294288735@s.whatsapp`) is an optional server-side configuration metadata field in `@haxtanx/config`.

- It is **strictly unverified metadata** in Phase 2B.
- It **NEVER** grants `full_owner` privileges automatically and **NEVER** bypasses password/JWT/RBAC authentication.
- Future WhatsApp command authorization phases must implement explicit out-of-band account binding and cryptographic/session verification before trusting any WhatsApp JID for privileged actions.
