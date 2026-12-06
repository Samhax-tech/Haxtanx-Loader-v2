# Haxtanx V2 — RBAC, Multi-Tenant Bot Isolation & Account Policy (Phase 2B)

## 1. Deny-by-Default Authorization Model

Every protected API endpoint under `/api/v2/bots/*` and `/api/v2/admin/*` and every WebSocket upgrade under `/ws/v2` is **deny-by-default**:

1. Authentication (`createRequireAuthMiddleware`) verifies the signed JWT access token **and** re-checks active session status, user account status (`account_status = 'active'`), and current active roles from PostgreSQL (`roles` + `user_roles WHERE revoked_at IS NULL`).
2. Client-supplied headers (`X-Role`, `X-User-Id`), query parameters (`ownerId`, `ownerUserId`), and request body claims (`role`, `ownerId`) are **never trusted** for authorization.
3. Permission checks evaluate server-side role mappings defined in `packages/shared/src/rbac.ts`.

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

## 3. Full Owner Management & Last-Owner Protection

Full Owner management endpoints live under `/api/v2/admin/*` and require both active authentication and the `full_owner` role:

- `GET /api/v2/admin/status` — Admin module status and unverified WhatsApp metadata indicator.
- `GET /api/v2/admin/users` — Paginated list of all users (filterable by `status` and `role`).
- `GET /api/v2/admin/users/:userId` — Inspect a single user account.
- `PATCH /api/v2/admin/users/:userId/status` — Change user account status (`active`, `suspended`, `disabled`); automatically revokes active sessions and disconnects active WebSockets when suspending/disabling.
- `POST /api/v2/admin/roles/full-owner/grant` — Grant `full_owner` to an existing active user.
- `POST /api/v2/admin/roles/full-owner/revoke` — Revoke `full_owner` from an existing user.
- `GET /api/v2/admin/bots` — List all bots across all customers.
- `PATCH /api/v2/admin/bots/:botId/status` — Override bot status across any customer.
- `POST /api/v2/admin/bots/:botId/transfer-ownership` — Transfer bot ownership to another active user and immediately revoke previous owner WebSocket subscriptions.
- `GET /api/v2/admin/audit-logs` — Strictly read-only paginated audit log viewer.

### Concurrency & Last Active Full Owner Guarantee

All Full Owner role grants, revocations, and user account status mutations execute inside serialized PostgreSQL transactions guarded by:

1. `SELECT pg_advisory_xact_lock(hashtext('haxtanx:full_owner_role_mutation'))`
2. Row-level locking (`FOR UPDATE`) on the target user and active `full_owner` `user_roles` rows joined with active `users`.

This prevents:
- Removing `full_owner` from the last active Full Owner (`409 LAST_FULL_OWNER_PROTECTED`).
- Suspending or disabling the last active Full Owner (`409 LAST_FULL_OWNER_PROTECTED`).
- Two Full Owners simultaneously revoking each other down to zero active Full Owners.
- Duplicate active `full_owner` rows under concurrent grants (reinforced by the partial unique index `user_roles_active_user_role_unique_idx`).

The Phase 2A CLI bootstrap (`packages/database/src/bootstrapOwner.ts`) remains intact for initial owner creation.

## 4. Multi-Tenant Bot Isolation (`/api/v2/bots/*`)

Every `:botId` route uses `requireBotAccess` (`apps/backend/api/src/rbac/middleware.ts`):

- `GET /api/v2/bots` — Customers see only their own bots; supplying another user's `ownerUserId`/`ownerId` returns `403` and audits `security.ownership_override_attempt`.
- `POST /api/v2/bots` — Customers automatically become the owner; attempting to pass `ownerId`/`ownerUserId` returns `403` and audits `security.ownership_override_attempt`. Full Owners may optionally assign a bot to an existing active user.
- `GET /api/v2/bots/:botId`, `PATCH /api/v2/bots/:botId`, `DELETE /api/v2/bots/:botId` — Accessible only to the verified bot owner or a Full Owner. Cross-customer attempts return a generic `403 FORBIDDEN` with zero private metadata and write `security.unauthorized_bot_access`.
- `POST /api/v2/bots/:botId/lifecycle` — Supports `deactivate` (`inactive`) and `archive` (`archived`) for owners, plus `suspend` for Full Owners. Live WhatsApp runtime lifecycle actions (`start`, `restart`, `connect`) pass ownership checks first and return `501 RUNTIME_DEFERRED`.
- `GET /api/v2/bots/:botId/config` & `GET /api/v2/bots/:botId/session` — Protected by ownership checks now; return `501` until WhatsApp/Baileys runtime phases are implemented.
- `GET /api/v2/bots/:botId/logs` & `GET /api/v2/bots/:botId/analytics` — Protected telemetry foundation returning `200` scoped to authorized owners/Full Owners and `403` + audit to unauthorized callers.

## 5. Account & Contact Verification Policy

Preserving Phase 2A.1 registration rules:
- Users register with `name`, `username`, `password`, `confirmPassword`, and **at least one** of `email` or `phoneNumber` (both allowed).
- Users may log in with `email`, `phoneNumber`, or `username` + password.
- No OTP, SMS login, social login, or magic-link login exists.
- **Phone-only customers are NOT locked out** of their own bot operations (`POST /api/v2/bots`, `GET /api/v2/bots`, updates, telemetry, and WebSocket subscriptions) because email verification is only applicable to accounts that provided an email address.
- Suspended or disabled accounts (`account_status != 'active'`) are blocked from login, token refresh, API access, and WebSocket access.

## 6. Main Owner WhatsApp Identity Metadata

`MAIN_OWNER_WHATSAPP_IDENTITY` (e.g., `923294288735@s.whatsapp`) is an optional server-side configuration metadata field in `@haxtanx/config`.

- It is **strictly unverified metadata** in Phase 2B.
- It **NEVER** grants `full_owner` privileges automatically and **NEVER** bypasses password/JWT/RBAC authentication.
- Future WhatsApp command authorization phases must implement explicit out-of-band account binding and cryptographic/session verification before trusting any WhatsApp JID for privileged actions.
