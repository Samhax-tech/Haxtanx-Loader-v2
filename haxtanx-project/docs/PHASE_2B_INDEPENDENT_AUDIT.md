# Haxtanx V2 — Phase 2B Independent Security & Architecture Audit

**Audit Date:** 2026-12-05  
**Scope:** `haxtanx-project/` — Phase 2B (RBAC, Full Owner Management, Multi-Tenant Bot Isolation, Authenticated WebSocket Gateway, Audit Enforcement, and Phase 2A/2A.1 Compatibility)  
**Audit Type:** Read-Only Independent Code & Architecture Audit (No project code or configuration modified)

---

## 1. Executive Summary

An independent, line-by-line security and architecture audit was conducted across the Phase 2B implementation in `haxtanx-project/`. Rather than relying on Phase 2B completion documentation, execution paths were traced directly from HTTP/WebSocket entry points through middleware, services, repositories, Drizzle PostgreSQL queries, configuration validation, logging redaction, and automated tests.

The core security architecture of Phase 2B is **well-structured and sound**:
- Deny-by-default authentication and server-side RBAC are genuinely wired on `/api/v2/admin/*`, `/api/v2/bots/*`, and `/ws/v2` when `authRepository` is supplied (as in production `apps/backend/api/src/index.ts`).
- Roles and account status are re-resolved from the repository/database on every protected HTTP request and WebSocket upgrade/subscribe operation rather than trusting client headers, query parameters, request bodies, or static JWT role claims.
- Multi-tenant bot isolation enforces ownership across all bot routes, including `501` deferred endpoints (`/config`, `/session`, and runtime `/lifecycle` actions) and telemetry foundations (`/logs`, `/analytics`).
- `Sec-WebSocket-Protocol` authentication does **not** reflect the `bearer.<jwt>` credential back in the server's handshake response (`handleProtocols` negotiates only `haxtanx.v2`).
- Phase 2A and Phase 2A.1 authentication semantics (optional email/phone registration, email/username/phone login, Argon2id hashing, refresh token rotation/replay protection, and Redis-backed auth rate limiting) remain intact.

However, direct source inspection uncovered **2 High**, **5 Medium**, **4 Low**, and **3 Info** findings that prevent an unconditional `PASS`:
- WebSocket revocation and event broadcast are strictly single-process in-memory (`Map`), causing up to 30–300 seconds of cross-replica unauthorized event exposure when running >1 API instance.
- All Phase 2B endpoints (`/api/v2/bots/*`, `/api/v2/admin/*`, and `/ws/v2` upgrades/frames) lack rate limiting and connection/query concurrency caps, enabling unauthenticated audit-log write amplification and `pg.Pool` exhaustion.
- Cookie-only `POST /api/v2/auth/logout` (without a valid `Authorization: Bearer` header) fails to invoke `onSessionRevoked`, leaving active WebSockets connected after logout until periodic revalidation.
- Recursive metadata sanitization misses snake_case secret/message keys (`api_key`, `private_key`, `private_message`, `auth_state`, `session_key`, etc.), mishandles `Buffer`/circular objects, and coexists with an older, weaker sanitizer in `auth/repository.ts` that skips arrays.
- Uncaught database exceptions inside `ws/gateway.ts` upgrade/message handlers can trigger unhandled promise rejections and leave sockets dangling; transient DB outages during periodic revalidation disconnect all active clients as `4401 SESSION_REVOKED`.
- `PostgresAdminRepository`, `PostgresBotsRepository`, and `PostgresAuditLogRepository` have zero automated unit or live PostgreSQL integration tests; all Phase 2B tests currently execute against an in-memory double.

---

## 2. Overall Audit Verdict

**VERDICT: `PASS WITH FIXES`**

**Rationale:**
- **0 Critical** vulnerabilities (no privilege escalation, authentication bypass, or single-instance cross-tenant leak).
- **2 High** and **5 Medium** fixable security/architecture issues remain and should be remediated before approving Phase 2B for multi-instance production use or advancing to Phase 2C.

---

## 3. Scope and Inspected Files

### Core API & Routing
- `haxtanx-project/apps/backend/api/src/index.ts`
- `haxtanx-project/apps/backend/api/src/app.ts`
- `haxtanx-project/apps/backend/admin/src/index.ts`

### Authentication (Phase 2A / 2A.1 + Phase 2B Hooks)
- `haxtanx-project/apps/backend/api/src/auth/router.ts`
- `haxtanx-project/apps/backend/api/src/auth/service.ts`
- `haxtanx-project/apps/backend/api/src/auth/middleware.ts`
- `haxtanx-project/apps/backend/api/src/auth/repository.ts`
- `haxtanx-project/apps/backend/api/src/auth/tokens.ts`
- `haxtanx-project/apps/backend/api/src/auth/rateLimiter.ts`

### RBAC, Admin, Bots, Audit & WebSocket (Phase 2B)
- `haxtanx-project/packages/shared/src/rbac.ts`
- `haxtanx-project/packages/shared/src/types.ts`
- `haxtanx-project/apps/backend/api/src/rbac/middleware.ts`
- `haxtanx-project/apps/backend/api/src/rbac/audit.ts`
- `haxtanx-project/apps/backend/api/src/admin/router.ts`
- `haxtanx-project/apps/backend/api/src/admin/service.ts`
- `haxtanx-project/apps/backend/api/src/admin/repository.ts`
- `haxtanx-project/apps/backend/api/src/bots/router.ts`
- `haxtanx-project/apps/backend/api/src/bots/service.ts`
- `haxtanx-project/apps/backend/api/src/bots/repository.ts`
- `haxtanx-project/apps/backend/api/src/ws/gateway.ts`

### Database, Config, Queue & Logger
- `haxtanx-project/packages/database/src/index.ts`
- `haxtanx-project/packages/database/src/client.ts`
- `haxtanx-project/packages/database/src/bootstrapOwner.ts`
- `haxtanx-project/packages/database/src/seedRoles.ts`
- `haxtanx-project/packages/database/src/schema/index.ts`
- `haxtanx-project/packages/database/src/schema/users.ts`
- `haxtanx-project/packages/database/src/schema/roles.ts`
- `haxtanx-project/packages/database/src/schema/bots.ts`
- `haxtanx-project/packages/database/src/schema/authSessions.ts`
- `haxtanx-project/packages/database/src/schema/auditLogs.ts`
- `haxtanx-project/packages/database/drizzle/0001_phase_2a_auth_foundation.sql`
- `haxtanx-project/packages/database/drizzle/0004_phase_2a_1_optional_email.sql`
- `haxtanx-project/packages/config/src/index.ts`
- `haxtanx-project/packages/logger/src/index.ts`
- `haxtanx-project/packages/queue/src/index.ts`
- `haxtanx-project/packages/queue/src/redis.ts`

### Automated Tests Inspected
- `haxtanx-project/apps/backend/api/src/__tests__/phase2b.security.test.ts`
- `haxtanx-project/apps/backend/api/src/__tests__/health.test.ts`
- `haxtanx-project/apps/backend/api/src/__tests__/auth.test.ts`
- `haxtanx-project/packages/config/src/__tests__/env.test.ts`
- `haxtanx-project/packages/database/src/__tests__/schema.test.ts`

---

## 4. RBAC Findings

### Verified Controls
| Control | Location | Observed Behavior | Status |
| --- | --- | --- | --- |
| Canonical permission matrix | `packages/shared/src/rbac.ts` (`PERMISSIONS`, `ROLE_PERMISSIONS`, `resolvePermissionsForRoles`) | Unknown roles map to empty permissions (deny-by-default). `customer` gets own-bot permissions only; `full_owner` inherits own + cross-tenant/admin permissions. | Meets requirement |
| Session & DB role hydration | `apps/backend/api/src/auth/middleware.ts:87-107` (`requireAuth`) -> `auth/service.ts:642-665` (`getCurrentUser`) | Verifies JWT signature/claims, checks active non-revoked session in DB, reloads user and active `user_roles WHERE revoked_at IS NULL`, and blocks non-`active` accounts (`403`). Stale JWT `roles` claim is never trusted for authorization. | Meets requirement |
| Role & permission guards | `apps/backend/api/src/rbac/middleware.ts:53-131` (`requireRole`, `requirePermission`) | Reads strictly from `res.locals.auth.user.roles`; ignores client headers/body; writes audit record on `403`. | Meets requirement |
| Admin router protection | `apps/backend/api/src/admin/router.ts:34-43` (`createProtectedAdminRouter`) | Applies `requireAuth` and `requireRole([SYSTEM_ROLES.FULL_OWNER])` globally to every route under `/api/v2/admin`. | Meets requirement |

### Issues Identified
- **`AUD-2B-009` (LOW):** `apps/backend/api/src/app.ts:318-321` mounts the unauthenticated Phase 1 `createAdminRouter()` (`/api/v2/admin/status`) when `deps.authRepository` is omitted (to keep `health.test.ts` green). Production `index.ts` always injects all repositories, so production is protected, but the factory fails open if miswired.

---

## 5. Full Owner Security Findings

### Verified Controls
| Control | Location | Observed Behavior | Status |
| --- | --- | --- | --- |
| Full Owner-only grant/revoke | `admin/router.ts:34-43, 152-203` | Both `POST /roles/full-owner/grant` and `POST /roles/full-owner/revoke` sit behind `requireAuth` + `requireRole(['full_owner'])`. Customers get `403` and emit `rbac.privileged_action_denied`. | Meets requirement |
| Last active Full Owner protection (revoke) | `admin/repository.ts:381-458` (`revokeFullOwner`) | Acquires `pg_advisory_xact_lock(hashtext('haxtanx:full_owner_role_mutation'))`, locks `roles`, target `users`, target `user_roles`, and all active `full_owner` rows joined with `users.account_status = 'active'` `FOR UPDATE`; blocks if remaining `< 1` (`409 LAST_FULL_OWNER_PROTECTED`) and inserts `rbac.full_owner_revoke_blocked`. | Meets requirement |
| Last active Full Owner protection (suspend/disable) | `admin/repository.ts:229-316` (`updateUserAccountStatus`) | Acquires the same advisory lock and blocks suspending/disabling if target is the only active `full_owner`, recording `rbac.full_owner_revoke_blocked`. When suspending/disabling any other user, transactionally revokes all active `auth_sessions`. | Meets requirement |
| CLI owner bootstrap safety | `packages/database/src/bootstrapOwner.ts:45-155` | Requires `--confirm-bootstrap`, requires existing registered active account, locks once any unrevoked `full_owner` row exists, records `rbac.full_owner_bootstrapped`, never embeds backdoor passwords or grants access via WhatsApp JID. | Meets requirement |
| Main Owner WhatsApp identity | `packages/config/src/index.ts:250-253`, `admin/router.ts:62-66` | Strictly validated optional metadata (`MAIN_OWNER_WHATSAPP_IDENTITY`), reported as `unverified_metadata_only`, never referenced in any auth/RBAC decision. | Meets requirement |

### Issues Identified
- **`AUD-2B-008` (LOW):** `bootstrapOwner.ts:73` uses advisory lock key `'haxtanx:bootstrap_full_owner'` while `admin/repository.ts:21` uses `'haxtanx:full_owner_role_mutation'`, and `updateUserAccountStatus` (`admin/repository.ts:248-253`) queries `roles` without `FOR UPDATE`. Consolidating to a single shared lock key across all Full Owner mutations prevents any split-lock edge case.
- **`AUD-2B-007` (MEDIUM):** `PostgresAdminRepository.listUsers` (`admin/repository.ts:163-177`) loads every user ID matching `filter.role` into Node.js memory and passes them to `inArray(schema.users.id, matchingIds)`. Above PostgreSQL's 65,535 bind-parameter ceiling (e.g., `GET /api/v2/admin/users?role=customer` on a large customer base), the query fails completely.

---

## 6. Multi-Tenant API Isolation Findings

Every route mounted under `/api/v2/bots/*` (`apps/backend/api/src/bots/router.ts`) was traced end-to-end:

| Route | Middleware Chain | Service / Repo Enforcement | Observed Result |
| --- | --- | --- | --- |
| `GET /api/v2/bots` | `requireAuth` -> `requirePermission(BOTS_READ_OWN)` | `bots/service.ts:61-125`: Customers are forced to `ownerUserId: actor.id`; supplying another `ownerId`/`ownerUserId` returns `403` + audits `security.ownership_override_attempt`. Full Owners (`BOTS_READ_ANY`) may list all or filter by valid UUID. | Enforced |
| `POST /api/v2/bots` | `requireAuth` -> `requirePermission(BOTS_CREATE_OWN)` | `bots/service.ts:128-211`: Non-Full-Owner passing `ownerId`/`ownerUserId` is rejected with `403` + audits `security.ownership_override_attempt`. Customers always own created bot (`actor.id`). Full Owners validate target owner exists & is `active`. | Enforced |
| `GET /api/v2/bots/:botId` | `requireAuth` -> `requireBotAccess(BOTS_READ_OWN / BOTS_READ_ANY)` | Validates UUID (`400`), loads bot (`404`), checks `canAccessAny || (canAccessOwn && bot.ownerUserId === auth.user.id)`, returns generic `403` + audits `security.unauthorized_bot_access` without leaking private bot fields. | Enforced |
| `PATCH /api/v2/bots/:botId` | `requireAuth` -> `requireBotAccess(BOTS_UPDATE_OWN / BOTS_UPDATE_ANY)` | Rejects any `ownerId`/`ownerUserId` field (`403` + `security.ownership_override_attempt`); rejects customer `status` override (`403` + `rbac.privileged_action_denied`). | Enforced |
| `DELETE /api/v2/bots/:botId` | `requireAuth` -> `requireBotAccess(BOTS_DELETE_OWN / BOTS_DELETE_ANY)` | Deletes verified bot in DB transaction with audit log and revokes local WS subscriptions. | Enforced |
| `POST /api/v2/bots/:botId/lifecycle` | `requireAuth` -> `requireBotAccess(BOTS_LIFECYCLE_OWN / BOTS_LIFECYCLE_ANY)` | Ownership check executes FIRST; `suspend` requires `BOTS_LIFECYCLE_ANY` (`403` + audit for customers); deferred runtime actions (`start`, `restart`, `connect`) return `501 RUNTIME_DEFERRED` only after authorization passes. | Enforced |
| `GET /api/v2/bots/:botId/config` | `requireAuth` -> `requireBotAccess(BOTS_CONFIG_OWN / BOTS_CONFIG_ANY)` | Enforces ownership BEFORE returning `501 BOT_CONFIG_DEFERRED`. | Enforced |
| `GET /api/v2/bots/:botId/session` | `requireAuth` -> `requireBotAccess(BOTS_SESSION_OWN / BOTS_SESSION_ANY)` | Enforces ownership BEFORE returning `501 WHATSAPP_SESSION_DEFERRED`. | Enforced |
| `GET /api/v2/bots/:botId/logs` | `requireAuth` -> `requireBotAccess(BOTS_TELEMETRY_OWN / BOTS_TELEMETRY_ANY)` | Enforces ownership before returning scoped `200` telemetry foundation. | Enforced |
| `GET /api/v2/bots/:botId/analytics` | `requireAuth` -> `requireBotAccess(BOTS_TELEMETRY_OWN / BOTS_TELEMETRY_ANY)` | Enforces ownership before returning scoped `200` analytics foundation. | Enforced |

### Issues Identified
- **No unprotected route was found** under `/api/v2/bots/*`.
- **`AUD-2B-002` (HIGH):** None of the `/api/v2/bots/*` or `/api/v2/admin/*` routes have rate limiting, allowing authenticated or unauthenticated callers to flood DB queries and `audit_logs` inserts.
- **`AUD-2B-010` (LOW):** `requireBotAccess` (`rbac/middleware.ts:167-193`) returns `404` for nonexistent UUIDs vs `403` for existing bots owned by another customer (minor UUID existence oracle if a bot UUID leaks; no private metadata is exposed).

---

## 7. WebSocket Security Findings

Traced directly through `apps/backend/api/src/ws/gateway.ts`:

### Verified Controls
- **Endpoint & Payload Cap**: Attached via `noServer: true` on `/ws/v2` with `maxPayload: 16 * 1024` (`gateway.ts:14, 179-181`). Non-`/ws/v2` upgrade paths are rejected with `404` (`gateway.ts:227-230`).
- **Query-String Rejection**: Rejects any upgrade containing `token`, `access_token`, `accesstoken`, `jwt`, `auth`, `authorization`, `userid`, `user_id`, `ownerid`, `owner_id`, `role`, or `roles` with `401` (`gateway.ts:16-29, 232-249`).
- **Origin Enforcement**: Rejects any present `Origin` header not in `AUTH_ALLOWED_ORIGINS` with `403` (`gateway.ts:252-267`).
- **Token Reflection Check (`Sec-WebSocket-Protocol`)**: **Verified safe against response reflection.** `extractAccessTokenFromUpgrade` (`gateway.ts:129-147`) reads `bearer.<jwt>` from `Sec-WebSocket-Protocol`, and `handleProtocols` (`gateway.ts:182-189`) returns **only** `'haxtanx.v2'` (or `false`), so `bearer.<jwt>` is **never echoed back** in the `101 Switching Protocols` response header.
- **Upgrade Auth & Subscription Isolation**: Verifies JWT (`tokenService.verifyAccessToken`) AND active session/account/DB roles (`authService.getCurrentUser`) on upgrade and again on every `subscribe` frame (`gateway.ts:281-306, 465-555`). Client `userId`/`ownerId`/`roles` fields are never trusted; `publish` frames are rejected (`CLIENT_PUBLISH_FORBIDDEN`); `unsubscribe` validates channel and UUID.

### Issues Identified
- **`AUD-2B-001` (HIGH):** Single-process in-memory `connections` map with no Redis Pub/Sub synchronization causes stale cross-replica subscriptions and missed revocations/events in multi-instance deployments (detailed in Section 8 & Section 14).
- **`AUD-2B-002` (HIGH):** Zero upgrade rate limit, zero per-user/global WebSocket connection limit, zero inbound frame rate limit, and unbounded `Promise.all` DB queries in `revalidateAllConnections()` (`gateway.ts:681`).
- **`AUD-2B-005` (MEDIUM):** `handleUpgrade` (`gateway.ts:199`) and `handleClientMessage` (`gateway.ts:330`) invoke async DB/audit calls without an outer `try/catch`, risking unhandled promise rejections and unclosed sockets during PostgreSQL outages; `revalidateConnection` (`gateway.ts:718-731`) treats transient DB errors as `4401 SESSION_REVOKED`.
- **`AUD-2B-006` (MEDIUM):** Carrying a 15-minute general-purpose API JWT in `Sec-WebSocket-Protocol` exposes it in an unredacted header to reverse proxies, and `packages/logger/src/index.ts` `DEFAULT_REDACT_PATHS` does not redact `sec-websocket-protocol` (prefer single-use short-lived WS tickets + adding `sec-websocket-protocol` to Pino redaction).
- **`AUD-2B-011` (LOW):** `extractRequestIp` (`gateway.ts:116-118`) reads `req.socket.remoteAddress` directly without honoring `TRUST_PROXY_VALUE`, recording proxy IPs behind reverse proxies.

---

## 8. Socket Revocation Findings

| Trigger | Actual Implementation | Single-Instance Behavior | Multi-Instance Behavior |
| --- | --- | --- | --- |
| User Logout (`POST /api/v2/auth/logout`) | `auth/service.ts:555-561` calls `onSessionRevoked` ONLY if `input.accessClaims` is present -> `wsGateway.disconnectSession(sid)`. | **Partial bug (`AUD-2B-003`)**: Works when valid `Authorization: Bearer` header matches the active session; **fails** on cookie-only logout or expired/rotated access token (waits up to 30–300s for periodic revalidation). | **Not propagated (`AUD-2B-001`)**: Relies on 30–300s periodic DB revalidation. |
| Refresh Token Reuse Detection | `auth/service.ts:479-482, 494-497` calls `onSessionRevoked({ userId })` -> `wsGateway.disconnectUser(userId)`. | Immediately closes local sockets (`4401`). | **Not propagated (`AUD-2B-001`)**. |
| Account Suspension / Disable | `admin/service.ts:123-125` calls `wsNotifier.disconnectUser(targetUserId, 'ACCOUNT_UNAVAILABLE', 4403)`. | Immediately closes local sockets (`4403`) after DB sessions are revoked. | **Not propagated (`AUD-2B-001`)**. |
| Full Owner Role Revocation | `admin/service.ts:198` calls `wsNotifier.revokeAdminSubscriptionsForUser(targetUserId)`. | Immediately removes `admin:bots` & non-owned bot subscriptions (`subscription_revoked`), keeping the socket open for customer-level own bots (`AUD-2B-011`). | **Not propagated (`AUD-2B-001`)**: Revoked Full Owner on another replica can keep receiving `admin:bots` events for up to 30–300s! |
| Bot Ownership Transfer | `admin/service.ts:300-304` calls `wsNotifier.revokeBotSubscriptionsForNonOwner(...)`. | Immediately revokes previous owner's local subscription before publishing `bot.ownership_transferred`. | **Not propagated (`AUD-2B-001`)**: Former owner on another replica can keep receiving bot events for up to 30–300s! |
| Bot Deletion | `bots/service.ts:375` calls `wsNotifier.revokeBotSubscriptionsForBot(deleted.id, 'bot_deleted')`. | Publishes `bot.deleted` then revokes local subscriptions. | **Not propagated (`AUD-2B-001`)**. |
| Periodic DB Revalidation | `ws/gateway.ts:201-205, 679-733` (`setInterval`, default 30s). | Re-calls `authService.getCurrentUser` and checks bot ownership; however `Promise.all` is unbounded (`AUD-2B-002`) and DB blips close sockets as `4401 SESSION_REVOKED` (`AUD-2B-005`). | Acts as delayed fallback (30–300s lag). |

---

## 9. Audit Logging Findings

### Verified Controls
- Transactional audit inserts are performed atomically alongside DB mutations in `PostgresAdminRepository` (`admin/repository.ts`) and `PostgresBotsRepository` (`bots/repository.ts`).
- Denied RBAC actions, unauthorized cross-tenant bot accesses, `ownerId` override attempts, unauthorized WS subscriptions, and client WS `publish` frames are recorded.
- Correlation IDs (`X-Request-Id`) are validated with a strict safe character allowlist (`SAFE_REQUEST_ID_REGEX = /^[a-zA-Z0-9._-]{1,64}$/` in `app.ts:69`), preventing log injection / CRLF injection via user-supplied `X-Request-Id` headers.
- `GET /api/v2/admin/audit-logs` is restricted to `full_owner`; `AuditLogRepository` has no update/delete methods; non-`GET` methods on `/api/v2/admin/audit-logs*` return `405 AUDIT_LOGS_IMMUTABLE` and emit `security.audit_log_tamper_attempt`.

### Issues Identified
- **`AUD-2B-004` (MEDIUM):**
  1. **Snake_case bypass in `sanitizeSecurityMetadata` (`rbac/audit.ts:6-7`)**: `SENSITIVE_KEY_REGEX` matches camelCase (`apiKey`, `privateKey`, `privateMessage`, `messageContent`, `rawMessage`, `chatBody`, `sessionKey`, `authState`, `confirmPassword`) but **misses snake_case equivalents** (`api_key`, `private_key`, `private_message`, `message_content`, `raw_message`, `chat_body`, `session_key`, `auth_state`, `confirm_password`) as well as `passwd`/`pwd`/`passphrase`.
  2. **Divergent, weaker sanitizer in `auth/repository.ts:171-195`**: `sanitizeAuditMetadata` does **not** recurse into arrays (`!Array.isArray(value)`), allowing objects inside arrays (`[{ password: '...', token: '...' }]`) to pass through unredacted, and omits `apiKey` and private-message patterns.
  3. **Non-plain objects & circular references**: `Buffer`/`Uint8Array` values serialize as indexed byte maps instead of being redacted; circular references throw `RangeError`.
  4. **Unscrubbed string values**: Free-text `reason` fields from request bodies are not scanned for accidental bearer tokens/JWTs (`eyJ...`) or control characters.
- **`AUD-2B-013` (INFO):** Database-level immutability (revoking `UPDATE`/`DELETE`/`TRUNCATE` on `audit_logs` from the runtime PostgreSQL role) is not yet enforced at the database privilege level (accurately disclosed in `docs/AUDIT_LOGGING.md`).

---

## 10. Authentication Regression Findings (Phase 2A / 2A.1)

All Phase 2A and Phase 2A.1 requirements were independently verified against actual code and test runs:

- **Registration (`auth/router.ts:29-36`, `auth/service.ts:101-267`, `0004_phase_2a_1_optional_email.sql`)**:
  - `name`, `username`, `password`, and `confirmPassword` are required.
  - At least one of `email` or `phoneNumber` is required (`MISSING_CONTACT_METHOD` + DB `users_contact_required_check` constraint).
  - Email-only, phone-only, and both email + phone are allowed; neither is rejected.
  - Duplicate identity suppression with Argon2id timing equalization remains intact.
- **Login (`auth/service.ts:269-380`)**: Email + password, username + password, and phone + password all work via `parseLoginIdentifier`.
- **Restrictions**: No OTP login, no SMS login, no Google/social login, no magic-link login. Phone-only accounts can log in and perform all own-bot HTTP and WebSocket operations without being locked out for lacking email verification.
- **Existing Protections**: Refresh-token rotation, replay-family revocation, AES-GCM encrypted refresh grace store, Redis-backed anti-lockout auth rate limiting, route-scoped CORS isolation (`/api/v2/auth` vs general routes), and `accountStatus === 'active'` checks all remain intact (`auth.test.ts`: 13/13 passing).
- **Regression Caveat**: The Phase 2B `onSessionRevoked` hook added in `auth/service.ts:555-561` preserves HTTP logout behavior but fails to notify WebSocket disconnection on cookie-only logout (`AUD-2B-003`).

---

## 11. Database and Infrastructure Findings

- **Connection Pooling (`packages/database/src/client.ts:15-23`)**: `pg.Pool` defaults to `max: 10`, `idleTimeoutMillis: 30_000`, `connectionTimeoutMillis: 10_000`. Combined with unbounded `Promise.all` in `ws/gateway.ts:681` and missing rate limits (`AUD-2B-002`), heavy WS or bot traffic can saturate all 10 DB connections.
- **Transaction Safety & Locking**:
  - `PostgresAdminRepository` uses `db.transaction` + `pg_advisory_xact_lock` + `FOR UPDATE` on `grantFullOwner`, `revokeFullOwner`, and `updateUserAccountStatus`. Because `pg_advisory_xact_lock` is transaction-scoped and shared across PostgreSQL connections, concurrent grants/revokes/suspensions serialize safely across multiple API instances at the PostgreSQL layer (pending live PostgreSQL verification).
  - `PostgresBotsRepository` uses `db.transaction` + `FOR UPDATE` on `updateBot`, `transferBotOwnership`, and `deleteBot`, writing audit logs atomically inside the same transaction.
- **No New Migration Needed**: Verified against `0001`–`0004` SQL migrations. The existing schema (`users`, `roles`, `user_roles` with `user_roles_active_user_role_unique_idx`, `bots`, `auth_sessions`, `audit_logs`) fully supports Phase 2B.
- **Redis Failure Handling**: Auth rate limiting uses `ResilientRateLimitStore` (`fallback` or `fail_closed`); Redis is **not yet used** for WebSocket revocation or cross-instance pub/sub (`AUD-2B-001`).
- **PostgreSQL Failure Handling**: Express HTTP routes forward DB exceptions cleanly to the global error handler (`500 INTERNAL_ERROR`), whereas `ws/gateway.ts` does not catch DB exceptions inside `handleUpgrade` / `handleClientMessage` (`AUD-2B-005`).

---

## 12. Test Coverage Assessment

### Commands Executed (Read-Only)
```bash
pnpm --dir haxtanx-project typecheck && \
pnpm --dir haxtanx-project lint && \
pnpm --dir haxtanx-project test && \
pnpm --dir haxtanx-project audit --audit-level=moderate
```

### Observed Results
- `typecheck`: **PASSED** (0 errors across all 9 workspace packages/apps)
- `lint`: **PASSED** (0 errors, 0 warnings)
- `test`: **PASSED — 10 test files passed, 51 tests passed**:
  - `apps/backend/api/src/__tests__/phase2b.security.test.ts` (4 suites)
  - `apps/backend/api/src/__tests__/auth.test.ts` (13 tests)
  - `apps/backend/api/src/__tests__/health.test.ts` (3 tests)
  - `apps/backend/api/src/__tests__/password.test.ts` (7 tests)
  - `apps/backend/api/src/__tests__/tokens.test.ts` (3 tests)
  - `packages/config/src/__tests__/env.test.ts` (6 tests)
  - `packages/shared/src/__tests__/validation.test.ts` (7 tests)
  - `packages/database/src/__tests__/schema.test.ts` (4 tests)
  - `packages/logger/src/__tests__/logger.test.ts` (2 tests)
  - `apps/backend/bot-worker/src/__tests__/lifecycle.test.ts` (2 tests)
- `audit --audit-level=moderate`: **PASSED** (`No known vulnerabilities found`)

### Meaningful Evidence vs. Mocked / Untested Gaps
- **Actually Exercised**: Real Express routing/middleware, real Argon2id hashing, real `TokenService` JWT verification, real TCP HTTP + `ws` client/server WebSocket handshakes, origin rejection, query-param rejection, `Sec-WebSocket-Protocol` non-reflection (`connA.ws.protocol === 'haxtanx.v2'`), bot/admin channel isolation, logout/suspension/role-revocation on single instance, and `405` audit tamper rejection.
- **Mocked / Not Exercised (`AUD-2B-012`)**:
  - `phase2b.security.test.ts` uses `InMemoryPhase2BStore` (with a JS promise mutex) — **zero lines of `PostgresAdminRepository`, `PostgresBotsRepository`, or `PostgresAuditLogRepository` are executed by tests**.
  - Missing automated test coverage for:
    - Cookie-only logout WebSocket disconnection (would have caught `AUD-2B-003`).
    - Periodic `revalidateAllConnections()` execution and transient DB failure handling.
    - WebSocket revocation upon `DELETE /api/v2/bots/:botId`, `POST /api/v2/admin/bots/:botId/transfer-ownership`, and `REFRESH_TOKEN_REUSED`.
    - Positive owner `POST /api/v2/bots/:botId/lifecycle` (`deactivate`, `archive`, customer `suspend` `403`, deferred `start` `501`), and owner `GET /config` & `/session` `501` responses.
    - Snake_case / array / `Buffer` audit metadata redaction edge cases (would have caught `AUD-2B-004`).

---

## 13. Pending Live Infrastructure Tests

Because Docker, PostgreSQL, and Redis are unavailable in this environment, the following live integration tests remain **PENDING** (not yet executed against real infrastructure):

1. **Live PostgreSQL Concurrency Tests**: Multi-connection `PostgresAdminRepository.grantFullOwner`, `revokeFullOwner`, and `updateUserAccountStatus` contending on `pg_advisory_xact_lock` + `FOR UPDATE` (including simultaneous mutual revocation of two Full Owners and simultaneous revoke + suspend).
2. **Live PostgreSQL Query & Constraint Verification**: Executing `PostgresBotsRepository`, `PostgresAdminRepository`, and `PostgresAuditLogRepository` SQL against migrations `0000`–`0004` (including Drizzle `INNER JOIN ... FOR UPDATE`, `transferBotOwnership`, and `listUsers` filtering).
3. **Live Redis Integration Tests**: Redis-backed auth rate limiting (`RedisRateLimitStore`), encrypted refresh grace store (`RedisRefreshGraceStore`), and future cross-instance WebSocket revocation Pub/Sub.
4. **Multi-Instance WebSocket Revocation Integration Test**: Two live API processes connected to shared PostgreSQL + Redis verifying immediate cross-replica revocation on logout, suspension, role revocation, bot deletion, and ownership transfer.

---

## 14. Severity-Classified Findings

### HIGH Findings

#### `AUD-2B-001` — Single-Process In-Memory WebSocket Revocation & Event Bus Fails Across Multiple API Instances
- **Severity:** **HIGH**
- **Affected Files:** `haxtanx-project/apps/backend/api/src/ws/gateway.ts`, `apps/backend/api/src/app.ts`, `apps/backend/api/src/index.ts`
- **Relevant Class / Methods:** `AuthenticatedWebSocketGateway` (`connections`, `publishBotEvent`, `disconnectSession`, `disconnectUser`, `revokeAdminSubscriptionsForUser`, `revokeBotSubscriptionsForNonOwner`, `revokeBotSubscriptionsForBot`)
- **Evidence:** All revocation methods and `publishBotEvent` iterate only the process-local `this.connections` `Map` (`gateway.ts:169, 558-677`). Neither `index.ts` nor `gateway.ts` subscribes to or publishes on Redis Pub/Sub.
- **Risk:** In any multi-instance deployment (or rolling zero-downtime restart), a logout, account suspension, Full Owner revocation, bot deletion, or bot ownership transfer handled by Instance B will **not** disconnect or prune sockets connected to Instance A until periodic revalidation runs (30–300s). During that window, `publishBotEvent` on Instance A checks stale in-memory `conn.user.roles` / `conn.subscribedBotIds`, risking cross-tenant or post-revocation event leakage.
- **Reproduction / Test Gap:** Open a WS connection to Instance A subscribed to `botB` or `admin:bots`; execute `transfer-ownership` or `revokeFullOwner` on Instance B; emit an event on Instance A before the 30s timer ticks -> revoked user receives the event. No multi-instance test exists.
- **Recommended Remediation:** Introduce a Redis Pub/Sub security-event bus for `ws:revoke:session`, `ws:revoke:user`, `ws:revoke:admin`, `ws:revoke:bot`, and `ws:event:bot`, with explicit single-instance fallback documentation and monitoring if Redis is unavailable.

#### `AUD-2B-002` — Missing Rate Limiting, WS Connection/Frame Caps & Bounded DB Revalidation on Phase 2B Surfaces
- **Severity:** **HIGH**
- **Affected Files:** `haxtanx-project/apps/backend/api/src/app.ts`, `apps/backend/api/src/bots/router.ts`, `apps/backend/api/src/admin/router.ts`, `haxtanx-project/apps/backend/api/src/ws/gateway.ts`, `packages/database/src/client.ts`
- **Relevant Functions / Routes:** `/api/v2/bots/*`, `/api/v2/admin/*`, `AuthenticatedWebSocketGateway.handleUpgrade`, `handleClientMessage`, `revalidateAllConnections`
- **Evidence:** `createAuthRateLimiters` is mounted exclusively on `/api/v2/auth` (`app.ts:258-274`). `/api/v2/bots`, `/api/v2/admin`, and `/ws/v2` have zero rate limiting. `handleUpgrade` writes an `audit_logs` row on every unauthenticated/invalid request (`gateway.ts:235, 255, 272, 296`). `revalidateAllConnections()` (`gateway.ts:681`) executes `Promise.all(active.map(...))` with no concurrency cap against a `pg.Pool` of `max: 10` (`client.ts:18`).
- **Risk:** (1) Unauthenticated attackers can flood `/ws/v2` upgrades to amplify `audit_logs` PostgreSQL writes (storage/IOPS DoS). (2) Authenticated customers can open thousands of WS sockets (no per-user cap), exhausting the 10-connection PostgreSQL pool every 30 seconds during `revalidateAllConnections()`. (3) High-frequency `POST /api/v2/bots` or WS `subscribe`/`publish` spam can flood `bots` and `audit_logs`.
- **Reproduction / Test Gap:** Send 500 unauthenticated `/ws/v2` upgrades/sec -> 500 `audit_logs` inserts/sec with zero `429` throttling. Open 100 WS connections for one user -> 100 simultaneous DB queries every 30s.
- **Recommended Remediation:** Add Redis-backed rate limiting on `/api/v2/bots/*`, `/api/v2/admin/*`, and `/ws/v2` upgrades; enforce per-user and global max WebSocket connection caps and per-socket message rate limits; process `revalidateAllConnections()` in bounded batches (e.g., concurrency 5) or via a single batched SQL query.

---

### MEDIUM Findings

#### `AUD-2B-003` — Cookie-Only Logout Fails to Immediately Disconnect Active WebSocket Connections
- **Severity:** **MEDIUM**
- **Affected Files:** `haxtanx-project/apps/backend/api/src/auth/service.ts`, `apps/backend/api/src/auth/repository.ts`, `apps/backend/api/src/auth/router.ts`
- **Relevant Functions:** `AuthService.logout` (`service.ts:529-562`), `PostgresAuthRepository.revokeSessionByRefreshTokenHash` (`repository.ts:714-751`)
- **Evidence:** `revokeSessionByRefreshTokenHash` returns only `Promise<boolean>` (not the revoked `session.id`). In `AuthService.logout`, `onSessionRevoked` is guarded strictly by `if (input.accessClaims)` (`service.ts:555`). In `auth/router.ts:184-190`, `accessClaims` is `undefined` whenever a browser calls `POST /api/v2/auth/logout` using only the `HttpOnly` refresh cookie or with an expired access token. Also, if `accessClaims.sid` differs from the rotated cookie session, the wrong session ID is passed to `disconnectSession`.
- **Risk:** Standard browser cookie-only logout leaves active WebSocket connections open and receiving live bot/admin events until periodic revalidation (up to 30–300s).
- **Reproduction / Test Gap:** Connect WS with valid `accessToken`; call `POST /api/v2/auth/logout` sending ONLY `Cookie: haxtanx_refresh=...` (no `Authorization` header); observe WS stays open and continues receiving `publishBotEvent` frames. Existing test in `phase2b.security.test.ts:1271` passed BOTH `Authorization` and `Cookie`, masking the bug.
- **Recommended Remediation:** Return the revoked `{ sessionId, userId, familyId } | null` from `revokeSessionByRefreshTokenHash` (and `revokeSessionById`) and invoke `onSessionRevoked` with the actual revoked `sessionId` (and optionally revoke/disconnect all sessions in the logged-out family if desired).

#### `AUD-2B-004` — Audit & WebSocket Sanitizer Bypasses (Snake_Case Keys, Divergent Auth Sanitizer, Non-Plain Objects)
- **Severity:** **MEDIUM**
- **Affected Files:** `haxtanx-project/apps/backend/api/src/rbac/audit.ts`, `haxtanx-project/apps/backend/api/src/auth/repository.ts`
- **Relevant Functions:** `sanitizeSecurityMetadata` (`rbac/audit.ts:6-40`), `sanitizeAuditMetadata` (`auth/repository.ts:171-195`)
- **Evidence:**
  1. `SENSITIVE_KEY_REGEX` in `rbac/audit.ts:6-7` matches `apiKey`, `privateKey`, `privateMessage`, `messageContent`, `rawMessage`, `chatBody`, `sessionKey`, `authState`, `confirmPassword` — none of which match snake_case variants (`api_key`, `private_key`, `private_message`, `message_content`, `raw_message`, `chat_body`, `session_key`, `auth_state`, `confirm_password`) or `passwd`/`pwd`/`passphrase`.
  2. `sanitizeAuditMetadata` in `auth/repository.ts:171-195` skips arrays (`!Array.isArray(value)`) and omits `apiKey` and private-message terms.
  3. `Buffer`/`Uint8Array` objects are iterated with `Object.entries` as numeric byte maps; circular references cause stack overflow; free-text `reason` values are not scrubbed for JWT/`Bearer` strings or control characters.
- **Risk:** Future runtime or admin events containing snake_case secret/message fields, arrays of objects in auth audit calls, or `Buffer` payloads can leak sensitive data into `audit_logs` or outbound WebSocket frames.
- **Reproduction / Test Gap:** Call `sanitizeSecurityMetadata({ api_key: 'sk-123', private_message: 'hi', auth_state: { x: 1 } })` -> all three keys survive unredacted. Call `sanitizeAuditMetadata({ items: [{ password: 'abc' }] })` -> `password` survives unredacted.
- **Recommended Remediation:** Unify on a single hardened recursive sanitizer (normalize keys by stripping `_`/`-` before regex matching, include `passwd|pwd|passphrase|key|body|text` policies appropriate to telemetry, handle arrays, redact `Buffer`/`Uint8Array`, enforce max depth + `WeakSet` cycle detection, and scrub `Bearer `/JWT value patterns).

#### `AUD-2B-005` — Unhandled Promise Rejections & Aggressive Disconnection During PostgreSQL Outages in WebSocket Gateway
- **Severity:** **MEDIUM**
- **Affected File:** `haxtanx-project/apps/backend/api/src/ws/gateway.ts`
- **Relevant Methods:** `attach` (`:198-200`), `handleUpgrade` (`:218-339`), `handleClientMessage` (`:341-556`), `revalidateConnection` (`:684-733`)
- **Evidence:** `handleUpgrade` and `handleClientMessage` are dispatched via `void this.handleUpgrade(...)` and `void this.handleClientMessage(...)` without top-level `try/catch` blocks. Inside them, `await this.auditRecorder.recordAuditEvent(...)` and `await this.botsRepository.findBotById(...)` are unguarded. Additionally, `revalidateConnection`'s `catch (error)` (`:718-731`) closes sockets with `4401 SESSION_REVOKED` for ANY non-`AuthError` exception (including transient PostgreSQL timeouts).
- **Risk:** A brief PostgreSQL outage during an incoming WS upgrade or `subscribe` frame can cause an unhandled promise rejection (potentially crashing the Node.js process) and leave raw sockets unclosed; during periodic revalidation, a 1-second DB blip forcibly logs out/disconnects every active WS client with `4401 SESSION_REVOKED`.
- **Reproduction / Test Gap:** Stub `auditRecorder.recordAuditEvent` or `botsRepository.findBotById` to reject with `new Error('ECONNREFUSED')` and send an unauthenticated upgrade or `subscribe` frame -> unhandled rejection. No DB-failure WS test exists.
- **Recommended Remediation:** Wrap `handleUpgrade` and `handleClientMessage` in top-level `try/catch` blocks that log safely, send `503` (upgrade) / `INTERNAL_ERROR` (frame), and destroy failed upgrade sockets cleanly; make best-effort audit writes inside rejection paths non-fatal to sending the HTTP `401`/`403` rejection; differentiate `isAuthError` from transient DB errors in `revalidateConnection` (e.g., retry or close with `1011` instead of `4401 SESSION_REVOKED`).

#### `AUD-2B-006` — Long-Lived API Access JWT Carried in Unredacted `Sec-WebSocket-Protocol` Header
- **Severity:** **MEDIUM**
- **Affected Files:** `haxtanx-project/apps/backend/api/src/ws/gateway.ts`, `haxtanx-project/packages/logger/src/index.ts`
- **Relevant Functions / Config:** `extractAccessTokenFromUpgrade` (`ws/gateway.ts:129-147`), `DEFAULT_REDACT_PATHS` (`packages/logger/src/index.ts:6-71`)
- **Evidence:** Browser WebSocket clients pass the full 15-minute API `accessToken` inside `Sec-WebSocket-Protocol: haxtanx.v2, bearer.<jwt>`. While the server correctly refuses to echo `bearer.<jwt>` back in the handshake response (`handleProtocols` returns `'haxtanx.v2'` only), `Sec-WebSocket-Protocol` is frequently logged in plaintext by reverse proxies/CDNs and is missing from `DEFAULT_REDACT_PATHS` (`req.headers["sec-websocket-protocol"]`, `headers["sec-websocket-protocol"]`).
- **Risk:** If reverse-proxy access logs or future request-header debug logs capture `Sec-WebSocket-Protocol`, a 15-minute full-scope API bearer token is exposed in plaintext logs.
- **Reproduction / Test Gap:** Inspect `DEFAULT_REDACT_PATHS` in `packages/logger/src/index.ts` — `sec-websocket-protocol` is absent.
- **Recommended Remediation:** Add `sec-websocket-protocol` paths to `DEFAULT_REDACT_PATHS` immediately, and replace long-lived API JWT transport in `Sec-WebSocket-Protocol` with a short-lived (e.g., 30s), single-use, Redis-backed WebSocket connection ticket minted via an authenticated `POST /api/v2/auth/ws-ticket` endpoint.

#### `AUD-2B-007` — Unbounded In-Memory ID Fetch & `IN (...)` Clause in `PostgresAdminRepository.listUsers` Role Filter
- **Severity:** **MEDIUM**
- **Affected File:** `haxtanx-project/apps/backend/api/src/admin/repository.ts`
- **Relevant Method:** `PostgresAdminRepository.listUsers` (`admin/repository.ts:163-177`)
- **Evidence:** When `filter.role` is specified, `listUsers` selects every matching `userId` from `user_roles` into a JS array (`matchingIds`) and passes the full array to `inArray(schema.users.id, matchingIds)` for both the `count()` and paginated `select()` queries.
- **Risk:** Once a role (such as `customer`) exceeds PostgreSQL's 65,535 bind-parameter limit, `GET /api/v2/admin/users?role=customer` fails with a protocol error; even below that limit, loading all customer IDs per admin page request creates unnecessary memory/latency pressure.
- **Reproduction / Test Gap:** `PostgresAdminRepository` has no unit or PostgreSQL integration tests.
- **Recommended Remediation:** Replace the two-step `inArray` lookup with a single SQL `EXISTS (SELECT 1 FROM user_roles ... JOIN roles ... WHERE user_roles.user_id = users.id AND roles.code = ... AND user_roles.revoked_at IS NULL)` predicate (or `INNER JOIN` with `GROUP BY`).

---

### LOW Findings

#### `AUD-2B-008` — Split Advisory Lock Keys Between CLI Bootstrap and Runtime Full Owner Mutations
- **Severity:** **LOW**
- **Affected Files:** `haxtanx-project/packages/database/src/bootstrapOwner.ts:73`, `haxtanx-project/apps/backend/api/src/admin/repository.ts:21, 248-253`
- **Evidence:** `bootstrapFullOwner` acquires `pg_advisory_xact_lock(hashtext('haxtanx:bootstrap_full_owner'))`, while `PostgresAdminRepository` acquires `pg_advisory_xact_lock(hashtext('haxtanx:full_owner_role_mutation'))`. Additionally, `updateUserAccountStatus` reads `roles` without `FOR UPDATE`.
- **Risk:** Low in practice because `bootstrapFullOwner` is a one-time operator CLI that only runs when zero owners exist, and `grantFullOwner`/`revokeFullOwner` also lock the `roles` row `FOR UPDATE`. Still, sharing one canonical lock constant removes any split-lock hazard.
- **Recommended Remediation:** Export a shared advisory lock constant (`haxtanx:full_owner_role_mutation`) from `@haxtanx/database` and use it in both `bootstrapOwner.ts` and `PostgresAdminRepository`.

#### `AUD-2B-009` — Unauthenticated `/api/v2/admin/status` Fallback When `authRepository` Is Omitted
- **Severity:** **LOW**
- **Affected File:** `haxtanx-project/apps/backend/api/src/app.ts:318-321`
- **Relevant Function:** `createApiRuntime` / `createApp`
- **Evidence:** When `deps.authRepository` is undefined, `app.use('/api/v2/admin', createAdminRouter())` mounts an unauthenticated endpoint to keep Phase 1 `health.test.ts` passing.
- **Risk:** Production (`index.ts`) always passes all repositories, so production is unaffected, but omitting `authRepository` in a custom harness fails open instead of failing closed.
- **Recommended Remediation:** Require explicit opt-in flag (e.g., `allowUnauthenticatedSkeletonForTests: true` restricted to `NODE_ENV === 'test'`) or update `health.test.ts` in a dedicated remediation pass so `/api/v2/admin` never mounts unauthenticated by default.

#### `AUD-2B-010` — Minor Bot UUID Existence Oracle (`403` vs `404`) on Cross-Tenant Access
- **Severity:** **LOW**
- **Affected Files:** `haxtanx-project/apps/backend/api/src/rbac/middleware.ts:167-193`, `haxtanx-project/apps/backend/api/src/ws/gateway.ts:508-543`
- **Evidence:** Non-existent UUIDs return `404 BOT_NOT_FOUND`, while existing bots owned by another customer return `403 FORBIDDEN`.
- **Risk:** UUID v4 values are unguessable and zero private bot attributes are leaked in `403` responses, so exploitation impact is minimal, but callers holding a leaked UUID can confirm whether that bot currently exists.
- **Recommended Remediation:** Decide whether uniform `404` for unauthorized non-owners (while still auditing `security.unauthorized_bot_access` server-side) is preferred over explicit `403`; document the chosen policy explicitly.

#### `AUD-2B-011` — WebSocket Client IP Ignores `TRUST_PROXY_VALUE` & Role Revocation Keeps Socket Open
- **Severity:** **LOW**
- **Affected File:** `haxtanx-project/apps/backend/api/src/ws/gateway.ts:116-118, 632-662`
- **Evidence:** (1) `extractRequestIp` returns `req.socket.remoteAddress`, ignoring `config.TRUST_PROXY_VALUE`, so WS audit logs behind a trusted reverse proxy record the proxy's IP instead of the client's IP. (2) `revokeAdminSubscriptionsForUser` strips `full_owner` and revokes privileged subscriptions in-place rather than disconnecting the socket.
- **Risk:** Reduced IP forensic accuracy in WS audit logs behind reverse proxies; if operational security expects full socket teardown on privilege downgrade, keeping the customer socket open diverges from that expectation.
- **Recommended Remediation:** Resolve client IP on WS upgrade using the same validated `TRUST_PROXY_VALUE` hop-count logic as Express (never trusting raw `X-Forwarded-For` when `TRUST_PROXY=false`); consider disconnecting the user's sockets (`4401 ROLE_CHANGED`) on `full_owner` revocation to force clean re-authentication with fresh claims.

---

### INFO Findings

#### `AUD-2B-012` — Repository SQL Implementations and Several Phase 2B Flows Lack Automated Tests
- **Severity:** **INFO**
- **Affected Files:** `haxtanx-project/apps/backend/api/src/__tests__/phase2b.security.test.ts`, `admin/repository.ts`, `bots/repository.ts`, `rbac/audit.ts`
- **Evidence:** All Phase 2B security tests run against `InMemoryPhase2BStore`. Zero unit or integration tests execute `PostgresAdminRepository`, `PostgresBotsRepository`, `PostgresAuditLogRepository`, `revalidateAllConnections()`, cookie-only logout WS disconnect, WS revocation on bot delete/transfer/refresh-reuse, positive bot lifecycle/`501` deferred flows, or snake_case/array redaction cases.
- **Recommended Remediation:** Add targeted unit tests for all missing flows and add a live PostgreSQL + Redis integration test suite executed in CI / Docker.

#### `AUD-2B-013` — Database-Level `audit_logs` Immutability Deferred to Deployment Hardening
- **Severity:** **INFO**
- **Affected Files:** `haxtanx-project/packages/database/src/schema/auditLogs.ts`, `haxtanx-project/docs/AUDIT_LOGGING.md`
- **Evidence:** Immutability is enforced at API (`405`) and repository layers, not yet via PostgreSQL role privileges (`REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs`). Properly documented in `docs/AUDIT_LOGGING.md`.
- **Recommended Remediation:** Enforce least-privilege PostgreSQL runtime DB role grants (`SELECT, INSERT` only on `audit_logs`) during deployment/infrastructure hardening.

#### `AUD-2B-014` — Live PostgreSQL & Redis Integration Verification Pending
- **Severity:** **INFO**
- **Evidence:** Docker, PostgreSQL, and Redis are not running in this environment, so live advisory-lock concurrency, `FOR UPDATE` join locking, and Redis integration remain unverified against live daemons.
- **Recommended Remediation:** Execute live PostgreSQL + Redis integration suite (`pnpm docker:up && pnpm db:migrate`) before production deployment.

---

## 15. Recommended Fixes in Priority Order

1. **[P0 — High / `AUD-2B-001`]** Add Redis Pub/Sub cross-instance WebSocket revocation & event fan-out so logout, suspension, role revocation, bot deletion, and ownership transfer immediately take effect across all API replicas.
2. **[P0 — High / `AUD-2B-002`]** Add Redis-backed rate limiting to `/api/v2/bots/*`, `/api/v2/admin/*`, and `/ws/v2` upgrades; enforce per-user/global WS connection limits and per-socket frame limits; batch `revalidateAllConnections()` to protect the PostgreSQL connection pool.
3. **[P1 — Medium / `AUD-2B-003`]** Return the revoked `{ sessionId, userId }` from `revokeSessionByRefreshTokenHash` so cookie-only and expired-bearer logouts immediately disconnect the exact revoked WebSocket session.
4. **[P1 — Medium / `AUD-2B-005`]** Add top-level error handling in `ws/gateway.ts` `handleUpgrade` and `handleClientMessage` (preventing unhandled rejections and dangling sockets during DB outages) and distinguish transient DB errors from `AuthError` in `revalidateConnection`.
5. **[P1 — Medium / `AUD-2B-004`]** Unify `sanitizeSecurityMetadata` and `sanitizeAuditMetadata` into one hardened sanitizer supporting normalized snake_case/camelCase keys, arrays, `Buffer` redaction, cycle/depth guards, and bearer/JWT value scrubbing.
6. **[P1 — Medium / `AUD-2B-006`]** Add `sec-websocket-protocol` redaction paths to `packages/logger/src/index.ts`, and migrate browser WS auth from 15-minute API JWTs in `Sec-WebSocket-Protocol` to short-lived single-use WS tickets (`POST /api/v2/auth/ws-ticket`).
7. **[P2 — Medium / `AUD-2B-007`]** Refactor `PostgresAdminRepository.listUsers` role filtering to use SQL `EXISTS` instead of loading all user IDs into an unbounded `IN (...)` parameter list.
8. **[P2 — Low / `AUD-2B-008`, `AUD-2B-009`, `AUD-2B-010`, `AUD-2B-011`]** Unify the Full Owner advisory lock key across bootstrap and admin mutations, restrict the unauthenticated `/api/v2/admin/status` test fallback, resolve trusted-proxy WS client IPs, and finalize `403` vs `404` & role-revocation disconnect policy.
9. **[P2 — Info / `AUD-2B-012`, `AUD-2B-013`, `AUD-2B-014`]** Expand automated test coverage for all missing Phase 2B paths and execute live PostgreSQL + Redis concurrency/integration tests.

---

## 16. Final Phase 2B Approval Recommendation

- **Verdict:** **`PASS WITH FIXES`**
- **Safe to approve as-is?** **Not yet for production or multi-instance scaling.** The Phase 2B architecture is clean and has zero Critical flaws, so no architectural rewrite is needed. However, a targeted **Phase 2B Security Remediation pass** addressing at minimum the 2 High findings (`AUD-2B-001`, `AUD-2B-002`) and 5 Medium findings (`AUD-2B-003`–`AUD-2B-007`) — plus regression tests for each fix — is strongly recommended before starting Phase 2C.
