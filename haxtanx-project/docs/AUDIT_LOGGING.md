# Haxtanx V2 — Security Audit Logging Architecture (Phase 2B)

## 1. Storage & Schema

Security and administrative events are persisted in the PostgreSQL `audit_logs` table (introduced in migration `0001_phase_2a_auth_foundation.sql`, preserved without schema changes in Phase 2B):

- `id` (`uuid`, primary key)
- `actor_user_id` (`uuid`, nullable FK to `users.id` with `ON DELETE SET NULL`)
- `action` (`text`, indexed)
- `target_type` (`text`)
- `target_id` (`text`, nullable)
- `metadata` (`jsonb`, sanitized object)
- `ip_address` (`text`, nullable)
- `created_at` (`timestamptz`, indexed)

Every HTTP request receives a validated `X-Request-Id` correlation ID (reused if safe `[a-zA-Z0-9._-]{1,64}`, otherwise generated as a UUID v4) which is stored inside `metadata.correlationId` on audit records.

---

## 2. Recorded Phase 2A / 2B Audit Events

### Authentication & Ticket Issuance
- `auth.user_registered`, `auth.register_duplicate_suppressed`
- `auth.login_succeeded`, `auth.login_failed`, `auth.login_blocked`
- `auth.token_refreshed`, `auth.refresh_token_reuse_detected`, `auth.logout`
- `auth.email_verified`, `auth.verification_requested`
- `auth.ws_ticket_issued` — Single-use Origin-bound WebSocket handshake ticket minted via `POST /api/v2/auth/ws-ticket` (logs `origin` metadata only; never the raw ticket).
- Bounded auth rate-limit memory-fallback activation alerts (when `AUTH_RATE_LIMIT_FAILURE_MODE=fallback`).

### Role & Privileged Access
- `rbac.full_owner_bootstrapped` — CLI initial Full Owner assignment.
- `rbac.full_owner_granted` — Full Owner granted to a user (transactional with role insert).
- `rbac.full_owner_revoked` — Full Owner revoked from a user (transactional with role revocation).
- `rbac.full_owner_revoke_blocked` — Attempt to revoke or suspend/disable the last active Full Owner.
- `rbac.privileged_action_denied` — Non-Full-Owner attempted a privileged route or action.
- `rbac.permission_denied` — Authenticated user lacked required permission.

### Multi-Tenant Bot Isolation & Management
- `bot.created`, `bot.updated`, `bot.deleted`, `bot.lifecycle_updated`
- `admin.bot_created`, `admin.bot_updated`, `admin.bot_deleted`, `admin.bot_status_changed`, `admin.bot_ownership_transferred`
- `admin.user_status_changed`
- `security.unauthorized_bot_access` — Cross-customer access attempt on any `:botId` route (returns uniform `404 BOT_NOT_FOUND` while logging the attempt).
- `security.ownership_override_attempt` — Customer attempted to supply or override `ownerId`/`ownerUserId` on `GET`/`POST /api/v2/bots` or `PATCH /api/v2/bots/:botId`.

### WebSocket Security
- `ws.auth_rejected` — Forbidden query-string credential/identity params, missing/deprecated `bearer.<jwt>` subprotocol, invalid/expired/reused/unbound `ticket.<opaque>`, session/account invalidity, or authorization verification unavailability.
- `ws.origin_rejected` — Missing or untrusted `Origin` header on WebSocket upgrade.
- `ws.unauthorized_subscription_attempt` — Cross-customer bot subscription attempt (socket receives uniform `BOT_NOT_FOUND`).
- `ws.unauthorized_admin_subscription` — Non-Full-Owner attempted `admin:bots` subscription.
- `ws.client_publish_rejected` — Client attempted to send a `publish` frame.
- `ws.frame_rate_limit_exceeded` — Client exceeded per-socket inbound frame limit (`WS_FRAME_RATE_LIMIT_MAX` / `WS_FRAME_RATE_LIMIT_WINDOW_SECONDS`), closing with `1008 POLICY_VIOLATION`.

### Audit Integrity
- `security.audit_log_tamper_attempt` — Any non-`GET` (`POST`, `PUT`, `PATCH`, `DELETE`, etc.) attempt against `/api/v2/admin/audit-logs*`.

---

## 3. Canonical Metadata & Free-Text Sanitization

Canonical sanitization lives in `packages/shared/src/sanitize.ts` (`@haxtanx/shared`: `sanitizeSecurityMetadata`, `sanitizeFreeText`, `isSensitiveMetadataKey`) and is re-exported by `apps/backend/api/src/rbac/audit.ts` for use across auth, RBAC, audit persistence/reads, and WebSocket outbound frames:

- **Format-Agnostic Key Stripping:** Normalizes keys by removing spaces, `_`, and `-` before case-insensitive regex matching so `password`, `confirmPassword`, `api_key`, `X-Auth-Token`, `privateKey`, `creds`, `authState`, `cookie`, `jwt`, `sessionKey`, `noiseKey`, `signedIdentityKey`, `wsTicket`, `ticket`, `messageContent`, `privateMessage`, `rawMessage`, and `chatBody` are stripped in camelCase, snake_case, kebab-case, spaced, and uppercase forms.
- **Prototype Pollution Defense:** Drops `__proto__`, `constructor`, and `prototype` keys cleanly on plain objects and `Map` entries.
- **Recursive Container Support:** Recursively traverses nested plain objects, arrays (including nested arrays), `Map`, `Set`, `Error` (`{ name, message }`), `RegExp`, and `Date` (ISO strings).
- **Binary Redaction:** Replaces `Buffer`, `Uint8Array`/TypedArrays, `ArrayBuffer`, and `SharedArrayBuffer` with `'[REDACTED_BINARY]'`.
- **Cycle & Depth Bounds:** Prevents stack overflows via ancestor tracking (`'[CIRCULAR]'`) and configurable `maxDepth` (`DEFAULT_SANITIZE_MAX_DEPTH = 8`, producing `'[MAX_DEPTH]'`).
- **Inline Free-Text Scrubbing (`sanitizeFreeText`):** Replaces C0/DEL control characters (including CRLF `\r\n`) with spaces and scrubs inline `Bearer <token>` and 3-part `eyJ...` JWT strings (`'Bearer [REDACTED]'` and `'[REDACTED_JWT]'`) before storage or emission.

---

## 4. Read-Only Access & Immutability Limitations

- **API Layer**: `GET /api/v2/admin/audit-logs` is restricted strictly to `full_owner`. `AuditLogRepository` intentionally exposes only `recordAuditEvent` (append) and `listAuditLogs` (read). All non-`GET` methods on `/api/v2/admin/audit-logs*` return `405 AUDIT_LOGS_IMMUTABLE` (with `Allow: GET`) and emit a `security.audit_log_tamper_attempt` record.
- **Rate Limiting on Admin Audit Endpoints**: `/api/v2/admin/*` applies fail-closed IP rate limits before `requireAuth` and per-user rate limits before `requireRole`, bounding both unauthenticated and unauthorized audit-log write amplification.
- **Database Layer Limitation (Documented)**: Immutability is currently enforced at the API and repository layers. A PostgreSQL superuser or table-owning runtime DB role could still execute direct SQL `UPDATE`/`DELETE` on `audit_logs`. Production deployment hardening must restrict the runtime DB role to `INSERT, SELECT` on `audit_logs` (revoking `UPDATE`/`DELETE`/`TRUNCATE`) and stream audit logs to append-only external storage.
