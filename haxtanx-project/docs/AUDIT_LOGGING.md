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

## 2. Recorded Phase 2B Audit Events

### Role & Privileged Access
- `rbac.full_owner_granted` — Full Owner granted to a user (transactional with role insert).
- `rbac.full_owner_revoked` — Full Owner revoked from a user (transactional with role revocation).
- `rbac.full_owner_revoke_blocked` — Attempt to revoke or suspend/disable the last active Full Owner.
- `rbac.privileged_action_denied` — Non-Full-Owner attempted a privileged route or action.
- `rbac.permission_denied` — Authenticated user lacked required permission.

### Multi-Tenant Bot Isolation & Management
- `bot.created`, `bot.updated`, `bot.deleted`, `bot.lifecycle_updated`
- `admin.bot_created`, `admin.bot_updated`, `admin.bot_deleted`, `admin.bot_status_changed`, `admin.bot_ownership_transferred`
- `admin.user_status_changed`
- `security.unauthorized_bot_access` — Cross-customer access attempt on any `:botId` route.
- `security.ownership_override_attempt` — Customer attempted to supply or override `ownerId`/`ownerUserId`.

### WebSocket Security
- `ws.auth_rejected` — Missing/invalid token or forbidden query-string auth/identity params.
- `ws.origin_rejected` — Disallowed browser `Origin` on WebSocket upgrade.
- `ws.unauthorized_subscription_attempt` — Cross-customer bot subscription attempt.
- `ws.unauthorized_admin_subscription` — Non-Full-Owner attempted `admin:bots` subscription.
- `ws.client_publish_rejected` — Client attempted to send a `publish` frame.

### Audit Integrity
- `security.audit_log_tamper_attempt` — Any `POST`, `PUT`, `PATCH`, or `DELETE` attempt against `/api/v2/admin/audit-logs*`.

## 3. Metadata Sanitization

`sanitizeSecurityMetadata` (`apps/backend/api/src/rbac/audit.ts`) recursively strips keys matching sensitive patterns (`password`, `confirmPassword`, `secret`, `token`, `cookie`, `authorization`, `credential`, `hash`, `jwt`, `privateKey`, `apiKey`, `messageContent`, `privateMessage`, `rawMessage`, `chatBody`, `sessionKey`, `authState`, `creds`) before writing to `audit_logs` or returning audit records via the API.

## 4. Read-Only Access & Immutability Limitations

- **API Layer**: `GET /api/v2/admin/audit-logs` is restricted strictly to `full_owner`. `AuditLogRepository` intentionally exposes only `recordAuditEvent` (append) and `listAuditLogs` (read). All non-`GET` methods on `/api/v2/admin/audit-logs*` return `405 AUDIT_LOGS_IMMUTABLE` and emit a `security.audit_log_tamper_attempt` record.
- **Database Layer Limitation (Documented)**: In Phase 2B, immutability is enforced at the API and repository layers. A PostgreSQL superuser or the application DB role with table owner privileges could still execute direct SQL `UPDATE`/`DELETE` on `audit_logs`. Production hardening in the deployment phase should restrict the runtime DB role to `INSERT, SELECT` on `audit_logs` (revoking `UPDATE`/`DELETE`/`TRUNCATE`) and stream audit logs to append-only external storage.
