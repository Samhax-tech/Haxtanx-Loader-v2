# Haxtanx V2 — Authenticated WebSocket Security Architecture (Phase 2B)

## 1. Endpoint & Handshake Authentication

The authenticated WebSocket gateway runs on `/ws/v2` via `AuthenticatedWebSocketGateway` (`apps/backend/api/src/ws/gateway.ts`), attached directly to the API `http.Server` (`noServer: true`, `maxPayload: 16 KiB`).

### Accepted Credential Transports
1. `Authorization: Bearer <access_token>` HTTP upgrade header (non-browser/API clients).
2. `Sec-WebSocket-Protocol: haxtanx.v2, bearer.<access_token>` (browser clients where custom `Authorization` headers cannot be set on `new WebSocket(...)`). The server negotiates only `haxtanx.v2` in `Sec-WebSocket-Protocol` and **never echoes** `bearer.<access_token>` back.

### Explicitly Rejected Patterns
- **Query-string credentials or identity parameters** (`?token=`, `?access_token=`, `?jwt=`, `?userId=`, `?ownerId=`, `?role=`, `?roles=`) are immediately rejected with `401 Unauthorized` and audited as `ws.auth_rejected`.
- **Untrusted browser `Origin` headers** not present in `AUTH_ALLOWED_ORIGINS` are rejected with `403 Forbidden` and audited as `ws.origin_rejected`.
- **Expired, malformed, or revoked sessions** and non-active user accounts (`suspended`/`disabled`) are rejected on upgrade via `TokenService.verifyAccessToken` + `AuthService.getCurrentUser`.

## 2. Subscription Authorization & Channel Isolation

All inbound client frames are validated strictly with Zod:

| Client Frame | Behavior |
| --- | --- |
| `{ "type": "ping" }` | Responds `{ "type": "pong", "timestamp": "..." }`. |
| `{ "type": "subscribe", "channel": "bot", "botId": "<uuid>" }` | Re-validates session & DB roles; loads bot from DB; allows only the verified bot owner (`ws:subscribe:own_bot` + `bot.ownerUserId === user.id`) or a Full Owner (`ws:subscribe:any_bot`). Unauthorized attempts return `FORBIDDEN` and audit `ws.unauthorized_subscription_attempt`. |
| `{ "type": "subscribe", "channel": "admin:bots" }` | Re-validates session & DB roles; requires `ws:subscribe:admin` (`full_owner`). Customer attempts return `FORBIDDEN` and audit `ws.unauthorized_admin_subscription`. |
| `{ "type": "unsubscribe", "channel": "bot" \| "admin:bots", "botId"?: "<uuid>" }` | Validates payload and removes the subscription cleanly. |
| `{ "type": "publish", ... }` | Always rejected with `CLIENT_PUBLISH_FORBIDDEN` and audited as `ws.client_publish_rejected`. |

Any client-supplied `userId`, `ownerId`, or `roles` fields inside WebSocket frames are ignored for authorization and flagged in denial audit logs.

## 3. Outbound Event Sanitization

Every server-published WebSocket event passes through `sanitizeSecurityMetadata` (`apps/backend/api/src/rbac/audit.ts`) before serialization, recursively stripping passwords, tokens, JWTs, cookies, API keys, credentials, auth states, and private WhatsApp message content.

## 4. Real-Time Revocation & Periodic Revalidation

Active sockets are terminated or pruned immediately when security state changes:

1. **User Logout (`POST /api/v2/auth/logout`)**: `AuthService` invokes `onSessionRevoked`, immediately closing sockets bound to that `sessionId` with close code `4401`.
2. **Refresh Token Reuse Detection**: `AuthService` disconnects all sockets for the affected user with close code `4401`.
3. **Account Suspension/Disable (`PATCH /api/v2/admin/users/:userId/status`)**: `AdminService` closes all sockets for the target user with close code `4403`.
4. **Full Owner Role Revocation (`POST /api/v2/admin/roles/full-owner/revoke`)**: `AdminService` immediately revokes `admin:bots` and any non-owned bot subscriptions on active sockets for that user (`subscription_revoked` frame).
5. **Bot Ownership Transfer / Bot Deletion**: Revokes bot subscriptions for non-owners or all subscribers respectively (`subscription_revoked` frame).
6. **Periodic Session Revalidation**: Background timer (`WS_SESSION_REVALIDATION_INTERVAL_SECONDS`, default `30s`) re-verifies every active socket against the database to catch out-of-band revocations (e.g., multi-instance API deployments).
