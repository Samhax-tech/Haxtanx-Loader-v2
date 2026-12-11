# Haxtanx V2 — Authenticated WebSocket Security Architecture (Phase 2B)

## 1. Endpoint, Ticket Issuance & Handshake Authentication

The authenticated WebSocket gateway runs on `/ws/v2` via `AuthenticatedWebSocketGateway` (`apps/backend/api/src/ws/gateway.ts`), attached directly to the API `http.Server` (`noServer: true`, `maxPayload: 16 KiB` = `16,384` bytes).

### Single-Use Origin-Bound Handshake Tickets (`POST /api/v2/auth/ws-ticket`)
WebSocket handshakes do **not** accept long-lived or short-lived JWTs directly on the upgrade request:
1. Authenticated clients on a trusted browser `Origin` (`AUTH_ALLOWED_ORIGINS`) call `POST /api/v2/auth/ws-ticket` with `Authorization: Bearer <accessToken>` (and valid `Origin` header, protected by fail-closed IP `30 / 60s` and per-user `20 / 60s` rate limiters plus `requireAuth`).
2. `RedisWsTicketStore` (`apps/backend/api/src/ws/ticketStore.ts`) generates a 256-bit opaque random ticket, derives an HKDF-SHA-256 key (`info: "ws-ticket-hmac"`) from `TOKEN_HASH_SECRET` (supporting `TOKEN_HASH_SECRET_PREVIOUS` rotation), and stores `{ v: 1, userId, sessionId, origin, issuedAt, expiresAt }` keyed strictly by the HMAC digest with bounded TTL (`WS_TICKET_TTL_SECONDS`, default `30s`, range `10..60s`). Raw tickets are never persisted in Redis or emitted in audit/logs (`auth.ws_ticket_issued`).
3. On `GET /ws/v2` upgrade, the client sends **`Sec-WebSocket-Protocol: haxtanx.v2, ticket.<opaque>`**. The server negotiates only `haxtanx.v2` in `Sec-WebSocket-Protocol` and never echoes `ticket.<opaque>`.
4. `RedisWsTicketStore.consume` atomically fetches and deletes the ticket in a single command (`GETDEL` on Redis `>= 6.2`, or automatic / configured `WS_TICKET_USE_LUA_CONSUME` atomic Lua `GET`-and-`DEL` fallback for Redis `< 6.2`), then timing-safe checks expiry and exact `Origin` binding against the upgrade request's validated `Origin`.

### Upgrade Pipeline Ordering & Explicitly Rejected Patterns
1. **Upgrade IP Rate Limit First:** Runs `wsUpgrade` fail-closed IP limiter (`WS_UPGRADE_RATE_LIMIT_IP_MAX`, default `30 / 60s`) before authentication or database calls using `resolveTrustedUpgradeIp(req, TRUST_PROXY_VALUE)` (`::ffff:` IPv4-mapped IPv6 normalized). Returns `429 RATE_LIMITED` or `503 RATE_LIMITER_UNAVAILABLE` if Redis fails.
2. **Fail-Closed Control Plane Pre-Check:** Rejects upgrades with `503 WS_CONTROL_PLANE_UNAVAILABLE` + `Retry-After` if `PgRevocationListener`, `WsPubSubBus`, or `WsConnectionLeaseStore` is unready/degraded.
3. **Origin & Credential Checks:**
   - **Missing or untrusted `Origin`** not present in `AUTH_ALLOWED_ORIGINS` is rejected with `403` and audited as `ws.origin_rejected`.
   - **Query-string credential/identity parameters** (`?token=`, `?access_token=`, `?jwt=`, `?ticket=`, `?ws_ticket=`, `?auth=`, `?authorization=`, `?userId=`, `?ownerId=`, `?role=`, `?roles=`) are rejected immediately with `401` and audited as `ws.auth_rejected`.
   - **`Authorization: Bearer ...` and `bearer.<jwt>` subprotocol** are strictly rejected with `401` and audited as `ws.auth_rejected`.
   - **Reused, expired, malformed, or wrong-Origin tickets** are rejected with `401` / `403` and audited.
4. **Database Authorization Verification:** `AuthService.getCurrentUser` verifies active session, `account_status === 'active'`, and PostgreSQL roles inside `WS_AUTH_CHECK_TIMEOUT_MS` (default `2000ms`), returning `503` on transient DB timeout/outage.
5. **Distributed Lease Acquisition & Pre-Upgrade TOCTOU Check:** Acquires a cluster-wide Redis lease (`WsConnectionLeaseStore`) and performs a **final pre-upgrade control-plane health check** immediately before completing `wss.handleUpgrade(...)`; if the control plane degraded concurrently during upgrade setup, the gateway releases the just-acquired lease and aborts with `503`.

---

## 2. Subscription Authorization, Channel Isolation & Frame Abuse Limits

All inbound client frames are checked against `maxPayload` (`16 KiB`, close `1009 MESSAGE_TOO_BIG`), inbound frame rate limit (`WS_FRAME_RATE_LIMIT_MAX`, default `20 / 10s`, close `1008 POLICY_VIOLATION` + audit `ws.frame_rate_limit_exceeded`), and strict Zod schemas:

| Client Frame | Behavior |
| --- | --- |
| `{ "type": "ping" }` | Responds `{ "type": "pong", "timestamp": "..." }`. |
| `{ "type": "subscribe", "channel": "bot", "botId": "<uuid>" }` | Re-validates session & DB roles (`forceFresh: true`); loads bot from DB; allows only the verified bot owner (`ws:subscribe:own_bot` + `bot.ownerUserId === user.id`) or a Full Owner (`ws:subscribe:any_bot`). Cross-customer attempts receive uniform **`BOT_NOT_FOUND`** and audit `ws.unauthorized_subscription_attempt`. |
| `{ "type": "subscribe", "channel": "admin:bots" }` | Re-validates session & DB roles (`forceFresh: true`); requires `ws:subscribe:admin` (`full_owner`). Customer attempts return `FORBIDDEN` and audit `ws.unauthorized_admin_subscription`. |
| `{ "type": "unsubscribe", "channel": "bot" \| "admin:bots", "botId"?: "<uuid>" }` | Validates payload and removes the subscription cleanly. |
| `{ "type": "publish", ... }` | Always rejected with `CLIENT_PUBLISH_FORBIDDEN` and audited as `ws.client_publish_rejected`. |

Client-supplied `userId`, `ownerId`, or `roles` fields inside WebSocket frames are ignored for authorization and flagged in denial audit logs.

---

## 3. Outbound Event Sanitization

Every server-published WebSocket event passes through canonical `sanitizeSecurityMetadata` (`@haxtanx/shared`, re-exported via `apps/backend/api/src/rbac/audit.ts`) before delivery, recursively stripping secrets, tokens, cookies, passwords, keys, credentials, auth states, and private message fields across all casing formats, redacting binary values, guarding circular/depth bounds, blocking prototype pollution keys, and scrubbing inline Bearer/JWT/control characters.

---

## 4. Dual-Transport Real-Time Control Plane & Distributed Leases

### Distributed Connection Leases (`apps/backend/api/src/ws/connectionLeaseStore.ts`)
- Enforces cluster-wide limits using hash-tagged Redis ZSET keys (`{ws-leases}:global`, `{ws-leases}:ip:<hmac>`, `{ws-leases}:user:<hmac>`) with IPv4-mapped IPv6 normalization (`WS_MAX_CONNECTIONS_PER_USER=5`, `WS_MAX_CONNECTIONS_PER_IP=20`, `WS_MAX_TOTAL_CONNECTIONS=1000`).
- Atomic Lua scripts execute capacity enforcement (`ACQUIRE`), existing-member-verified TTL extension (`RENEW`, refusing re-creation of missing/expired leases), and idempotent `ZREM` cleanup (`RELEASE`).
- Background lease renewal (`WS_CONNECTION_LEASE_RENEW_INTERVAL_SECONDS`, default `20s`, must be `< TTL / 2` where default TTL = `60s`) closes expired sockets (`4503 LEASE_EXPIRED`) and marks the lease store degraded if Redis fails.
- Peer-replica Redis heartbeats (`WS_REPLICA_HEARTBEAT_INTERVAL_SECONDS=3`, `WS_REPLICA_HEARTBEAT_TTL_SECONDS=10`) detect crashed/restarted peer replicas and invalidate all local delivery authorization leases (`peer_replica_heartbeat_expired`) alongside bounded exponential recovery probes when heartbeat checks fail transiently.

### Dual-Transport Cross-Replica Revocation (`WsPubSubBus` + `PgRevocationListener`)
Every security state change (`session_revoked`, `user_suspended`, `full_owner_revoked`, `bot_deleted`, `bot_transferred`) propagates across all API replicas over two independent HMAC-authenticated transports sharing a single `BoundedEventDeduplicator` (capacity `10,000`, TTL `5m`) so each event executes once across replicas regardless of transport arrival order:

1. **Redis Pub/Sub (`apps/backend/api/src/ws/pubsub.ts`):** Uses domain-separated HKDF (`info: "ws-pubsub-hmac"`), key rotation fallback (`TOKEN_HASH_SECRET_PREVIOUS`), `1 KiB` control payload cap (`1024` bytes) and `8 KiB` bot-event payload cap (`8192` bytes) on channels `haxtanx:v2:ws:control` / `haxtanx:v2:ws:events`, `+-60s` clock skew check, `64`-char control reason normalization, secret scrubbing on bot events, dedicated `wsSubRedis` subscriber + `securityRedis` publisher readiness probing, and subscriber-epoch recovery guards (preventing stale recovery attempts from clearing degraded state if the subscriber or publisher drops mid-sweep).
2. **PostgreSQL `LISTEN/NOTIFY` (`apps/backend/api/src/ws/pgRevocationListener.ts`):** Uses an independent HKDF key (`info: "pg-notify-hmac"`) and key rotation fallback (`1 KiB` notification payload cap). Database repositories emit `pg_notify('haxtanx_v2_security_revocations', ...)` **strictly post-commit** via `PgPostCommitRevocationEmitter`. A dedicated `pg.Client` listener tracks per-connection generation state, enters degraded mode on drops/missed notifications, forces a fresh serialized authorization sweep on recovery, and refuses to mark healthy if the PG listener disconnects mid-recovery.

### Authorization Freshness, Single-Flight Coalescing & Safe DB Outage Handling
- **Admin Subscriptions (`admin:bots`):** `WS_ADMIN_AUTH_LEASE_TTL_SECONDS=0` (default) enforces synchronous PostgreSQL role/session/status verification before **every** `admin:bots` event delivery (`role_revoked` / `4401 ROLE_REVOKED`).
- **Bot Subscriptions (`bot`):** `WS_AUTH_LEASE_TTL_SECONDS=10` bounds local delivery lease TTL between event checks, invalidated immediately on control-plane notifications or peer-replica expiry.
- **Periodic Background Sweep:** `WS_SESSION_REVALIDATION_INTERVAL_SECONDS=15` (range `5..30s`) runs bounded concurrency sweeps (`WS_REVALIDATION_CONCURRENCY=4`, coalesced per `(userId, sessionId)` with union of subscribed bots; recovery sweeps use serialized `requireFreshSweep: true`).
- **Transient DB Outage Pause & 3-Strike Close:** If PostgreSQL authorization verification errors or times out during delivery/periodic sweep, affected sockets immediately enter `unverifiedDbError = true` (pausing sensitive event delivery until verified clean) and close with `1011 SERVER_ERROR` after 3 consecutive DB verification failures.

### Fail-Closed Control-Plane & Shutdown Guarantees
- Any drop or failure on `WsPubSubBus`, `WsConnectionLeaseStore`, or `PgRevocationListener` closes active connections (`4503 CONTROL_PLANE_UNAVAILABLE`), pauses/blocks deliveries, and rejects `/ws/v2` upgrades (`503`).
- Graceful shutdown drains WS/PG/Redis clients while keeping non-fatal `error` traps attached until async socket teardown finishes, avoiding uncaught `'error'` process crashes.

---

## 5. Redis Topology Requirement

- **Supported:** **Redis Standalone** and **Redis Sentinel** (single logical keyspace).
- **NOT Supported:** **Redis Cluster** is NOT supported because `WsConnectionLeaseStore` executes multi-key atomic Lua scripts (`{ws-leases}:global`, IP, and user keys) and `WsPubSubBus` uses standard Redis Pub/Sub broker semantics.
