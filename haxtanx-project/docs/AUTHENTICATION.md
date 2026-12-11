# Haxtanx V2 — Authentication Architecture & Security Guide (Phase 2A + 2A.1 + 2B Auth Integration)

This document defines the authentication architecture, multi-identifier login and registration contracts, anti-lockout rate limiting, self-healing Argon2id protection, token lifecycle, multi-subdomain concurrency handling, host-only cookie/CORS/CSRF isolation, WebSocket ticket minting, email verification policy, secret rotation procedure, and Full Owner bootstrap implemented through Phase 2B.

---

## 1. Authentication API (`/api/v2/auth`)

All auth responses include `Cache-Control: no-store` and `Pragma: no-cache`, never return `passwordHash`, `confirmPassword`, raw Argon2id hashes, raw refresh tokens in JSON, or raw verification tokens, and log only `req.path` (never query strings).

| Method | Path | Rate Limits (Default) | Auth Required | Purpose |
|---|---|---|---|---|
| `POST` | `/api/v2/auth/register` | 10/hr per IP, 5/15m per (IP, contact), 15/5m per contact | Public (Trusted Origin if header present) | Open customer registration requiring `name`, `username`, `password`, `confirmPassword`, and at least one of `email` or `phoneNumber` (both allowed). Assigns `customer` role only; creates hashed email verification token only when `email` is provided; returns uniform `202` with consistent `emailDelivery` (`sent` / `unavailable` when email provided, `not_applicable` when phone-only) to prevent account enumeration. |
| `POST` | `/api/v2/auth/login` | 20/15m per IP, 8/15m per (IP, identifier), 40/3m per identifier | Public (Trusted Origin if header present) | Multi-identifier login (`{ identifier, password }`) accepting email, E.164 phone number, or username. Verifies Argon2id password (self-healing dummy verify for unknown/invalid identifiers), allows unverified phone and phone-only accounts, blocks `suspended`/`disabled`, creates session family, clamps `user_agent` to 512 chars, sets host-only `HttpOnly` refresh cookie, returns short-lived Bearer JWT. |
| `POST` | `/api/v2/auth/refresh` | 60/5m per IP | `HttpOnly` Refresh Cookie + Strict Trusted Origin | Rotates refresh token inside a PostgreSQL `FOR UPDATE` transaction; supports short encrypted Redis grace window (`10s`) for simultaneous multi-subdomain refreshes while revoking the entire session family on post-grace, ancestor, or revoked-token replay (emitting post-commit `pg_notify` + Redis Pub/Sub user revocation). |
| `POST` | `/api/v2/auth/logout` | 30/5m per IP | Cookie and/or Bearer Token + Trusted Origin if cookie present | Revokes active session by refresh cookie hash (persisting session revocation and disconnecting active WebSockets across replicas via `pg_notify` + Redis Pub/Sub even on cookie-only logout); if cookie is missing/stale/invalid and a valid Bearer token is present, falls back to revoking `accessClaims.sid` scoped strictly to `accessClaims.sub`; clears refresh cookie. |
| `POST` | `/api/v2/auth/verify-email` | 15/15m per IP | Public | Verifies a single-use, expiring verification token (keyed HMAC lookup with rotation fallback) for accounts with a non-null email, marks `email_verified = true`, invalidates other unused tokens. |
| `POST` | `/api/v2/auth/resend-verification` | 10/hr per IP, 5/15m per (IP, email), 15/5m per email | Public | Replaces unused tokens for active unverified email accounts; never creates tokens for phone-only accounts; returns identical `202` and `emailDelivery` shape for unverified, already-verified, phone-only, and nonexistent emails. |
| `GET` | `/api/v2/auth/me` | 120/1m per IP | `Authorization: Bearer <accessToken>` | Verifies JWT, checks active unrevoked session in PostgreSQL, checks `account_status === 'active'`, returns safe `AuthenticatedUser` (including `name`, `username`, nullable `email`, nullable `phoneNumber`, `emailVerified`, `phoneVerified`). |
| `POST` | `/api/v2/auth/ws-ticket` | Fail-closed: 30/60s per IP, 20/60s per user | `Authorization: Bearer <accessToken>` + Trusted `Origin` | Mints a single-use `30s` Origin-bound opaque WebSocket handshake ticket stored in fail-closed Redis (`GETDEL` / Lua fallback via `ws-ticket-hmac`), audited as `auth.ws_ticket_issued`. Returns `503 WS_TICKET_STORE_UNAVAILABLE` or `503 RATE_LIMITER_UNAVAILABLE` if security Redis is unavailable. |

---

## 2. Registration & Multi-Identifier Login Contracts (Phase 2A.1)

### Registration (`POST /api/v2/auth/register`)

> **Confirmed Contact Rule:** At least one of email address or phone number is required. Both may be provided.

**Request Body:**
```json
{
  "name": "Alice Example",
  "username": "alice_dev",
  "email": "alice@example.com",
  "phoneNumber": "+923001234567",
  "password": "StrongPassword#2026",
  "confirmPassword": "StrongPassword#2026"
}
```
*(Either `email` or `phoneNumber` may be omitted, `null`, or empty, provided the other is supplied and valid. Both may be provided together.)*

**Server-Side Rules:**
- **`name`** *(required)*: Trimmed, internal whitespace collapsed, 2–100 characters, ASCII control characters rejected.
- **`username`** *(required)*: Normalized via `trim().toLowerCase()`, 3–32 characters, **must start with an ASCII letter `[a-z]`**, end with `[a-z0-9]`, allow only `[a-z0-9._-]`, disallow consecutive punctuation (`..`, `__`, `--`, `._`, etc.) and `@`, unique case-insensitively (`lower(username)`).
- **`email`** *(optional; required if `phoneNumber` is omitted)*: When supplied, strictly validated (never silently ignored), normalized via `trim().toLowerCase()`, max 254 characters, unique case-insensitively (`lower(email)`). Stored as `NULL` for phone-only registrations.
- **`phoneNumber`** *(optional; required if `email` is omitted)*: When supplied, strictly validated (never silently ignored) and normalized to **E.164** (`+[1-9]\d{6,14}`). Strips formatting characters (`spaces`, `-`, `(`, `)`, `.`) and converts a leading `00` international prefix to `+`. Ambiguous local numbers starting with a single `0` are rejected with HTTP `400`. Unique on exact normalized E.164 value. Stored as `NULL` for email-only registrations.
- **Missing Both Contacts:** If both `email` and `phoneNumber` are missing, `null`, or blank, registration is rejected with `400 MISSING_CONTACT_METHOD`.
- **`password` & `confirmPassword`** *(both required)*: `password` must be 10–128 characters. `password === confirmPassword` is enforced server-side (mismatch returns `400 PASSWORD_MISMATCH`). `confirmPassword` is **never** persisted, returned, included in audit metadata, or emitted in logs (explicitly redacted in `@haxtanx/logger`).
- **Duplicate Identity Handling (Anti-Enumeration):** If any supplied `email`, `username`, or `phoneNumber` already belongs to an existing account (either on pre-check or PostgreSQL unique violation `23505`), the server runs a dummy Argon2id verification and returns the exact same HTTP `202` payload and `emailDelivery` result as a brand-new registration with the same contact shape (`sent` / `unavailable` when email was provided, `not_applicable` when phone-only), without disclosing which field collided.
- **Verification Defaults:**
  - When `email` is provided: creates a single-use hashed email verification token and invokes `EmailDeliveryService.sendVerificationEmail`; `emailVerified: false`, `phoneVerified: false`.
  - When no `email` is provided (phone-only): **no** email verification token is created, **no** email is sent, `emailVerified` remains `false`, `phoneVerified` remains `false`, and `emailDelivery` returns `{ status: "not_applicable", provider: "none", message: "No email address was provided. No verification email was sent." }`.

### Login (`POST /api/v2/auth/login`)

**Request Body:**
```json
{
  "identifier": "alice@example.com | alice_dev | +923001234567",
  "password": "StrongPassword#2026"
}
```

**Unambiguous Identifier Classification:**
Because emails always contain `@`, usernames must start with an ASCII letter `[a-z]` and cannot contain `@`, and international E.164 phone numbers start with `+` or digits (or `(`), every login identifier classifies unambiguously:
1. Contains `@` → validated and normalized as **email** (`trim().toLowerCase()`) → queries `lower(users.email)`.
2. Starts with `+`, digit, or `(` → normalized to strict **E.164 phone** → queries `users.phone_number`.
3. Otherwise → validated and normalized as **username** (`trim().toLowerCase()`) → queries `lower(users.username)`.

- **Unrecognized / Unknown Identifiers:** If the identifier fails classification or matches no user, the server runs `verifyDummy(password)` to equalize timing and returns generic `401 INVALID_CREDENTIALS` (`"Invalid credentials"`), identical to a wrong-password failure.
- **Phone Verification Policy:** Phone verification is **not** required for login or account activation. No SMS, OTP, social, magic-link, or guest login flows exist.
- **Legacy Account Compatibility:** Pre-Phase-2A.1 rows with `NULL` `name`, `username`, or `phone_number` continue to log in by email seamlessly and return `null` for unpopulated optional fields in `AuthenticatedUser`.

---

## 3. Anti-Lockout Rate Limiting & Self-Healing Argon2id Protection

### Redis-Backed Atomic Rate Limiting (Anti-Lockout Ordering)
- All 7 `/api/v2/auth/*` endpoints enforce Redis-backed fixed-window rate limits using a single atomic Lua script (`INCR` + `PEXPIRE` + `PTTL`) shared across all API instances so counters and expirations never drift.
- **Ordered Short-Circuit Evaluation:** Rules execute strictly in order and stop immediately on rejection:
  1. **Per-IP** (`login:ip`, default `20 / 15m`): stops high-volume single-source credential stuffing.
  2. **Per-(IP, normalized identifier)** (`login:ip_identifier`, default `8 / 15m`): blocks a single attacker IP (or small group of IPs) targeting a victim's email, username, or phone number **before** incrementing the global identifier bucket — preventing attackers from locking out a legitimate user on their own IP.
  3. **Short-Window Bounded Global Identifier Guard** (`login:identifier`, default `40 / 3m`, window strictly capped at `<= 600s` in `@haxtanx/config`): protects against large distributed botnet floods while guaranteeing automatic recovery within minutes and **never** causing permanent lockout.
- The same short-circuit ordering (`ip` → `ip_email` → short-window `email`) applies to `POST /register` (`10/hr`, `5/15m`, `15/5m`) and `POST /resend-verification` (`10/hr`, `5/15m`, `15/5m`).
- **PII-Safe Redis Keys:** Client IPs and normalized login identifiers (email, username, or E.164 phone) are SHA-256 hashed before forming Redis keys.
- **Exceeding Limits:** Returns HTTP `429 RATE_LIMITED` with `Retry-After`, `RateLimit-Limit`, `RateLimit-Remaining`, and `RateLimit-Reset` headers.
- **Redis Failure Modes (`AUTH_RATE_LIMIT_FAILURE_MODE`):**
  - `fallback` (default): logs a structured warning and enforces bounded per-process memory limits (capped at 10,000 keys with expired/oldest eviction) so auth never fails open to unlimited requests.
  - `fail_closed`: rejects auth requests with HTTP `503 RATE_LIMITER_UNAVAILABLE` + `Retry-After` until Redis recovers.

### Bounded Concurrent Argon2id & Self-Healing Dummy Hash
- **Parameters:** `memoryCost = 65536` (64 MiB), `timeCost = 3`, `parallelism = 4` (staging/production enforce `memoryCost >= 19456`).
- **Concurrency Semaphore:** `ARGON2_MAX_CONCURRENCY` (default `4`, queue cap `maxConcurrency * 4`) bounds simultaneous Argon2id hash/verify/dummy operations so burst traffic cannot OOM the VM. Excess bursts fail fast with HTTP `503 AUTH_OVERLOADED` + `Retry-After`.
- **Self-Healing Dummy Hash Initialization (Phase 2A.1 Fix):**
  - Lazy dummy hash generation shares a single in-flight initialization promise across concurrent callers (`dummyHashInitPromise`) and caches the resolved hash (`dummyHash`) only after success.
  - If initialization fails transiently (e.g., semaphore overload `503 AUTH_OVERLOADED` or temporary native/memory error), the cached promise is immediately cleared so subsequent requests automatically retry and recover without restarting the process.
  - Unexpected internal errors are wrapped in a safe generic `503 AUTH_TEMPORARILY_UNAVAILABLE` error so native error details never leak to clients.
- **No V1 password reuse:** V1 unsalted SHA-256 hashes and hardcoded credentials are never imported or accepted.

---

## 4. Access Tokens, Refresh Rotation & Multi-Subdomain Concurrency

### Separate Cryptographic Secrets & Zero-Downtime Rotation
- **`ACCESS_TOKEN_SECRET`** signs short-lived `HS256` JWTs (`iss = "haxtanx-api"`, `aud = "haxtanx-clients"`, protected header `kid = ACCESS_TOKEN_KID`).
- **`TOKEN_HASH_SECRET`** (required, validated distinct from `ACCESS_TOKEN_SECRET`) derives domain-separated HKDF-SHA-256 keys exclusively for:
  - Refresh token HMAC-SHA-256 digests (`info: "refresh-token-hmac"`)
  - Email verification token HMAC-SHA-256 digests (`info: "email-verification-hmac"`)
  - AES-256-GCM authenticated encryption keys for the short-lived refresh grace cache (`info: "refresh-grace-cache-aead"`)
- **Zero-Downtime Key Rotation Procedure:**
  1. Generate a new 48-byte base64 secret (`openssl rand -base64 48`).
  2. Move the current `ACCESS_TOKEN_SECRET` → `ACCESS_TOKEN_SECRET_PREVIOUS`, set the new `ACCESS_TOKEN_SECRET`, and bump `ACCESS_TOKEN_KID` (e.g., `v1` → `v2`). Deploy/restart API. After `ACCESS_TOKEN_TTL` (15m) elapses, remove `ACCESS_TOKEN_SECRET_PREVIOUS`.
  3. To rotate `TOKEN_HASH_SECRET`: move current `TOKEN_HASH_SECRET` → `TOKEN_HASH_SECRET_PREVIOUS` and set the new `TOKEN_HASH_SECRET`. Active refresh cookies and pending verification tokens remain seamlessly verifiable via dual-key candidate lookup (`inArray`), and every refresh re-hashes the replacement session under the new key. After `REFRESH_TOKEN_TTL` (14d) elapses, remove `TOKEN_HASH_SECRET_PREVIOUS`.

### Keyed HMAC-SHA-256 Database Lookup
- Opaque tokens are 256-bit CSPRNG values (`crypto.randomBytes(32).toString('base64url')`).
- Database lookup hashes the incoming opaque token with the server-side HKDF-derived HMAC-SHA-256 key(s) and queries PostgreSQL's unique B-tree index (`auth_sessions_refresh_token_hash_unique_idx` / `email_verification_tokens_token_hash_unique_idx`). Raw opaque tokens are never persisted in PostgreSQL.

### Multi-Subdomain Concurrent Refresh Grace Window
Because `billing.haxtanx.com` and `panel.haxtanx.com` share the same host-only refresh cookie on `api.haxtanx.com`, two browser tabs may trigger `POST /api/v2/auth/refresh` simultaneously using the same token `T0`:
1. Request 1 locks `T0` in PostgreSQL (`SELECT ... FOR UPDATE`), inserts successor `T1`, marks `T0` as `revoked_reason = 'rotated'` with `replaced_by_session_id = T1.id`, and — while still holding the row lock — stores `T1` in Redis encrypted with **AES-256-GCM** (random 12-byte IV, AAD bound to `previousTokenHash:familyId`, strict TTL `REFRESH_CONCURRENCY_GRACE_SECONDS`, default `10s`, max `30s`).
2. Request 2 acquires `FOR UPDATE` on `T0`, sees `revoked_reason = 'rotated'` within `REFRESH_CONCURRENCY_GRACE_SECONDS` **and** confirms `T1` is still the active, unrevoked, unrotated head of the family, decrypts the authenticated grace entry from Redis, and returns `T1` + a fresh access token.
3. **Full Replay/Theft Detection Remains Enforced:**
   - Replaying `T0` **after** the grace window (`> 10s`) immediately revokes the entire session family (`401 REFRESH_TOKEN_REUSED`).
   - Replaying an ancestor token `T0` **even inside 10s** after `T1` has already rotated to `T2` immediately revokes the entire session family.
   - Replaying any logged-out or revoked token, or hitting a missing/tampered grace entry, immediately revokes the entire session family.
   - Raw refresh tokens are never stored in plaintext in PostgreSQL or Redis.

---

## 5. Host-Only Cookie, Route-Scoped CORS, CSRF & `TRUST_PROXY`

### Host-Only Refresh Cookie (`api.haxtanx.com`)
- Leave `AUTH_COOKIE_DOMAIN` **empty** in both local development and production (`staging`/`production`).
- Leaving `Domain` omitted sets a strict **host-only cookie** bound exclusively to `api.haxtanx.com`.
- Both `https://billing.haxtanx.com` and `https://panel.haxtanx.com` send `credentials: 'include'` requests to `https://api.haxtanx.com`, so the browser delivers the host-only cookie to `api.haxtanx.com` while **never** exposing it to unrelated sibling subdomains.
- `AUTH_COOKIE_SECURE` auto-defaults to `true` in both `staging` and `production` and cannot be disabled (`false` fails startup validation in both environments). Clearing the cookie on logout/revocation sends identical attributes (`HttpOnly`, `Secure`, `SameSite`, `Path=/api/v2/auth`, optional `Domain`).

### Route-Scoped CORS Isolation & CSRF Protection
- **`/api/v2/auth/*`** uses a dedicated CORS middleware restricted strictly to `AUTH_ALLOWED_ORIGINS` with `credentials: true`.
- **Non-auth routes** use a separate CORS middleware allowing `CORS_ORIGINS` with `credentials: false`. Broadening `CORS_ORIGINS` can never widen credentialed authentication origins.
- In `staging` and `production`, `AUTH_ALLOWED_ORIGINS` must be explicitly set using `https://` origins (no silent fallback to `CORS_ORIGINS`, no wildcards).
- `requireTrustedOrigin` validates `Origin` (falling back to `Referer` origin) against `AUTH_ALLOWED_ORIGINS` on cookie-authenticated routes and rejects `Sec-Fetch-Site: cross-site`.

### Strict `TRUST_PROXY` Hop Validation
- `@haxtanx/config` accepts ONLY `"false"` or an explicit integer proxy hop count `"0"` through `"5"`.
- `"true"` and arbitrary strings are rejected at startup so attackers cannot spoof `X-Forwarded-For` to bypass per-IP rate limits or falsify audit logs.

---

## 6. Email Verification Policy & Delivery Interface

- **Current Phase 2A / 2A.1 / 2B Login & Account Policy:** Active accounts may register, log in (via email, username, or phone), refresh sessions, call `GET /api/v2/auth/me`, mint WS tickets, and manage their own bots/subscriptions (`customer` role, including phone-only registrations where `email === null`) without mandatory email or phone verification while transactional email/SMS verification workflows remain unconfigured (`EMAIL_PROVIDER=none`).
- **Phone Verification Policy:** `phone_verified` and `phone_verified_at` exist in the database as future-ready fields (`false` / `null` by default). Phone verification is **not** required to use the account and no SMS/OTP flow is active.
- **Future Phase 2C+ Sensitive Capability Policy:** Once transactional email delivery, billing/checkout, subscriptions, WhatsApp session pairing, and payouts are implemented in Phase 2C+, stricter contact verification policies for email-registered accounts may be enforced alongside phone-only protections.
- **Anti-Enumeration Guarantee:** `EmailDeliveryService.getPublicDeliveryResult()` ensures `POST /register` (when email is supplied) and `POST /resend-verification` return identical HTTP status (`202`), message, and `emailDelivery` status (`unavailable` when `EMAIL_PROVIDER=none`, or `sent` when a real provider is active) for new, duplicate, unverified, already-verified, phone-only, and nonexistent accounts. Phone-only registrations consistently return `emailDelivery.status = "not_applicable"` for both new and duplicate requests without generating any email verification tokens.

---

## 7. Initial Full Owner Bootstrap Procedure

The planned primary platform owner WhatsApp identity is `923294288735@s.whatsapp`.

**Security invariants:**
- Never hardcoded as an authentication or authorization backdoor.
- Public `POST /api/v2/auth/register` assigns only `customer`.
- Serialized inside PostgreSQL via `pg_advisory_xact_lock(hashtext('haxtanx:bootstrap_full_owner'))` and `SELECT ... FOR UPDATE` on the `full_owner` role row so two concurrent executions cannot assign two owners.
- Inserts a new `user_roles` row backed by the partial unique index `user_roles_active_user_role_unique_idx (user_id, role_id) WHERE revoked_at IS NULL`, preserving any historical revoked role rows intact.
- Records an immutable `audit_logs` entry (`action: "rbac.full_owner_bootstrapped"`) with `whatsappIdentityVerified: false` pending future WhatsApp worker verification.

```bash
cd haxtanx-project
pnpm owner:bootstrap -- \
  --email owner@your-domain.com \
  --confirm-bootstrap \
  --pending-whatsapp-identity 923294288735@s.whatsapp
```
