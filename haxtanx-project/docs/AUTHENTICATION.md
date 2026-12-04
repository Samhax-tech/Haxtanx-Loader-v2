# Haxtanx V2 — Authentication Architecture & Security Guide (Phase 2A)

This document defines the authentication architecture, rate limiting, token lifecycle, multi-subdomain concurrency handling, host-only cookie/CORS/CSRF isolation, email verification policy, secret rotation procedure, and Full Owner bootstrap implemented in Phase 2A (including all 13 security remediation controls).

---

## 1. Authentication API (`/api/v2/auth`)

All auth responses include `Cache-Control: no-store` and `Pragma: no-cache`, never return `passwordHash`, raw Argon2id hashes, raw refresh tokens in JSON, or raw verification tokens, and log only `req.path` (never query strings).

| Method | Path | Rate Limits (Default) | Auth Required | Purpose |
|---|---|---|---|---|
| `POST` | `/api/v2/auth/register` | 10/hr per IP, 5/hr per email | Public (Trusted Origin if header present) | Open customer registration. Assigns `customer` role only, creates hashed verification token, returns uniform `202` with provider-consistent `emailDelivery` to prevent account enumeration. |
| `POST` | `/api/v2/auth/login` | 20/15m per IP, 8/15m per (IP, email), 30/15m per email | Public (Trusted Origin if header present) | Verifies Argon2id password (dummy verify for missing email), blocks `suspended`/`disabled`, creates session family, clamps `user_agent` to 512 chars, sets host-only `HttpOnly` refresh cookie, returns short-lived Bearer JWT. |
| `POST` | `/api/v2/auth/refresh` | 60/5m per IP | `HttpOnly` Refresh Cookie + Strict Trusted Origin | Rotates refresh token inside a PostgreSQL `FOR UPDATE` transaction; supports short encrypted Redis grace window (`10s`) for simultaneous multi-subdomain refreshes while revoking the entire session family on post-grace, ancestor, or revoked-token replay. |
| `POST` | `/api/v2/auth/logout` | 30/5m per IP | Cookie and/or Bearer Token + Trusted Origin if cookie present | Revokes active session by refresh cookie hash; if cookie is missing/stale/invalid and a valid Bearer token is present, falls back to revoking `accessClaims.sid` scoped strictly to `accessClaims.sub`; clears refresh cookie. |
| `POST` | `/api/v2/auth/verify-email` | 15/15m per IP | Public | Verifies a single-use, expiring verification token (keyed HMAC lookup with rotation fallback), marks `email_verified = true`, invalidates other unused tokens. |
| `POST` | `/api/v2/auth/resend-verification` | 10/hr per IP, 5/hr per email | Public | Replaces unused tokens for active unverified accounts; returns identical `202` and `emailDelivery` shape for unverified, already-verified, and nonexistent emails. |
| `GET` | `/api/v2/auth/me` | 120/1m per IP | `Authorization: Bearer <accessToken>` | Verifies JWT, checks active unrevoked session in PostgreSQL, checks `account_status === 'active'`, returns safe `AuthenticatedUser`. |

---

## 2. Rate Limiting & Argon2id Concurrency Protection

### Redis-Backed Atomic Rate Limiting
- All 7 `/api/v2/auth/*` endpoints enforce Redis-backed fixed-window rate limits using a single atomic Lua script (`INCR` + `PEXPIRE` + `PTTL`) so counters and expirations never drift.
- **Anti-Lockout Design:** `POST /login` layers three independent buckets:
  1. **Per-IP** (`20 / 15m`): stops credential-stuffing sources quickly.
  2. **Per-(IP, normalized email)** (`8 / 15m`): blocks a single attacker targeting a victim's email without locking out the legitimate user from their own IP.
  3. **Per-normalized-email** (`30 / 15m`): short auto-expiring ceiling against distributed credential stuffing — **never** causes a permanent lockout.
- **PII-Safe Redis Keys:** Normalized emails and client IPs are SHA-256 hashed before forming Redis keys.
- **Exceeding Limits:** Returns HTTP `429 RATE_LIMITED` with `Retry-After`, `RateLimit-Limit`, `RateLimit-Remaining`, and `RateLimit-Reset` headers.
- **Redis Failure Modes (`AUTH_RATE_LIMIT_FAILURE_MODE`):**
  - `fallback` (default): logs a structured warning and enforces bounded per-process memory limits (capped at 10,000 keys with expired/oldest eviction) so auth never fails open to unlimited requests.
  - `fail_closed`: rejects auth requests with HTTP `503 RATE_LIMITER_UNAVAILABLE` + `Retry-After` until Redis recovers.

### Bounded Concurrent Argon2id
- **Parameters:** `memoryCost = 65536` (64 MiB), `timeCost = 3`, `parallelism = 4` (staging/production enforce `memoryCost >= 19456`).
- **Concurrency Semaphore:** `ARGON2_MAX_CONCURRENCY` (default `4`, queue cap `maxConcurrency * 4`) bounds simultaneous Argon2id hash/verify/dummy operations so burst traffic cannot OOM the Oracle Cloud VM. Excess bursts fail fast with HTTP `503 AUTH_OVERLOADED` + `Retry-After`.
- **No V1 password reuse:** V1 unsalted SHA-256 hashes and hardcoded credentials are never imported or accepted.

---

## 3. Access Tokens, Refresh Rotation & Multi-Subdomain Concurrency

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

## 4. Host-Only Cookie, Route-Scoped CORS, CSRF & `TRUST_PROXY`

### Host-Only Refresh Cookie (`api.haxtanx.com`)
- Leave `AUTH_COOKIE_DOMAIN` **empty** in both local development and production (`staging`/`production`).
- Leaving `Domain` omitted sets a strict **host-only cookie** bound exclusively to `api.haxtanx.com`.
- Both `https://billing.haxtanx.com` and `https://panel.haxtanx.com` send `credentials: 'include'` requests to `https://api.haxtanx.com`, so the browser delivers the host-only cookie to `api.haxtanx.com` while **never** exposing it to unrelated sibling subdomains.
- `AUTH_COOKIE_SECURE` auto-defaults to `true` in both `staging` and `production` and cannot be disabled (`false` fails startup validation in both environments). Clearing the cookie on logout/revocation sends identical attributes (`HttpOnly`, `Secure`, `SameSite`, `Path=/api/v2/auth`, optional `Domain`).

### Production Configuration Example (Oracle Cloud VM + Nginx)
```env
NODE_ENV=production
TRUST_PROXY=1
ACCESS_TOKEN_SECRET=<openssl rand -base64 48>
ACCESS_TOKEN_KID=v1
TOKEN_HASH_SECRET=<openssl rand -base64 48 (different value!)>
AUTH_COOKIE_NAME=haxtanx_refresh
AUTH_COOKIE_DOMAIN=
AUTH_COOKIE_SECURE=
AUTH_COOKIE_SAME_SITE=lax
CORS_ORIGINS=https://billing.haxtanx.com,https://panel.haxtanx.com
AUTH_ALLOWED_ORIGINS=https://billing.haxtanx.com,https://panel.haxtanx.com
```

### Route-Scoped CORS Isolation & CSRF Protection
- **`/api/v2/auth/*`** uses a dedicated CORS middleware restricted strictly to `AUTH_ALLOWED_ORIGINS` with `credentials: true`.
- **Non-auth routes** use a separate CORS middleware allowing `CORS_ORIGINS` with `credentials: false`. Broadening `CORS_ORIGINS` can never widen credentialed authentication origins.
- In `staging` and `production`, `AUTH_ALLOWED_ORIGINS` must be explicitly set using `https://` origins (no silent fallback to `CORS_ORIGINS`, no wildcards).
- `requireTrustedOrigin` validates `Origin` (falling back to `Referer` origin) against `AUTH_ALLOWED_ORIGINS` on cookie-authenticated routes and rejects `Sec-Fetch-Site: cross-site`.

### Strict `TRUST_PROXY` Hop Validation
- `@haxtanx/config` accepts ONLY `"false"` or an explicit integer proxy hop count `"0"` through `"5"`.
- `"true"` and arbitrary strings are rejected at startup so attackers cannot spoof `X-Forwarded-For` to bypass per-IP rate limits or falsify audit logs.
- **Oracle Cloud VM behind Nginx:** set `TRUST_PROXY=1` (and configure Nginx to overwrite/append `X-Forwarded-For` cleanly).
- **Cloudflare + Nginx:** set `TRUST_PROXY=2` only when Nginx restricts origin access to Cloudflare IPs.

---

## 5. Email Verification Policy & Delivery Interface

- **Current Phase 2A Login Policy:** Active accounts may register, log in, refresh sessions, and call `GET /api/v2/auth/me` before verifying their email so frontend apps can show an email-verification banner and resend button.
- **Phase 2B+ Enforcement Policy:** All sensitive platform capabilities — including **billing/checkout, subscriptions, bot creation/provisioning, WhatsApp session pairing, referral payouts, and administrative/Full Owner actions** — **MUST** require `emailVerified === true` (enforced via server-side RBAC/policy middleware in Phase 2B+).
- **Anti-Enumeration Guarantee:** `EmailDeliveryService.getPublicDeliveryResult()` ensures `POST /register` and `POST /resend-verification` return identical HTTP status (`202`), message, and `emailDelivery` status (`unavailable` when `EMAIL_PROVIDER=none`, or `sent` when a real provider is active) for new, duplicate, unverified, already-verified, and nonexistent emails.

---

## 6. Initial Full Owner Bootstrap Procedure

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
