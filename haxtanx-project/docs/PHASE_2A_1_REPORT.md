# Haxtanx V2 — Phase 2A.1 Report
## Authentication Identity Update & Final Security Fixes

**Scope:** Phase 2A.1 only inside `haxtanx-project/`.  
**Preserved Boundaries:** All V1 files remain untouched. Migrations `0000`, `0001`, and `0002` were preserved without modification. Phase 2B (RBAC enforcement, Full Owner workflows), frontend login/registration pages, billing/payments, and WhatsApp/Baileys integration were intentionally excluded.

---

## 1. New User Identity Fields

Added to `users` (`packages/database/src/schema/users.ts`) via migration `0003_phase_2a_1_user_identity.sql`:
- `name` (`text`, nullable for legacy compatibility, required on all new registrations)
- `username` (`text`, nullable for legacy compatibility, required on all new registrations)
- `phone_number` (`text`, nullable for legacy compatibility, required on all new registrations)
- `phone_verified` (`boolean`, `NOT NULL`, default `false`)
- `phone_verified_at` (`timestamptz`, nullable)

Projected into `AuthenticatedUser` (`@haxtanx/shared`) and returned on `/api/v2/auth/login`, `/api/v2/auth/refresh`, `/api/v2/auth/verify-email`, and `/api/v2/auth/me` (never including `passwordHash` or `confirmPassword`).

---

## 2. Identifier Normalization & Disambiguation Rules

Centralized in `packages/shared/src/validation.ts`:
- **Full Name (`normalizeName` / `fullNameSchema`):** Trimmed, consecutive whitespace collapsed to a single space, 2–100 characters, ASCII control characters rejected.
- **Email (`normalizeEmail` / `emailSchema`):** Trimmed and lowercased (`trim().toLowerCase()`), valid email syntax, max 254 characters.
- **Username (`normalizeUsername` / `usernameSchema`):** Trimmed and lowercased, 3–32 characters, **must start with an ASCII letter `[a-z]`**, end with `[a-z0-9]`, allow only `[a-z0-9._-]`, disallow consecutive punctuation (`..`, `__`, `--`, `._`, etc.) and `@`.
- **Phone Number (`normalizePhoneE164` / `phoneNumberSchema`):** Strips visual separators (spaces, `-`, `(`, `)`, `.`), converts leading `00` international dial prefix to `+`, requires strict **E.164** (`+[1-9]\d{6,14}`), and rejects ambiguous local numbers starting with a single `0`.
- **Disambiguation (`parseLoginIdentifier`):**
  - Contains `@` → `email`
  - Starts with `+`, digit, or `(` → `phone` (strict E.164)
  - Otherwise → `username` (must start with ASCII letter)
  Because the three syntax spaces are disjoint, an email, phone number, and username can never collide or be misclassified.

---

## 3. Username Uniqueness & Phone Verification Policy

- **Username Uniqueness:** Enforced case-insensitively in PostgreSQL via partial unique index `users_username_lower_unique_idx ON users (lower(username)) WHERE username IS NOT NULL`, plus application-level normalization and duplicate-identity suppression.
- **Phone Uniqueness:** Enforced on normalized E.164 via partial unique index `users_phone_number_unique_idx ON users (phone_number) WHERE phone_number IS NOT NULL`.
- **Phone Verification Policy:** Phone verification is **not mandatory**. Accounts register with `phoneVerified: false` and `phoneVerifiedAt: null`, and users can log in with email, username, or phone while `phoneVerified === false`. No SMS, OTP, social, magic-link, or guest login flows were implemented.

---

## 4. Updated Registration & Login Formats

### `POST /api/v2/auth/register`
- **Request:** `{ name, email, phoneNumber, username, password, confirmPassword }`
- **Validation:** All 6 fields required; `password === confirmPassword` enforced server-side (`400 PASSWORD_MISMATCH` on mismatch); `confirmPassword` is never persisted, returned, stored in audit logs, or logged (`@haxtanx/logger` redacts `confirmPassword` and `*.confirmPassword`).
- **Response:** Uniform `202 Accepted` with provider-consistent `emailDelivery` for both newly created accounts and duplicate email/username/phone submissions (runs dummy Argon2id verify on duplicates so no field existence is disclosed).

### `POST /api/v2/auth/login`
- **Request:** `{ identifier, password }` where `identifier` is email, E.164 phone number, or username.
- **Response:**
  - Valid active account → `200 OK` with `{ accessToken, accessTokenExpiresInSeconds, user }` + host-only `HttpOnly` refresh cookie.
  - Unknown identifier, invalid identifier syntax, or wrong password → dummy Argon2id verify when no user matches, returning identical `401 INVALID_CREDENTIALS` (`"Invalid credentials"`).
  - Suspended/disabled account → `403`.

---

## 5. Anti-Lockout Rate-Limiting Policy

Updated in `packages/config/src/index.ts`, `apps/backend/api/src/auth/rateLimiter.ts`, and `.env.example`:
- **Ordered Short-Circuit Evaluation:** On `POST /login`, middleware evaluates:
  1. `login:ip` (`20 / 900s`)
  2. `login:ip_identifier` (`8 / 900s`) — keyed by hashed `(trusted IP, normalized identifier)`
  3. `login:identifier` (`40 / 180s`, window hard-capped at `<= 600s` in config validation)
- Because execution short-circuits on the first exceeded rule, a single attacker IP (or small cluster of attacker IPs) is blocked at `login:ip_identifier` and **cannot** exhaust the global `login:identifier` bucket or lock out a legitimate user connecting from another IP.
- If a genuine distributed burst across many IPs triggers `login:identifier`, HTTP `429 RATE_LIMITED` + `Retry-After` is returned and automatically expires after the short window (default 3 minutes; never permanent lockout).
- Same short-circuit layering (`ip` → `ip_email` → short-window `email`) applied to `POST /register` (`10/3600s`, `5/900s`, `15/300s`) and `POST /resend-verification` (`10/3600s`, `5/900s`, `15/300s`).
- Preserves atomic Redis Lua counters (`INCR` + `PEXPIRE` + `PTTL`), multi-instance sharing via Redis, strict `TRUST_PROXY` validation, and configurable Redis outage handling (`fallback` bounded memory vs `fail_closed` HTTP `503`).

---

## 6. Self-Healing Argon2id Dummy Hash Fix

Fixed in `apps/backend/api/src/auth/password.ts`:
- Replaced the permanently-cached failed promise with separated `dummyHash: string | null` and `dummyHashInitPromise: Promise<string> | null`.
- Concurrent callers arriving during initialization share a single in-flight promise (computing the dummy hash once).
- If dummy hash initialization fails (for example due to semaphore saturation `503 AUTH_OVERLOADED` or a transient native error), `dummyHashInitPromise` is cleared inside `.finally(...)` and `dummyHash` stays `null`, so subsequent requests automatically retry and recover.
- `AuthError` (`503 AUTH_OVERLOADED`) propagates cleanly with `Retry-After`; unexpected internal failures are wrapped in a safe generic `503 AUTH_TEMPORARILY_UNAVAILABLE` error with zero internal error leakage.

---

## 7. Database Migration Strategy (`0003_phase_2a_1_user_identity.sql`)

Generated via `pnpm db:generate --name=phase_2a_1_user_identity`:
- Adds `name`, `username`, `phone_number` (nullable), `phone_verified` (`boolean NOT NULL DEFAULT false`), and `phone_verified_at` (`timestamptz`).
- Creates partial unique indexes `users_username_lower_unique_idx` (`WHERE username IS NOT NULL`) and `users_phone_number_unique_idx` (`WHERE phone_number IS NOT NULL`).
- **Pre-existing row safety:** Existing Phase 2A rows (such as test accounts or a pre-bootstrapped Full Owner) migrate cleanly with zero downtime and zero synthetic placeholder collisions, and remain able to log in by email. All new registrations strictly require `name`, `username`, and `phoneNumber`. A future post-backfill migration can tighten those columns to `NOT NULL` once all legacy rows are populated.
- Migrations `0000`, `0001`, and `0002` remain completely untouched.

---

## 8. Executed Unit Tests vs. Pending Live Integration Tests

### Executed & Passed (Sandbox)
- `pnpm build` — all workspace packages, API, Bot Worker, Billing Portal, and Bot Panel compiled cleanly.
- `pnpm typecheck` — zero TypeScript errors across all workspaces.
- `pnpm lint` — zero ESLint errors or warnings.
- `pnpm audit --audit-level=moderate` — `No known vulnerabilities found`.
- `pnpm test` — **9 test files, 45 unit tests passed**:
  - `packages/shared/src/__tests__/validation.test.ts` (7 tests): name, username, E.164 phone normalization, disambiguation, rate-limit identifier normalization, password bounds.
  - `packages/config/src/__tests__/env.test.ts` (5 tests): API/worker/DB/Redis config validation, secret separation, `TRUST_PROXY`, cookie/CORS invariants, Phase 2A.1 rate-limit defaults and `<= 600s` global window bound.
  - `packages/logger/src/__tests__/logger.test.ts` (2 tests): JSON formatting & secret redaction.
  - `packages/database/src/__tests__/schema.test.ts` (4 tests): tables, role constants, and sequential migrations `0000`, `0001`, `0002`, and `0003_phase_2a_1_user_identity.sql`.
  - `apps/backend/api/src/__tests__/password.test.ts` (7 tests): Argon2id hashing/verification, length bounds, bounded concurrency (`503 AUTH_OVERLOADED`), dummy hash transient failure recovery, single shared in-flight init promise across concurrent callers, safe error wrapping with no internal leakage, and permanent hash caching after success.
  - `apps/backend/api/src/__tests__/tokens.test.ts` (3 tests): JWT signing/verification, `kid` key rotation, HKDF-HMAC dual-key rotation, AES-256-GCM grace cipher.
  - `apps/backend/api/src/__tests__/auth.test.ts` (12 tests): 6-field registration validation & normalization, password mismatch, `confirmPassword` non-storage & redaction, duplicate email/username/phone anti-enumeration, login by email/username/E.164 phone, unverified phone login, legacy pre-2A.1 user login, generic `401`, anti-lockout across single & multiple attacker IPs, short-window distributed expiry recovery, shared multi-instance rate-limit store across 2 HTTP servers, Redis `fallback`/`fail_closed`, refresh grace & replay detection, logout `sid` fallback, route-scoped CORS, key rotation, email verification lifecycle.
  - `apps/backend/api/src/__tests__/health.test.ts` (3 tests) & `apps/backend/bot-worker/src/__tests__/lifecycle.test.ts` (2 tests).

### Pending Live PostgreSQL & Redis Integration Verification
- Docker, PostgreSQL 16, and Redis 7 are **not installed** in this sandbox environment.
- Therefore, the following remain **pending** execution on your local Docker host:
  1. Running `pnpm docker:up && pnpm db:migrate` to apply `0000`–`0003` against a live PostgreSQL 16 database.
  2. Live PostgreSQL integration checks: `users_username_lower_unique_idx` and `users_phone_number_unique_idx` unique-violation handling under concurrent registrations, `FOR UPDATE` refresh locking, and `pg_advisory_xact_lock` owner bootstrap.
  3. Live Redis integration checks: executing `REDIS_ATOMIC_RATE_LIMIT_LUA` (`eval`) and `RedisRefreshGraceStore` against a real Redis 7 instance across multiple API processes.

---

## 9. Remaining Risks & Limitations

1. **Live DB/Redis Runtime Verification Pending:** Must be verified on a Docker-enabled host via `pnpm docker:up && pnpm db:migrate` before deploying to staging/production.
2. **Staged `NOT NULL` Enforcement:** `name`, `username`, and `phone_number` remain nullable at the SQL column level for pre-2A.1 row compatibility; tighten to `NOT NULL` in a future migration after backfilling any pre-2A.1 rows.
3. **Email Provider Not Configured Yet:** `EMAIL_PROVIDER=none` remains the safe default until SMTP/Resend/Postmark credentials are configured.
4. **Email Verification Gating Deferred to Phase 2B:** Active unverified accounts can log in and call `/me`; sensitive actions (billing, bot provisioning, admin/owner routes) must enforce `emailVerified === true` in Phase 2B RBAC middleware.
