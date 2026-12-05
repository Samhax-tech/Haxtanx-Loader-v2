# Haxtanx V2 — Phase 2A.1 Report
## Authentication Identity Update, Optional Email/Phone Correction & Final Security Fixes

**Scope:** Phase 2A.1 only inside `haxtanx-project/`.  
**Preserved Boundaries:** All V1 files remain untouched. Migrations `0000`, `0001`, `0002`, and `0003` were preserved without modification; optional-email support was added via new migration `0004_phase_2a_1_optional_email.sql`. Phase 2B (RBAC enforcement, Full Owner workflows), frontend login/registration pages, billing/payments, and WhatsApp/Baileys integration were intentionally excluded.

---

## 1. Final Registration Rule & User Identity Fields

> **Confirmed Registration Rule:** At least one of email address or phone number is required. Both may be provided.

Added to `users` (`packages/database/src/schema/users.ts`) via migrations `0003_phase_2a_1_user_identity.sql` and `0004_phase_2a_1_optional_email.sql`:
- `name` (`text`, nullable for pre-2A.1 row compatibility; **required** on all new registrations)
- `username` (`text`, nullable for pre-2A.1 row compatibility; **required** on all new registrations)
- `email` (`text`, nullable via migration `0004`; **optional** when `phone_number` is provided)
- `phone_number` (`text`, nullable; **optional** when `email` is provided)
- `phone_verified` (`boolean`, `NOT NULL`, default `false`)
- `phone_verified_at` (`timestamptz`, nullable)
- Database constraint `users_contact_required_check`: `CHECK (email IS NOT NULL OR phone_number IS NOT NULL)`

Projected into `AuthenticatedUser` (`@haxtanx/shared`, with `email: string | null` and `phoneNumber: string | null`) and returned on `/api/v2/auth/login`, `/api/v2/auth/refresh`, `/api/v2/auth/verify-email`, and `/api/v2/auth/me` (never including `passwordHash` or `confirmPassword`).

---

## 2. Identifier Normalization & Disambiguation Rules

Centralized in `packages/shared/src/validation.ts`:
- **Full Name (`normalizeName` / `fullNameSchema`):** Trimmed, consecutive whitespace collapsed to a single space, 2–100 characters, ASCII control characters rejected.
- **Email (`normalizeEmail` / `emailSchema`):** When provided, trimmed and lowercased (`trim().toLowerCase()`), valid email syntax, max 254 characters. Invalid supplied emails are rejected with `400 INVALID_EMAIL` (never silently ignored).
- **Username (`normalizeUsername` / `usernameSchema`):** Trimmed and lowercased, 3–32 characters, **must start with an ASCII letter `[a-z]`**, end with `[a-z0-9]`, allow only `[a-z0-9._-]`, disallow consecutive punctuation (`..`, `__`, `--`, `._`, etc.) and `@`.
- **Phone Number (`normalizePhoneE164` / `phoneNumberSchema`):** When provided, strips visual separators (spaces, `-`, `(`, `)`, `.`), converts leading `00` international dial prefix to `+`, requires strict **E.164** (`+[1-9]\d{6,14}`), and rejects ambiguous local numbers starting with a single `0` with `400 INVALID_PHONE_NUMBER` (never silently ignored).
- **Disambiguation (`parseLoginIdentifier`):**
  - Contains `@` → `email`
  - Starts with `+`, digit, or `(` → `phone` (strict E.164)
  - Otherwise → `username` (must start with ASCII letter)
  Because the three syntax spaces are disjoint, an email, phone number, and username can never collide or be misclassified.

---

## 3. Uniqueness & Verification Policies

- **Email Uniqueness:** Existing `users_email_unique_idx` and `users_email_lower_unique_idx` remain untouched; PostgreSQL treats `NULL` as distinct, allowing multiple phone-only accounts (`email IS NULL`) while enforcing case-insensitive uniqueness on all non-null emails.
- **Username Uniqueness:** Enforced case-insensitively via partial unique index `users_username_lower_unique_idx ON users (lower(username)) WHERE username IS NOT NULL`.
- **Phone Uniqueness:** Enforced on normalized E.164 via partial unique index `users_phone_number_unique_idx ON users (phone_number) WHERE phone_number IS NOT NULL`.
- **Email Verification Behavior:**
  - When `email` is supplied during registration: creates a single-use hashed email verification token and calls `EmailDeliveryService.sendVerificationEmail`; `emailVerified` starts `false`.
  - When no `email` is supplied (phone-only registration): **no** email verification token is created, **no** email is sent, `emailVerified` remains `false` (never falsely marked verified), and `emailDelivery` returns `{ status: "not_applicable", provider: "none", message: "No email address was provided. No verification email was sent." }`.
  - `POST /api/v2/auth/resend-verification` safely ignores phone-only accounts without creating any tokens and returns uniform `202` responses without leaking account existence.
  - `POST /api/v2/auth/verify-email` rejects tokens if the target user has `email === null`.
- **Phone Verification Policy:** Phone verification is **not mandatory**. Phone-only and dual-contact accounts register with `phoneVerified: false` and `phoneVerifiedAt: null`, and can log in immediately with phone/username/email + password. No SMS, OTP, social, magic-link, or guest login flows were implemented.

---

## 4. Updated Registration & Login Formats

### `POST /api/v2/auth/register`
- **Request:** `{ name, username, email?, phoneNumber?, password, confirmPassword }`
  - Required: `name`, `username`, `password`, `confirmPassword`, and **at least one of `email` or `phoneNumber`** (both allowed).
  - Missing both `email` and `phoneNumber` (omitted, `null`, or blank) → `400 MISSING_CONTACT_METHOD`.
  - `password !== confirmPassword` → `400 PASSWORD_MISMATCH`. `confirmPassword` is never stored, returned, audited, or logged (`@haxtanx/logger` redacts `confirmPassword` and `*.confirmPassword`).
- **Response:** Uniform `202 Accepted` across new and duplicate submissions with the same contact shape (`emailDelivery.status` = `'sent'` / `'unavailable'` when email was supplied; `'not_applicable'` when phone-only). Duplicate email, username, or phone submissions run dummy Argon2id verification without disclosing which field collided.

### `POST /api/v2/auth/login`
- **Request:** `{ identifier, password }` where `identifier` is email, E.164 phone number, or username.
- **Response:**
  - Valid active account (email-only, phone-only, both, or legacy pre-2A.1 account) → `200 OK` with `{ accessToken, tokenType, expiresInSeconds, user }` + host-only `HttpOnly` refresh cookie.
  - Unknown identifier, invalid identifier syntax, or wrong password → dummy Argon2id verify when no user matches, returning identical `401 INVALID_CREDENTIALS` (`"Invalid credentials"`).
  - Suspended/disabled account → `403`.

---

## 5. Anti-Lockout Rate-Limiting Policy & Self-Healing Argon2id Dummy Hash

- **Ordered Short-Circuit Rate Limiting (`apps/backend/api/src/auth/rateLimiter.ts`, `packages/config/src/index.ts`):**
  - `POST /login`: `login:ip` (`20/15m`) → `login:ip_identifier` (`8/15m`) → bounded short-window `login:identifier` (`40/3m`, max configurable `<= 600s`).
  - `POST /register`: `register:ip` (`10/1h`) → `register:ip_contact` (`5/15m`, keyed by normalized email or normalized E.164 phone) → short-window `register:contact` (`15/5m`).
  - `POST /resend-verification`: `resend:ip` (`10/1h`) → `resend:ip_email` (`5/15m`) → short-window `resend:email` (`15/5m`).
  - Short-circuiting prevents single or small groups of attacker IPs from exhausting global identifier budgets and locking out legitimate accounts; atomic Redis Lua counters share limits across API instances; Redis outages follow `fallback` (bounded memory) or `fail_closed` (`503`).
- **Self-Healing Argon2id Dummy Hash (`apps/backend/api/src/auth/password.ts`):**
  - Separated `dummyHash` and `dummyHashInitPromise` so concurrent callers share one in-flight init, transient failures clear the promise and auto-retry on subsequent requests, `503 AUTH_OVERLOADED` propagates cleanly, and unexpected errors return safe `503 AUTH_TEMPORARILY_UNAVAILABLE` with zero internal detail leakage.

---

## 6. Database Migration History (`0000`–`0004`)

- `0000_curved_sage.sql` — preserved untouched.
- `0001_phase_2a_auth_foundation.sql` — preserved untouched.
- `0002_phase_2a_security_remediation.sql` — preserved untouched.
- `0003_phase_2a_1_user_identity.sql` — preserved untouched.
- **`0004_phase_2a_1_optional_email.sql`** (new):
  ```sql
  ALTER TABLE "users" ALTER COLUMN "email" DROP NOT NULL;
  ALTER TABLE "users" ADD CONSTRAINT "users_contact_required_check"
    CHECK ("users"."email" is not null or "users"."phone_number" is not null);
  ```
  - Preserves every existing email address and existing unique index (`users_email_unique_idx`, `users_email_lower_unique_idx`, `users_username_lower_unique_idx`, `users_phone_number_unique_idx`) untouched with zero synthetic placeholder data.

---

## 7. Executed Unit Tests vs. Pending Live Integration Tests

### Executed & Passed (Sandbox)
- `pnpm build`, `pnpm typecheck`, `pnpm lint`, and `pnpm audit --audit-level=moderate` (`No known vulnerabilities found`).
- `pnpm test` — **9 test files, 46 unit tests passed**:
  - `packages/shared/src/__tests__/validation.test.ts` (7 tests)
  - `packages/config/src/__tests__/env.test.ts` (5 tests)
  - `packages/logger/src/__tests__/logger.test.ts` (2 tests)
  - `packages/database/src/__tests__/schema.test.ts` (4 tests — verifies `0000`–`0003` untouched and `0004_phase_2a_1_optional_email.sql` DDL)
  - `apps/backend/api/src/__tests__/password.test.ts` (7 tests)
  - `apps/backend/api/src/__tests__/tokens.test.ts` (3 tests)
  - `apps/backend/api/src/__tests__/auth.test.ts` (13 tests — covers email-only, phone-only, and dual-contact registration; rejection when both contacts are missing or either supplied value is invalid; duplicate email, phone, and username suppression; zero email tokens for phone-only users; preserved verification lifecycle for email users; phone-only and legacy email-only login; anti-enumeration; anti-lockout rate limiting; multi-instance shared store; refresh grace/replay; logout fallback; CORS; key rotation)
  - `apps/backend/api/src/__tests__/health.test.ts` (3 tests)
  - `apps/backend/bot-worker/src/__tests__/lifecycle.test.ts` (2 tests)

### Pending Live PostgreSQL & Redis Integration Verification
- Docker, PostgreSQL 16, and Redis 7 are **not installed** in this sandbox environment.
- Pending on your local Docker host:
  1. `pnpm docker:up && pnpm db:migrate` to apply migrations `0000`–`0004` against live PostgreSQL 16.
  2. Live PostgreSQL verification of `users_contact_required_check`, multiple `email IS NULL` phone-only inserts alongside `users_email_lower_unique_idx`, `users_username_lower_unique_idx`, `users_phone_number_unique_idx`, concurrent `FOR UPDATE` refresh locking, and `pg_advisory_xact_lock` Full Owner bootstrap.
  3. Live Redis 7 verification of `REDIS_ATOMIC_RATE_LIMIT_LUA` and `RedisRefreshGraceStore` across multiple API instances.

---

## 8. Remaining Risks & Limitations

1. **Live DB/Redis Runtime Verification Pending:** Must be verified on a Docker-enabled host via `pnpm docker:up && pnpm db:migrate`.
2. **Email Provider Not Configured Yet:** `EMAIL_PROVIDER=none` remains the safe default until SMTP/Resend/Postmark credentials are configured.
3. **Phase 2B Access Policy Gating:** Determining which sensitive platform capabilities require a verified email vs. phone-only account policies will be defined in Phase 2B RBAC/policy middleware.
