# Haxtanx V2 — Phase 2A Security Remediation Report

All **13 security findings** from the Phase 2A read-only security review have been remediated exclusively inside `haxtanx-project/` without touching V1 files, rewriting applied migrations, weakening security controls, or starting Phase 2B.

---

## 1. Remediation Ledger (All 13 Findings)

| # | Severity | Finding | Remediation Implemented | Key Files |
|---|---|---|---|---|
| 1 | **HIGH** | Missing Auth Rate Limiting & Unbounded Argon2id Concurrency | Added Redis-backed atomic Lua rate limiting (`INCR` + `PEXPIRE` + `PTTL`) on all 7 `/api/v2/auth/*` routes with per-IP, per-(IP, normalized email), and auto-expiring per-email ceilings (preventing permanent third-party lockouts), configurable limits, HTTP `429` + `Retry-After`, safe `fallback` / `fail_closed` Redis outage handling, and a bounded concurrency semaphore (`ARGON2_MAX_CONCURRENCY`) on `Argon2idPasswordHasher` (`503 AUTH_OVERLOADED` on burst saturation). | `apps/backend/api/src/auth/rateLimiter.ts`, `password.ts`, `router.ts`, `errors.ts`, `packages/config/src/index.ts` |
| 2 | **MEDIUM** | Email Account Enumeration with Configured Providers | Added `EmailDeliveryService.getPublicDeliveryResult()` so `/register` and `/resend-verification` return identical HTTP status (`202`), message, and `emailDelivery` shape (`unavailable` or `sent`) for new, duplicate, unverified, verified, and nonexistent emails. | `apps/backend/api/src/auth/emailService.ts`, `service.ts` |
| 3 | **MEDIUM** | Multi-Subdomain Concurrent Refresh False Revocation | Implemented a bounded (`REFRESH_CONCURRENCY_GRACE_SECONDS`, default `10s`, max `30s`) Redis grace store (`RedisRefreshGraceStore`) storing successor tokens strictly as **AES-256-GCM** ciphertext (random 12-byte IV, AAD bound to `previousTokenHash:familyId`), written under the `FOR UPDATE` row lock before commit. Replays after grace expiry, ancestor replays after `T1 → T2`, logged-out replays, or missing/tampered cache entries still trigger immediate full session-family revocation. | `apps/backend/api/src/auth/refreshGraceStore.ts`, `repository.ts`, `service.ts`, `tokens.ts` |
| 4 | **MEDIUM** | Overly Broad Subdomain Cookie Recommendation | Defaulted `AUTH_COOKIE_DOMAIN` to empty (host-only cookie on `api.haxtanx.com`) in dev, staging, and production; removed `.haxtanx.com` recommendations from `.env.example` and docs while preserving `HttpOnly`, `Secure`, `SameSite`, identical clearing attributes, and CSRF checks. | `.env.example`, `packages/config/src/index.ts`, `docs/AUTHENTICATION.md` |
| 5 | **MEDIUM** | Single Secret Shared for JWT & Token Hashing + No Key Rotation | Required a distinct `TOKEN_HASH_SECRET` (validated `!== ACCESS_TOKEN_SECRET`) for HKDF-derived HMAC-SHA-256 and AES-256-GCM keys; added `ACCESS_TOKEN_KID`, `ACCESS_TOKEN_SECRET_PREVIOUS`, and `TOKEN_HASH_SECRET_PREVIOUS` for zero-downtime rotation across JWTs, refresh cookies, verification tokens, and grace ciphertexts; expanded logger redaction paths. | `packages/config/src/index.ts`, `packages/logger/src/index.ts`, `apps/backend/api/src/auth/tokens.ts`, `repository.ts`, `service.ts` |
| 6 | **MEDIUM** | Full Owner Bootstrap Concurrency Race | Serialized `bootstrapFullOwner()` inside PostgreSQL with `SELECT pg_advisory_xact_lock(hashtext('haxtanx:bootstrap_full_owner'))` and `SELECT ... FOR UPDATE` on the `full_owner` role row prior to checking `existingOwner` and inserting. | `packages/database/src/bootstrapOwner.ts` |
| 7 | **MEDIUM** | Broad `CORS_ORIGINS` Widening Credentialed Auth Origins | Split CORS into route-scoped middleware: `/api/v2/auth/*` accepts ONLY `AUTH_ALLOWED_ORIGINS` with `credentials: true`; non-auth routes accept `CORS_ORIGINS` with `credentials: false`. Enforced explicit `https://` `AUTH_ALLOWED_ORIGINS` in `staging` and `production` with no silent fallback or wildcards. | `apps/backend/api/src/app.ts`, `packages/config/src/index.ts` |
| 8 | **LOW** | Logout Did Not Fall Back to Bearer Token on Stale Cookie | Updated `AuthService.logout()` to check the boolean return of `revokeSessionByRefreshTokenHash()`; if `false` (missing/stale/rotated/invalid cookie) and valid `accessClaims` exist, revokes `accessClaims.sid` strictly scoped to `accessClaims.sub`. | `apps/backend/api/src/auth/service.ts` |
| 9 | **LOW** | Unused `timingSafeEqualHash` Method | Removed dead `timingSafeEqualHash()` from `TokenService` and accurately documented keyed HMAC-SHA-256 unique B-tree index lookup in PostgreSQL. | `apps/backend/api/src/auth/tokens.ts`, `docs/AUTHENTICATION.md` |
| 10 | **LOW** | Query Strings in HTTP Logs & Unbounded `user_agent` | Changed HTTP request log field from `req.originalUrl` to `req.path`; clamped stored `user_agent` strings to `512` characters before persisting to `auth_sessions`. | `apps/backend/api/src/app.ts`, `apps/backend/api/src/auth/service.ts` |
| 11 | **LOW** | Staging Cookie `Secure=false` Override in Docker Compose | Changed `docker-compose.yml` to `AUTH_COOKIE_SECURE: ${AUTH_COOKIE_SECURE:-}` and enforced `AUTH_COOKIE_SECURE === true` in both `staging` and `production` inside `@haxtanx/config`. | `docker-compose.yml`, `packages/config/src/index.ts` |
| 12 | **LOW** | Permissive `TRUST_PROXY` Accepting `"true"` / Arbitrary Strings | Restricted `TRUST_PROXY` strictly to `"false"` or integer hop count `"0".."5"` in `@haxtanx/config` (`TRUST_PROXY_VALUE`), rejecting `"true"`, negative values, `> 5`, and arbitrary strings; removed permissive parser in `app.ts`. | `packages/config/src/index.ts`, `apps/backend/api/src/app.ts`, `.env.example` |
| 13 | **LOW** | `user_roles` Unique Index Overwrote Revoked History & Undocumented Verification Policy | Replaced `user_roles_user_role_unique_idx` with partial unique index `user_roles_active_user_role_unique_idx (user_id, role_id) WHERE revoked_at IS NULL`, generated new migration `0002_phase_2a_security_remediation.sql` (preserving `0000` and `0001`), updated `bootstrapFullOwner()` to insert cleanly without `onConflictDoUpdate`, and documented the Phase 2A vs Phase 2B+ email verification policy. | `packages/database/src/schema/roles.ts`, `bootstrapOwner.ts`, `packages/database/drizzle/0002_phase_2a_security_remediation.sql`, `docs/AUTHENTICATION.md` |

---

## 2. Generated Migration Inspection (`0002_phase_2a_security_remediation.sql`)

```sql
DROP INDEX "user_roles_user_role_unique_idx";--> statement-breakpoint
CREATE UNIQUE INDEX "user_roles_active_user_role_unique_idx" ON "user_roles" USING btree ("user_id","role_id") WHERE "user_roles"."revoked_at" is null;
```

- `0000_curved_sage.sql` and `0001_phase_2a_auth_foundation.sql` remain completely unmodified.

---

## 3. Verification Breakdown (Honest Execution Status)

### A. Automated Verification & Unit Tests Passed (Executed in Sandbox)
- `pnpm build` — **PASSED** (all 10 workspace packages/apps)
- `pnpm typecheck` — **PASSED**
- `pnpm lint` — **PASSED** (0 errors, 0 warnings)
- `pnpm audit --audit-level=moderate` — **PASSED** (0 known vulnerabilities)
- `pnpm test` — **PASSED: 9 test files, 39 unit tests** covering all 13 remediations:
  - `packages/config/src/__tests__/env.test.ts` (5 tests): separate `TOKEN_HASH_SECRET`, key rotation vars, host-only cookie default, staging + production `AUTH_COOKIE_SECURE`, explicit `https://` `AUTH_ALLOWED_ORIGINS`, strict `TRUST_PROXY`.
  - `packages/database/src/__tests__/schema.test.ts` (4 tests): preserved `0000`/`0001`, new `0002` partial unique index SQL, `bootstrapFullOwner()` advisory + `FOR UPDATE` locks and history-preserving insert.
  - `apps/backend/api/src/__tests__/password.test.ts` (4 tests): Argon2id hashing/verification + bounded concurrency burst `503 AUTH_OVERLOADED`.
  - `apps/backend/api/src/__tests__/tokens.test.ts` (3 tests): distinct `TOKEN_HASH_SECRET`, JWT/HMAC rotation, AES-256-GCM grace cipher tamper/AAD checks, removal of `timingSafeEqualHash`.
  - `apps/backend/api/src/__tests__/health.test.ts` (3 tests): health/ready/admin routes, general CORS `credentials: false`, `req.path`-only logging without query strings.
  - `apps/backend/api/src/__tests__/auth.test.ts` (11 tests): rate limits + non-spoofable `X-Forwarded-For` + IP/email isolation + Redis `fallback`/`fail_closed`, non-enumerating `/register` & `/resend-verification` with `unavailable` and `sent` providers, multi-subdomain encrypted grace refresh + post-grace & ancestor family revocation, host-only cookie, end-to-end key rotation, route-scoped CORS isolation, logout Bearer fallback, 512-char UA clamping.
  - `packages/logger/src/__tests__/logger.test.ts` (2 tests), `packages/shared/src/__tests__/validation.test.ts` (5 tests), `apps/backend/bot-worker/src/__tests__/lifecycle.test.ts` (2 tests).

### B. Actual PostgreSQL / Redis Integration Tests Passed
- **None in this sandbox** (Docker, PostgreSQL 16, and Redis 7 are not installed in the sandbox environment).

### C. Pending Live PostgreSQL & Redis Integration Tests (Run on Docker Host / Oracle Cloud VM)
1. Apply `0000`, `0001`, and `0002` via `pnpm docker:up && pnpm db:migrate` and verify partial unique index `user_roles_active_user_role_unique_idx` allows re-assigning a revoked role while blocking duplicate active rows.
2. Execute concurrent `bootstrapFullOwner()` transactions against live PostgreSQL 16 to verify `pg_advisory_xact_lock` + `FOR UPDATE` serialization.
3. Execute concurrent `POST /api/v2/auth/refresh` requests against live PostgreSQL 16 + Redis 7 to verify `FOR UPDATE` + `RedisRefreshGraceStore` AEAD caching and family revocation on post-grace / ancestor replay.
4. Verify live `RedisRateLimitStore` atomic Lua script execution and key TTL expiry against Redis 7.

### D. Remaining Findings
- **Zero remaining open code findings from the Phase 2A security review.** Only live PostgreSQL/Redis runtime execution (Section C) and future Phase 2B+ deliverables (real email provider transport, RBAC/verified-email policy enforcement) remain.
