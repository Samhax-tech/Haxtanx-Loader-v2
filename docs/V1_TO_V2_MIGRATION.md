# Haxtanx V1 to V2 — Migration Strategy & Execution Roadmap

This document synthesizes findings from `V1_AUDIT.md`, `COMMAND_INVENTORY.md`, `DATABASE_AUDIT.md`, and `SECURITY_AUDIT.md` into a phased, low-risk migration plan for building **Haxtanx V2**.

---

## 1. Strategic Approach: Clean-Room V2 Architecture (Strangler / Fresh Core)

Because V1 carries systemic architectural debt across authentication, multi-tenant isolation, database modeling, and monolithic in-process bot execution (`sessionManager.ts` at 2,008 lines), **incremental patching of V1 is not recommended**. Instead, V2 should be built on a clean modular foundation while selectively porting validated V1 business capabilities and optionally migrating existing V1 database records.

### Target V2 Architecture Pillars
1. **Multi-Tenant Auth & RBAC Layer:**
   - Dedicated auth service using `argon2id` or `scrypt` password hashing, timing-safe comparisons, and server-verified JWT / HTTP-only session tokens.
   - Roles: `platform_admin`, `tenant_owner`, `operator` — zero hardcoded credentials or backdoor WhatsApp LIDs.
   - Authenticated WebSocket upgrade handshake (`Authorization` / short-lived WS ticket) verifying session ownership before subscribing.
2. **Normalized, Encrypted PostgreSQL Schema:**
   - Managed migrations (Drizzle or Prisma) with strict foreign keys (`ON DELETE CASCADE`) and indexes.
   - Tables: `tenants`, `users`, `sessions`, `session_configs`, `session_members` (owners/monitors/blocked/etc.), `templates` (tenant/session-scoped, replacing global `data/*.txt`), `scheduled_jobs`, `baileys_auth_creds` (AES-256-GCM encrypted), `baileys_auth_keys` (AES-256-GCM encrypted + batched queries), `session_logs` (pruned/TTL), `audit_logs`.
   - Atomic counter updates (or periodic flushed in-memory counters) instead of per-message full-JSON rewrites.
3. **Decoupled WhatsApp Session Runtime:**
   - Extract `sessionManager.ts` into clean modules:
     - `BaileysClientWrapper` (socket config, cached WA version fallback, real message store for `getMessage`, LID + E.164 normalization via `jidNormalizedUser` and `participantAlt`).
     - `SessionLifecycleManager` (single authoritative state machine for `Disconnected -> Connecting -> Connected -> LoggedOut/Error`, clean `shutdown()` clearing all timers/listeners, proper credential purge on `loggedOut`, lease/lock mechanism if horizontally scaled).
     - `CommandRegistry & Router` (declarative command definitions with schema validation, permission decorators, auto-generated `help`, configurable prefix only).
     - `AutomationEngine & RateLimiter` (per-session & per-chat token buckets, sender cooldowns, bot-loop detection, opt-out handling, unified emergency `stopall`).
4. **Modernized React Frontend:**
   - Proper client routing, centralized typed API client, single shared WebSocket hook per active session with exponential-backoff reconnect, synchronized form state (React Query / SWR or explicit prop-sync), inline toast/modal dialogs (no `window.alert`/`confirm`), and valid Tailwind v4 classes.

---

## 2. Feature & Command Disposition Plan

| Category | V1 Feature / Commands | V2 Disposition | Rationale |
|---|---|---|---|
| **Core Bot Control** | `ping`, `help`, `stats`, `pre` | **Port & Refactor** | Essential UX; auto-generate `help`, fix prefix leakage (`.`/`!`), remove developer branding. |
| **Access Lists** | `owners`, `addowner`, `removeowner`, `blocked`, `block`, `unblock` | **Port & Refactor** | Fix execution order (`blocked` first), add LID/E.164 normalization, prevent co-owner lockout. |
| **Auto-Responders** | `monitors`, `addmonitor`, `removemonitor`, `addmtxt`, `rmmtxt`, `responseTexts` | **Rebuild Compliantly** | Fix dead `mon.txt` bug, store templates per session in DB, add per-sender cooldowns, loop protection, and opt-out (`STOP`) rules. |
| **Group Utilities** | `join`, `left`/`leave`, `allowedGroups` | **Port with Guardrails** | Keep group allowlisting and join/leave with rate limits and audit logging. |
| **Scheduled Messaging** | `temp`, `ment`, `leak`, `set del`, `stopall` | **Redesign with Consent & Rate Limits** | Fix timer leaks/stale closures/SSRF; enforce safe minimum delays, max message counts, opt-in checks, validated uploaded media, and a real global `stopall`. |
| **Node Provisioning** | `addbot` | **Admin-Only / Quota-Gated** | Move behind server-side tenant plan quotas and fix 5s pairing race. |
| **Harassment / Destructive Tools** | `nuke`, `hax`, `lpc`, `htr`, `mute` (harassment auto-replier), abusive `data/*.txt` defaults | **Remove** | High ban risk, abusive/destructive behavior, incompatible with a commercial multi-customer platform. |
| **Legacy Artifacts** | `firebase*` files, `@google/genai`, `firebase`, `autoprefixer`, fake Google login | **Remove** | Eliminates dead code, removes `bun audit` `@grpc/grpc-js` vulnerabilities, closes critical auth takeover hole. |

---

## 3. Data Migration Plan (If Existing V1 Production Data Exists)

If an active V1 PostgreSQL database must be preserved when launching V2:

1. **Pre-Migration Snapshot:** Take a full `pg_dump` backup of V1 tables (`users`, `bot_sessions`, `baileys_creds`, `baileys_keys`, `bot_logs`) and archive `data/*.txt`.
2. **Users Migration:**
   - Migrate `users` into V2 `users` + `tenants`, normalizing `LOWER(email)` and resolving duplicates.
   - Flag legacy unsalted `SHA-256` hashes with a `hash_algo = 'legacy_sha256'` marker (transparently upgrading to `argon2id`/`scrypt` on next login, or requiring password reset); **immediately invalidate** the hardcoded `papa%hamza` plaintext admin credential.
   - Reconcile synthetic `owner_id = 'admin_root'` sessions to the real migrated admin user UUID.
3. **Sessions & Config Migration:**
   - Parse `bot_sessions.payload` JSON into normalized V2 `sessions`, `session_configs`, and `session_members` tables.
   - Strip `:device` suffixes from migrated `phoneNumber` values and drop obsolete/removed fields (`haterNames`, `htrTargets`, `activeLoops` for removed spam loops).
4. **Baileys Auth State Migration (Zero Re-Pair):**
   - Encrypt each `baileys_creds.data` and `baileys_keys.val` blob with V2's envelope encryption key and insert into `baileys_auth_creds` / `baileys_auth_keys` (dropping orphaned rows whose `session_id` no longer exists in `bot_sessions`).
   - Run V1 and V2 **strictly mutually exclusive** (stop V1 completely before starting V2) to prevent WhatsApp `440 connectionReplaced` conflicts.
5. **Templates & Logs:**
   - Do **not** auto-seed abusive `data/*.txt` content into customer workspaces; start each tenant with clean, neutral editable templates (or allow opt-in import by admin).
   - Migrate only the most recent N logs per session (or start fresh in V2).

---

## 4. Recommended Phase-by-Phase Roadmap (Pending User Approval)

- **Phase 1 — Foundation, Auth & Database Schema:** Scaffold clean V2 backend/frontend, PostgreSQL schema + migrations, secure auth + RBAC, encrypted storage helpers, and tenant-scoped CRUD APIs.
- **Phase 2 — Hardened Baileys Session Engine:** Modular `BaileysClientWrapper`, batched encrypted key store, clean lifecycle/reconnect state machine, authenticated WebSocket streaming, LID/E.164 normalization.
- **Phase 3 — Command Framework & Compliant Automation Engine:** Declarative command registry, auto-generated `help`, rate-limited auto-responders & scheduled messaging with consent/cooldown/kill-switch guardrails.
- **Phase 4 — V2 Dashboard UI & Templates Manager:** Synchronized React UI, single reconnecting WebSocket client, tenant-scoped templates/media manager, audit logs, and role-aware admin controls.
- **Phase 5 — Verification, Security Testing & Cutover:** End-to-end tests, security/isolation verification, load/reconnect testing, optional V1 DB migration script, and production deployment checklist.

---

## 5. Open Decisions Required Before Starting Phase 1

1. Confirm which V1 features/commands you want **preserved/redesigned** vs **removed** (specifically regarding `hax`, `lpc`, `htr`, `nuke`, `mute`, `leak`, `ment`, `temp`, `addbot`).
2. Confirm V2 database & hosting target (PostgreSQL provider, single-server vs multi-worker).
3. Confirm whether real Google OAuth is needed alongside email/password auth, and whether public self-signup or admin-provisioned customer accounts should be used.
4. Confirm whether there is a live V1 PostgreSQL database whose existing sessions/credentials must be migrated, and whether the legacy Firebase project (`phat-mode-qtxfk`) can be retired completely.
