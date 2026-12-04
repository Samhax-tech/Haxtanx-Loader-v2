# Haxtanx Loader V1 — Database & Storage Architecture Audit

**Primary Source Files:**
- `src/server/db.ts` (522 lines) — PostgreSQL pool + local JSON fallback
- `src/server/sessionManager.ts` (`lines 36–159, 196–262, 1778–1934`) — Mock Firestore wrapper, Baileys auth state adapter, flat-file template I/O
- `src/types.ts` (71 lines) — TypeScript domain models
- `data/supabase_db.json` & `data/*.txt` — Runtime local persistence
- `firebase-blueprint.json`, `firestore.rules`, `firebase-applet-config.json` — Legacy orphaned Firebase files

---

## 1. Storage Architecture Overview

V1 implements a **three-layer fragmented storage model**:

1. **Primary Relational Store (Optional):** PostgreSQL via `pg.Pool` when `process.env.SUPABASE_DB_URL` or `process.env.DATABASE_URL` is set (`src/server/db.ts:33-49`).
2. **Local JSON Fallback:** If no connection string is present **or** `initDb()` fails to connect to PostgreSQL (`src/server/db.ts:50-61, 147-150`), `pgPool` is set to `null` and all state falls back to an in-memory object synchronously dumped to `data/supabase_db.json`.
3. **Global Flat-File Templates:** Five `.txt` files under `data/` (`hater.txt`, `lpc.txt`, `mon.txt`, `ment.txt`, `htr.txt`) read/written directly on disk by both `server.ts` and `sessionManager.ts`.

> **Silent Split-Brain Failover Risk (`src/server/db.ts:147-150`):** If PostgreSQL experiences a transient outage during server boot, `initDb()` catches the error, sets `pgPool = null`, and silently switches to `data/supabase_db.json` for the lifetime of the process without alerting operators or recovering when Postgres returns.

---

## 2. PostgreSQL Schema Analysis (`src/server/db.ts:101-142`)

Schema creation runs inline via `CREATE TABLE IF NOT EXISTS` on every server startup (no migration runner or version tracking).

| Table | Columns | Keys & Constraints | Indexes | Issues Identified |
|---|---|---|---|---|
| `users` | `id VARCHAR`, `username VARCHAR`, `email VARCHAR`, `password_hash VARCHAR`, `created_at BIGINT` | `PK(id)`, `UNIQUE(username)`, `UNIQUE(email)` | Implicit PK & unique indexes only | No `role`, `status`, `updated_at`, or `tenant_id`. Admin seeded with plaintext password (`db.ts:157`). `LOWER(username)` / `LOWER(email)` queries (`db.ts:174`) cannot use standard B-tree unique indexes (case-sensitive uniqueness allows `Alice` and `alice`!). |
| `bot_sessions` | `id VARCHAR`, `owner_id VARCHAR`, `name VARCHAR`, `status VARCHAR`, `payload TEXT`, `created_at BIGINT` | `PK(id)` only — **NO Foreign Key** to `users(id)` | **NO index** on `owner_id` or `status` | Entire `BotSession` object is stored as an unvalidated JSON string in `payload TEXT` (not `JSONB`). Columns `owner_id`, `name`, `status` duplicate fields inside `payload` (drift risk). `ON CONFLICT (id) DO UPDATE SET owner_id = $2` allows session ID hijacking across users! |
| `baileys_creds` | `session_id VARCHAR`, `data TEXT` | `PK(session_id)` only — **NO Foreign Key** to `bot_sessions(id)` | PK only | Plaintext WhatsApp credentials (`noiseKey`, `signedIdentityKey`, `advSecretKey`, etc.) stored unencrypted in `TEXT`. Deleting a session leaves orphaned rows. |
| `baileys_keys` | `session_id VARCHAR`, `key_id VARCHAR`, `val TEXT` | `PK(session_id, key_id)` — **NO Foreign Key** | Composite PK only | Plaintext Signal cryptographic session/pre-keys stored unencrypted. Hundreds to thousands of rows per active WhatsApp account; never cleaned up on `deleteSession()`. |
| `bot_logs` | `id VARCHAR`, `session_id VARCHAR`, `level VARCHAR`, `message TEXT`, `timestamp BIGINT` | `PK(id)` — **NO Foreign Key** | **NO index** on `(session_id, timestamp DESC)` | `id` generated via `Math.random().toString(36).substring(7)` (~6 chars, high collision risk causing silent PK violations). Unbounded table growth in PostgreSQL (no pruning/TTL). |

---

## 3. Data Model Drift & Schema Inconsistencies

1. **Undocumented `activeLoops` field:** `persistActiveLoopsState()` (`sessionManager.ts:1780-1791`) writes an `activeLoops` object (`haxChats`, `lpcChats`, `leakChats`, `mentChats`, `tempChats`) into `BotSession`, but `activeLoops` is **not declared** in `src/types.ts` (accessed via `(config as any).activeLoops` at `line 1803`).
2. **Unused `BotSession` fields:**
   - `htrEnabled` (`src/types.ts:60`, toggled in `BotConfigPanel.tsx:237`) is persisted in DB but **never read** by `sessionManager.ts`.
   - `hrtext` (`src/types.ts:59`) is persisted in DB (`BotConfigPanel.tsx:109`, `sessionManager.ts:1610`) but **never read** by the HTR responder.
   - `WebUser` (`src/types.ts:66-70`) is dead legacy code from Firebase Auth.
3. **Inconsistent initial payloads:**
   - Dashboard creation (`src/App.tsx:70-91`) omits `delays.hax`, `delays.lpc`, `delays.htr`, `delays.temp`, `hname`, `hrtext`, `htrEnabled`, `htrTargets`, and `tempTexts`, and sets `allowedGroups: null`.
   - WhatsApp `addbot` creation (`sessionManager.ts:908-950`) populates all those fields, sets `allowedGroups: []`, and injects abusive default `responseTexts`.
4. **Admin ID Split:**
   - `initDb()` (`db.ts:154-158`) creates a `users` row with random ID `user_<8chars>` and email `hax@haxtanx.com` (observed in `data/supabase_db.json`: `user_o92bcb95`, `password_hash: "papa%hamza"`).
   - `POST /api/supabase/auth/login` (`server.ts:270-281`) bypasses the `users` table for `ADMIN_USERNAME` and returns synthetic `id: 'admin_root'`, email `'haxtanx@nexuswa.com'`.
   - Consequently, sessions owned by `admin_root` have no matching row in `users`.

---

## 4. Query Patterns, Concurrency & Pool Configuration

### Connection Pool (`src/server/db.ts:38-46`)
- `max: 5`, `connectionTimeoutMillis: 30000`, `idleTimeoutMillis: 60000`, `ssl: { rejectUnauthorized: false }`.
- `withRetry()` (`db.ts:73-93`) retries transient errors up to 3 times with 1.5s / 3s backoff.
- **Swallowed write errors:** `saveSession()`, `deleteSession()`, `saveBaileysCreds()`, `saveBaileysKey()`, `deleteBaileysKey()` catch and log errors without rethrowing, causing callers (including REST `/api/supabase/sessions/create`, `/update`, `/delete`) to return `{ success: true }` even when the database write failed!

### High-Impact Data Integrity & Performance Flaws
1. **Read-Modify-Write Race Conditions (`db.ts:303-308`, `sessionManager.ts:56-76`):**
   - `updateSessionFields()` fetches the full JSON blob, merges top-level fields in JS, and writes the entire blob back.
   - Concurrent updates (e.g., user editing `owners` in Web UI while bot increments `stats.msgs`) silently overwrite each other!
2. **Double/Triple Queries via Mock Firestore Wrapper (`sessionManager.ts:56-76`):**
   - `updateDoc()` runs `getSession()` inside a `for..in` loop for dot-notation keys (`stats.msgs`, `stats.start`), then calls `updateSessionFields()` which runs `getSession()` again before `saveSession()`.
3. **Unbatched Signal Key I/O (`sessionManager.ts:207-244`):**
   - `keys.get` fires N parallel single-row `SELECT`s; `keys.set` fires N sequential single-row `UPSERT`/`DELETE`s. Under multi-tenant WhatsApp traffic, this starves the 5-connection pool.
4. **Orphaned Records on Deletion (`db.ts:310-321`):**
   - `deleteSession(sessionId)` deletes ONLY from `bot_sessions`, leaving behind `baileys_creds`, `baileys_keys`, and `bot_logs` rows permanently.
5. **Local JSON Fallback Bottleneck & Data-Loss Risk (`db.ts:63-70`):**
   - Non-atomic `fs.writeFileSync` (no write-to-temp + rename), risking file corruption on crash/SIGTERM.
   - Full-file synchronous serialization on every log line and Signal key update.
   - `data/supabase_db.json` is not in `.gitignore`.

---

## 5. Legacy / Orphaned Firebase Artifacts

The workspace still contains three Firebase files not imported by any runtime code:
- `firebase-applet-config.json`: References live project `phat-mode-qtxfk` and Firestore DB `ai-studio-73d4570d-01ae-476b-b071-ed0c68756f07`.
- `firebase-blueprint.json`: Documents old Firestore collections (`/sessions/{sessionId}`, `auth/creds`, `keys/{keyId}`, `logs/{logId}`).
- `firestore.rules`: Permits public unauthenticated `read` on `/sessions/{sessionId}` (`line 20`) and public unauthenticated `read, write` on `/auth/**`, `/keys/**`, and `/logs/**` (`lines 28-38`).

---

## 6. Recommended V2 Database Direction

- **Single authoritative PostgreSQL schema** managed via versioned migrations (e.g., Drizzle ORM or Prisma); eliminate the silent local-JSON failover and all legacy Firebase files.
- **Normalize multi-tenant tables** with `tenant_id` / `owner_id`, strict foreign keys with `ON DELETE CASCADE`, and proper indexes (`(owner_id)`, `(status)`, `(session_id, created_at DESC)`, case-insensitive unique index on `LOWER(email)` / `LOWER(username)`).
- **Separate hot mutable counters & logs** from session configuration (use atomic SQL `UPDATE ... SET msgs = msgs + 1` or buffered/Redis counters instead of full-JSON blob rewrites).
- **Encrypt WhatsApp credentials & Signal keys at rest** (AES-256-GCM envelope encryption using a server-side KMS/env master key) and batch `keys.get` (`ANY($2)`) and `keys.set` (transactional multi-row upsert).
- **Move `.txt` templates into a tenant/session-scoped `templates` table** with size and row limits, removing global filesystem writes.
- **Enforce log retention** (ring buffer, scheduled pruning, or time-based partitioning) and use UUIDv7/BIGSERIAL log IDs instead of 6-character `Math.random()`.
