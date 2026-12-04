# Haxtanx Loader V1 — Security & Multi-Tenant Isolation Audit

**Audit Scope:** Complete threat model, static code security review, multi-customer data isolation audit, and dependency vulnerability check (`bun audit`).  
**Note:** Per Phase 0 rules, this is a read-only audit; no V1 files were modified. Every finding below is backed by verified source code evidence and must be remediated in V2 before any production or multi-customer use.

---

## 1. Threat Model Summary

### Untrusted Entry Points
1. **HTTP REST APIs (`server.ts:110-432`):** All 14 `/api/*` endpoints accept untrusted JSON bodies, URL params, and query strings.
2. **WebSocket Server (`server.ts:435-476`):** Accepts arbitrary client JSON messages on `ws(s)://<host>`.
3. **Incoming WhatsApp Messages (`src/server/sessionManager.ts:526-700`):** Untrusted external senders across DMs and groups trigger parsing, presence updates, auto-replies, and command authorization checks.
4. **Browser `localStorage` (`src/lib/supabase.ts:19`):** Client-controlled JSON (`nexus_wa_user`) trusted as the sole authenticated identity.
5. **User-Supplied Media URLs & Text Templates (`BotConfigPanel.tsx:76-91`, `TemplateFilesManager.tsx:96-123`):** Passed to server filesystem writes and Baileys outbound media fetching.

### Sensitive Assets at Risk
- **WhatsApp Account Credentials (`baileys_creds`, `baileys_keys`):** Full persistent access to customers' WhatsApp accounts (read/send messages, join/wipe groups).
- **Live QR Codes & 8-Digit Pairing Codes:** Allow immediate device linking / account hijacking during pairing.
- **Private Chat Metadata & Message Snippets (`bot_logs` & WS `log` stream):** Phone numbers, display names, and message previews.
- **User Account Credentials (`users` table & hardcoded root admin password).**

---

## 2. Verified Security Vulnerabilities

### Critical Findings

| # | Vulnerability | Evidence (`file:line`) | Impact & Exploitation Path |
|---|---|---|---|
| **S-01** | **Complete Absence of Server-Side Authentication & Authorization on All APIs** | `server.ts:115-200`, `310-431`; `src/lib/supabase.ts:19-53` | Login endpoints issue no JWT, session cookie, or bearer token. Every API route (`/api/sessions/start`, `/stop`, `/wipe`, `/api/supabase/sessions/*`, `/api/templates*`) is completely unauthenticated. Any anonymous caller can list any user's sessions (`?ownerId=...`), modify `owners` to take over a bot, start/stop/wipe any customer's WhatsApp session, read any session's logs, or overwrite templates. |
| **S-02** | **Trivial Account Takeover via Mocked Google Login Endpoint** | `server.ts:223-259`; `src/components/AuthPanel.tsx:255-314` | `POST /api/supabase/auth/google-login` performs **zero** OAuth token verification and trusts raw `{ username, email }` from the request body. Submitting any existing user's email (including `hax@haxtanx.com`) immediately logs in as that user and grants `isAdmin: true` if the stored username matches `ADMIN_USERNAME`. |
| **S-03** | **Hardcoded Root Admin Password & Plaintext Credential Storage** | `src/server/db.ts:8-9, 157`; `server.ts:270-282`; `data/supabase_db.json:7` | `ADMIN_USERNAME = 'haxtanx'` and `ADMIN_PASSWORD = 'papa%hamza'` are hardcoded in source code. Moreover, `initDb()` writes `ADMIN_PASSWORD` in **plaintext** directly into the `password_hash` column (verified on disk in `data/supabase_db.json` line 7). |
| **S-04** | **Hardcoded Global WhatsApp Backdoor (`mainOwnerLids` & Fallback Admin Phones)** | `src/server/sessionManager.ts:183-193, 616-623, 890` | Nine hardcoded WhatsApp LIDs in `mainOwnerLids` are granted full command execution privileges across **every customer's linked WhatsApp bot** (including `nuke`, `addowner`, `hax`, `lpc`, `join`, `left`). Three hardcoded phone numbers (`923012345678`, `923078440536`, `923000867825`) also receive special `addbot` privileges. |
| **S-05** | **Unauthenticated WebSocket Eavesdropping & Pairing Hijack** | `server.ts:435-476` | Any unauthenticated client can open a WebSocket and send `{"type":"subscribe","sessionId":"<target>"}` to receive live QR codes, 8-digit pairing codes, status updates, and live incoming message logs for any customer's session. |
| **S-06** | **Cross-Tenant Session Hijacking via `ON CONFLICT DO UPDATE`** | `src/App.tsx:68`; `server.ts:325-337`; `src/server/db.ts:286-291` | Users can choose a custom `sessionId` when creating a bot. `saveSession()` executes `INSERT INTO bot_sessions ... ON CONFLICT (id) DO UPDATE SET owner_id = $2, ...`. Creating a profile with an existing `sessionId` transfers ownership of another customer's bot and inherits its linked `baileys_creds`/`baileys_keys`! |

### High Findings

| # | Vulnerability | Evidence (`file:line`) | Impact & Exploitation Path |
|---|---|---|---|
| **S-07** | **Global Shared Template Files Destroy Multi-Tenant Isolation** | `server.ts:383-431`; `src/server/sessionManager.ts:95-145, 1087-1139, 1570-1645` | All customers and all bot sessions read from and write to the same 5 files (`data/hater.txt`, `lpc.txt`, `mon.txt`, `ment.txt`, `htr.txt`). Any user (or unauthenticated attacker) can read or overwrite every other customer's message templates. |
| **S-08** | **Unsalted SHA-256 Password Hashing & Non-Constant-Time Comparison** | `server.ts:214, 245, 290-291` | Passwords are hashed with bare `SHA-256` without salt or key stretching, and compared using `===`. Vulnerable to rainbow tables and rapid offline cracking. |
| **S-09** | **Unencrypted WhatsApp Auth Credentials at Rest & Disabled Postgres TLS Verification** | `src/server/db.ts:40, 121-133, 351-354, 412-415`; `.gitignore` | Baileys Signal keys and auth credentials are stored as plaintext JSON in PostgreSQL and `data/supabase_db.json` (which is also missing from `.gitignore`). PostgreSQL connections set `ssl: { rejectUnauthorized: false }`, allowing MITM attacks on DB traffic. |
| **S-10** | **Server-Side Request Forgery (SSRF) via `leakImages` URLs** | `src/components/BotConfigPanel.tsx:76-91`; `src/server/sessionManager.ts:1467, 1852` | User-supplied `pick.url` is passed without scheme, hostname, or private-IP validation into Baileys `{ image: { url: pick.url } }`, allowing attackers to trigger server-side fetches to loopback, cloud metadata (`169.254.169.254`), or internal RFC1918 endpoints. |
| **S-11** | **Permissive Legacy Firestore Security Rules & Active Project Config** | `firestore.rules:20, 28-38`; `firebase-applet-config.json` | Although unused by V1 runtime code, `firestore.rules` allows public unauthenticated `read` on `/sessions/*` and public `read, write` on `/auth/**`, `/keys/**`, and `/logs/**` for project `phat-mode-qtxfk`. If deployed on Firebase, any data stored there is publicly exposed. |
| **S-12** | **Abuse/Harassment Automation Without Rate Limits or Consent Controls** | `src/server/sessionManager.ts:101-145, 756-857, 1391-1727` | Unlimited 1-second spam loops (`hax`, `lpc`, `ment`, `leak`, `temp`), targeted harassment auto-responders (`htr`, `muted`), destructive group takeover (`nuke`), and explicit abusive default seed text expose operators to mass WhatsApp bans and platform abuse liability. |

### Medium & Low Findings

| # | Vulnerability | Evidence (`file:line`) | Impact |
|---|---|---|---|
| **S-13** | **Zero HTTP Rate Limiting & Account Enumeration** | `server.ts:207-307` | No rate limiting on login/register/session control routes. `/login` explicitly distinguishes `"Account not found"` (`line 286`) vs `"Password does not match"` (`line 302`), allowing username/email enumeration. |
| **S-14** | **Missing Security Headers & Unbounded 10MB Request Payloads** | `server.ts:48-50` | No `helmet`/security headers, no explicit CORS policy, and a blanket `10mb` JSON body limit on all routes (including auth/template writes, enabling disk/DB exhaustion). |
| **S-15** | **Raw Internal Error Leakage** | `server.ts:132, 157, 198, 218, 257, 305, 320, 335, 350, 365, 376, 403, 429` | Express routes return raw `err.message` directly to clients, potentially exposing database schema details or filesystem paths. |
| **S-16** | **Known Transitive Dependency Vulnerabilities (`bun audit`)** | `package.json:20`, `bun.lock` | `bun audit` flagged **2 vulnerabilities** (1 High, 1 Low) in `@grpc/grpc-js@1.9.16` pulled in solely by the **unused** `firebase` package (`GHSA-m9gg-hp2v-232j` High, `GHSA-f596-whhp-79r4` Low). |

---

## 3. Multi-Customer Data Isolation Matrix

| Resource | Current Scoping in V1 | Isolated Across Customers? | Failure Mode |
|---|---|---|---|
| **Bot Profiles (`bot_sessions`)** | `owner_id` query filter only (client-supplied) | **NO** | Any user can query `?ownerId=<other>`, update/delete by `sessionId`, or hijack an existing `sessionId` on create. |
| **WhatsApp Runtime Controls (`/start`, `/stop`, `/wipe`)** | `sessionId` in request body | **NO** | Zero ownership check; any caller can disconnect or wipe any customer's WhatsApp session. |
| **Live WebSocket Streams (QR, Pairing, Logs)** | `sessionId` in `subscribe` message | **NO** | Any anonymous WebSocket client can subscribe to any `sessionId`. |
| **WhatsApp Auth State (`baileys_creds`, `baileys_keys`)** | Keyed by `session_id` | **PARTIAL (Broken via S-06)** | Hijacking a `sessionId` via `create` or `/start` attaches the attacker to the victim's linked WhatsApp credentials. |
| **Operational Logs (`bot_logs`)** | Keyed by `session_id` | **NO** | `GET /api/supabase/sessions/:id/logs` has no auth or ownership check. |
| **Template Files (`data/*.txt`)** | **Global singleton files** | **NO (0% Isolation)** | Every customer shares and overwrites the exact same 5 files. |
| **In-Chat Bot Ownership** | `config.owners` + global `mainOwnerLids` | **NO** | 9 hardcoded LIDs have root bot command access to every customer's WhatsApp number. |

---

## 4. Dependency Audit Results (`bun audit`)

Executed read-only `bun audit` against `bun.lock`:
- **High:** `@grpc/grpc-js@1.9.16` (`firebase > @firebase/firestore-compat > @firebase/firestore > @grpc/grpc-js`) — `GHSA-m9gg-hp2v-232j` (Unauthorized certificate handling in `getAuthContext`, fixed in `>=1.13.6`).
- **Low:** `@grpc/grpc-js@1.9.16` — `GHSA-f596-whhp-79r4` (Server error message exposure in status messages, fixed in `>=1.13.6`).
- **Note:** Removing the unused `firebase` dependency in V2 immediately eliminates both findings.

---

## 5. V2 Security Baseline Requirements

1. **Real Authentication:** Server-issued signed sessions (HTTP-only `Secure` cookies or short-lived access JWT + refresh tokens) with `scrypt`/`argon2id` password hashing (`crypto.timingSafeEqual`), real Google OAuth ID-token verification (if Google login is kept), and removal of all hardcoded passwords/backdoor LIDs.
2. **Strict Tenant & Resource Authorization:** Middleware deriving `userId`/`tenantId` exclusively from verified auth context (never from query/body) and enforcing `WHERE id = $1 AND owner_id = $2` on every read, mutation, lifecycle action, and WebSocket handshake.
3. **Encrypted Secrets & Validated TLS:** AES-256-GCM encryption for `baileys_creds` and `baileys_keys` at rest; strict TLS verification for PostgreSQL; secrets exclusively in server environment variables.
4. **Eliminate Global Filesystem State:** Move templates to tenant-scoped DB rows and replace arbitrary image URLs with validated object-storage uploads (or strict SSRF-safe allowlisted URLs).
5. **Rate Limiting, Quotas & Abuse Guardrails:** Apply HTTP rate limits, per-session outbound message throttling, explicit recipient opt-in/opt-out controls, and remove destructive/harassment commands.
