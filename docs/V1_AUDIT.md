# Haxtanx Loader V1 — Comprehensive Architecture & Technical Audit

**Audit Scope:** Read-only Phase 0 audit of the uploaded V1 project workspace.  
**Audit Method:** Complete static inspection of every source file, configuration file, runtime data file, lockfile dependency audit (`bun audit`), and TypeScript type-check (`npx tsc --noEmit`). No original project files were modified.

---

## A. Project Overview

**Haxtanx Loader V1** (labeled `WhatsApp Bot Manager` in `metadata.json`, `Haxtanx Loader V2.4` in `index.html`, `HaxtanxWA Loader v2.4` in `src/App.tsx`, and `HAXTANX LOADER V1` in `src/server/sessionManager.ts`) is a monolithic full-stack Node.js + React web application for managing multiple WhatsApp Web bot sessions via `@whiskeysockets/baileys`.

### Core Capabilities Implemented in V1
- **Multi-session WhatsApp orchestration:** Create named bot profiles, link devices via QR code or 8-digit phone pairing code, start/stop sessions, and wipe credentials.
- **Web dashboard:** Profile listing, real-time connection status, live log terminal, configuration editors (delays, owners, monitors, blocked, muted, allowed groups, HTR targets, leak image URLs, response phrases), and a `.txt` template file editor/uploader.
- **WhatsApp in-chat command processor:** 30+ commands/subcommands controlling bot behavior, auto-responders, recurring message/mention/image loops, group join/leave/wipe, and dynamic node creation (`addbot`).
- **Dual-mode persistence:** PostgreSQL via `pg` (`SUPABASE_DB_URL` or `DATABASE_URL`) with automatic fallback to a local JSON file (`data/supabase_db.json`) plus 5 global `.txt` template files under `data/`.

### Codebase Metrics & Build Health
- **TypeScript compilation:** `npx tsc --noEmit` passes with **0 errors**.
- **Source footprint:** 15 source/config files; backend core is heavily concentrated in `src/server/sessionManager.ts` (2,008 lines), `server.ts` (565 lines), and `src/server/db.ts` (522 lines).
- **Architectural drift:** The codebase shows clear signs of an incomplete migration from **Firebase/Firestore** to **PostgreSQL/Supabase-style REST proxying**:
  - `firebase`, `@google/genai`, and `autoprefixer` remain installed in `package.json` but are never imported anywhere in `src/` or `server.ts`.
  - `firebase-applet-config.json`, `firebase-blueprint.json`, and `firestore.rules` remain in the root directory.
  - `src/server/sessionManager.ts:36-84` uses a hand-written Firestore-shaped mock wrapper (`doc`, `collection`, `getDoc`, `updateDoc`, `addDoc`) around `src/server/db.ts` to avoid refactoring older Firestore calls.
  - `src/lib/supabase.ts` emulates `@supabase/supabase-js` syntax (`supabase.auth.*`, `supabase.from('sessions').*`) over custom Express REST endpoints.

---

## B. Complete Directory Structure

```text
/
├── .env.example                       # Declares SUPABASE_DB_URL= (omits DATABASE_URL, APP_URL, PORT)
├── .gitignore                         # Ignores node_modules, build, dist, coverage, .env* (MISSING data/supabase_db.json)
├── bun.lock                           # Bun lockfile
├── firebase-applet-config.json        # Legacy Firebase client config (unused in code; references live project)
├── firebase-blueprint.json            # Legacy Firestore schema blueprint (unused in code)
├── firestore.rules                    # Legacy Firestore security rules (unused in code; permissive rules)
├── index.html                         # SPA HTML entry (title: "Haxtanx Loader V2.4")
├── metadata.json                      # App metadata ("WhatsApp Bot Manager")
├── package.json                       # Dependencies & scripts (vite duplicated in deps & devDeps)
├── server.ts                          # Express + WebSocket + Vite dev/static prod entry point (565 lines)
├── tsconfig.json                      # TypeScript ES2022 bundler config
├── vite.config.ts                     # Vite + React + Tailwind v4 config
├── data/                              # Runtime local data directory (checked into workspace)
│   ├── hater.txt                      # Global Hax spam templates (7 lines)
│   ├── htr.txt                        # Global HTR responder templates (4 lines)
│   ├── lpc.txt                        # Global LPC mention-flood templates (5 lines)
│   ├── ment.txt                       # Global Ment loop templates (3 lines)
│   ├── mon.txt                        # Global Monitor templates (3 lines — UNUSED by bot runtime)
│   └── supabase_db.json               # Local JSON DB fallback (contains seeded plaintext admin password)
└── src/
    ├── App.tsx                        # Root UI: auth gate, dashboard grid, create modal, 3s session poll (361 lines)
    ├── index.css                      # Tailwind v4 import + base dark theme styles
    ├── main.tsx                       # React 19 root mount
    ├── types.ts                       # Shared TypeScript interfaces (BotSession, BotStats, BotDelays, etc.)
    ├── components/
    │   ├── ActiveSessionView.tsx      # Session workspace: QR/pairing UI, WS client #1, lifecycle buttons (464 lines)
    │   ├── AuthPanel.tsx              # Sign-in, registration, mocked Google modal, Guest bypass (318 lines)
    │   ├── BotConfigPanel.tsx         # Sliders, HTR controls, mode toggles, lists & leak image editor (655 lines)
    │   ├── BotStatsWidget.tsx         # 4 stat cards + client-calculated uptime display (86 lines)
    │   ├── LogTerminal.tsx            # Log viewer, level/search filters, WS client #2 (204 lines)
    │   └── TemplateFilesManager.tsx   # Drag/drop & textarea editor for the 5 global data/*.txt files (286 lines)
    ├── lib/
    │   └── supabase.ts                # Custom fetch wrapper emulating Supabase Auth & DB client (235 lines)
    └── server/
        ├── db.ts                      # PostgreSQL pool + local JSON fallback + CRUD handlers (522 lines)
        └── sessionManager.ts          # Baileys socket lifecycle, auth state, commands, loops, supervisor (2,008 lines)
```

---

## C. Frontend & Backend Architecture

### 1. Frontend Architecture
- **Stack:** React 19.0.1, TypeScript ~5.8.2, Vite 6.2.3, Tailwind CSS v4 (`@tailwindcss/vite` 4.1.14), `lucide-react`, `motion` (`motion/react`), `qrcode` (browser-side QR data URL generation).
- **Routing & State Management:** No router or global state library. `src/App.tsx` switches between `AuthPanel`, the session card grid, and `ActiveSessionView` via local `user` and `selectedSessionId` state.
- **Data Synchronization:**
  - `src/App.tsx:34-52` polls `GET /api/supabase/sessions?ownerId=<user.id>` every **3 seconds** via `setInterval`.
  - `src/components/ActiveSessionView.tsx:28-55` opens WebSocket #1 to subscribe to `status`, `qr`, and `pairing` events.
  - `src/components/LogTerminal.tsx:18-74` fetches the last 50 logs via `GET /api/supabase/sessions/:id/logs` and opens WebSocket #2 to stream live `log` events.
- **Identified Frontend Defects:**
  1. **Stale local form state (`src/components/BotConfigPanel.tsx:29-38`):** Delay sliders (`mentDelay`, `leakDelay`, etc.) and `hname`/`hrtext` initialize from `session` props once on mount and never resync when `session` updates via WhatsApp commands or polling.
  2. **Stale status badge (`src/components/ActiveSessionView.tsx:19`):** `sessionStatus` is initialized from `session.status` once and only updates from WebSocket messages or local button clicks; polling updates to `session.status` are ignored.
  3. **Broken secondary pairing button (`src/components/ActiveSessionView.tsx:405-415`):** If a user clicks "Spin up and Get QR" and then tries to request a pairing code in the right-hand panel, clicking "Generate Pairing Code" calls `/api/sessions/start` while `isConnecting` is already `true`. `WhatsAppBotInstance.connect()` (`sessionManager.ts:343-346`) skips the call with `"Connection handshake already in progress. Redundant start skipped."`
  4. **Local-mode log ordering inversion (`src/components/LogTerminal.tsx:27` vs `src/server/db.ts:486`):** `LogTerminal` unconditionally calls `loaded.reverse()`. PostgreSQL returns logs `ORDER BY timestamp DESC` (so reverse produces oldest-first), whereas local JSON fallback returns `list.slice(-limitAmount)` (already oldest-first), causing inverted order in local mode.
  5. **Non-persistent log clear (`src/components/LogTerminal.tsx:83-85`):** "Clear display logs" only clears React state; logs reappear on reload.
  6. **Invalid Tailwind v4 utility classes:** Multiple typo/non-existent classes appear across components (`text-slate-305`, `text-slate-550`, `text-slate-350`, `bg-blue-550/10`, `text-gray-450`, `text-gray-505`, `text-gray-550`, `text-gray-650`, `text-rose-450`, `text-rose-455`, `hover:text-red-450`, `hover:bg-red-950/45`, `px-4.5`, `border-3`).
  7. **Native browser dialogs:** Uses `window.alert()` and `window.confirm()` (`App.tsx:62,103`, `ActiveSessionView.tsx:107,133`, `BotConfigPanel.tsx:54,78,111`, `TemplateFilesManager.tsx:70`), which are blocked or degraded in embedded iframes.
  8. **Guest login breaks after first guest (`src/components/AuthPanel.tsx:46-50`):** Every guest signs up with the identical hardcoded username `"Haxwa Guest"`, colliding with the `UNIQUE` username constraint in `src/server/db.ts:104,215`.

### 2. Backend Architecture & API Routes
- **Runtime:** Single Node.js process (`tsx server.ts` in dev; `esbuild`-bundled `dist/server.cjs` in prod) serving Express 4.21.2 HTTP routes, a `ws` WebSocketServer attached to the same HTTP server (`server.ts:53-54`), Vite middleware in dev (`server.ts:516-521`) or static `dist/` in prod (`server.ts:522-535`), and all live Baileys sockets in-process.
- **Port & Binding:** Hardcoded `PORT = 3000` (`server.ts:52`) ignoring `process.env.PORT` (can fail on PaaS hosts like Railway/Render unless explicitly mapped).
- **Keep-Alive Daemon:** `startAutoPingDaemon()` (`server.ts:479-504`) pings `process.env.APP_URL` or `http://localhost:3000/api/health` every 5 minutes.

#### Complete HTTP Route Table (`server.ts`)
| Method | Path | Line | Purpose | Auth Check |
|---|---|---|---|---|
| `GET` | `/api/health` | 110 | Health check (`status`, `uptime`) | None |
| `POST` | `/api/sessions/start` | 115 | Instantiates/starts Baileys connection (`sessionId`, optional `phoneNumberToPair`) | **None** |
| `POST` | `/api/sessions/stop` | 137 | Shuts down bot instance & sets DB status `Disconnected` | **None** |
| `POST` | `/api/sessions/wipe` | 162 | Shuts down bot, deletes Baileys creds/keys/logs, resets stats/phone | **None** |
| `POST` | `/api/supabase/auth/register` | 207 | Registers user with unsalted SHA-256 password hash | Public |
| `POST` | `/api/supabase/auth/google-login` | 223 | Looks up or creates user solely from client-supplied `email` & `username` | **None (Spoofable)** |
| `POST` | `/api/supabase/auth/login` | 262 | Authenticates root admin (`ADMIN_USERNAME`/`ADMIN_PASSWORD`) or DB user | Public |
| `GET` | `/api/supabase/sessions` | 310 | Lists sessions by query param `?ownerId=...` | **None** |
| `POST` | `/api/supabase/sessions/create` | 325 | Upserts full `BotSession` payload | **None** |
| `POST` | `/api/supabase/sessions/update` | 340 | Merges `fields` into `BotSession` by `sessionId` | **None** |
| `POST` | `/api/supabase/sessions/delete` | 355 | Deletes row from `bot_sessions` by `sessionId` | **None** |
| `GET` | `/api/supabase/sessions/:id/logs` | 370 | Returns up to 50 latest logs for `:id` | **None** |
| `GET` | `/api/templates` | 391 | Reads all 5 global `data/*.txt` files | **None** |
| `POST` | `/api/templates/upload` | 407 | Overwrites any of the 5 global `data/*.txt` files | **None** |
| `GET` | `*` (prod only) | 532 | Serves `dist/index.html` SPA fallback | Public |

### 3. WebSocket Implementation (`server.ts:54-88, 435-476`)
- **Transport:** `ws.WebSocketServer` bound directly to the HTTP server (no custom path, no `verifyClient`, no auth token handshake, no ping/pong heartbeat).
- **Subscription Map:** `wssClients: Map<string, Set<WebSocket>>` keyed by `sessionId`.
- **Protocol:**
  - Client → Server: `{ type: 'subscribe', sessionId: string }`
  - Server → Client:
    - Immediate snapshot on subscribe (if instance exists in memory): `{ type: 'status', data: 'Connected' | 'Connecting', qr, pairing }`
    - Live push events: `qr`, `pairing`, `status` (with optional `error`), `log`.
- **Weaknesses:**
  - No subscription cleanup if the same WebSocket sends a second `subscribe` for a different `sessionId` (leaks the socket in the previous session's `Set` until close).
  - No client-side reconnection backoff on disconnect (`ActiveSessionView.tsx` and `LogTerminal.tsx`).
  - No WebSocket heartbeat/dead-peer detection.
  - Duplicate WebSocket connections per open session workspace (2 sockets per tab).

### 4. Dependencies & Environment Configuration
- **Environment variables referenced in code:**
  - `SUPABASE_DB_URL` (`src/server/db.ts:33`, listed in `.env.example`)
  - `DATABASE_URL` (`src/server/db.ts:33`, **undocumented** in `.env.example`)
  - `APP_URL` (`server.ts:480`, **undocumented** in `.env.example`)
  - `NODE_ENV` (`server.ts:516`)
  - `DISABLE_HMR` (`vite.config.ts:15-17`)
- **Package hygiene issues (`package.json`):**
  - Unused packages: `@google/genai`, `firebase` (pulls in vulnerable `@grpc/grpc-js@1.9.16`), `autoprefixer`.
  - Duplicate entry: `vite` is listed in both `dependencies` (line 28) and `devDependencies` (line 41).
  - Pre-release runtime core: `@whiskeysockets/baileys: ^7.0.0-rc13`.

---

## G. Performance Bottlenecks & Scalability Issues

1. **Per-Message Database Read-Modify-Write Storm (`src/server/sessionManager.ts:546-558, 56-76`):**
   - Every single incoming WhatsApp message (even ignored messages in active groups) triggers:
     1. `getDoc(sessionRef)` → full JSON `SELECT` + `JSON.parse` from `bot_sessions`.
     2. `updateDoc(sessionRef, { 'stats.msgs': ... })` → calls `getSession()` inside the dot-notation loop (`line 64`), then `updateSessionFields()` calls `getSession()` **a second time** (`db.ts:304`), then `saveSession()` serializes the entire `BotSession` blob and executes a full-row `UPSERT`.
     3. `addLog()` → inserts into `bot_logs` (or synchronously writes the entire `supabase_db.json` file to disk).
   - Concurrent messages also suffer from classic **lost-update race conditions** on `stats.msgs`, `stats.replies`, `stats.cmds`, and arrays (`owners`, `htrTargets`, etc.).
2. **Tiny PG Pool Saturated by Unbatched Signal Key Queries (`src/server/db.ts:44`, `src/server/sessionManager.ts:207-244`):**
   - `pgPool` is capped at `max: 5` connections.
   - `keys.get()` issues `Promise.all` with one separate SQL `SELECT` per key ID (no `WHERE key_id = ANY($2)` batching).
   - `keys.set()` executes sequential single-row `UPSERT`/`DELETE` queries inside nested loops (no multi-row batching or transaction).
3. **Synchronous Filesystem I/O on Hot Paths:**
   - `readLinesFromFile()` (`sessionManager.ts:148-159`) performs synchronous `fs.readFileSync()` on every `hax`, `lpc`, `ment`, and `htr` send.
   - Local JSON fallback `saveLocalDb()` (`db.ts:63-70`) performs synchronous `fs.writeFileSync(LOCAL_DB_PATH, JSON.stringify(localDb, null, 2))` on every single log entry, stat bump, and Baileys Signal key write, blocking the Node event loop.
4. **Missing Database Indexes & Unbounded Log Growth (`src/server/db.ts:101-142, 490-508`):**
   - Zero secondary indexes on `bot_sessions(owner_id)`, `bot_sessions(status)`, or `bot_logs(session_id, timestamp DESC)`.
   - PostgreSQL `bot_logs` has no TTL or row-cap pruning (grows infinitely).
5. **Unnecessary WhatsApp Network Calls on Unauthorized Messages (`src/server/sessionManager.ts:615-623`):**
   - Any non-owner sending any message starting with `.`, `!`, or `config.prefix` triggers an outbound `this.sock.onWhatsApp(senderPhone)` network call to check `mainOwnerLids`. In active groups, punctuation messages (`"..."`, `"!?"`) trigger continuous remote lookups.
6. **Frontend 3-Second Full-Payload Polling (`src/App.tsx:49`):**
   - Polls full `BotSession` JSON payloads (including `leakImages`, `responseTexts`, `activeLoops`) every 3 seconds per open browser tab.
7. **Memory & Timer Leaks (`src/server/sessionManager.ts`):**
   - `leakInterval` (`line 1457`) and `mentInterval` (`line 1503`) are single instance fields; starting `leak` or `ment` in a second chat overwrites the timer handle without clearing the first, permanently leaking active timers.
   - `lpc` (`line 1280`) starts a new recursive `runLpcSpam()` without cancelling any running `this.lpcTimer`, spawning stacked duplicate loops.
   - `shutdown()` (`line 1736`) fails to clear `this.reconnectTimer`, allowing a stopped/wiped bot to silently reconnect later when the timer fires.
8. **Single-Process Non-Scalable Coupling:**
   - `SessionManager.activeInstances` and `wssClients` live in process memory; running >1 replica causes `440 connectionReplaced` disconnect wars across instances and broken WebSocket streaming.

---

## H. WhatsApp Baileys Integration & Session Management Analysis

### 1. Baileys Configuration (`src/server/sessionManager.ts:368-387`)
- **Version:** `@whiskeysockets/baileys@^7.0.0-rc13` (release candidate).
- **WA Web Version Fetch:** Calls `await fetchLatestBaileysVersion()` on every `connect()` with no caching or fallback version; transient network errors fail connection startup.
- **Socket Options:**
  - `browser: Browsers.macOS('Safari')`
  - `markOnlineOnConnect: true`, `syncFullHistory: false`, `emitOwnEvents: false`
  - `defaultQueryTimeoutMs: 20000`, `connectTimeoutMs: 30000`, `keepAliveIntervalMs: 30000`, `maxMsgRetryCount: 3`
  - `getMessage: async () => null` — Baileys expects `Promise<proto.IMessage | undefined>` backed by a recent-message store for message retry/decryption; returning `null` breaks retry decryption when peers request re-encryption.
- **Auth State Adapter (`useFirestoreAuthState`, lines 196-262):**
  - Wraps DB key store with `makeCacheableSignalKeyStore`.
  - Uses `JSON.parse(JSON.stringify(val, BufferJSON.replacer))` / `BufferJSON.reviver`, which double-serializes (`db.ts` calls `JSON.stringify` and `JSON.parse` a second time).

### 2. Critical Baileys & Lifecycle Bugs Identified
1. **`botNum` Includes `:device` Suffix, Breaking Self-Owner Auth (`sessionManager.ts:423, 615, 889`):**
   - On `connection === 'open'`, line 423 sets `const botNum = this.sock.user?.id?.split('@')[0];`.
   - In Baileys, `sock.user.id` has the form `<phone>:<device>@s.whatsapp.net` (e.g., `923001234567:14@s.whatsapp.net`). Because `jidNormalizedUser()` is NOT called on line 423, `config.phoneNumber` stores `923001234567:14`, whereas `senderPhone` on line 562 uses `jidNormalizedUser(sender).split('@')[0]` (`923001234567`). As a result, `senderPhone === config.phoneNumber` evaluates to `false`!
2. **Baileys v7 LID Compatibility Gaps (`sessionManager.ts:560-562, 615-623`):**
   - In Baileys v7, group `msg.key.participant` frequently carries a `@lid` identifier instead of `@s.whatsapp.net`. Splitting on `@` yields a LID rather than an E.164 phone number, breaking phone-based matching for `owners`, `monitors`, `blocked`, `muted`, and `htrTargets`.
3. **False "Credentials Cleared" on `DisconnectReason.loggedOut` (`sessionManager.ts:457-466`):**
   - Logs `"Logged out. Session credentials cleared."`, but **never calls** `deleteBaileysCreds()` or `clearBaileysKeys()`. Re-starting the session attempts to authenticate with revoked credentials again.
4. **Reconnection Race Between Backoff Timer, `shutdown()`, and Global Supervisor:**
   - `shutdown()` (`lines 1736-1776`) does not clear `this.reconnectTimer`, does not reset `this.isConnecting`, `this.isHaxRunning`, `this.isLpcRunning`, `this.haxChatJid`, `this.lpcChatJid`, or `this.lpcTargets`, and does not remove listeners before `sock.end(undefined)`.
   - On `515 restartRequired` (`lines 469-481`), DB `status` stays `'Connected'`/`'Connecting'`; if exponential backoff exceeds 120s, the global supervisor loop (`lines 1944-1960`) sees `!inst.isConnected && !inst.isConnecting` and triggers a competing `inst.connect()` concurrently with the pending `reconnectTimer`.
   - On `440 connectionReplaced` (`lines 484-503`), the code logs `"Session replaced"` and **still auto-reconnects forever**, guaranteeing an endless disconnect fight if another deployment or session is genuinely active.
   - `phoneNumberToPair` captured in `connect(phoneNumberToPair)` is forwarded to every future automatic reconnect (`lines 477, 499, 520`), which could erroneously request pairing codes after a disconnect.
5. **Loop Recovery Defects (`recoverActiveLoops`, lines 1797-1934):**
   - `leak`, `ment`, and `temp` loops capture a stale `config` snapshot in their `setInterval` closure; changes made via dashboard or WhatsApp commands do not apply until full reconnection.
   - `recoverActiveLoops()` loops over `state.leakChats` and `state.mentChats`, clearing `this.leakInterval` / `this.mentInterval` on each iteration — so if >1 chat was saved, only the **last** chat actually runs!
   - `persistActiveLoopsState()` (`line 1787`) saves `tempChats` with `texts: []` (unused), while `recoverActiveLoops()` reads `config.tempTexts`.
6. **`addbot` Pairing Race (`sessionManager.ts:956-981`):**
   - Calls `newSession.connect(phone)` (which triggers `requestPairingCode(phone)` on the QR event) AND also schedules a 5-second `setTimeout` calling `newSession.sock.requestPairingCode(phone)` directly, risking a null-pointer crash if `newSession.sock` is not ready or a double pairing request.

---

## J. Important Risks & Unresolved Questions

### High-Priority Risks
1. **WhatsApp Ban & Platform Policy Risk:** V1's core automated loops (`hax`, `lpc`, `ment`, `leak`, `temp`, `htr`, `nuke`) and default abusive template files (`data/*.txt`) present severe WhatsApp account ban risks and platform abuse/ToS liability if exposed to multi-tenant customers without strict redesign, consent controls, and rate limits.
2. **Immediate Compromise Risk If Deployed As-Is:** Anyone who knows or discovers the URL can log into any account (via `/api/supabase/auth/google-login`), read all sessions/QR codes/pairing codes (via unauthenticated REST + WebSockets), hijack any bot profile ID, or overwrite global templates.
3. **Ephemeral Filesystem Data Loss:** On container hosts (Railway, Render, Cloud Run), `data/*.txt` and `data/supabase_db.json` are lost on every redeploy unless migrated to persistent database/object storage.

### Unresolved Questions to Clarify Before Phase 1
1. **Product Scope for V2:** Which V1 capabilities are legitimately required for Haxtanx V2 customers (e.g., compliant auto-responders, group administration, scheduled broadcasts with opt-in/rate limits), and which abusive/destructive commands (`nuke`, `hax`, `lpc`, `leak`, `htr`, abusive `data/*.txt` seed defaults) should be **removed** or **fundamentally redesigned**?
2. **Target Deployment & Database:** Will V2 target PostgreSQL (e.g., Supabase / Cloud SQL / Railway Postgres) exclusively, and do you need horizontal multi-worker scaling or a single-node architecture with Redis/BullMQ queues?
3. **Authentication Provider:** Should V2 use real email/password auth (bcrypt/scrypt + JWT/HTTP-only sessions), Supabase Auth, Firebase Auth, or real Google OAuth — and should self-registration or invite-only customer onboarding be used?
4. **Legacy Firebase Project (`phat-mode-qtxfk`):** Is the Firestore database referenced in `firebase-applet-config.json` still active or holding production data, or should all Firebase artifacts be removed in V2?
5. **Existing Production Data:** Is there an existing live PostgreSQL database with V1 customer rows/Baileys credentials that must be migrated cleanly to V2 without forcing users to re-pair WhatsApp?
