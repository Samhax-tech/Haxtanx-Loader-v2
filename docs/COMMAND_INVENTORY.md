# Haxtanx Loader V1 — Complete Bot Command & Automation Inventory

**Primary Source File:** `src/server/sessionManager.ts`  
**Message Entry Point:** `WhatsAppBotInstance.processMessage()` (`lines 543–700`)  
**Command Dispatcher:** `WhatsAppBotInstance.handleCommand()` (`lines 859–1734`)

---

## 1. Command Parsing, Prefix & Authorization Mechanics

### Prefix Detection (`src/server/sessionManager.ts:588–612`)
A message is classified as a command (`isCommand = true`) if trimmed message text matches **any** of the following (in order):
1. Starts with `config.prefix || '%'` (configurable via `pre` command)
2. Starts with `.` (**hardcoded**, always active regardless of `config.prefix`)
3. Starts with `!` (**hardcoded**, always active regardless of `config.prefix`)
4. Exact case-insensitive match (no prefix required): `hax start`, `stop hax`, `stop lpc`, `stopall`
5. Case-insensitive prefixless startsWith: `hax ` (e.g., `hax stop`, `hax anything`)

> **Verified Defect — Dead Code Collision:** Because `.` is checked at `line 595` before non-command handlers, any message equal to `..` sets `isCommand = true` and returns at `line 627` or `line 631`. Therefore the HTR trigger `else if (text === '..')` at `line 647` is **completely unreachable**.

### Authorization Model (`src/server/sessionManager.ts:614–628`)
A sender is authorized to execute commands if **any** of the following holds:
1. `config.owners?.includes(senderPhone)`
2. `senderPhone === config.phoneNumber` *(Broken in practice when `sock.user.id` includes `:device`, because `line 423` stores `sock.user.id.split('@')[0]` without `jidNormalizedUser`)*
3. `this.sock.onWhatsApp(senderPhone)` returns a `lid` present in the hardcoded global `mainOwnerLids` Set (`lines 183–193`, containing 9 LIDs). *(Severe multi-tenant backdoor across all customer sessions)*

> **Verified Defect — Blocked vs Command Order:** `config.blocked` is checked at `line 635` **after** `muted` (`line 582`) and **after** `isCommand` (`line 614`). Contrary to `help` text ("Stop user from commands"), blocking a user does NOT stop them from executing commands if they are an owner, nor does it stop `muted` auto-replies.

---

## 2. Complete Command Inventory

All commands below live in `src/server/sessionManager.ts` inside `handleCommand()` (`lines 859–1734`) unless noted otherwise. All prefixed commands accept `<config.prefix>`, `.`, or `!`.

### A. System, Configuration & Node Management Commands

| Command & Aliases | Source & Lines | Existing Behavior | Required Permissions | Dependencies | Status | V2 Recommendation |
|---|---|---|---|---|---|---|
| `ping` | `sessionManager.ts:884–886` | Replies with hardcoded static liveness string (`Pong! DADDY HAMZA LOADER...`). Does not measure actual latency. | Command Owner (`owners` / `phoneNumber` / `mainOwnerLids`) | Baileys `sendMessage` | **Working** | **Modify** — Remove hardcoded developer branding; report real latency/health metrics. |
| `help` | `sessionManager.ts:985–1049` | Sends formatted multi-section command menu + random watermark. | Command Owner | `config.prefix`, `WATERMARKS` | **Partially Broken** — Advertises non-existent `addhatxt`/`rmhatxt` (missing space); omits `addbot`, `rmtext`, `stoplpc`, `stop`, `leave`, `rm temp`, `temp rm`; misstates `block` behavior. | **Modify** — Auto-generate help from a structured command registry so docs never drift from code; remove hardcoded branding/Telegram handle. |
| `stats` | `sessionManager.ts:1375–1389` | Replies with session uptime, `msgs`, `replies`, `cmds`, and list counts. | Command Owner | `config.stats`, `config.owners`, `config.responseTexts`, `config.haterNames` | **Working** *(counts may undercount due to RMW race conditions; shows `NaN`/huge uptime if `stats.start` is `0` after wipe)* | **Modify** — Use atomic counters, remove hardcoded `"Premium Daddy Hamza"`, handle `start === 0`. |
| `pre <char>` | `sessionManager.ts:1051–1059` | Changes `config.prefix` (1–2 chars) in DB. | Command Owner | DB `updateDoc` (`prefix`) | **Partially Broken** — `.` and `!` remain hardcoded active prefixes even after changing `config.prefix`. | **Modify** — Honor configured prefix exclusively (or make fallback prefixes configurable per tenant). |
| `set del <type> <seconds>` | `sessionManager.ts:1542–1564` | Sets `config.delays[type]` where `type` ∈ `[ment, hax, lpc, leak, htr, temp]` and `seconds > 0`. | Command Owner | DB `updateDoc` (`delays`) | **Partially Broken** — Running `leak`, `ment`, and `temp` intervals capture stale `config` and ignore updates until restart. Allows `1s` spam delays (no safe floor/cap). | **Modify** — Enforce tenant-safe min/max bounds, hot-reload active schedules, and drop removed spam types. |
| `addbot <phone>` *(Hidden — not in `help`)* | `sessionManager.ts:888–983` | Provisions a brand-new `BotSession` in DB under `config.ownerId`, spawns a new `WhatsAppBotInstance`, starts pairing mode, and replies after 5s with pairing code. | Command Owner **AND** (`owners` / `phoneNumber` / 3 hardcoded fallback phone numbers at `line 890`) | `saveSession`, `SessionManager`, Baileys `requestPairingCode` | **Partially Broken / High Risk** — Races `connect(phone)`'s QR-triggered `requestPairingCode` with a 5s `setTimeout` calling `newSession.sock.requestPairingCode(phone)` (throws if `sock` not ready); bypasses web quota/billing; contains hardcoded fallback numbers; seeds abusive `responseTexts`. | **Modify or Remove** — If kept for admins, move behind authenticated tenant quota/plan checks, remove hardcoded phones & abusive defaults, and fix pairing race. |

### B. Access Control, Moderation & Filter Commands

| Command & Aliases | Source & Lines | Existing Behavior | Required Permissions | Dependencies | Status | V2 Recommendation |
|---|---|---|---|---|---|---|
| `owners` | `sessionManager.ts:1285–1287` | Lists phone numbers in `config.owners`. | Command Owner | `config.owners` | **Working** | **Preserve** (update for Baileys v7 LID + E.164 normalization). |
| `addowner <phone>` | `sessionManager.ts:1289–1296` | Strips non-digits and adds phone to `config.owners`. | Command Owner | DB `updateDoc` (`owners`) | **Working** *(no E.164 length validation; breaks on LID-only group senders)* | **Modify** — Validate E.164/LID, restrict to primary tenant owner/admin role, audit-log changes. |
| `removeowner <phone>` | `sessionManager.ts:1298–1305` | Removes phone from `config.owners`. | Command Owner | DB `updateDoc` (`owners`) | **Working** *(any co-owner can remove all other owners, causing lockout)* | **Modify** — Introduce role hierarchy (Primary Owner vs Operator) to prevent lockout. |
| `monitors` | `sessionManager.ts:1307–1309` | Lists phone numbers in `config.monitors`. | Command Owner | `config.monitors` | **Working** | **Preserve** (rename/scope cleanly for compliant auto-reply rules). |
| `addmonitor <phone>` | `sessionManager.ts:1311–1318` | Adds phone to `config.monitors` (triggers 3s auto-reply when they send letters). | Command Owner | DB `updateDoc` (`monitors`) | **Working** | **Modify** — Add rate limits, cooldowns, and opt-in/auto-reply rule configuration. |
| `removemonitor <phone>` | `sessionManager.ts:1320–1327` | Removes phone from `config.monitors`. | Command Owner | DB `updateDoc` (`monitors`) | **Working** | **Preserve** |
| `blocked` | `sessionManager.ts:1353–1355` | Lists phone numbers in `config.blocked`. | Command Owner | `config.blocked` | **Working** | **Preserve** |
| `block <phone>` | `sessionManager.ts:1357–1364` | Adds phone to `config.blocked`. | Command Owner | DB `updateDoc` (`blocked`) | **Partially Broken** — Checked after `muted` and `isCommand`, so does NOT block commands or mute replies as `help` claims. | **Modify** — Enforce blocklist immediately at top of message pipeline (except primary owner safety check). |
| `unblock <phone>` | `sessionManager.ts:1366–1373` | Removes phone from `config.blocked`. | Command Owner | DB `updateDoc` (`blocked`) | **Working** | **Preserve** |
| `mute` *(via mention or reply)* | `sessionManager.ts:1329–1339` | Group-only. Extracts mentioned/quoted JID phone and adds to `config.muted`. Causes bot to auto-reply to every message from that user (harassment responder, NOT WhatsApp mute). | Command Owner | Group context, DB `updateDoc` (`muted`) | **Working (Misleading Name / Abuse Vector)** — Fails if JID is LID and user sends from phone JID or vice versa. | **Remove or Redesign** — Replace harassment auto-replier with real moderation (e.g., delete messages / warn / rate-limited quiet mode with admin consent). |
| `unmute` *(via mention or reply)* | `sessionManager.ts:1341–1351` | Group-only. Removes mentioned/quoted user from `config.muted`. | Command Owner | Group context, DB `updateDoc` (`muted`) | **Working** | **Modify** — Align with redesigned moderation feature. |

### C. Group Management Commands

| Command & Aliases | Source & Lines | Existing Behavior | Required Permissions | Dependencies | Status | V2 Recommendation |
|---|---|---|---|---|---|---|
| `join <group-link>` | `sessionManager.ts:1061–1073` | Extracts 20–24 char invite code from `chat.whatsapp.com/...` URL (or raw code) and calls `sock.groupAcceptInvite()`. | Command Owner | Baileys `groupAcceptInvite` | **Needs Testing** (regex `{20,24}` may reject newer invite codes of different length; no rate limit). | **Modify** — Add rate limit, audit logging, and tenant permission flag. |
| `left`, `leave` | `sessionManager.ts:1075–1085` | Group-only. Sends exit notice and calls `sock.groupLeave(chatJid)`. | Command Owner | Group context, Baileys `groupLeave` | **Working** | **Preserve** (cleanly stop any active schedules tied to that group upon leaving). |
| `nuke` | `sessionManager.ts:1391–1445` | Group-only (requires bot admin). Renames group (`☣️ DOMAIN SHATTERED ☣️`), overwrites description, locks settings, enables announcement-only, revokes invite, demotes all non-owner admins (1.2s delay), removes all non-owner members (1.5s delay). | Command Owner + Bot Group Admin | Baileys `groupMetadata`, `groupUpdateSubject`, `groupUpdateDescription`, `groupSettingUpdate`, `groupRevokeInvite`, `groupParticipantsUpdate` | **Needs Testing / Extreme Abuse Risk** — High ban risk and destructive griefing tool; LID mismatch may accidentally evict/demote owners. | **Remove** — Destructive group-takeover/wipeout tool is incompatible with a safe multi-customer V2 platform. |

### D. Template File Management Commands (Global Filesystem — Multi-Tenant Broken)

| Command & Aliases | Source & Lines | Existing Behavior | Required Permissions | Dependencies | Status | V2 Recommendation |
|---|---|---|---|---|---|---|
| `addtext <text>` *(Legacy)* | `sessionManager.ts:1087–1098` | Appends text (`\n` escaped) to global `data/hater.txt`. | Command Owner | Local FS `data/hater.txt` | **Working (Cross-Tenant Leak)** | **Remove / Replace** with per-session DB template CRUD. |
| `rmtext <text>` *(Undocumented in `help`)* | `sessionManager.ts:1100–1112` | Removes exact matching line from global `data/hater.txt`. | Command Owner | Local FS `data/hater.txt` | **Working (Cross-Tenant Leak)** | **Remove / Replace** with per-session DB template CRUD. |
| `add hatxt <text>` *(Help mislabels as `addhatxt`)* | `sessionManager.ts:1566, 1579–1587` | Appends text to global `data/hater.txt`. | Command Owner | Local FS `data/hater.txt` | **Working (Docs Mismatch & Cross-Tenant Leak)** | **Remove / Replace** with per-session DB templates. |
| `rm hatxt <text>` *(Help mislabels as `rmhatxt`)* | `sessionManager.ts:1621, 1635–1644` | Removes exact line from global `data/hater.txt`. | Command Owner | Local FS `data/hater.txt` | **Working (Docs Mismatch & Cross-Tenant Leak)** | **Remove / Replace** with per-session DB templates. |
| `addhatxt` / `rmhatxt` *(Ghost commands in `help`)* | `sessionManager.ts:1018–1019` | Listed in `help` output, **no `case` handler exists** in `handleCommand()`. | N/A | None | **Broken (Unimplemented)** — Returns `"Command not found"`. | **Remove** from help/docs. |
| `add lptxt <text>` | `sessionManager.ts:1566, 1570–1578` | Appends text to global `data/lpc.txt`. | Command Owner | Local FS `data/lpc.txt` | **Working (Cross-Tenant Leak)** | **Remove** (if `lpc` removed) or migrate to per-tenant DB. |
| `rm lptxt <text>` | `sessionManager.ts:1621, 1625–1634` | Removes exact line from global `data/lpc.txt`. | Command Owner | Local FS `data/lpc.txt` | **Working (Cross-Tenant Leak)** | **Remove** (if `lpc` removed) or migrate to per-tenant DB. |
| `addmtxt <text>` | `sessionManager.ts:1114–1125` | Appends text to global `data/mon.txt`. | Command Owner | Local FS `data/mon.txt` | **Broken (Dead Storage)** — `mon.txt` is NEVER read when monitors trigger (`sendAutoReplyText` reads `config.responseTexts` instead). | **Modify / Replace** — Store auto-reply templates per session in DB and actually read them. |
| `rmmtxt <text>` | `sessionManager.ts:1127–1139` | Removes exact line from global `data/mon.txt`. | Command Owner | Local FS `data/mon.txt` | **Broken (Dead Storage)** — Same `mon.txt` bug. | **Modify / Replace** — Per-session DB template management. |
| `add hrtext <text>` | `sessionManager.ts:1566, 1608–1614` | Sets `config.hrtext` in DB **and** appends text to global `data/htr.txt`. | Command Owner | DB `updateDoc` (`hrtext`), Local FS `data/htr.txt` | **Partially Broken** — `config.hrtext` is never read; only `data/htr.txt` is read, leaking across tenants. | **Remove** (with HTR) or migrate to per-tenant DB. |

### E. Automated Spam, Mention-Flood & Targeted Responder Commands

| Command & Aliases | Source & Lines | Existing Behavior | Required Permissions | Dependencies | Status | V2 Recommendation |
|---|---|---|---|---|---|---|
| `addhater <name>` | `sessionManager.ts:1141–1148` | Adds string `<name>` to `config.haterNames`. | Command Owner | DB `updateDoc` (`haterNames`) | **Working** | **Remove** (harassment spam feature). |
| `rmhater <name>` | `sessionManager.ts:1150–1157` | Removes `<name>` from `config.haterNames`. | Command Owner | DB `updateDoc` (`haterNames`) | **Working** | **Remove** |
| `haters` | `sessionManager.ts:1159–1162` | Lists `config.haterNames`. | Command Owner | `config.haterNames` | **Working** | **Remove** |
| `hax start`, `<pre>hax start` | `sessionManager.ts:602, 609, 1164–1172, 756–804` | Starts recursive `setTimeout` loop (`runHaxSpam`) sending `*<haterName>*` + random line from `data/hater.txt` + watermark every `delays.hax` or random 9/12/15s. Persists to `activeLoops`. | Command Owner | `config.haterNames`, `data/hater.txt`, `WATERMARKS`, `activeLoops` | **Working (Abuse/Ban Risk)** | **Remove** — Unsolicited harassment loop; if scheduled broadcasts are desired in V2, rebuild as an opt-in, rate-limited scheduler. |
| `hax stop`, `<pre>hax stop`, `stop hax` | `sessionManager.ts:603, 609, 1173–1181, 1190–1198` | Stops `hax` spam timer and updates `activeLoops`. | Command Owner | `this.haxTimer`, `activeLoops` | **Working** | **Remove** (replace with unified job stop control). |
| `lpc @user...` (typically `.lpc @user`) | `sessionManager.ts:1246–1283, 806–857` | Extracts mentioned JIDs (or digits from text) and runs recursive `runLpcSpam` mentioning targets with random lines from `data/lpc.txt` + watermark every `delays.lpc` or 8/10/12s. | Command Owner | `data/lpc.txt`, `WATERMARKS`, `activeLoops` | **Partially Broken (Timer Stack Bug & Abuse Risk)** — Re-invoking while active starts duplicate overlapping loops without clearing `this.lpcTimer`. | **Remove** — Mention-flooding harassment tool; severe ban risk. |
| `lpc stop`, `stop lpc`, `stoplpc` *(stoplpc prefixed only)* | `sessionManager.ts:604, 1199–1208, 1236–1244, 1248–1259` | Stops `lpc` loop and clears `lpcTargets`. | Command Owner | `this.lpcTimer`, `activeLoops` | **Working** | **Remove** |
| `stop [all]` / `stopall` | `sessionManager.ts:605, 1188–1234` | `stop all` (prefixed) stops ONLY `lpc`! `stop` (no arg) and `stopall` (prefixless or prefixed) stop `hax` and `lpc` ONLY. | Command Owner | `haxTimer`, `lpcTimer`, `activeLoops` | **Broken** — Claims "All active background spamming systems successfully shutdown", yet leaves `leak`, `ment`, and `temp` loops running! Also `stop all` fails to stop `hax`. | **Modify** — Replace with a true `jobs stop-all` emergency kill switch that stops every active scheduled task in the session/chat. |
| `add htr [phone\|reply\|mention]` | `sessionManager.ts:1566, 1588–1603` | Adds target phone to `config.htrTargets` (triggers automatic insulting replies whenever target speaks). | Command Owner | DB `updateDoc` (`htrTargets`) | **Partially Broken** — Dashboard `htrEnabled` toggle is never checked; `..` branch is dead code; LID mismatch in groups. | **Remove** — Targeted harassment auto-responder. |
| `rm htr [phone\|reply\|mention]` | `sessionManager.ts:1621, 1645–1659` | Removes target phone from `config.htrTargets`. | Command Owner | DB `updateDoc` (`htrTargets`) | **Working** | **Remove** |
| `add hname <name>` | `sessionManager.ts:1566, 1604–1607` | Sets `config.hname` prepended to HTR responses. | Command Owner | DB `updateDoc` (`hname`) | **Working** | **Remove** |
| `leak start` / `leak stop` | `sessionManager.ts:1447–1488` | Starts/stops `setInterval` sending random `config.leakImages` (`{ image: { url }, caption }`) every `delays.leak || 30`s. | Command Owner | `config.leakImages`, `delays.leak`, `activeLoops` | **Broken (Timer Leak, Stale Closure, SSRF Risk)** — Single `this.leakInterval` leaks timers if started in >1 chat; stale `config` closure; unvalidated URL fetching. | **Remove or Redesign** — Replace with a rate-limited, opt-in media scheduler using uploaded/validated assets (not arbitrary URLs). |
| `ment start` / `ment stop` | `sessionManager.ts:1490–1540` | Starts/stops `setInterval` tagging random user from `config.mentUsers` using `data/ment.txt` (fallback `config.responseTexts`) every `delays.ment || 10`s. | Command Owner | `config.mentUsers`, `data/ment.txt`, `delays.ment`, `activeLoops` | **Broken (Timer Leak & Stale Closure)** — Same single-interval leak and stale closure bugs as `leak`. | **Remove or Redesign** — Replace with rate-limited, consent-based group announcements/reminders. |
| `temp add <text>` | `sessionManager.ts:1669–1678` | Appends template string to `config.tempTexts`. | Command Owner | DB `updateDoc` (`tempTexts`) | **Working** | **Modify** — Migrate into structured per-session scheduled campaign/template manager. |
| `temp start` | `sessionManager.ts:1679–1709` | Starts per-chat `setInterval` (`this.tempIntervals`) sending random `config.tempTexts` + watermark every `delays.temp || 5`s. | Command Owner | `config.tempTexts`, `delays.temp`, `activeLoops` | **Partially Broken** — Captures stale `config` in closure (updates/clears don't apply until restart); 1s–5s spam rate; no max-count cap. | **Modify** — Enforce rate limits, max iterations/TTL, opt-in guardrails, and fresh DB/cache reads. |
| `temp stop` | `sessionManager.ts:1710–1719` | Stops per-chat `tempIntervals` timer and updates `activeLoops`. | Command Owner | `this.tempIntervals`, `activeLoops` | **Working** | **Modify** — Integrate into unified job manager. |
| `temp clear`, `temp rm`, `rm temp` | `sessionManager.ts:1660–1662, 1720–1722` | Clears `config.tempTexts` in DB. | Command Owner | DB `updateDoc` (`tempTexts`) | **Partially Broken** — Does not stop running `temp` intervals (which keep sending stale cached templates!). | **Modify** — Also pause/stop dependent running jobs when templates are cleared. |

---

## 3. Non-Command Automated Message Handlers (Hidden Outside `switch (cmd)`)

| Handler Name | Source & Lines | Trigger Condition | Existing Behavior | Status | V2 Recommendation |
|---|---|---|---|---|---|
| **Muted Auto-Replier** (`handleMutedReplier`) | `sessionManager.ts:581–585, 702–718` | Any message from `senderPhone ∈ config.muted` (checked BEFORE commands & blocked list). | Waits 1s, quotes message, mentions sender, sends random `config.responseTexts`. | **Working (High Abuse Risk)** — Zero cooldown/rate limit; can create infinite bot-to-bot reply loops! | **Remove / Redesign** — Add loop detection, per-sender cooldown, and replace harassment behavior with compliant auto-responder rules. |
| **HTR Responder** | `sessionManager.ts:639–692` | Any non-command, non-blocked message from `senderPhone ∈ config.htrTargets`. | Replies to stickers, numeric messages, or ≥2-word messages using hardcoded abusive strings or `data/htr.txt` + `config.hname` + emoji after `delays.htr` or 1–3s. | **Partially Broken (Abuse Risk)** — Ignores `config.htrEnabled` dashboard toggle; `text === '..'` branch (`line 647`) is dead code; zero rate limit/cooldown. | **Remove** — Targeted harassment responder. |
| **Monitor Auto-Responder** (`sendAutoReplyText`) | `sessionManager.ts:694–699, 720–736` | Non-command, non-blocked message containing `[a-zA-Z]` from `senderPhone ∈ config.monitors`. | Sends `composing` presence, waits 3s, quotes sender with random `config.responseTexts`, sets `paused`. | **Partially Broken** — Dashboard says monitors use `mon.txt` (`TemplateFilesManager.tsx:127`), but code ignores `mon.txt` and reads `config.responseTexts`. Zero cooldown/rate limit (bot-to-bot loop risk). | **Modify** — Rebuild as a compliant keyword/contact auto-responder with per-user cooldowns, business-hours rules, opt-out keywords (`STOP`), and per-session templates. |

---

## 4. Automation Features Requiring Rate Limits & Consent Controls in V2

Every outbound automation in V1 currently has **zero platform-enforced rate limits**, **zero opt-in/opt-out consent tracking**, **zero per-tenant quotas**, and **zero bot-loop protection**:

1. **Continuous Loop Broadcasters (`hax`, `lpc`, `ment`, `leak`, `temp`):**
   - Currently run indefinitely (`setInterval` / recursive `setTimeout`) with delays as low as `1s` (`set del ... 1`) and automatically resume after restarts (`recoverActiveLoops`).
   - **V2 Controls Required:** Remove unsolicited harassment loops (`hax`, `lpc`, `htr`). For any legitimate scheduled messaging/announcements (`temp`, `ment`, `leak` equivalents), enforce:
     - Hard minimum intervals (e.g., ≥60s per chat) and per-session/per-minute/per-day outbound token-bucket quotas.
     - Explicit maximum message count or expiration window (no infinite unattended loops).
     - Explicit group/recipient opt-in flag and instant opt-out command (`STOP` / `UNSUBSCRIBE`).
     - Emergency global + per-session kill switch (`stopall` that genuinely halts all jobs).
2. **Reactive Auto-Responders (`monitors`, `muted`, `htr`):**
   - Currently fire on every single incoming message from a target with 1–3s delay, creating instant spam storms or infinite ping-pong loops if two bots reply to each other.
   - **V2 Controls Required:** Per-sender and per-chat cooldown windows (e.g., max 1 auto-reply per sender per N minutes), deduplication/loop-breaker detection, opt-out compliance, and strict tenant-scoped template libraries.
3. **Group Actions (`join`, `nuke`):**
   - `nuke` should be removed entirely.
   - `join` must be rate-limited (e.g., max N joins/hour), audited, and restricted to authorized admins.
4. **Dynamic Session Creation (`addbot`):**
   - Currently lets any WhatsApp owner spawn unlimited bot sessions bypassing UI/billing limits.
   - **V2 Controls Required:** Per-customer session quota enforcement and server-side RBAC.
