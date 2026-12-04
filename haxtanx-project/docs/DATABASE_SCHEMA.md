# Haxtanx V2 — PostgreSQL Database Schema & Migrations (Phase 2A)

PostgreSQL 16 is the **only** production database for Haxtanx V2, managed exclusively via Drizzle ORM (`@haxtanx/database`). There is no JSON fallback, SQLite, or in-memory production persistence.

---

## 1. Migration History

| Index | Migration File | Purpose |
|---|---|---|
| `0` | `packages/database/drizzle/0000_curved_sage.sql` | Phase 1 foundation metadata table (`_haxtanx_system_meta`). Preserved unchanged. |
| `1` | `packages/database/drizzle/0001_phase_2a_auth_foundation.sql` | Phase 2A enums, normalized auth/RBAC/bot/audit tables, foreign keys, and indexes. Preserved unchanged. |
| `2` | `packages/database/drizzle/0002_phase_2a_security_remediation.sql` | Replaces `user_roles_user_role_unique_idx` with partial unique index `user_roles_active_user_role_unique_idx (user_id, role_id) WHERE revoked_at IS NULL` so revoked role assignment history is preserved. |

---

## 2. PostgreSQL Enums

- **`user_account_status`**: `'active' | 'suspended' | 'disabled'`
- **`bot_status`**: `'inactive' | 'provisioning' | 'active' | 'suspended' | 'archived'`

*(Roles are modeled as a normalized table rather than a PostgreSQL enum so new roles can be added without `ALTER TYPE` migrations.)*

---

## 3. Tables & Relationships

### `users`
Stores customer and platform accounts. Never stores plaintext passwords.
- `id` (`uuid`, PK, `gen_random_uuid()`)
- `email` (`text`, `NOT NULL`) — stored normalized (`trim().toLowerCase()`)
- `password_hash` (`text`, `NOT NULL`) — Argon2id hash
- `email_verified` (`boolean`, `NOT NULL`, default `false`)
- `email_verified_at` (`timestamptz`, nullable)
- `account_status` (`user_account_status`, `NOT NULL`, default `'active'`)
- `created_at` (`timestamptz`, `NOT NULL`, default `now()`)
- `updated_at` (`timestamptz`, `NOT NULL`, default `now()`)
- `last_login_at` (`timestamptz`, nullable)
- **Indexes:** `users_email_unique_idx (email)`, `users_email_lower_unique_idx (lower(email))`, `users_account_status_idx (account_status)`, `users_created_at_idx (created_at)`.

### `roles` & `user_roles` (RBAC Foundation with Role History)
- **`roles`**: `id` (PK), `code` (`text`, unique — seeded idempotently with `'customer'` and `'full_owner'`), `name`, `description`, `is_system`, `created_at`, `updated_at`.
- **`user_roles`**: `id` (PK), `user_id` (FK → `users.id` `ON DELETE CASCADE`), `role_id` (FK → `roles.id` `ON DELETE RESTRICT`), `assigned_by_user_id` (nullable FK → `users.id` `ON DELETE SET NULL`), `assigned_reason`, `assigned_at`, `revoked_at`.
- **Indexes:**
  - `roles_code_unique_idx (code)`
  - `user_roles_active_user_role_unique_idx (user_id, role_id) WHERE revoked_at IS NULL` — enforces at most one **active** assignment per `(user_id, role_id)` while preserving immutable historical rows for revoked and later re-assigned roles.
  - `user_roles_user_id_idx (user_id)`
  - `user_roles_role_id_idx (role_id)`

### `auth_sessions`
Supports multiple concurrent devices per user, rotating refresh tokens, short-window multi-subdomain concurrency coordination, and family-wide reuse revocation.
- `id` (`uuid`, PK)
- `user_id` (FK → `users.id` `ON DELETE CASCADE`)
- `family_id` (`uuid`, `NOT NULL`) — shared across a login's rotated refresh chain
- `refresh_token_hash` (`text`, `NOT NULL`, unique) — HKDF-keyed HMAC-SHA-256 digest derived from `TOKEN_HASH_SECRET`
- `replaced_by_session_id` (nullable self-FK → `auth_sessions.id` `ON DELETE SET NULL`)
- `expires_at` (`timestamptz`, `NOT NULL`)
- `revoked_at` (`timestamptz`, nullable)
- `revoked_reason` (`text`, nullable)
- `created_at`, `last_used_at` (`timestamptz`, `NOT NULL`)
- `user_agent` (`text`, nullable, clamped to 512 chars at application layer), `ip_address` (`text`, nullable), `device_metadata` (`jsonb`, nullable)
- **Indexes:** `auth_sessions_refresh_token_hash_unique_idx`, `auth_sessions_user_id_idx`, `auth_sessions_family_id_idx`, `auth_sessions_expires_at_idx`, `auth_sessions_user_active_idx (user_id, revoked_at, expires_at)`.

### `email_verification_tokens`
Stores single-use, expiring verification token hashes only.
- `id` (`uuid`, PK)
- `user_id` (FK → `users.id` `ON DELETE CASCADE`)
- `token_hash` (`text`, `NOT NULL`, unique) — HKDF-keyed HMAC-SHA-256 digest derived from `TOKEN_HASH_SECRET`
- `expires_at` (`timestamptz`, `NOT NULL`)
- `used_at` (`timestamptz`, nullable)
- `created_at` (`timestamptz`, `NOT NULL`)
- **Indexes:** `email_verification_tokens_token_hash_unique_idx`, `email_verification_tokens_user_id_idx`, `email_verification_tokens_expires_at_idx`.

### `bots` (Foundational Ownership Model)
Establishes multi-tenant bot ownership without WhatsApp/Baileys session state yet.
- `id` (`uuid`, PK)
- `owner_user_id` (FK → `users.id` `ON DELETE CASCADE`)
- `name` (`text`, `NOT NULL`)
- `status` (`bot_status`, `NOT NULL`, default `'inactive'`)
- `created_at`, `updated_at` (`timestamptz`, `NOT NULL`)
- **Indexes:** `bots_owner_user_id_idx`, `bots_status_idx`, `bots_owner_created_at_idx (owner_user_id, created_at)`.

### `audit_logs` (Append-Oriented Security Audit Foundation)
- `id` (`uuid`, PK)
- `actor_user_id` (nullable FK → `users.id` `ON DELETE SET NULL` to preserve logs for system events and deleted users)
- `action` (`text`, `NOT NULL`)
- `target_type` (`text`, `NOT NULL`)
- `target_id` (`text`, nullable)
- `metadata` (`jsonb`, `NOT NULL`, default `'{}'`) — sanitized before insert to strip secret/token/password fields
- `ip_address` (`text`, nullable)
- `created_at` (`timestamptz`, `NOT NULL`)
- **Indexes:** `audit_logs_actor_user_id_idx`, `audit_logs_action_idx`, `audit_logs_target_idx (target_type, target_id)`, `audit_logs_created_at_idx`.

---

## 4. Relationship Summary

```text
users (1) ──< (N) user_roles (N) >── (1) roles
users (1) ──< (N) auth_sessions ──(self optional)──> auth_sessions (replaced_by_session_id)
users (1) ──< (N) email_verification_tokens
users (1) ──< (N) bots
users (0..1) ──< (N) audit_logs (actor_user_id, ON DELETE SET NULL)
```

---

## 5. Applying Migrations

Ensure PostgreSQL is running (e.g., via `pnpm docker:up` on your Docker host or Oracle Cloud VM) and `.env` has a valid `DATABASE_URL`:

```bash
cd haxtanx-project

# Generate new migration after future schema edits (never edit applied migrations)
pnpm db:generate --name=<descriptive_name>

# Apply pending migrations (0000, 0001, 0002) and idempotently ensure canonical system roles
pnpm db:migrate
```
