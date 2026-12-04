# `@haxtanx/database`

PostgreSQL persistence layer and migration infrastructure for Haxtanx V2.

## ORM Decision: Drizzle ORM vs. Prisma

We selected **Drizzle ORM (`drizzle-orm` + `drizzle-kit` + `pg`)** over Prisma for Haxtanx V2:

1. **Zero native query-engine binaries:** Drizzle runs pure TypeScript directly over `node-postgres` (`pg`), keeping Docker images small and ensuring seamless portability across Oracle Cloud VM architectures (`x86_64` and `ARM64` Ampere A1) without OpenSSL/musl binary mismatches.
2. **Explicit SQL and pool control:** Phase 0 audited V1's severe bottleneck with Baileys Signal key I/O. Drizzle gives direct access to PostgreSQL `pg.Pool`, multi-row batched upserts, `JSONB`, advisory locks, and transactions.
3. **Inspectable SQL migrations:** `drizzle-kit generate` produces standard versioned `.sql` migration files under `drizzle/` that can be reviewed in PRs and applied programmatically via `pnpm db:migrate`.
4. **No codegen bottleneck:** Schema definitions in `src/schema/` immediately infer TypeScript types without requiring a separate code-generation step before `tsc` or tests.

## Phase 1 Scope

Only the minimal `_haxtanx_system_meta` table is defined in Phase 1 to verify PostgreSQL connectivity and Drizzle migrations. Full business schemas will be introduced in Phase 2+.
