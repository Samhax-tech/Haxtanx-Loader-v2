import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { getTableName } from 'drizzle-orm';
import { describe, expect, it } from 'vitest';
import {
  bootstrapFullOwner,
  createDedicatedListenerClient,
  DEFAULT_SYSTEM_ROLES,
  exists,
  FULL_OWNER_ADVISORY_LOCK_KEY,
  schema,
  type Database
} from '../index.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const drizzleDir = path.resolve(currentDir, '../../drizzle');

describe('@haxtanx/database Phase 2A schema, migration & bootstrap lock integrity (unit)', () => {
  it('defines all expected normalized PostgreSQL tables', () => {
    expect(getTableName(schema.systemMetadata)).toBe('_haxtanx_system_meta');
    expect(getTableName(schema.users)).toBe('users');
    expect(getTableName(schema.roles)).toBe('roles');
    expect(getTableName(schema.userRoles)).toBe('user_roles');
    expect(getTableName(schema.authSessions)).toBe('auth_sessions');
    expect(getTableName(schema.emailVerificationTokens)).toBe('email_verification_tokens');
    expect(getTableName(schema.bots)).toBe('bots');
    expect(getTableName(schema.auditLogs)).toBe('audit_logs');
  });

  it('defines canonical customer and full_owner roles cleanly', () => {
    const codes = DEFAULT_SYSTEM_ROLES.map((role) => role.code);
    expect(codes).toEqual(['customer', 'full_owner']);
  });

  it('preserves 0000, 0001, 0002, and 0003 migrations intact and adds 0004 optional-email migration', () => {
    const phase1Migration = path.join(drizzleDir, '0000_curved_sage.sql');
    const phase2aMigration = path.join(drizzleDir, '0001_phase_2a_auth_foundation.sql');
    const remediationMigration = path.join(drizzleDir, '0002_phase_2a_security_remediation.sql');
    const identityMigration = path.join(drizzleDir, '0003_phase_2a_1_user_identity.sql');
    const optionalEmailMigration = path.join(drizzleDir, '0004_phase_2a_1_optional_email.sql');
    const journalPath = path.join(drizzleDir, 'meta/_journal.json');

    expect(fs.existsSync(phase1Migration)).toBe(true);
    expect(fs.existsSync(phase2aMigration)).toBe(true);
    expect(fs.existsSync(remediationMigration)).toBe(true);
    expect(fs.existsSync(identityMigration)).toBe(true);
    expect(fs.existsSync(optionalEmailMigration)).toBe(true);

    const journal = JSON.parse(fs.readFileSync(journalPath, 'utf8')) as {
      entries: Array<{ idx: number; tag: string }>;
    };
    expect(journal.entries.map((entry) => entry.tag)).toEqual([
      '0000_curved_sage',
      '0001_phase_2a_auth_foundation',
      '0002_phase_2a_security_remediation',
      '0003_phase_2a_1_user_identity',
      '0004_phase_2a_1_optional_email'
    ]);

    const sql0001 = fs.readFileSync(phase2aMigration, 'utf8');
    expect(sql0001).toContain('CREATE TABLE "users"');
    expect(sql0001).toContain('CREATE TABLE "auth_sessions"');
    expect(sql0001).toContain('CREATE TABLE "email_verification_tokens"');
    expect(sql0001).toContain('CREATE TABLE "bots"');
    expect(sql0001).toContain('CREATE TABLE "roles"');
    expect(sql0001).toContain('CREATE TABLE "user_roles"');
    expect(sql0001).toContain('CREATE TABLE "audit_logs"');
    expect(sql0001).toContain('users_email_lower_unique_idx');

    const sql0002 = fs.readFileSync(remediationMigration, 'utf8');
    expect(sql0002).toContain('DROP INDEX "user_roles_user_role_unique_idx"');
    expect(sql0002).toContain('CREATE UNIQUE INDEX "user_roles_active_user_role_unique_idx"');
    expect(sql0002).toContain('WHERE "user_roles"."revoked_at" is null');

    const sql0003 = fs.readFileSync(identityMigration, 'utf8');
    expect(sql0003).toContain('ALTER TABLE "users" ADD COLUMN "name" text');
    expect(sql0003).toContain('ALTER TABLE "users" ADD COLUMN "username" text');
    expect(sql0003).toContain('ALTER TABLE "users" ADD COLUMN "phone_number" text');
    expect(sql0003).toContain('ALTER TABLE "users" ADD COLUMN "phone_verified" boolean DEFAULT false NOT NULL');
    expect(sql0003).toContain('ALTER TABLE "users" ADD COLUMN "phone_verified_at" timestamp with time zone');
    expect(sql0003).toContain(
      'CREATE UNIQUE INDEX "users_username_lower_unique_idx" ON "users" USING btree (lower("username")) WHERE "users"."username" is not null'
    );
    expect(sql0003).toContain(
      'CREATE UNIQUE INDEX "users_phone_number_unique_idx" ON "users" USING btree ("phone_number") WHERE "users"."phone_number" is not null'
    );

    const sql0004 = fs.readFileSync(optionalEmailMigration, 'utf8');
    expect(sql0004).toContain('ALTER TABLE "users" ALTER COLUMN "email" DROP NOT NULL');
    expect(sql0004).toContain(
      'ALTER TABLE "users" ADD CONSTRAINT "users_contact_required_check" CHECK ("users"."email" is not null or "users"."phone_number" is not null)'
    );
    expect(sql0004).not.toContain('DROP INDEX');
    expect(sql0004).not.toContain('DELETE FROM');
  });

  it('acquires pg_advisory_xact_lock and row-level FOR UPDATE lock during bootstrapFullOwner and inserts without overwriting revoked rows (Fixes 6 & 13)', async () => {
    const executedSqlChunks: string[] = [];
    let rolesForUpdateCalled = false;
    let userRolesInsertedValues: unknown = null;
    let userRolesOnConflictCalled = false;
    let auditInsertedValues: unknown = null;
    let existingOwnerPresent = false;

    const fakeDb = {
      transaction: async <T>(fn: (tx: unknown) => Promise<T>): Promise<T> => {
        let selectCallIndex = 0;
        const fakeTx = {
          execute: async (query: { queryChunks?: Array<{ value?: string[] }> }) => {
            const text = JSON.stringify(query);
            executedSqlChunks.push(text);
            return { rows: [] };
          },
          insert: (table: unknown) => {
            if (table === schema.roles) {
              return {
                values: () => ({
                  onConflictDoNothing: async () => []
                })
              };
            }
            if (table === schema.userRoles) {
              return {
                values: (vals: unknown) => {
                  userRolesInsertedValues = vals;
                  return {
                    then: (resolve: (v: unknown) => void) => resolve([]),
                    onConflictDoUpdate: () => {
                      userRolesOnConflictCalled = true;
                      return Promise.resolve([]);
                    }
                  };
                }
              };
            }
            if (table === schema.auditLogs) {
              return {
                values: async (vals: unknown) => {
                  auditInsertedValues = vals;
                  return [];
                }
              };
            }
            throw new Error('Unexpected table insert');
          },
          select: () => ({
            from: (table: unknown) => {
              selectCallIndex += 1;
              if (table === schema.roles && selectCallIndex === 1) {
                return {
                  where: () => ({
                    for: (mode: string) => {
                      if (mode === 'update') rolesForUpdateCalled = true;
                      return {
                        limit: async () => [{ id: 'role-full-owner', code: 'full_owner' }]
                      };
                    }
                  })
                };
              }
              if (table === schema.userRoles) {
                return {
                  where: () => ({
                    limit: async () => (existingOwnerPresent ? [{ id: 'existing-owner-row' }] : [])
                  })
                };
              }
              if (table === schema.users) {
                return {
                  where: () => ({
                    for: () => ({
                      limit: async () => [
                        {
                          id: 'user-owner-1',
                          email: 'owner@haxtanx.com',
                          emailVerified: true,
                          accountStatus: 'active'
                        }
                      ]
                    })
                  })
                };
              }
              throw new Error('Unexpected select');
            }
          })
        };

        return fn(fakeTx);
      }
    } as unknown as Database;

    const result = await bootstrapFullOwner(fakeDb, {
      targetEmail: 'OWNER@Haxtanx.com',
      confirmBootstrap: true,
      pendingWhatsAppIdentity: '15551234567@s.whatsapp.net'
    });

    expect(result.userId).toBe('user-owner-1');
    expect(result.roleCode).toBe('full_owner');
    expect(result.whatsappIdentityVerified).toBe(false);
    expect(executedSqlChunks.some((chunk) => chunk.includes('pg_advisory_xact_lock'))).toBe(true);
    expect(
      executedSqlChunks.some((chunk) => chunk.includes(FULL_OWNER_ADVISORY_LOCK_KEY))
    ).toBe(true);
    expect(FULL_OWNER_ADVISORY_LOCK_KEY).toBe('haxtanx:full_owner_role_mutation');
    expect(rolesForUpdateCalled).toBe(true);
    expect(userRolesInsertedValues).toMatchObject({
      userId: 'user-owner-1',
      roleId: 'role-full-owner',
      assignedReason: 'initial_owner_bootstrap'
    });
    expect(userRolesOnConflictCalled).toBe(false);
    expect(auditInsertedValues).toMatchObject({
      action: 'rbac.full_owner_bootstrapped',
      targetId: 'user-owner-1'
    });

    // Second run when an active owner exists must fail
    existingOwnerPresent = true;
    await expect(
      bootstrapFullOwner(fakeDb, {
        targetEmail: 'owner@haxtanx.com',
        confirmBootstrap: true
      })
    ).rejects.toThrow(/already exists/);
  });

  it('exports Drizzle exists helper and constructs a dedicated keepalive pg.Client for LISTEN/NOTIFY', () => {
    expect(typeof exists).toBe('function');

    const listenerClient = createDedicatedListenerClient({
      connectionString: 'postgresql://user:pass@localhost:5432/haxtanx',
      applicationName: 'test-listener'
    });
    expect(listenerClient).toBeDefined();
    expect(typeof listenerClient.connect).toBe('function');
    expect(typeof listenerClient.query).toBe('function');
    expect(typeof listenerClient.on).toBe('function');
    expect(typeof listenerClient.end).toBe('function');
  });
});
