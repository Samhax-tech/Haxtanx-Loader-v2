import { describe, expect, it } from 'vitest';
import { FULL_OWNER_ADVISORY_LOCK_KEY, schema, type Database } from '@haxtanx/database';
import { PostgresAdminRepository } from '../admin/repository.js';

function createLockCapturingDb(): {
  db: Database;
  executedSql: string[];
  lockEventsPerTx: string[][];
} {
  const executedSql: string[] = [];
  const lockEventsPerTx: string[][] = [];

  const db = {
    transaction: async <T>(fn: (tx: unknown) => Promise<T>): Promise<T> => {
      const txLockEvents: string[] = [];
      lockEventsPerTx.push(txLockEvents);

      const fakeTx = {
        execute: async (query: unknown) => {
          const serialized = JSON.stringify(query);
          executedSql.push(serialized);
          if (serialized.toLowerCase().includes('pg_advisory_xact_lock')) {
            txLockEvents.push('advisory_lock');
          }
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
          throw new Error('Unexpected insert during lock verification');
        },
        select: () => ({
          from: (table: unknown) => {
            if (table === schema.roles) {
              return {
                where: () => ({
                  for: (mode: string) => ({
                    limit: async () => {
                      txLockEvents.push(`roles:${mode}`);
                      return [{ id: 'role-full-owner', code: 'full_owner' }];
                    }
                  }),
                  limit: async () => [{ id: 'role-full-owner', code: 'full_owner' }]
                })
              };
            }
            if (table === schema.users) {
              return {
                where: () => ({
                  for: (mode: string) => ({
                    limit: async () => {
                      txLockEvents.push(`users:${mode}`);
                      return [];
                    }
                  })
                })
              };
            }
            throw new Error('Unexpected select during lock verification');
          }
        })
      };

      return fn(fakeTx);
    }
  } as unknown as Database;

  return { db, executedSql, lockEventsPerTx };
}

describe('PostgresAdminRepository canonical Full Owner advisory lock consistency (AUD-2B-008 / S2-04)', () => {
  it('uses FULL_OWNER_ADVISORY_LOCK_KEY and acquires advisory -> roles FOR UPDATE -> users FOR UPDATE in consistent order across status, grant, and revoke transactions', async () => {
    const { db, executedSql, lockEventsPerTx } = createLockCapturingDb();
    const repo = new PostgresAdminRepository(db);

    const statusResult = await repo.updateUserAccountStatus({
      actorUserId: 'actor-1',
      targetUserId: 'missing-user',
      nextStatus: 'suspended'
    });
    const grantResult = await repo.grantFullOwner({
      actorUserId: 'actor-1',
      targetUserId: 'missing-user'
    });
    const revokeResult = await repo.revokeFullOwner({
      actorUserId: 'actor-1',
      targetUserId: 'missing-user'
    });

    expect(statusResult).toEqual({ outcome: 'not_found' });
    expect(grantResult).toEqual({ outcome: 'not_found' });
    expect(revokeResult).toEqual({ outcome: 'not_found' });

    expect(executedSql).toHaveLength(3);
    for (const serializedQuery of executedSql) {
      expect(serializedQuery.toLowerCase()).toContain('pg_advisory_xact_lock');
      expect(serializedQuery).toContain(FULL_OWNER_ADVISORY_LOCK_KEY);
      expect(serializedQuery).not.toContain('haxtanx:bootstrap_full_owner');
    }

    // S2-04: Identical deadlock-free lock order across all Full Owner mutating transactions
    expect(lockEventsPerTx).toEqual([
      ['advisory_lock', 'roles:update', 'users:update'],
      ['advisory_lock', 'roles:update', 'users:update'],
      ['advisory_lock', 'roles:update', 'users:update']
    ]);
  });
});
