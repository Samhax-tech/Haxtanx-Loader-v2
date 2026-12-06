import { SYSTEM_ROLES } from '@haxtanx/shared';
import type { Database } from './client.js';
import { roles } from './schema/roles.js';

/**
 * Canonical PostgreSQL transactional advisory lock key shared across
 * bootstrapFullOwner and all runtime full_owner role / status mutations
 * so concurrent operations serialize safely against the same lock.
 */
export const FULL_OWNER_ADVISORY_LOCK_KEY = 'haxtanx:full_owner_role_mutation';

export const DEFAULT_SYSTEM_ROLES = [
  {
    code: SYSTEM_ROLES.CUSTOMER,
    name: 'Customer',
    description: 'Standard customer account with access only to own resources.',
    isSystem: true
  },
  {
    code: SYSTEM_ROLES.FULL_OWNER,
    name: 'Full Owner',
    description:
      'Highest-privilege platform owner role. Assignable only via auditable administrative bootstrap or authorized role workflow.',
    isSystem: true
  }
] as const;

type RoleExecutor = Pick<Database, 'insert'>;

/**
 * Idempotently ensures canonical system roles exist in the roles table.
 * Safe to run repeatedly inside transactions or during bootstrap.
 */
export async function ensureSystemRoles(db: RoleExecutor): Promise<void> {
  await db
    .insert(roles)
    .values([...DEFAULT_SYSTEM_ROLES])
    .onConflictDoNothing({ target: roles.code });
}
