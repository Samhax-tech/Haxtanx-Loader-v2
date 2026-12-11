import {
  and,
  count,
  desc,
  ensureSystemRoles,
  eq,
  exists,
  FULL_OWNER_ADVISORY_LOCK_KEY,
  inArray,
  isNull,
  schema,
  sql,
  type Database
} from '@haxtanx/database';
import {
  SYSTEM_ROLES,
  type AuthenticatedUser,
  type PaginatedResponse,
  type UserAccountStatus
} from '@haxtanx/shared';
import { toAuthenticatedUser } from '../auth/repository.js';
import type { BotOwnerLookup } from '../bots/service.js';
import { sanitizeSecurityMetadata } from '../rbac/audit.js';
import type { PostCommitRevocationEmitter } from '../ws/pgRevocationListener.js';

export interface ListUsersFilter {
  page: number;
  pageSize: number;
  status?: UserAccountStatus;
  role?: string;
}

export interface UpdateUserStatusInput {
  actorUserId: string;
  targetUserId: string;
  nextStatus: UserAccountStatus;
  reason?: string;
  ipAddress?: string | null;
  correlationId?: string;
}

export type UpdateUserStatusResult =
  | { outcome: 'updated'; user: AuthenticatedUser; previousStatus: UserAccountStatus }
  | { outcome: 'not_found' }
  | { outcome: 'unchanged'; user: AuthenticatedUser }
  | { outcome: 'last_full_owner_protected' };

export interface MutateFullOwnerRoleInput {
  actorUserId: string;
  targetUserId: string;
  reason?: string;
  ipAddress?: string | null;
  correlationId?: string;
}

export type GrantFullOwnerResult =
  | { outcome: 'granted'; user: AuthenticatedUser }
  | { outcome: 'not_found' }
  | { outcome: 'user_inactive' }
  | { outcome: 'already_assigned'; user: AuthenticatedUser };

export type RevokeFullOwnerResult =
  | { outcome: 'revoked'; user: AuthenticatedUser }
  | { outcome: 'not_found' }
  | { outcome: 'not_assigned'; user: AuthenticatedUser }
  | { outcome: 'last_full_owner_protected' };

export interface AdminRepository extends BotOwnerLookup {
  listUsers(filter: ListUsersFilter): Promise<PaginatedResponse<AuthenticatedUser>>;
  getUserById(userId: string): Promise<AuthenticatedUser | null>;
  updateUserAccountStatus(input: UpdateUserStatusInput): Promise<UpdateUserStatusResult>;
  grantFullOwner(input: MutateFullOwnerRoleInput): Promise<GrantFullOwnerResult>;
  revokeFullOwner(input: MutateFullOwnerRoleInput): Promise<RevokeFullOwnerResult>;
}

type DbExecutor = Pick<Database, 'select' | 'insert' | 'update' | 'delete' | 'execute'>;

async function fetchActiveRolesForUsers(
  executor: DbExecutor,
  userIds: string[]
): Promise<Map<string, string[]>> {
  const map = new Map<string, string[]>();
  if (userIds.length === 0) return map;

  const rows = await executor
    .select({
      userId: schema.userRoles.userId,
      roleCode: schema.roles.code
    })
    .from(schema.userRoles)
    .innerJoin(schema.roles, eq(schema.userRoles.roleId, schema.roles.id))
    .where(and(inArray(schema.userRoles.userId, userIds), isNull(schema.userRoles.revokedAt)));

  for (const row of rows) {
    const list = map.get(row.userId) ?? [];
    list.push(row.roleCode);
    map.set(row.userId, list);
  }
  return map;
}

async function hydrateAuthenticatedUser(
  executor: DbExecutor,
  userRow: schema.UserRow
): Promise<AuthenticatedUser> {
  const rolesMap = await fetchActiveRolesForUsers(executor, [userRow.id]);
  const roles = rolesMap.get(userRow.id) ?? [];
  return toAuthenticatedUser({
    ...userRow,
    roles
  });
}

export class PostgresAdminRepository implements AdminRepository {
  private readonly db: Database;
  private readonly revocationEmitter?: PostCommitRevocationEmitter;

  constructor(db: Database, revocationEmitter?: PostCommitRevocationEmitter) {
    this.db = db;
    this.revocationEmitter = revocationEmitter;
  }

  public async findUserSummaryById(
    userId: string
  ): Promise<{ id: string; accountStatus: string } | null> {
    const [row] = await this.db
      .select({
        id: schema.users.id,
        accountStatus: schema.users.accountStatus
      })
      .from(schema.users)
      .where(eq(schema.users.id, userId))
      .limit(1);

    return row ?? null;
  }

  public async listUsers(filter: ListUsersFilter): Promise<PaginatedResponse<AuthenticatedUser>> {
    const page = Math.max(1, filter.page);
    const pageSize = Math.min(100, Math.max(1, filter.pageSize));
    const offset = (page - 1) * pageSize;

    const conditions = [];
    if (filter.status) {
      conditions.push(eq(schema.users.accountStatus, filter.status));
    }

    if (filter.role) {
      const roleExistsSubquery = this.db
        .select({ one: sql`1` })
        .from(schema.userRoles)
        .innerJoin(schema.roles, eq(schema.userRoles.roleId, schema.roles.id))
        .where(
          and(
            eq(schema.userRoles.userId, schema.users.id),
            eq(schema.roles.code, filter.role),
            isNull(schema.userRoles.revokedAt)
          )
        );
      conditions.push(exists(roleExistsSubquery));
    }

    const whereClause = conditions.length > 0 ? and(...conditions) : undefined;

    const [totalRow] = await this.db
      .select({ total: count() })
      .from(schema.users)
      .where(whereClause);
    const total = Number(totalRow?.total ?? 0);

    const rows = await this.db
      .select()
      .from(schema.users)
      .where(whereClause)
      .orderBy(desc(schema.users.createdAt))
      .limit(pageSize)
      .offset(offset);

    const rolesMap = await fetchActiveRolesForUsers(
      this.db,
      rows.map((r) => r.id)
    );

    return {
      items: rows.map((row) =>
        toAuthenticatedUser({
          ...row,
          roles: rolesMap.get(row.id) ?? []
        })
      ),
      meta: {
        page,
        pageSize,
        total,
        totalPages: total === 0 ? 0 : Math.ceil(total / pageSize)
      }
    };
  }

  public async getUserById(userId: string): Promise<AuthenticatedUser | null> {
    const [row] = await this.db
      .select()
      .from(schema.users)
      .where(eq(schema.users.id, userId))
      .limit(1);

    if (!row) return null;
    return hydrateAuthenticatedUser(this.db, row);
  }

  public async updateUserAccountStatus(
    input: UpdateUserStatusInput
  ): Promise<UpdateUserStatusResult> {
    return this.db.transaction(async (tx) => {
      // Serialize with Full Owner role mutations so the last active Full Owner can never be suspended/disabled.
      await tx.execute(
        sql`select pg_advisory_xact_lock(hashtext(${FULL_OWNER_ADVISORY_LOCK_KEY}))`
      );

      const [fullOwnerRole] = await tx
        .select()
        .from(schema.roles)
        .where(eq(schema.roles.code, SYSTEM_ROLES.FULL_OWNER))
        .for('update')
        .limit(1);

      const [target] = await tx
        .select()
        .from(schema.users)
        .where(eq(schema.users.id, input.targetUserId))
        .for('update')
        .limit(1);

      if (!target) {
        return { outcome: 'not_found' };
      }

      if (target.accountStatus === input.nextStatus) {
        const user = await hydrateAuthenticatedUser(tx, target);
        return { outcome: 'unchanged', user };
      }

      if (input.nextStatus !== 'active' && target.accountStatus === 'active' && fullOwnerRole) {
        const activeFullOwners = await tx
          .select({ userId: schema.userRoles.userId })
          .from(schema.userRoles)
          .innerJoin(schema.users, eq(schema.users.id, schema.userRoles.userId))
          .where(
            and(
              eq(schema.userRoles.roleId, fullOwnerRole.id),
              isNull(schema.userRoles.revokedAt),
              eq(schema.users.accountStatus, 'active')
            )
          )
          .for('update');

        const targetIsActiveFullOwner = activeFullOwners.some((row) => row.userId === target.id);
        if (targetIsActiveFullOwner && activeFullOwners.length <= 1) {
          await tx.insert(schema.auditLogs).values({
            actorUserId: input.actorUserId,
            action: 'rbac.full_owner_revoke_blocked',
            targetType: 'user',
            targetId: target.id,
            metadata: sanitizeSecurityMetadata({
              operation: 'update_account_status',
              attemptedStatus: input.nextStatus,
              reason: 'last_active_full_owner',
              correlationId: input.correlationId
            }),
            ipAddress: input.ipAddress ?? null
          });
          return { outcome: 'last_full_owner_protected' };
        }
      }

      const now = new Date();
      const [updated] = await tx
        .update(schema.users)
        .set({
          accountStatus: input.nextStatus,
          updatedAt: now
        })
        .where(eq(schema.users.id, target.id))
        .returning();

      if (input.nextStatus !== 'active') {
        await tx
          .update(schema.authSessions)
          .set({
            revokedAt: now,
            revokedReason: `account_${input.nextStatus}`
          })
          .where(
            and(eq(schema.authSessions.userId, target.id), isNull(schema.authSessions.revokedAt))
          );
      }

      await tx.insert(schema.auditLogs).values({
        actorUserId: input.actorUserId,
        action: 'admin.user_status_changed',
        targetType: 'user',
        targetId: target.id,
        metadata: sanitizeSecurityMetadata({
          previousStatus: target.accountStatus,
          nextStatus: input.nextStatus,
          reason: input.reason,
          correlationId: input.correlationId
        }),
        ipAddress: input.ipAddress ?? null
      });

      if (!updated) {
        return { outcome: 'not_found' };
      }

      const user = await hydrateAuthenticatedUser(tx, updated);

      if (input.nextStatus !== 'active' && this.revocationEmitter) {
        await this.revocationEmitter.emitInTransaction(tx, {
          type: 'user_suspended',
          userId: target.id,
          status: input.nextStatus
        });
      }

      return {
        outcome: 'updated',
        user,
        previousStatus: target.accountStatus
      };
    });
  }

  public async grantFullOwner(input: MutateFullOwnerRoleInput): Promise<GrantFullOwnerResult> {
    return this.db.transaction(async (tx) => {
      await tx.execute(
        sql`select pg_advisory_xact_lock(hashtext(${FULL_OWNER_ADVISORY_LOCK_KEY}))`
      );

      await ensureSystemRoles(tx);
      const [fullOwnerRole] = await tx
        .select()
        .from(schema.roles)
        .where(eq(schema.roles.code, SYSTEM_ROLES.FULL_OWNER))
        .for('update')
        .limit(1);
      if (!fullOwnerRole) {
        throw new Error('System role full_owner is missing');
      }
      const fullOwnerRoleId = fullOwnerRole.id;

      const [target] = await tx
        .select()
        .from(schema.users)
        .where(eq(schema.users.id, input.targetUserId))
        .for('update')
        .limit(1);

      if (!target) {
        return { outcome: 'not_found' };
      }

      if (target.accountStatus !== 'active') {
        return { outcome: 'user_inactive' };
      }

      const [existingAssignment] = await tx
        .select()
        .from(schema.userRoles)
        .where(
          and(
            eq(schema.userRoles.userId, target.id),
            eq(schema.userRoles.roleId, fullOwnerRoleId),
            isNull(schema.userRoles.revokedAt)
          )
        )
        .for('update')
        .limit(1);

      if (existingAssignment) {
        const user = await hydrateAuthenticatedUser(tx, target);
        return { outcome: 'already_assigned', user };
      }

      await tx.insert(schema.userRoles).values({
        userId: target.id,
        roleId: fullOwnerRoleId,
        assignedByUserId: input.actorUserId,
        assignedReason: input.reason ?? 'full_owner_granted_by_full_owner'
      });

      await tx.insert(schema.auditLogs).values({
        actorUserId: input.actorUserId,
        action: 'rbac.full_owner_granted',
        targetType: 'user',
        targetId: target.id,
        metadata: sanitizeSecurityMetadata({
          role: SYSTEM_ROLES.FULL_OWNER,
          reason: input.reason,
          correlationId: input.correlationId
        }),
        ipAddress: input.ipAddress ?? null
      });

      const user = await hydrateAuthenticatedUser(tx, target);
      return { outcome: 'granted', user };
    });
  }

  public async revokeFullOwner(input: MutateFullOwnerRoleInput): Promise<RevokeFullOwnerResult> {
    return this.db.transaction(async (tx) => {
      await tx.execute(
        sql`select pg_advisory_xact_lock(hashtext(${FULL_OWNER_ADVISORY_LOCK_KEY}))`
      );

      await ensureSystemRoles(tx);
      const [fullOwnerRole] = await tx
        .select()
        .from(schema.roles)
        .where(eq(schema.roles.code, SYSTEM_ROLES.FULL_OWNER))
        .for('update')
        .limit(1);
      if (!fullOwnerRole) {
        throw new Error('System role full_owner is missing');
      }
      const fullOwnerRoleId = fullOwnerRole.id;

      const [target] = await tx
        .select()
        .from(schema.users)
        .where(eq(schema.users.id, input.targetUserId))
        .for('update')
        .limit(1);

      if (!target) {
        return { outcome: 'not_found' };
      }

      const [targetAssignment] = await tx
        .select()
        .from(schema.userRoles)
        .where(
          and(
            eq(schema.userRoles.userId, target.id),
            eq(schema.userRoles.roleId, fullOwnerRoleId),
            isNull(schema.userRoles.revokedAt)
          )
        )
        .for('update')
        .limit(1);

      if (!targetAssignment) {
        const user = await hydrateAuthenticatedUser(tx, target);
        return { outcome: 'not_assigned', user };
      }

      const activeFullOwners = await tx
        .select({ userId: schema.userRoles.userId })
        .from(schema.userRoles)
        .innerJoin(schema.users, eq(schema.users.id, schema.userRoles.userId))
        .where(
          and(
            eq(schema.userRoles.roleId, fullOwnerRoleId),
            isNull(schema.userRoles.revokedAt),
            eq(schema.users.accountStatus, 'active')
          )
        )
        .for('update');

      const remainingActiveFullOwners = activeFullOwners.filter((row) => row.userId !== target.id);
      if (remainingActiveFullOwners.length < 1) {
        await tx.insert(schema.auditLogs).values({
          actorUserId: input.actorUserId,
          action: 'rbac.full_owner_revoke_blocked',
          targetType: 'user',
          targetId: target.id,
          metadata: sanitizeSecurityMetadata({
            role: SYSTEM_ROLES.FULL_OWNER,
            reason: 'last_active_full_owner',
            correlationId: input.correlationId
          }),
          ipAddress: input.ipAddress ?? null
        });
        return { outcome: 'last_full_owner_protected' };
      }

      await tx
        .update(schema.userRoles)
        .set({
          revokedAt: new Date()
        })
        .where(eq(schema.userRoles.id, targetAssignment.id));

      await tx.insert(schema.auditLogs).values({
        actorUserId: input.actorUserId,
        action: 'rbac.full_owner_revoked',
        targetType: 'user',
        targetId: target.id,
        metadata: sanitizeSecurityMetadata({
          role: SYSTEM_ROLES.FULL_OWNER,
          reason: input.reason,
          correlationId: input.correlationId
        }),
        ipAddress: input.ipAddress ?? null
      });

      const user = await hydrateAuthenticatedUser(tx, target);

      if (this.revocationEmitter) {
        await this.revocationEmitter.emitInTransaction(tx, {
          type: 'full_owner_revoked',
          userId: target.id
        });
      }

      return { outcome: 'revoked', user };
    });
  }
}
