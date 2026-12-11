import crypto from 'node:crypto';
import {
  and,
  ensureSystemRoles,
  eq,
  gt,
  inArray,
  isNull,
  or,
  schema,
  sql,
  type Database
} from '@haxtanx/database';
import {
  hasPermission,
  PERMISSIONS,
  sanitizeSecurityMetadata,
  SYSTEM_ROLES,
  type AuthenticatedUser,
  type UserAccountStatus
} from '@haxtanx/shared';
import type { PostCommitRevocationEmitter } from '../ws/pgRevocationListener.js';

export interface UserWithRolesRecord {
  id: string;
  name: string | null;
  username: string | null;
  email: string | null;
  phoneNumber: string | null;
  passwordHash: string;
  emailVerified: boolean;
  emailVerifiedAt: Date | null;
  phoneVerified: boolean;
  phoneVerifiedAt: Date | null;
  accountStatus: UserAccountStatus;
  roles: string[];
  createdAt: Date;
  updatedAt: Date;
  lastLoginAt: Date | null;
}

export interface AuthSessionRecord {
  id: string;
  userId: string;
  familyId: string;
  refreshTokenHash: string;
  replacedBySessionId: string | null;
  expiresAt: Date;
  revokedAt: Date | null;
  revokedReason: string | null;
  createdAt: Date;
  lastUsedAt: Date;
  userAgent: string | null;
  ipAddress: string | null;
  deviceMetadata: Record<string, unknown> | null;
}

export interface CreateCustomerInput {
  name: string;
  username: string;
  email: string | null;
  phoneNumber: string | null;
  passwordHash: string;
  verificationTokenHash?: string | null;
  verificationExpiresAt?: Date | null;
  ipAddress?: string;
}

export type CreateCustomerResult =
  | { status: 'created'; user: UserWithRolesRecord }
  | { status: 'duplicate_identity' };

export interface CreateSessionInput {
  userId: string;
  refreshTokenHash: string;
  expiresAt: Date;
  userAgent?: string;
  ipAddress?: string;
  deviceMetadata?: Record<string, unknown>;
}

export interface RotateRefreshSessionInput {
  currentTokenHashes: string[];
  nextTokenHash: string;
  nextExpiresAt: Date;
  now: Date;
  graceWindowMs: number;
  userAgent?: string;
  ipAddress?: string;
  deviceMetadata?: Record<string, unknown>;
  /**
   * Optional hook invoked inside the rotation transaction right before commit
   * (while holding the row-level FOR UPDATE lock) so the encrypted grace cache
   * is populated before any concurrent refresh request acquires the lock.
   */
  onRotated?: (event: {
    previousTokenHash: string;
    successorSession: AuthSessionRecord;
  }) => Promise<void>;
}

export type RotateRefreshSessionResult =
  | { outcome: 'not_found' }
  | { outcome: 'expired' }
  | { outcome: 'reused'; userId: string; familyId: string }
  | { outcome: 'account_inactive'; accountStatus?: UserAccountStatus }
  | {
      outcome: 'grace_candidate';
      matchedTokenHash: string;
      previousSessionId: string;
      user: UserWithRolesRecord;
      successorSession: AuthSessionRecord;
    }
  | { outcome: 'rotated'; user: UserWithRolesRecord; session: AuthSessionRecord };

export type ConsumeVerificationTokenResult =
  | { outcome: 'invalid' }
  | { outcome: 'already_used' }
  | { outcome: 'expired' }
  | { outcome: 'account_inactive' }
  | { outcome: 'verified'; user: UserWithRolesRecord };

export interface AuditEventInput {
  actorUserId?: string | null;
  action: string;
  targetType: string;
  targetId?: string | null;
  metadata?: Record<string, unknown>;
  ipAddress?: string | null;
}

export interface RevokedSessionInfo {
  sessionId: string;
  userId: string;
  familyId: string;
  alreadyRevoked?: boolean;
}

export interface SocketAuthorizationVerification {
  sessionActive: boolean;
  accountStatus: UserAccountStatus | null;
  user: AuthenticatedUser | null;
  authorizedBotIds: string[];
  botOwnershipVerified?: boolean;
}

export interface AuthRepository {
  findUserByEmail(normalizedEmail: string): Promise<UserWithRolesRecord | null>;
  findUserByUsername(normalizedUsername: string): Promise<UserWithRolesRecord | null>;
  findUserByPhoneNumber(normalizedPhoneE164: string): Promise<UserWithRolesRecord | null>;
  findUserByAnyIdentity(input: {
    email?: string | null;
    username: string;
    phoneNumber?: string | null;
  }): Promise<UserWithRolesRecord | null>;
  findUserById(userId: string): Promise<UserWithRolesRecord | null>;
  createCustomerWithVerificationToken(input: CreateCustomerInput): Promise<CreateCustomerResult>;
  createSessionAndUpdateLastLogin(input: CreateSessionInput): Promise<AuthSessionRecord>;
  rotateRefreshSession(input: RotateRefreshSessionInput): Promise<RotateRefreshSessionResult>;
  revokeSessionFamilyOnReuse(input: {
    familyId: string;
    userId: string;
    compromisedSessionId: string;
    now: Date;
    ipAddress?: string;
  }): Promise<void>;
  revokeSessionByRefreshTokenHash(
    tokenHashes: string | string[],
    reason: string,
    ipAddress?: string
  ): Promise<RevokedSessionInfo | null>;
  revokeSessionById(
    sessionId: string,
    userId: string,
    reason: string,
    ipAddress?: string
  ): Promise<RevokedSessionInfo | null>;
  isSessionActive(sessionId: string, userId: string, now: Date): Promise<boolean>;
  verifySocketAuthorization?(input: {
    userId: string;
    sessionId: string;
    subscribedBotIds?: string[];
    now: Date;
  }): Promise<SocketAuthorizationVerification>;
  consumeEmailVerificationToken(
    tokenHashes: string | string[],
    now: Date,
    ipAddress?: string
  ): Promise<ConsumeVerificationTokenResult>;
  replaceVerificationToken(input: {
    userId: string;
    tokenHash: string;
    expiresAt: Date;
    now: Date;
    ipAddress?: string;
  }): Promise<void>;
  recordAuditEvent(event: AuditEventInput): Promise<void>;
}

/**
 * Recursively removes any sensitive keys, binary payloads, inline tokens,
 * and private message fields before writing metadata into audit_logs.
 */
export function sanitizeAuditMetadata(
  input: Record<string, unknown> | undefined
): Record<string, unknown> {
  return sanitizeSecurityMetadata(input);
}

/**
 * Projects an internal database user record into a safe client-facing AuthenticatedUser.
 * Password hashes and internal credential data are never included.
 */
export function toAuthenticatedUser(record: UserWithRolesRecord): AuthenticatedUser {
  return {
    id: record.id,
    name: record.name,
    username: record.username,
    email: record.email,
    phoneNumber: record.phoneNumber,
    emailVerified: record.emailVerified,
    emailVerifiedAt: record.emailVerifiedAt ? record.emailVerifiedAt.toISOString() : null,
    phoneVerified: record.phoneVerified,
    phoneVerifiedAt: record.phoneVerifiedAt ? record.phoneVerifiedAt.toISOString() : null,
    accountStatus: record.accountStatus,
    roles: [...record.roles],
    createdAt: record.createdAt.toISOString(),
    updatedAt: record.updatedAt.toISOString(),
    lastLoginAt: record.lastLoginAt ? record.lastLoginAt.toISOString() : null
  };
}

function normalizeHashList(hashes: string | string[]): string[] {
  return Array.isArray(hashes) ? hashes : [hashes];
}

function isPgUniqueViolation(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false;
  const candidate = error as { code?: unknown; cause?: { code?: unknown } };
  return candidate.code === '23505' || candidate.cause?.code === '23505';
}

type QueryExecutor = Pick<Database, 'select' | 'insert' | 'update' | 'execute'>;

async function fetchActiveRoleCodes(executor: QueryExecutor, userId: string): Promise<string[]> {
  const rows = await executor
    .select({ code: schema.roles.code })
    .from(schema.userRoles)
    .innerJoin(schema.roles, eq(schema.userRoles.roleId, schema.roles.id))
    .where(and(eq(schema.userRoles.userId, userId), isNull(schema.userRoles.revokedAt)));

  return rows.map((row) => row.code);
}

async function hydrateUserWithRoles(
  executor: QueryExecutor,
  row: schema.UserRow | undefined
): Promise<UserWithRolesRecord | null> {
  if (!row) return null;
  const roles = await fetchActiveRoleCodes(executor, row.id);
  return {
    id: row.id,
    name: row.name,
    username: row.username,
    email: row.email,
    phoneNumber: row.phoneNumber,
    passwordHash: row.passwordHash,
    emailVerified: row.emailVerified,
    emailVerifiedAt: row.emailVerifiedAt,
    phoneVerified: row.phoneVerified,
    phoneVerifiedAt: row.phoneVerifiedAt,
    accountStatus: row.accountStatus,
    roles,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
    lastLoginAt: row.lastLoginAt
  };
}

async function revokeFamilyAndAudit(
  executor: QueryExecutor,
  params: {
    familyId: string;
    userId: string;
    compromisedSessionId: string;
    now: Date;
    ipAddress?: string;
  },
  revocationEmitter?: PostCommitRevocationEmitter
): Promise<void> {
  const revokedRows = await executor
    .update(schema.authSessions)
    .set({
      revokedAt: params.now,
      revokedReason: 'refresh_token_reuse_detected'
    })
    .where(
      and(
        eq(schema.authSessions.familyId, params.familyId),
        isNull(schema.authSessions.revokedAt)
      )
    )
    .returning({ id: schema.authSessions.id });

  await executor.insert(schema.auditLogs).values({
    actorUserId: params.userId,
    action: 'auth.refresh_token_reuse_detected',
    targetType: 'auth_session_family',
    targetId: params.familyId,
    metadata: sanitizeAuditMetadata({
      compromisedSessionId: params.compromisedSessionId,
      familyId: params.familyId
    }),
    ipAddress: params.ipAddress ?? null
  });

  if (revocationEmitter) {
    const revokedSessionIds = new Set<string>(revokedRows.map((row) => row.id));
    if (revokedSessionIds.size === 0) {
      revokedSessionIds.add(params.compromisedSessionId);
    }
    for (const sessionId of revokedSessionIds) {
      await revocationEmitter.emitInTransaction(executor, {
        type: 'session_revoked',
        userId: params.userId,
        sessionId,
        reason: 'refresh_token_reuse_detected'
      });
    }
  }
}

export class PostgresAuthRepository implements AuthRepository {
  private readonly db: Database;
  private readonly revocationEmitter?: PostCommitRevocationEmitter;

  constructor(db: Database, revocationEmitter?: PostCommitRevocationEmitter) {
    this.db = db;
    this.revocationEmitter = revocationEmitter;
  }

  public async findUserByEmail(normalizedEmail: string): Promise<UserWithRolesRecord | null> {
    const [row] = await this.db
      .select()
      .from(schema.users)
      .where(sql`lower(${schema.users.email}) = ${normalizedEmail}`)
      .limit(1);

    return hydrateUserWithRoles(this.db, row);
  }

  public async findUserByUsername(normalizedUsername: string): Promise<UserWithRolesRecord | null> {
    const [row] = await this.db
      .select()
      .from(schema.users)
      .where(sql`lower(${schema.users.username}) = ${normalizedUsername}`)
      .limit(1);

    return hydrateUserWithRoles(this.db, row);
  }

  public async findUserByPhoneNumber(
    normalizedPhoneE164: string
  ): Promise<UserWithRolesRecord | null> {
    const [row] = await this.db
      .select()
      .from(schema.users)
      .where(eq(schema.users.phoneNumber, normalizedPhoneE164))
      .limit(1);

    return hydrateUserWithRoles(this.db, row);
  }

  public async findUserByAnyIdentity(input: {
    email?: string | null;
    username: string;
    phoneNumber?: string | null;
  }): Promise<UserWithRolesRecord | null> {
    const conditions = [sql`lower(${schema.users.username}) = ${input.username}`];
    if (input.email) {
      conditions.push(sql`lower(${schema.users.email}) = ${input.email}`);
    }
    if (input.phoneNumber) {
      conditions.push(eq(schema.users.phoneNumber, input.phoneNumber));
    }

    const [row] = await this.db
      .select()
      .from(schema.users)
      .where(conditions.length === 1 ? conditions[0] : or(...conditions))
      .limit(1);

    return hydrateUserWithRoles(this.db, row);
  }

  public async findUserById(userId: string): Promise<UserWithRolesRecord | null> {
    const [row] = await this.db
      .select()
      .from(schema.users)
      .where(eq(schema.users.id, userId))
      .limit(1);

    return hydrateUserWithRoles(this.db, row);
  }

  public async createCustomerWithVerificationToken(
    input: CreateCustomerInput
  ): Promise<CreateCustomerResult> {
    try {
      return await this.db.transaction(async (tx) => {
        await ensureSystemRoles(tx);

        const [customerRole] = await tx
          .select()
          .from(schema.roles)
          .where(eq(schema.roles.code, SYSTEM_ROLES.CUSTOMER))
          .limit(1);

        if (!customerRole) {
          throw new Error('Canonical customer role could not be resolved');
        }

        const [createdUser] = await tx
          .insert(schema.users)
          .values({
            name: input.name,
            username: input.username,
            email: input.email,
            phoneNumber: input.phoneNumber,
            passwordHash: input.passwordHash,
            emailVerified: false,
            phoneVerified: false,
            phoneVerifiedAt: null,
            accountStatus: 'active'
          })
          .returning();

        if (!createdUser) {
          throw new Error('Failed to insert user record');
        }

        await tx.insert(schema.userRoles).values({
          userId: createdUser.id,
          roleId: customerRole.id,
          assignedReason: 'public_registration'
        });

        if (input.email && input.verificationTokenHash && input.verificationExpiresAt) {
          await tx.insert(schema.emailVerificationTokens).values({
            userId: createdUser.id,
            tokenHash: input.verificationTokenHash,
            expiresAt: input.verificationExpiresAt
          });
        }

        await tx.insert(schema.auditLogs).values({
          actorUserId: createdUser.id,
          action: 'auth.user_registered',
          targetType: 'user',
          targetId: createdUser.id,
          metadata: sanitizeAuditMetadata({
            assignedRole: SYSTEM_ROLES.CUSTOMER,
            emailProvided: Boolean(input.email),
            phoneProvided: Boolean(input.phoneNumber),
            emailVerified: false,
            phoneVerified: false
          }),
          ipAddress: input.ipAddress ?? null
        });

        return {
          status: 'created',
          user: {
            id: createdUser.id,
            name: createdUser.name,
            username: createdUser.username,
            email: createdUser.email,
            phoneNumber: createdUser.phoneNumber,
            passwordHash: createdUser.passwordHash,
            emailVerified: createdUser.emailVerified,
            emailVerifiedAt: createdUser.emailVerifiedAt,
            phoneVerified: createdUser.phoneVerified,
            phoneVerifiedAt: createdUser.phoneVerifiedAt,
            accountStatus: createdUser.accountStatus,
            roles: [SYSTEM_ROLES.CUSTOMER],
            createdAt: createdUser.createdAt,
            updatedAt: createdUser.updatedAt,
            lastLoginAt: createdUser.lastLoginAt
          }
        };
      });
    } catch (error) {
      if (isPgUniqueViolation(error)) {
        return { status: 'duplicate_identity' };
      }
      throw error;
    }
  }

  public async createSessionAndUpdateLastLogin(
    input: CreateSessionInput
  ): Promise<AuthSessionRecord> {
    const now = new Date();
    const familyId = crypto.randomUUID();

    return this.db.transaction(async (tx) => {
      const [session] = await tx
        .insert(schema.authSessions)
        .values({
          userId: input.userId,
          familyId,
          refreshTokenHash: input.refreshTokenHash,
          expiresAt: input.expiresAt,
          createdAt: now,
          lastUsedAt: now,
          userAgent: input.userAgent ?? null,
          ipAddress: input.ipAddress ?? null,
          deviceMetadata: input.deviceMetadata ?? null
        })
        .returning();

      if (!session) {
        throw new Error('Failed to create authentication session');
      }

      await tx
        .update(schema.users)
        .set({ lastLoginAt: now, updatedAt: now })
        .where(eq(schema.users.id, input.userId));

      await tx.insert(schema.auditLogs).values({
        actorUserId: input.userId,
        action: 'auth.login_succeeded',
        targetType: 'auth_session',
        targetId: session.id,
        metadata: sanitizeAuditMetadata({ familyId }),
        ipAddress: input.ipAddress ?? null
      });

      return session;
    });
  }

  public async rotateRefreshSession(
    input: RotateRefreshSessionInput
  ): Promise<RotateRefreshSessionResult> {
    const candidateHashes = normalizeHashList(input.currentTokenHashes);
    if (candidateHashes.length === 0) {
      return { outcome: 'not_found' };
    }

    return this.db.transaction(async (tx) => {
      const [session] = await tx
        .select()
        .from(schema.authSessions)
        .where(inArray(schema.authSessions.refreshTokenHash, candidateHashes))
        .for('update')
        .limit(1);

      if (!session) {
        return { outcome: 'not_found' };
      }

      if (session.revokedAt !== null || session.replacedBySessionId !== null) {
        const elapsedSinceRotationMs =
          session.revokedAt !== null ? input.now.getTime() - session.revokedAt.getTime() : Infinity;

        const withinGraceWindow =
          input.graceWindowMs > 0 &&
          session.revokedReason === 'rotated' &&
          session.replacedBySessionId !== null &&
          elapsedSinceRotationMs >= 0 &&
          elapsedSinceRotationMs <= input.graceWindowMs;

        if (withinGraceWindow && session.replacedBySessionId) {
          const [successor] = await tx
            .select()
            .from(schema.authSessions)
            .where(eq(schema.authSessions.id, session.replacedBySessionId))
            .for('update')
            .limit(1);

          if (
            successor &&
            successor.revokedAt === null &&
            successor.replacedBySessionId === null &&
            successor.expiresAt > input.now
          ) {
            const [userRow] = await tx
              .select()
              .from(schema.users)
              .where(eq(schema.users.id, session.userId))
              .limit(1);
            const user = await hydrateUserWithRoles(tx, userRow);
            if (!user || user.accountStatus !== 'active') {
              await tx
                .update(schema.authSessions)
                .set({
                  revokedAt: input.now,
                  revokedReason: 'account_inactive'
                })
                .where(
                  and(
                    eq(schema.authSessions.familyId, session.familyId),
                    isNull(schema.authSessions.revokedAt)
                  )
                );
              return {
                outcome: 'account_inactive',
                accountStatus: user?.accountStatus
              };
            }

            return {
              outcome: 'grace_candidate',
              matchedTokenHash: session.refreshTokenHash,
              previousSessionId: session.id,
              user,
              successorSession: successor
            };
          }
        }

        await revokeFamilyAndAudit(
          tx,
          {
            familyId: session.familyId,
            userId: session.userId,
            compromisedSessionId: session.id,
            now: input.now,
            ipAddress: input.ipAddress
          },
          this.revocationEmitter
        );

        return {
          outcome: 'reused',
          userId: session.userId,
          familyId: session.familyId
        };
      }

      if (session.expiresAt <= input.now) {
        await tx
          .update(schema.authSessions)
          .set({
            revokedAt: input.now,
            revokedReason: 'expired'
          })
          .where(eq(schema.authSessions.id, session.id));

        return { outcome: 'expired' };
      }

      const [userRow] = await tx
        .select()
        .from(schema.users)
        .where(eq(schema.users.id, session.userId))
        .limit(1);

      const user = await hydrateUserWithRoles(tx, userRow);
      if (!user || user.accountStatus !== 'active') {
        await tx
          .update(schema.authSessions)
          .set({
            revokedAt: input.now,
            revokedReason: 'account_inactive'
          })
          .where(
            and(
              eq(schema.authSessions.familyId, session.familyId),
              isNull(schema.authSessions.revokedAt)
            )
          );

        return {
          outcome: 'account_inactive',
          accountStatus: user?.accountStatus
        };
      }

      const [nextSession] = await tx
        .insert(schema.authSessions)
        .values({
          userId: user.id,
          familyId: session.familyId,
          refreshTokenHash: input.nextTokenHash,
          expiresAt: input.nextExpiresAt,
          createdAt: input.now,
          lastUsedAt: input.now,
          userAgent: input.userAgent ?? session.userAgent,
          ipAddress: input.ipAddress ?? session.ipAddress,
          deviceMetadata: input.deviceMetadata ?? session.deviceMetadata
        })
        .returning();

      if (!nextSession) {
        throw new Error('Failed to rotate authentication session');
      }

      await tx
        .update(schema.authSessions)
        .set({
          revokedAt: input.now,
          revokedReason: 'rotated',
          replacedBySessionId: nextSession.id,
          lastUsedAt: input.now
        })
        .where(eq(schema.authSessions.id, session.id));

      await tx.insert(schema.auditLogs).values({
        actorUserId: user.id,
        action: 'auth.token_refreshed',
        targetType: 'auth_session',
        targetId: nextSession.id,
        metadata: sanitizeAuditMetadata({
          previousSessionId: session.id,
          familyId: session.familyId
        }),
        ipAddress: input.ipAddress ?? null
      });

      if (input.onRotated) {
        await input.onRotated({
          previousTokenHash: session.refreshTokenHash,
          successorSession: nextSession
        });
      }

      return {
        outcome: 'rotated',
        user,
        session: nextSession
      };
    });
  }

  public async revokeSessionFamilyOnReuse(input: {
    familyId: string;
    userId: string;
    compromisedSessionId: string;
    now: Date;
    ipAddress?: string;
  }): Promise<void> {
    await this.db.transaction(async (tx) => {
      await revokeFamilyAndAudit(tx, input, this.revocationEmitter);
    });
  }

  public async revokeSessionByRefreshTokenHash(
    tokenHashes: string | string[],
    reason: string,
    ipAddress?: string
  ): Promise<RevokedSessionInfo | null> {
    const candidates = normalizeHashList(tokenHashes);
    if (candidates.length === 0) return null;

    const now = new Date();
    return this.db.transaction(async (tx) => {
      const [matched] = await tx
        .select()
        .from(schema.authSessions)
        .where(inArray(schema.authSessions.refreshTokenHash, candidates))
        .for('update')
        .limit(1);

      if (!matched) {
        return null;
      }

      // If the refresh cookie belonged to a recently rotated session, walk the successor chain
      // within the same family (bounded) to revoke the current active head session.
      let target: schema.AuthSessionRow | undefined = matched;
      let hops = 0;
      const maxRotationHops = 10;
      while (
        target &&
        target.revokedAt !== null &&
        target.revokedReason === 'rotated' &&
        target.replacedBySessionId !== null &&
        hops < maxRotationHops
      ) {
        hops += 1;
        const [successor] = await tx
          .select()
          .from(schema.authSessions)
          .where(
            and(
              eq(schema.authSessions.id, target.replacedBySessionId),
              eq(schema.authSessions.familyId, matched.familyId)
            )
          )
          .for('update')
          .limit(1);
        target = successor;
      }

      if (!target) {
        return null;
      }

      if (target.revokedAt !== null) {
        return {
          sessionId: target.id,
          userId: target.userId,
          familyId: target.familyId,
          alreadyRevoked: true
        };
      }

      await tx
        .update(schema.authSessions)
        .set({ revokedAt: now, revokedReason: reason })
        .where(eq(schema.authSessions.id, target.id));

      await tx.insert(schema.auditLogs).values({
        actorUserId: target.userId,
        action: 'auth.logout',
        targetType: 'auth_session',
        targetId: target.id,
        metadata: sanitizeAuditMetadata({ familyId: target.familyId, reason }),
        ipAddress: ipAddress ?? null
      });

      if (this.revocationEmitter) {
        await this.revocationEmitter.emitInTransaction(tx, {
          type: 'session_revoked',
          userId: target.userId,
          sessionId: target.id,
          reason
        });
      }

      return {
        sessionId: target.id,
        userId: target.userId,
        familyId: target.familyId
      };
    });
  }

  public async revokeSessionById(
    sessionId: string,
    userId: string,
    reason: string,
    ipAddress?: string
  ): Promise<RevokedSessionInfo | null> {
    const now = new Date();
    return this.db.transaction(async (tx) => {
      const [session] = await tx
        .select()
        .from(schema.authSessions)
        .where(
          and(
            eq(schema.authSessions.id, sessionId),
            eq(schema.authSessions.userId, userId),
            isNull(schema.authSessions.revokedAt)
          )
        )
        .for('update')
        .limit(1);

      if (!session) {
        return null;
      }

      await tx
        .update(schema.authSessions)
        .set({ revokedAt: now, revokedReason: reason })
        .where(eq(schema.authSessions.id, session.id));

      await tx.insert(schema.auditLogs).values({
        actorUserId: userId,
        action: 'auth.logout',
        targetType: 'auth_session',
        targetId: session.id,
        metadata: sanitizeAuditMetadata({ familyId: session.familyId, reason }),
        ipAddress: ipAddress ?? null
      });

      if (this.revocationEmitter) {
        await this.revocationEmitter.emitInTransaction(tx, {
          type: 'session_revoked',
          userId,
          sessionId: session.id,
          reason
        });
      }

      return {
        sessionId: session.id,
        userId: session.userId,
        familyId: session.familyId
      };
    });
  }

  public async isSessionActive(sessionId: string, userId: string, now: Date): Promise<boolean> {
    const [row] = await this.db
      .select({ id: schema.authSessions.id })
      .from(schema.authSessions)
      .where(
        and(
          eq(schema.authSessions.id, sessionId),
          eq(schema.authSessions.userId, userId),
          isNull(schema.authSessions.revokedAt),
          gt(schema.authSessions.expiresAt, now)
        )
      )
      .limit(1);

    return Boolean(row);
  }

  /**
   * Single-statement composite verification of a WebSocket connection's authoritative
   * PostgreSQL state (active session, active user account, live roles, and live bot
   * ownership/existence) using one pool connection and one MVCC snapshot.
   */
  public async verifySocketAuthorization(input: {
    userId: string;
    sessionId: string;
    subscribedBotIds?: string[];
    now: Date;
  }): Promise<SocketAuthorizationVerification> {
    const uniqueBotIds = Array.from(new Set(input.subscribedBotIds ?? [])).slice(0, 500);
    const botIdsPredicate =
      uniqueBotIds.length > 0
        ? sql`b.id IN (${sql.join(
            uniqueBotIds.map((id) => sql`${id}`),
            sql`, `
          )})`
        : sql`FALSE`;

    const queryResult = await this.db.execute(sql`
      WITH
        sess AS (
          SELECT id
          FROM auth_sessions
          WHERE id = ${input.sessionId}
            AND user_id = ${input.userId}
            AND revoked_at IS NULL
            AND expires_at > ${input.now}
          LIMIT 1
        ),
        usr AS (
          SELECT
            id,
            name,
            username,
            email,
            phone_number,
            email_verified,
            email_verified_at,
            phone_verified,
            phone_verified_at,
            account_status,
            created_at,
            updated_at,
            last_login_at
          FROM users
          WHERE id = ${input.userId}
          LIMIT 1
        ),
        active_roles AS (
          SELECT COALESCE(json_agg(r.code), '[]'::json) AS roles
          FROM user_roles ur
          INNER JOIN roles r ON r.id = ur.role_id
          WHERE ur.user_id = ${input.userId}
            AND ur.revoked_at IS NULL
        ),
        matched_bots AS (
          SELECT COALESCE(
            json_agg(json_build_object('id', b.id, 'ownerUserId', b.owner_user_id)),
            '[]'::json
          ) AS bots
          FROM bots b
          WHERE ${botIdsPredicate}
        )
      SELECT
        EXISTS (SELECT 1 FROM sess) AS session_active,
        (SELECT row_to_json(usr) FROM usr) AS user_row,
        (SELECT roles FROM active_roles) AS roles,
        (SELECT bots FROM matched_bots) AS bots
    `);

    const row = (queryResult.rows?.[0] ?? null) as {
      session_active?: unknown;
      user_row?: unknown;
      roles?: unknown;
      bots?: unknown;
    } | null;

    const sessionActive = Boolean(row?.session_active);
    const rawUser =
      row?.user_row && typeof row.user_row === 'object'
        ? (row.user_row as Record<string, unknown>)
        : null;

    if (!rawUser || typeof rawUser.id !== 'string') {
      return {
        sessionActive,
        accountStatus: null,
        user: null,
        authorizedBotIds: [],
        botOwnershipVerified: true
      };
    }

    const toIsoString = (value: unknown): string => {
      if (value instanceof Date) return value.toISOString();
      if (typeof value === 'string') return value;
      return new Date(0).toISOString();
    };
    const toNullableIsoString = (value: unknown): string | null => {
      if (value === null || value === undefined) return null;
      if (value instanceof Date) return value.toISOString();
      return typeof value === 'string' ? value : null;
    };

    const roles = Array.isArray(row?.roles)
      ? row.roles.filter((code): code is string => typeof code === 'string')
      : [];

    const accountStatus = rawUser.account_status as UserAccountStatus;
    const user: AuthenticatedUser = {
      id: rawUser.id,
      name: typeof rawUser.name === 'string' ? rawUser.name : null,
      username: typeof rawUser.username === 'string' ? rawUser.username : null,
      email: typeof rawUser.email === 'string' ? rawUser.email : null,
      phoneNumber: typeof rawUser.phone_number === 'string' ? rawUser.phone_number : null,
      emailVerified: Boolean(rawUser.email_verified),
      emailVerifiedAt: toNullableIsoString(rawUser.email_verified_at),
      phoneVerified: Boolean(rawUser.phone_verified),
      phoneVerifiedAt: toNullableIsoString(rawUser.phone_verified_at),
      accountStatus,
      roles,
      createdAt: toIsoString(rawUser.created_at),
      updatedAt: toIsoString(rawUser.updated_at),
      lastLoginAt: toNullableIsoString(rawUser.last_login_at)
    };

    if (!sessionActive || user.accountStatus !== 'active') {
      return {
        sessionActive,
        accountStatus: user.accountStatus,
        user,
        authorizedBotIds: [],
        botOwnershipVerified: true
      };
    }

    const botRows = Array.isArray(row?.bots)
      ? row.bots.filter(
          (entry): entry is { id: string; ownerUserId: string } =>
            Boolean(entry) &&
            typeof entry === 'object' &&
            typeof (entry as { id?: unknown }).id === 'string' &&
            typeof (entry as { ownerUserId?: unknown }).ownerUserId === 'string'
        )
      : [];

    const canAccessAnyBot = hasPermission(roles, PERMISSIONS.WS_SUBSCRIBE_ANY_BOT);
    const canAccessOwnBot = hasPermission(roles, PERMISSIONS.WS_SUBSCRIBE_OWN_BOT);
    const authorizedBotIds = botRows
      .filter((bot) => canAccessAnyBot || (canAccessOwnBot && bot.ownerUserId === user.id))
      .map((bot) => bot.id);

    return {
      sessionActive: true,
      accountStatus: user.accountStatus,
      user,
      authorizedBotIds,
      botOwnershipVerified: true
    };
  }

  public async consumeEmailVerificationToken(
    tokenHashes: string | string[],
    now: Date,
    ipAddress?: string
  ): Promise<ConsumeVerificationTokenResult> {
    const candidates = normalizeHashList(tokenHashes);
    if (candidates.length === 0) {
      return { outcome: 'invalid' };
    }

    return this.db.transaction(async (tx) => {
      const [tokenRow] = await tx
        .select()
        .from(schema.emailVerificationTokens)
        .where(inArray(schema.emailVerificationTokens.tokenHash, candidates))
        .for('update')
        .limit(1);

      if (!tokenRow) {
        return { outcome: 'invalid' };
      }

      if (tokenRow.usedAt !== null) {
        return { outcome: 'already_used' };
      }

      if (tokenRow.expiresAt <= now) {
        return { outcome: 'expired' };
      }

      const [userRow] = await tx
        .select()
        .from(schema.users)
        .where(eq(schema.users.id, tokenRow.userId))
        .for('update')
        .limit(1);

      if (!userRow || userRow.accountStatus !== 'active') {
        return { outcome: 'account_inactive' };
      }

      if (!userRow.email) {
        return { outcome: 'invalid' };
      }

      await tx
        .update(schema.emailVerificationTokens)
        .set({ usedAt: now })
        .where(
          and(
            eq(schema.emailVerificationTokens.userId, userRow.id),
            isNull(schema.emailVerificationTokens.usedAt)
          )
        );

      const [updatedUser] = await tx
        .update(schema.users)
        .set({
          emailVerified: true,
          emailVerifiedAt: userRow.emailVerifiedAt ?? now,
          updatedAt: now
        })
        .where(eq(schema.users.id, userRow.id))
        .returning();

      const hydrated = await hydrateUserWithRoles(tx, updatedUser);
      if (!hydrated) {
        throw new Error('Failed to load verified user');
      }

      await tx.insert(schema.auditLogs).values({
        actorUserId: hydrated.id,
        action: 'auth.email_verified',
        targetType: 'user',
        targetId: hydrated.id,
        metadata: sanitizeAuditMetadata({ verificationTokenId: tokenRow.id }),
        ipAddress: ipAddress ?? null
      });

      return { outcome: 'verified', user: hydrated };
    });
  }

  public async replaceVerificationToken(input: {
    userId: string;
    tokenHash: string;
    expiresAt: Date;
    now: Date;
    ipAddress?: string;
  }): Promise<void> {
    await this.db.transaction(async (tx) => {
      await tx
        .update(schema.emailVerificationTokens)
        .set({ usedAt: input.now })
        .where(
          and(
            eq(schema.emailVerificationTokens.userId, input.userId),
            isNull(schema.emailVerificationTokens.usedAt)
          )
        );

      await tx.insert(schema.emailVerificationTokens).values({
        userId: input.userId,
        tokenHash: input.tokenHash,
        expiresAt: input.expiresAt,
        createdAt: input.now
      });

      await tx.insert(schema.auditLogs).values({
        actorUserId: input.userId,
        action: 'auth.verification_requested',
        targetType: 'user',
        targetId: input.userId,
        metadata: sanitizeAuditMetadata({ expiresAt: input.expiresAt.toISOString() }),
        ipAddress: input.ipAddress ?? null
      });
    });
  }

  public async recordAuditEvent(event: AuditEventInput): Promise<void> {
    await this.db.insert(schema.auditLogs).values({
      actorUserId: event.actorUserId ?? null,
      action: event.action,
      targetType: event.targetType,
      targetId: event.targetId ?? null,
      metadata: sanitizeAuditMetadata(event.metadata),
      ipAddress: event.ipAddress ?? null
    });
  }
}
