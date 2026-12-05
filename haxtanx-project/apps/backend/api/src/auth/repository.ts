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
import { SYSTEM_ROLES, type AuthenticatedUser, type UserAccountStatus } from '@haxtanx/shared';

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
  ): Promise<boolean>;
  revokeSessionById(
    sessionId: string,
    userId: string,
    reason: string,
    ipAddress?: string
  ): Promise<boolean>;
  isSessionActive(sessionId: string, userId: string, now: Date): Promise<boolean>;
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

const SENSITIVE_AUDIT_KEY_REGEX =
  /(password|secret|token|cookie|authorization|credential|hash|jwt|privatekey)/i;

/**
 * Recursively removes any sensitive keys before writing metadata into audit_logs.
 */
export function sanitizeAuditMetadata(
  input: Record<string, unknown> | undefined
): Record<string, unknown> {
  if (!input) return {};
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(input)) {
    if (SENSITIVE_AUDIT_KEY_REGEX.test(key)) {
      continue;
    }
    if (value && typeof value === 'object' && !Array.isArray(value) && !(value instanceof Date)) {
      result[key] = sanitizeAuditMetadata(value as Record<string, unknown>);
    } else if (value instanceof Date) {
      result[key] = value.toISOString();
    } else {
      result[key] = value;
    }
  }
  return result;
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

type QueryExecutor = Pick<Database, 'select' | 'insert' | 'update'>;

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
  }
): Promise<void> {
  await executor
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
    );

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
}

export class PostgresAuthRepository implements AuthRepository {
  private readonly db: Database;

  constructor(db: Database) {
    this.db = db;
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

        await revokeFamilyAndAudit(tx, {
          familyId: session.familyId,
          userId: session.userId,
          compromisedSessionId: session.id,
          now: input.now,
          ipAddress: input.ipAddress
        });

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
      await revokeFamilyAndAudit(tx, input);
    });
  }

  public async revokeSessionByRefreshTokenHash(
    tokenHashes: string | string[],
    reason: string,
    ipAddress?: string
  ): Promise<boolean> {
    const candidates = normalizeHashList(tokenHashes);
    if (candidates.length === 0) return false;

    const now = new Date();
    return this.db.transaction(async (tx) => {
      const [session] = await tx
        .select()
        .from(schema.authSessions)
        .where(inArray(schema.authSessions.refreshTokenHash, candidates))
        .for('update')
        .limit(1);

      if (!session || session.revokedAt !== null) {
        return false;
      }

      await tx
        .update(schema.authSessions)
        .set({ revokedAt: now, revokedReason: reason })
        .where(eq(schema.authSessions.id, session.id));

      await tx.insert(schema.auditLogs).values({
        actorUserId: session.userId,
        action: 'auth.logout',
        targetType: 'auth_session',
        targetId: session.id,
        metadata: sanitizeAuditMetadata({ familyId: session.familyId, reason }),
        ipAddress: ipAddress ?? null
      });

      return true;
    });
  }

  public async revokeSessionById(
    sessionId: string,
    userId: string,
    reason: string,
    ipAddress?: string
  ): Promise<boolean> {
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
        return false;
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

      return true;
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
