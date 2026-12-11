import crypto from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { WebSocket } from 'ws';
import { validateApiConfig, type ApiConfig } from '@haxtanx/config';
import { createLogger } from '@haxtanx/logger';
import {
  SYSTEM_ROLES,
  type AuditLogRecord,
  type AuthenticatedUser,
  type BotResource,
  type PaginatedResponse,
  type UserAccountStatus
} from '@haxtanx/shared';
import type {
  AdminRepository,
  GrantFullOwnerResult,
  ListUsersFilter,
  MutateFullOwnerRoleInput,
  RevokeFullOwnerResult,
  UpdateUserStatusInput,
  UpdateUserStatusResult
} from '../admin/repository.js';
import { createApiRuntime } from '../app.js';
import { Argon2idPasswordHasher } from '../auth/password.js';
import {
  FailClosedRedisRateLimitStore,
  type RateLimitRedisClient
} from '../rbac/rateLimiter.js';
import { RedisWsTicketStore, type WsTicketRedisClient } from '../ws/ticketStore.js';
import {
  toAuthenticatedUser,
  type AuditEventInput,
  type AuthRepository,
  type AuthSessionRecord,
  type ConsumeVerificationTokenResult,
  type CreateCustomerInput,
  type CreateCustomerResult,
  type CreateSessionInput,
  type RevokedSessionInfo,
  type RotateRefreshSessionInput,
  type RotateRefreshSessionResult,
  type UserWithRolesRecord
} from '../auth/repository.js';
import type {
  BotsRepository,
  CreateBotInput,
  DeleteBotInput,
  ListBotsFilter,
  TransferBotOwnershipInput,
  TransferBotOwnershipResult,
  UpdateBotInput
} from '../bots/repository.js';
import {
  sanitizeSecurityMetadata,
  type AuditLogRepository,
  type ListAuditLogsFilter
} from '../rbac/audit.js';
import { WS_ENDPOINT_PATH, WS_SUBPROTOCOL } from '../ws/gateway.js';

const TRUSTED_ORIGIN = 'http://localhost:5173';
const UNTRUSTED_ORIGIN = 'https://evil.example.net';
const ACCESS_SECRET = 'K8mN2pQ9rS4tV7wX1yZ5aB3cD6eF0gH2jL4mN8pQ';
const HASH_SECRET = 'Z9yX6wV3uT0sR7qP4oN1mL8kJ5iH2gF9eD6cB3aA';

function makeConfig(overrides: Record<string, string | undefined> = {}): ApiConfig {
  return validateApiConfig({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: 'postgresql://user:pass@localhost:5432/haxtanx',
    REDIS_URL: 'redis://localhost:6379',
    API_PORT: '4000',
    TRUST_PROXY: 'false',
    ACCESS_TOKEN_SECRET: ACCESS_SECRET,
    ACCESS_TOKEN_KID: 'v1',
    TOKEN_HASH_SECRET: HASH_SECRET,
    ACCESS_TOKEN_TTL: '15m',
    REFRESH_TOKEN_TTL: '14d',
    REFRESH_CONCURRENCY_GRACE_SECONDS: '10',
    EMAIL_VERIFICATION_TOKEN_TTL: '1h',
    AUTH_COOKIE_NAME: 'haxtanx_refresh',
    AUTH_COOKIE_DOMAIN: '',
    AUTH_COOKIE_SECURE: 'false',
    AUTH_COOKIE_SAME_SITE: 'lax',
    CORS_ORIGINS: TRUSTED_ORIGIN,
    AUTH_ALLOWED_ORIGINS: TRUSTED_ORIGIN,
    EMAIL_PROVIDER: 'none',
    ARGON2_MEMORY_COST: '4096',
    ARGON2_TIME_COST: '2',
    ARGON2_PARALLELISM: '1',
    ARGON2_MAX_CONCURRENCY: '4',
    MAIN_OWNER_WHATSAPP_IDENTITY: '923294288735@s.whatsapp',
    WS_SESSION_REVALIDATION_INTERVAL_SECONDS: '30',
    ...overrides
  });
}

const silentLogger = createLogger({
  service: 'haxtanx-api-phase2b-test',
  level: 'silent',
  environment: 'test'
});

/**
 * In-memory Vitest test double for Phase 2B unit & real local HTTP/WebSocket security tests.
 * Production runtime always uses PostgresAuthRepository, PostgresBotsRepository,
 * PostgresAdminRepository, and PostgresAuditLogRepository backed by PostgreSQL.
 */
class InMemoryPhase2BStore
  implements AuthRepository, BotsRepository, AdminRepository, AuditLogRepository
{
  public readonly users = new Map<string, UserWithRolesRecord>();
  public readonly sessions = new Map<string, AuthSessionRecord>();
  public readonly bots = new Map<string, BotResource>();
  public readonly auditLogs: AuditLogRecord[] = [];
  private roleLockChain: Promise<void> = Promise.resolve();

  private async withSerializedRoleLock<T>(fn: () => Promise<T>): Promise<T> {
    const previous = this.roleLockChain;
    let release!: () => void;
    this.roleLockChain = new Promise<void>((resolve) => {
      release = resolve;
    });
    await previous;
    try {
      // Yield a microtask so concurrent callers actually contend on the lock.
      await Promise.resolve();
      return await fn();
    } finally {
      release();
    }
  }

  public async seedUser(input: {
    name: string;
    username: string;
    email?: string | null;
    phoneNumber?: string | null;
    passwordHash: string;
    roles: string[];
    accountStatus?: UserAccountStatus;
  }): Promise<UserWithRolesRecord> {
    const now = new Date();
    const record: UserWithRolesRecord = {
      id: crypto.randomUUID(),
      name: input.name,
      username: input.username,
      email: input.email ?? null,
      phoneNumber: input.phoneNumber ?? null,
      passwordHash: input.passwordHash,
      emailVerified: Boolean(input.email),
      emailVerifiedAt: input.email ? now : null,
      phoneVerified: false,
      phoneVerifiedAt: null,
      accountStatus: input.accountStatus ?? 'active',
      createdAt: now,
      updatedAt: now,
      lastLoginAt: null,
      roles: [...input.roles]
    };
    this.users.set(record.id, record);
    return record;
  }

  // --- AuthRepository ---
  public async findUserByEmail(email: string): Promise<UserWithRolesRecord | null> {
    const lower = email.toLowerCase();
    for (const user of this.users.values()) {
      if (user.email?.toLowerCase() === lower) return { ...user, roles: [...user.roles] };
    }
    return null;
  }

  public async findUserByUsername(username: string): Promise<UserWithRolesRecord | null> {
    const lower = username.toLowerCase();
    for (const user of this.users.values()) {
      if (user.username?.toLowerCase() === lower) return { ...user, roles: [...user.roles] };
    }
    return null;
  }

  public async findUserByPhoneNumber(phoneNumber: string): Promise<UserWithRolesRecord | null> {
    for (const user of this.users.values()) {
      if (user.phoneNumber === phoneNumber) return { ...user, roles: [...user.roles] };
    }
    return null;
  }

  public async findUserByAnyIdentity(input: {
    email?: string | null;
    username: string;
    phoneNumber?: string | null;
  }): Promise<UserWithRolesRecord | null> {
    if (input.email) {
      const byEmail = await this.findUserByEmail(input.email);
      if (byEmail) return byEmail;
    }
    const byUsername = await this.findUserByUsername(input.username);
    if (byUsername) return byUsername;
    if (input.phoneNumber) {
      const byPhone = await this.findUserByPhoneNumber(input.phoneNumber);
      if (byPhone) return byPhone;
    }
    return null;
  }

  public async findUserById(userId: string): Promise<UserWithRolesRecord | null> {
    const user = this.users.get(userId);
    return user ? { ...user, roles: [...user.roles] } : null;
  }

  public async createCustomerWithVerificationToken(
    input: CreateCustomerInput
  ): Promise<CreateCustomerResult> {
    const existing = await this.findUserByAnyIdentity({
      email: input.email,
      username: input.username,
      phoneNumber: input.phoneNumber
    });
    if (existing) return { status: 'duplicate_identity' };

    const user = await this.seedUser({
      name: input.name,
      username: input.username,
      email: input.email,
      phoneNumber: input.phoneNumber,
      passwordHash: input.passwordHash,
      roles: [SYSTEM_ROLES.CUSTOMER]
    });
    return { status: 'created', user };
  }

  public async createSessionAndUpdateLastLogin(
    input: CreateSessionInput
  ): Promise<AuthSessionRecord> {
    const now = new Date();
    const session: AuthSessionRecord = {
      id: crypto.randomUUID(),
      userId: input.userId,
      familyId: crypto.randomUUID(),
      refreshTokenHash: input.refreshTokenHash,
      expiresAt: input.expiresAt,
      revokedAt: null,
      revokedReason: null,
      replacedBySessionId: null,
      userAgent: input.userAgent ?? null,
      ipAddress: input.ipAddress ?? null,
      lastUsedAt: null,
      deviceMetadata: null,
      createdAt: now
    };
    this.sessions.set(session.id, session);
    const user = this.users.get(input.userId);
    if (user) {
      user.lastLoginAt = now;
    }
    return session;
  }

  public async isSessionActive(sessionId: string, userId: string, now: Date): Promise<boolean> {
    const session = this.sessions.get(sessionId);
    if (!session) return false;
    return (
      session.userId === userId &&
      session.revokedAt === null &&
      session.expiresAt.getTime() > now.getTime()
    );
  }

  public async rotateRefreshSession(
    _input: RotateRefreshSessionInput
  ): Promise<RotateRefreshSessionResult> {
    return { outcome: 'not_found' };
  }

  public async revokeSessionFamilyOnReuse(input: {
    familyId: string;
    userId: string;
    compromisedSessionId: string;
    now: Date;
    ipAddress?: string;
  }): Promise<void> {
    for (const session of this.sessions.values()) {
      if (session.familyId === input.familyId && session.revokedAt === null) {
        session.revokedAt = input.now;
        session.revokedReason = 'refresh_token_reused';
      }
    }
  }

  public async revokeSessionByRefreshTokenHash(
    tokenHashes: string | string[],
    reason: string
  ): Promise<RevokedSessionInfo | null> {
    const list = Array.isArray(tokenHashes) ? tokenHashes : [tokenHashes];
    const matched = [...this.sessions.values()].find((s) => list.includes(s.refreshTokenHash));
    if (!matched) {
      return null;
    }

    let target: AuthSessionRecord | undefined = matched;
    let hops = 0;
    while (
      target &&
      target.revokedAt !== null &&
      target.revokedReason === 'rotated' &&
      target.replacedBySessionId !== null &&
      hops < 10
    ) {
      hops += 1;
      const successor = this.sessions.get(target.replacedBySessionId);
      target = successor && successor.familyId === matched.familyId ? successor : undefined;
    }

    if (!target || target.revokedAt !== null) {
      return null;
    }
    target.revokedAt = new Date();
    target.revokedReason = reason;
    return {
      sessionId: target.id,
      userId: target.userId,
      familyId: target.familyId
    };
  }

  public async revokeSessionById(
    sessionId: string,
    userId: string,
    reason: string
  ): Promise<RevokedSessionInfo | null> {
    const session = this.sessions.get(sessionId);
    if (!session || session.userId !== userId || session.revokedAt !== null) return null;
    session.revokedAt = new Date();
    session.revokedReason = reason;
    return {
      sessionId: session.id,
      userId: session.userId,
      familyId: session.familyId
    };
  }

  public async consumeEmailVerificationToken(): Promise<ConsumeVerificationTokenResult> {
    return { outcome: 'invalid' };
  }

  public async replaceVerificationToken(): Promise<void> {
    // Not exercised in Phase 2B RBAC suite
  }

  // --- AuditLogRepository ---
  public async recordAuditEvent(event: AuditEventInput): Promise<void> {
    this.auditLogs.unshift({
      id: crypto.randomUUID(),
      actorUserId: event.actorUserId ?? null,
      action: event.action,
      targetType: event.targetType,
      targetId: event.targetId ?? null,
      metadata: sanitizeSecurityMetadata(event.metadata),
      ipAddress: event.ipAddress ?? null,
      createdAt: new Date().toISOString()
    });
  }

  public async listAuditLogs(filter: ListAuditLogsFilter): Promise<PaginatedResponse<AuditLogRecord>> {
    let items = [...this.auditLogs];
    if (filter.action) items = items.filter((e) => e.action === filter.action);
    if (filter.actorUserId) items = items.filter((e) => e.actorUserId === filter.actorUserId);
    if (filter.targetType) items = items.filter((e) => e.targetType === filter.targetType);
    if (filter.targetId) items = items.filter((e) => e.targetId === filter.targetId);

    const total = items.length;
    const offset = (filter.page - 1) * filter.pageSize;
    return {
      items: items.slice(offset, offset + filter.pageSize),
      meta: {
        page: filter.page,
        pageSize: filter.pageSize,
        total,
        totalPages: total === 0 ? 0 : Math.ceil(total / filter.pageSize)
      }
    };
  }

  // --- BotsRepository ---
  public async listBots(filter: ListBotsFilter): Promise<PaginatedResponse<BotResource>> {
    let items = Array.from(this.bots.values());
    if (filter.ownerUserId) items = items.filter((b) => b.ownerUserId === filter.ownerUserId);
    if (filter.status) items = items.filter((b) => b.status === filter.status);
    items.sort((a, b) => b.createdAt.localeCompare(a.createdAt));

    const total = items.length;
    const offset = (filter.page - 1) * filter.pageSize;
    return {
      items: items.slice(offset, offset + filter.pageSize),
      meta: {
        page: filter.page,
        pageSize: filter.pageSize,
        total,
        totalPages: total === 0 ? 0 : Math.ceil(total / filter.pageSize)
      }
    };
  }

  public async findBotById(botId: string): Promise<BotResource | null> {
    const bot = this.bots.get(botId);
    return bot ? { ...bot } : null;
  }

  public async createBot(input: CreateBotInput): Promise<BotResource> {
    const now = new Date().toISOString();
    const bot: BotResource = {
      id: crypto.randomUUID(),
      ownerUserId: input.ownerUserId,
      name: input.name,
      status: input.status ?? 'inactive',
      createdAt: now,
      updatedAt: now
    };
    this.bots.set(bot.id, bot);
    await this.recordAuditEvent({
      actorUserId: input.actorUserId,
      action: input.isAdminAction ? 'admin.bot_created' : 'bot.created',
      targetType: 'bot',
      targetId: bot.id,
      metadata: {
        ownerUserId: bot.ownerUserId,
        name: bot.name,
        status: bot.status,
        correlationId: input.correlationId
      },
      ipAddress: input.ipAddress ?? null
    });
    return { ...bot };
  }

  public async updateBot(input: UpdateBotInput): Promise<BotResource | null> {
    const existing = this.bots.get(input.botId);
    if (!existing) return null;
    const updated: BotResource = {
      ...existing,
      name: input.name ?? existing.name,
      status: input.status ?? existing.status,
      updatedAt: new Date().toISOString()
    };
    this.bots.set(updated.id, updated);
    await this.recordAuditEvent({
      actorUserId: input.actorUserId,
      action: input.auditAction,
      targetType: 'bot',
      targetId: updated.id,
      metadata: {
        ownerUserId: updated.ownerUserId,
        previousStatus: existing.status,
        nextStatus: updated.status,
        reason: input.reason,
        correlationId: input.correlationId
      },
      ipAddress: input.ipAddress ?? null
    });
    return { ...updated };
  }

  public async transferBotOwnership(
    input: TransferBotOwnershipInput
  ): Promise<TransferBotOwnershipResult> {
    const existing = this.bots.get(input.botId);
    if (!existing) return { outcome: 'not_found' };
    const targetUser = this.users.get(input.nextOwnerUserId);
    if (!targetUser) return { outcome: 'target_user_not_found' };
    if (targetUser.accountStatus !== 'active') return { outcome: 'target_user_inactive' };
    if (existing.ownerUserId === targetUser.id) return { outcome: 'same_owner', bot: { ...existing } };

    const previousOwnerUserId = existing.ownerUserId;
    const updated: BotResource = {
      ...existing,
      ownerUserId: targetUser.id,
      updatedAt: new Date().toISOString()
    };
    this.bots.set(updated.id, updated);
    await this.recordAuditEvent({
      actorUserId: input.actorUserId,
      action: 'admin.bot_ownership_transferred',
      targetType: 'bot',
      targetId: updated.id,
      metadata: {
        previousOwnerUserId,
        nextOwnerUserId: updated.ownerUserId,
        reason: input.reason,
        correlationId: input.correlationId
      },
      ipAddress: input.ipAddress ?? null
    });
    return { outcome: 'transferred', bot: { ...updated }, previousOwnerUserId };
  }

  public async deleteBot(input: DeleteBotInput): Promise<BotResource | null> {
    const existing = this.bots.get(input.botId);
    if (!existing) return null;
    this.bots.delete(existing.id);
    await this.recordAuditEvent({
      actorUserId: input.actorUserId,
      action: input.isAdminAction ? 'admin.bot_deleted' : 'bot.deleted',
      targetType: 'bot',
      targetId: existing.id,
      metadata: {
        ownerUserId: existing.ownerUserId,
        correlationId: input.correlationId
      },
      ipAddress: input.ipAddress ?? null
    });
    return { ...existing };
  }

  // --- AdminRepository ---
  public async findUserSummaryById(
    userId: string
  ): Promise<{ id: string; accountStatus: string } | null> {
    const user = this.users.get(userId);
    return user ? { id: user.id, accountStatus: user.accountStatus } : null;
  }

  public async listUsers(filter: ListUsersFilter): Promise<PaginatedResponse<AuthenticatedUser>> {
    let items = Array.from(this.users.values());
    if (filter.status) items = items.filter((u) => u.accountStatus === filter.status);
    if (filter.role) items = items.filter((u) => u.roles.includes(filter.role!));
    const total = items.length;
    const offset = (filter.page - 1) * filter.pageSize;
    return {
      items: items.slice(offset, offset + filter.pageSize).map((u) => toAuthenticatedUser(u)),
      meta: {
        page: filter.page,
        pageSize: filter.pageSize,
        total,
        totalPages: total === 0 ? 0 : Math.ceil(total / filter.pageSize)
      }
    };
  }

  public async getUserById(userId: string): Promise<AuthenticatedUser | null> {
    const user = this.users.get(userId);
    return user ? toAuthenticatedUser(user) : null;
  }

  public async updateUserAccountStatus(
    input: UpdateUserStatusInput
  ): Promise<UpdateUserStatusResult> {
    return this.withSerializedRoleLock(async () => {
      const target = this.users.get(input.targetUserId);
      if (!target) return { outcome: 'not_found' };
      if (target.accountStatus === input.nextStatus) {
        return { outcome: 'unchanged', user: toAuthenticatedUser(target) };
      }

      if (input.nextStatus !== 'active' && target.accountStatus === 'active') {
        const activeOwners = Array.from(this.users.values()).filter(
          (u) => u.accountStatus === 'active' && u.roles.includes(SYSTEM_ROLES.FULL_OWNER)
        );
        if (
          target.roles.includes(SYSTEM_ROLES.FULL_OWNER) &&
          activeOwners.length <= 1
        ) {
          await this.recordAuditEvent({
            actorUserId: input.actorUserId,
            action: 'rbac.full_owner_revoke_blocked',
            targetType: 'user',
            targetId: target.id,
            metadata: {
              operation: 'update_account_status',
              attemptedStatus: input.nextStatus,
              reason: 'last_active_full_owner',
              correlationId: input.correlationId
            },
            ipAddress: input.ipAddress ?? null
          });
          return { outcome: 'last_full_owner_protected' };
        }
      }

      const previousStatus = target.accountStatus;
      target.accountStatus = input.nextStatus;
      target.updatedAt = new Date();
      if (input.nextStatus !== 'active') {
        for (const session of this.sessions.values()) {
          if (session.userId === target.id && session.revokedAt === null) {
            session.revokedAt = new Date();
            session.revokedReason = `account_${input.nextStatus}`;
          }
        }
      }

      await this.recordAuditEvent({
        actorUserId: input.actorUserId,
        action: 'admin.user_status_changed',
        targetType: 'user',
        targetId: target.id,
        metadata: {
          previousStatus,
          nextStatus: input.nextStatus,
          reason: input.reason,
          correlationId: input.correlationId
        },
        ipAddress: input.ipAddress ?? null
      });

      return { outcome: 'updated', user: toAuthenticatedUser(target), previousStatus };
    });
  }

  public async grantFullOwner(input: MutateFullOwnerRoleInput): Promise<GrantFullOwnerResult> {
    return this.withSerializedRoleLock(async () => {
      const target = this.users.get(input.targetUserId);
      if (!target) return { outcome: 'not_found' };
      if (target.accountStatus !== 'active') return { outcome: 'user_inactive' };
      if (target.roles.includes(SYSTEM_ROLES.FULL_OWNER)) {
        return { outcome: 'already_assigned', user: toAuthenticatedUser(target) };
      }

      target.roles.push(SYSTEM_ROLES.FULL_OWNER);
      await this.recordAuditEvent({
        actorUserId: input.actorUserId,
        action: 'rbac.full_owner_granted',
        targetType: 'user',
        targetId: target.id,
        metadata: {
          role: SYSTEM_ROLES.FULL_OWNER,
          reason: input.reason,
          correlationId: input.correlationId
        },
        ipAddress: input.ipAddress ?? null
      });

      return { outcome: 'granted', user: toAuthenticatedUser(target) };
    });
  }

  public async revokeFullOwner(input: MutateFullOwnerRoleInput): Promise<RevokeFullOwnerResult> {
    return this.withSerializedRoleLock(async () => {
      const target = this.users.get(input.targetUserId);
      if (!target) return { outcome: 'not_found' };
      if (!target.roles.includes(SYSTEM_ROLES.FULL_OWNER)) {
        return { outcome: 'not_assigned', user: toAuthenticatedUser(target) };
      }

      const activeOwners = Array.from(this.users.values()).filter(
        (u) => u.accountStatus === 'active' && u.roles.includes(SYSTEM_ROLES.FULL_OWNER)
      );
      const remaining = activeOwners.filter((u) => u.id !== target.id);
      if (remaining.length < 1) {
        await this.recordAuditEvent({
          actorUserId: input.actorUserId,
          action: 'rbac.full_owner_revoke_blocked',
          targetType: 'user',
          targetId: target.id,
          metadata: {
            role: SYSTEM_ROLES.FULL_OWNER,
            reason: 'last_active_full_owner',
            correlationId: input.correlationId
          },
          ipAddress: input.ipAddress ?? null
        });
        return { outcome: 'last_full_owner_protected' };
      }

      target.roles = target.roles.filter((r) => r !== SYSTEM_ROLES.FULL_OWNER);
      await this.recordAuditEvent({
        actorUserId: input.actorUserId,
        action: 'rbac.full_owner_revoked',
        targetType: 'user',
        targetId: target.id,
        metadata: {
          role: SYSTEM_ROLES.FULL_OWNER,
          reason: input.reason,
          correlationId: input.correlationId
        },
        ipAddress: input.ipAddress ?? null
      });

      return { outcome: 'revoked', user: toAuthenticatedUser(target) };
    });
  }
}

interface RunningHarness {
  baseUrl: string;
  wsUrl: string;
  store: InMemoryPhase2BStore;
  wsGateway: NonNullable<ReturnType<typeof createApiRuntime>['wsGateway']>;
  hasher: Argon2idPasswordHasher;
  close: () => Promise<void>;
}

const activeHarnesses: RunningHarness[] = [];

class HarnessFakeRedis implements RateLimitRedisClient, WsTicketRedisClient {
  public status: 'ready' | 'wait' = 'ready';
  private readonly kv = new Map<string, { value: string; expiresAtMs: number }>();
  private readonly counters = new Map<string, { count: number; expiresAtMs: number }>();

  public async connect(): Promise<void> {
    this.status = 'ready';
  }

  public async set(
    key: string,
    value: string,
    expiryMode: 'EX',
    ttlSeconds: number
  ): Promise<'OK'> {
    const ttlMs = expiryMode === 'EX' ? ttlSeconds * 1000 : 60_000;
    this.kv.set(key, { value, expiresAtMs: Date.now() + ttlMs });
    return 'OK';
  }

  public async getdel(key: string): Promise<string | null> {
    const entry = this.kv.get(key);
    this.kv.delete(key);
    if (!entry || entry.expiresAtMs <= Date.now()) {
      return null;
    }
    return entry.value;
  }

  public async eval(script: string, _numkeys: number, ...args: string[]): Promise<unknown> {
    const key = args[0] ?? '';
    const arg1 = args[1];
    if (script.includes("redis.call('INCR'")) {
      const windowMs = Math.max(1000, Number(arg1 ?? 60_000));
      const nowMs = Date.now();
      const existing = this.counters.get(key);
      if (!existing || existing.expiresAtMs <= nowMs) {
        this.counters.set(key, { count: 1, expiresAtMs: nowMs + windowMs });
        return [1, windowMs];
      }
      existing.count += 1;
      return [existing.count, Math.max(1000, existing.expiresAtMs - nowMs)];
    }
    if (script.includes("redis.call('GET'") && script.includes("redis.call('DEL'")) {
      return this.getdel(key);
    }
    throw new Error('Unsupported Lua script in HarnessFakeRedis');
  }
}

async function startHarness(): Promise<RunningHarness> {
  const store = new InMemoryPhase2BStore();
  const fakeRedis = new HarnessFakeRedis();
  const config = makeConfig();
  const hasher = new Argon2idPasswordHasher({
    memoryCost: 4096,
    timeCost: 2,
    parallelism: 1,
    maxConcurrency: 4
  });

  const { app, wsGateway } = createApiRuntime({
    config,
    logger: silentLogger,
    checkDatabase: async () => ({ status: 'up', latencyMs: 1 }),
    checkRedis: async () => ({ status: 'up', latencyMs: 1 }),
    authRepository: store,
    botsRepository: store,
    adminRepository: store,
    auditLogRepository: store,
    passwordHasher: hasher,
    phase2bRateLimitStore: new FailClosedRedisRateLimitStore({
      redis: fakeRedis,
      logger: silentLogger
    }),
    wsTicketStore: new RedisWsTicketStore({
      redis: fakeRedis,
      tokenHashSecret: config.TOKEN_HASH_SECRET,
      ttlSeconds: config.WS_TICKET_TTL_SECONDS,
      logger: silentLogger
    })
  });

  if (!wsGateway) {
    throw new Error('Expected wsGateway to be initialized');
  }

  const server = http.createServer(app);
  wsGateway.attach(server);

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;
  const wsUrl = `ws://127.0.0.1:${port}${WS_ENDPOINT_PATH}`;

  const harness: RunningHarness = {
    baseUrl,
    wsUrl,
    store,
    wsGateway,
    hasher,
    close: async () => {
      await wsGateway.close();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  };
  activeHarnesses.push(harness);
  return harness;
}

afterEach(async () => {
  while (activeHarnesses.length > 0) {
    const h = activeHarnesses.pop();
    if (h) await h.close();
  }
});

async function loginUser(
  baseUrl: string,
  identifier: string,
  password: string
): Promise<{ accessToken: string; user: AuthenticatedUser; cookie: string }> {
  const res = await fetch(`${baseUrl}/api/v2/auth/login`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Origin: TRUSTED_ORIGIN
    },
    body: JSON.stringify({ identifier, password })
  });
  expect(res.status).toBe(200);
  const body = (await res.json()) as {
    success: boolean;
    data: { accessToken: string; user: AuthenticatedUser };
  };
  const cookie = res.headers.get('set-cookie')?.split(';')[0] ?? '';
  return { accessToken: body.data.accessToken, user: body.data.user, cookie };
}

function connectWs(
  url: string,
  options: {
    headers?: Record<string, string>;
    protocols?: string | string[];
  } = {}
): Promise<{ ws: WebSocket; messages: Record<string, unknown>[]; nextMessage: () => Promise<Record<string, unknown>> }> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, options.protocols, {
      headers: options.headers
    });
    const messages: Record<string, unknown>[] = [];
    const waiters: Array<(msg: Record<string, unknown>) => void> = [];

    ws.on('message', (data) => {
      const parsed = JSON.parse(data.toString('utf8')) as Record<string, unknown>;
      const waiter = waiters.shift();
      if (waiter) {
        waiter(parsed);
      } else {
        messages.push(parsed);
      }
    });

    const nextMessage = (): Promise<Record<string, unknown>> => {
      const queued = messages.shift();
      if (queued) return Promise.resolve(queued);
      return new Promise((resMsg, rejMsg) => {
        const timeout = setTimeout(() => rejMsg(new Error('Timed out waiting for WS message')), 3000);
        waiters.push((msg) => {
          clearTimeout(timeout);
          resMsg(msg);
        });
      });
    };

    ws.once('open', () => resolve({ ws, messages, nextMessage }));
    ws.once('unexpected-response', (_req, res) => {
      reject(Object.assign(new Error(`WS upgrade rejected with ${res.statusCode}`), { statusCode: res.statusCode }));
    });
    ws.once('error', (err) => reject(err));
  });
}

function waitForClose(ws: WebSocket): Promise<{ code: number; reason: string }> {
  return new Promise((resolve, reject) => {
    if (ws.readyState === WebSocket.CLOSED) {
      resolve({ code: 1000, reason: '' });
      return;
    }
    const timer = setTimeout(() => reject(new Error('Timed out waiting for WS close')), 3000);
    ws.once('close', (code, reasonBuf) => {
      clearTimeout(timer);
      resolve({ code, reason: reasonBuf.toString('utf8') });
    });
  });
}

describe('Phase 2B Security Suite: RBAC, Multi-Tenant Bot Isolation, WebSocket Authorization & Audit Enforcement', () => {
  describe('1. RBAC & Full Owner Management', () => {
    it('enforces deny-by-default auth, blocks customer admin access & self-escalation, supports Full Owner grant/revoke, and protects the last active Full Owner under concurrency', async () => {
      const h = await startHarness();
      const pw = 'StrongOwnerPass#2026';
      const hash = await h.hasher.hash(pw);

      const owner1 = await h.store.seedUser({
        name: 'Primary Owner',
        username: 'owner_one',
        email: 'owner1@haxtanx.test',
        passwordHash: hash,
        roles: [SYSTEM_ROLES.CUSTOMER, SYSTEM_ROLES.FULL_OWNER]
      });
      const customerA = await h.store.seedUser({
        name: 'Customer Alice',
        username: 'alice_cust',
        email: 'alice@haxtanx.test',
        passwordHash: hash,
        roles: [SYSTEM_ROLES.CUSTOMER]
      });
      await h.store.seedUser({
        name: 'Customer Bob',
        username: 'bob_cust',
        phoneNumber: '+923001112233',
        passwordHash: hash,
        roles: [SYSTEM_ROLES.CUSTOMER]
      });

      // Unauthenticated requests rejected with 401
      const unauthAdmin = await fetch(`${h.baseUrl}/api/v2/admin/users`);
      expect(unauthAdmin.status).toBe(401);
      const unauthBots = await fetch(`${h.baseUrl}/api/v2/bots`);
      expect(unauthBots.status).toBe(401);

      const owner1Session = await loginUser(h.baseUrl, 'owner_one', pw);
      const custASession = await loginUser(h.baseUrl, 'alice_cust', pw);
      const custBSession = await loginUser(h.baseUrl, '+923001112233', pw);

      // Customer denied on admin routes even with forged role headers/body
      const custAdminRes = await fetch(`${h.baseUrl}/api/v2/admin/users`, {
        headers: {
          Authorization: `Bearer ${custASession.accessToken}`,
          'X-Role': 'full_owner',
          'X-User-Id': owner1.id
        }
      });
      expect(custAdminRes.status).toBe(403);

      // Customer cannot self-grant Full Owner
      const selfGrantRes = await fetch(`${h.baseUrl}/api/v2/admin/roles/full-owner/grant`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${custASession.accessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ userId: customerA.id, role: 'full_owner' })
      });
      expect(selfGrantRes.status).toBe(403);
      expect(
        h.store.auditLogs.some(
          (log) =>
            log.action === 'rbac.privileged_action_denied' && log.actorUserId === customerA.id
        )
      ).toBe(true);

      // Cannot revoke the last active Full Owner
      const revokeLastRes = await fetch(`${h.baseUrl}/api/v2/admin/roles/full-owner/revoke`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${owner1Session.accessToken}`,
          'Content-Type': 'application/json',
          'X-Request-Id': 'req-revoke-last-1'
        },
        body: JSON.stringify({ userId: owner1.id, reason: 'attempt_last_revoke' })
      });
      expect(revokeLastRes.status).toBe(409);
      const revokeLastBody = (await revokeLastRes.json()) as { error: { code: string } };
      expect(revokeLastBody.error.code).toBe('LAST_FULL_OWNER_PROTECTED');
      expect(
        h.store.auditLogs.some(
          (log) =>
            log.action === 'rbac.full_owner_revoke_blocked' &&
            log.metadata.correlationId === 'req-revoke-last-1'
        )
      ).toBe(true);

      // Cannot suspend the last active Full Owner
      const suspendLastRes = await fetch(`${h.baseUrl}/api/v2/admin/users/${owner1.id}/status`, {
        method: 'PATCH',
        headers: {
          Authorization: `Bearer ${owner1Session.accessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ accountStatus: 'suspended', reason: 'test_suspend_last' })
      });
      expect(suspendLastRes.status).toBe(409);

      // Concurrent parallel Full Owner grants serialize cleanly without duplicate roles
      const [grant1, grant2] = await Promise.all([
        fetch(`${h.baseUrl}/api/v2/admin/roles/full-owner/grant`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${owner1Session.accessToken}`,
            'Content-Type': 'application/json',
            'X-Request-Id': 'req-grant-a-1'
          },
          body: JSON.stringify({ userId: customerA.id, reason: 'co_owner_promotion' })
        }),
        fetch(`${h.baseUrl}/api/v2/admin/roles/full-owner/grant`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${owner1Session.accessToken}`,
            'Content-Type': 'application/json',
            'X-Request-Id': 'req-grant-a-2'
          },
          body: JSON.stringify({ userId: customerA.id, reason: 'co_owner_promotion_retry' })
        })
      ]);
      expect(grant1.status).toBe(200);
      expect(grant2.status).toBe(200);
      const grantBodies = await Promise.all([
        grant1.json() as Promise<{ data: { alreadyAssigned: boolean; user: AuthenticatedUser } }>,
        grant2.json() as Promise<{ data: { alreadyAssigned: boolean; user: AuthenticatedUser } }>
      ]);
      expect(grantBodies.filter((b) => !b.data.alreadyAssigned)).toHaveLength(1);
      expect(grantBodies.filter((b) => b.data.alreadyAssigned)).toHaveLength(1);
      expect(
        h.store.users.get(customerA.id)?.roles.filter((r) => r === SYSTEM_ROLES.FULL_OWNER)
      ).toHaveLength(1);

      // Now Customer A (freshly promoted to Full Owner) can access /api/v2/admin/status immediately via DB-resolved roles
      const promotedAdminCheck = await fetch(`${h.baseUrl}/api/v2/admin/status`, {
        headers: { Authorization: `Bearer ${custASession.accessToken}` }
      });
      expect(promotedAdminCheck.status).toBe(200);
      const statusBody = (await promotedAdminCheck.json()) as {
        data: { mainOwnerWhatsAppIdentity: { configured: boolean; verificationStatus: string } };
      };
      expect(statusBody.data.mainOwnerWhatsAppIdentity.configured).toBe(true);
      expect(statusBody.data.mainOwnerWhatsAppIdentity.verificationStatus).toBe(
        'unverified_metadata_only'
      );

      // Concurrent mutual revocations: owner1 revokes customerA AND customerA revokes owner1 simultaneously!
      // Serialized locking guarantees strictly one succeeds and the second fails with 409 LAST_FULL_OWNER_PROTECTED.
      const [mutualRevoke1, mutualRevoke2] = await Promise.all([
        fetch(`${h.baseUrl}/api/v2/admin/roles/full-owner/revoke`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${owner1Session.accessToken}`,
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({ userId: customerA.id, reason: 'mutual_revoke_1' })
        }),
        fetch(`${h.baseUrl}/api/v2/admin/roles/full-owner/revoke`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${custASession.accessToken}`,
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({ userId: owner1.id, reason: 'mutual_revoke_2' })
        })
      ]);
      const statuses = [mutualRevoke1.status, mutualRevoke2.status].sort();
      expect(statuses[0]).toBe(200);
      expect([403, 409]).toContain(statuses[1]);

      const activeFullOwnersAfterRace = Array.from(h.store.users.values()).filter(
        (u) => u.accountStatus === 'active' && u.roles.includes(SYSTEM_ROLES.FULL_OWNER)
      );
      expect(activeFullOwnersAfterRace.length).toBe(1);

      // Re-promote the revoked user so we can also test direct repository-level lock contention
      // (simulating both transactions passing middleware before reaching the serialized DB lock).
      const remainingOwner = activeFullOwnersAfterRace[0]!;
      const otherOwnerId = remainingOwner.id === owner1.id ? customerA.id : owner1.id;
      const reGrant = await h.store.grantFullOwner({
        actorUserId: remainingOwner.id,
        targetUserId: otherOwnerId,
        reason: 're_promote_for_lock_test'
      });
      expect(reGrant.outcome).toBe('granted');

      const [lockRevoke1, lockRevoke2] = await Promise.all([
        h.store.revokeFullOwner({
          actorUserId: owner1.id,
          targetUserId: customerA.id,
          reason: 'lock_race_1'
        }),
        h.store.revokeFullOwner({
          actorUserId: customerA.id,
          targetUserId: owner1.id,
          reason: 'lock_race_2'
        })
      ]);
      expect([lockRevoke1.outcome, lockRevoke2.outcome].sort()).toEqual([
        'last_full_owner_protected',
        'revoked'
      ]);
      expect(
        Array.from(h.store.users.values()).filter(
          (u) => u.accountStatus === 'active' && u.roles.includes(SYSTEM_ROLES.FULL_OWNER)
        )
      ).toHaveLength(1);

      // Confirm phone-only customer (customerB) still cannot access admin routes
      const phoneCustAdmin = await fetch(`${h.baseUrl}/api/v2/admin/bots`, {
        headers: { Authorization: `Bearer ${custBSession.accessToken}` }
      });
      expect(phoneCustAdmin.status).toBe(403);
    });
  });

  describe('2. Multi-Tenant Bot Isolation & Full Owner Override', () => {
    it('isolates all customer bot operations, prevents ownerId spoofing, supports phone-only customers, and allows Full Owner cross-customer management', async () => {
      const h = await startHarness();
      const pw = 'StrongBotPass#2026';
      const hash = await h.hasher.hash(pw);

      const owner = await h.store.seedUser({
        name: 'Platform Owner',
        username: 'platform_owner',
        email: 'owner@haxtanx.test',
        passwordHash: hash,
        roles: [SYSTEM_ROLES.CUSTOMER, SYSTEM_ROLES.FULL_OWNER]
      });
      const custA = await h.store.seedUser({
        name: 'Customer A',
        username: 'cust_a',
        email: 'a@haxtanx.test',
        passwordHash: hash,
        roles: [SYSTEM_ROLES.CUSTOMER]
      });
      // Phone-only customer (no email) must be able to create & manage own bots normally
      const custB = await h.store.seedUser({
        name: 'Phone Only Customer B',
        username: 'cust_b_phone',
        phoneNumber: '+923291234567',
        passwordHash: hash,
        roles: [SYSTEM_ROLES.CUSTOMER]
      });

      const ownerAuth = await loginUser(h.baseUrl, 'platform_owner', pw);
      const authA = await loginUser(h.baseUrl, 'cust_a', pw);
      const authB = await loginUser(h.baseUrl, '+923291234567', pw);

      // Customer A creates own bot
      const createA = await fetch(`${h.baseUrl}/api/v2/bots`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${authA.accessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ name: 'Alpha Support Bot' })
      });
      expect(createA.status).toBe(201);
      const botA = ((await createA.json()) as { data: { bot: BotResource } }).data.bot;
      expect(botA.ownerUserId).toBe(custA.id);

      // Phone-only Customer B creates own bot
      const createB = await fetch(`${h.baseUrl}/api/v2/bots`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${authB.accessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ name: 'Bravo Sales Bot' })
      });
      expect(createB.status).toBe(201);
      const botB = ((await createB.json()) as { data: { bot: BotResource } }).data.bot;
      expect(botB.ownerUserId).toBe(custB.id);

      // Customer A listing only shows Customer A's bot
      const listA = await fetch(`${h.baseUrl}/api/v2/bots`, {
        headers: { Authorization: `Bearer ${authA.accessToken}` }
      });
      expect(listA.status).toBe(200);
      const listABody = (await listA.json()) as { data: PaginatedResponse<BotResource> };
      expect(listABody.data.items.map((b) => b.id)).toEqual([botA.id]);

      // Customer A cannot spoof ownerId on create, list, or update
      const spoofCreate = await fetch(`${h.baseUrl}/api/v2/bots`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${authA.accessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ name: 'Spoofed Bot', ownerId: custB.id })
      });
      expect(spoofCreate.status).toBe(403);

      const spoofList = await fetch(`${h.baseUrl}/api/v2/bots?ownerUserId=${custB.id}`, {
        headers: { Authorization: `Bearer ${authA.accessToken}` }
      });
      expect(spoofList.status).toBe(403);

      const spoofPatch = await fetch(`${h.baseUrl}/api/v2/bots/${botA.id}`, {
        method: 'PATCH',
        headers: {
          Authorization: `Bearer ${authA.accessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ name: 'Renamed', ownerUserId: custB.id })
      });
      expect(spoofPatch.status).toBe(403);
      expect(
        h.store.auditLogs.filter((l) => l.action === 'security.ownership_override_attempt').length
      ).toBeGreaterThanOrEqual(3);

      // Customer A gets uniform 404 BOT_NOT_FOUND across ALL of Customer B's bot routes (IDOR + existence-oracle protection)
      const crossChecks = await Promise.all([
        fetch(`${h.baseUrl}/api/v2/bots/${botB.id}`, {
          headers: { Authorization: `Bearer ${authA.accessToken}` }
        }),
        fetch(`${h.baseUrl}/api/v2/bots/${botB.id}`, {
          method: 'PATCH',
          headers: {
            Authorization: `Bearer ${authA.accessToken}`,
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({ name: 'Hijacked' })
        }),
        fetch(`${h.baseUrl}/api/v2/bots/${botB.id}`, {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${authA.accessToken}` }
        }),
        fetch(`${h.baseUrl}/api/v2/bots/${botB.id}/lifecycle`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${authA.accessToken}`,
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({ action: 'archive' })
        }),
        fetch(`${h.baseUrl}/api/v2/bots/${botB.id}/config`, {
          headers: { Authorization: `Bearer ${authA.accessToken}` }
        }),
        fetch(`${h.baseUrl}/api/v2/bots/${botB.id}/session`, {
          headers: { Authorization: `Bearer ${authA.accessToken}` }
        }),
        fetch(`${h.baseUrl}/api/v2/bots/${botB.id}/logs`, {
          headers: { Authorization: `Bearer ${authA.accessToken}` }
        }),
        fetch(`${h.baseUrl}/api/v2/bots/${botB.id}/analytics`, {
          headers: { Authorization: `Bearer ${authA.accessToken}` }
        })
      ]);
      for (const res of crossChecks) {
        expect(res.status).toBe(404);
        const body = (await res.json()) as { error?: { code?: string } };
        expect(body.error?.code).toBe('BOT_NOT_FOUND');
        const text = JSON.stringify(body);
        expect(text).not.toContain('Bravo Sales Bot');
        expect(text).not.toContain(custB.id);
      }
      expect(
        h.store.auditLogs.filter(
          (l) =>
            l.action === 'security.unauthorized_bot_access' &&
            l.actorUserId === custA.id &&
            l.targetId === botB.id
        ).length
      ).toBe(8);

      // Customer B (phone-only) CAN access own logs, analytics, update, and lifecycle
      const ownLogs = await fetch(`${h.baseUrl}/api/v2/bots/${botB.id}/logs`, {
        headers: { Authorization: `Bearer ${authB.accessToken}` }
      });
      expect(ownLogs.status).toBe(200);
      const ownAnalytics = await fetch(`${h.baseUrl}/api/v2/bots/${botB.id}/analytics`, {
        headers: { Authorization: `Bearer ${authB.accessToken}` }
      });
      expect(ownAnalytics.status).toBe(200);

      // Full Owner CAN list all bots across customers, inspect Customer B's bot, change status, and transfer ownership
      const adminList = await fetch(`${h.baseUrl}/api/v2/admin/bots`, {
        headers: { Authorization: `Bearer ${ownerAuth.accessToken}` }
      });
      expect(adminList.status).toBe(200);
      const adminListBody = (await adminList.json()) as { data: PaginatedResponse<BotResource> };
      expect(adminListBody.data.items).toHaveLength(2);

      const ownerReadB = await fetch(`${h.baseUrl}/api/v2/bots/${botB.id}`, {
        headers: { Authorization: `Bearer ${ownerAuth.accessToken}` }
      });
      expect(ownerReadB.status).toBe(200);

      const adminSuspendBot = await fetch(`${h.baseUrl}/api/v2/admin/bots/${botB.id}/status`, {
        method: 'PATCH',
        headers: {
          Authorization: `Bearer ${ownerAuth.accessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ status: 'suspended', reason: 'abuse_review' })
      });
      expect(adminSuspendBot.status).toBe(200);

      const transferRes = await fetch(
        `${h.baseUrl}/api/v2/admin/bots/${botB.id}/transfer-ownership`,
        {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${ownerAuth.accessToken}`,
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({ newOwnerUserId: custA.id, reason: 'customer_transfer' })
        }
      );
      expect(transferRes.status).toBe(200);
      const transferredBot = ((await transferRes.json()) as { data: { bot: BotResource } }).data
        .bot;
      expect(transferredBot.ownerUserId).toBe(custA.id);
      expect(owner.id).toBeTruthy();

      // After transfer, Customer B no longer has access to botB (uniform 404 BOT_NOT_FOUND)
      const custBAfterTransfer = await fetch(`${h.baseUrl}/api/v2/bots/${botB.id}`, {
        headers: { Authorization: `Bearer ${authB.accessToken}` }
      });
      expect(custBAfterTransfer.status).toBe(404);
      const custBAfterTransferBody = (await custBAfterTransfer.json()) as {
        error?: { code?: string };
      };
      expect(custBAfterTransferBody.error?.code).toBe('BOT_NOT_FOUND');
    });
  });

  describe('3. Authenticated WebSocket Authorization, Isolation & Live Revocation', () => {
    it('enforces upgrade auth, rejects query params & untrusted origins, isolates bot/admin channels, strips secrets, and disconnects on logout/suspension/role-revocation', async () => {
      const h = await startHarness();
      const pw = 'StrongWsPass#2026';
      const hash = await h.hasher.hash(pw);

      const owner1 = await h.store.seedUser({
        name: 'Owner One',
        username: 'ws_owner1',
        email: 'wsowner1@haxtanx.test',
        passwordHash: hash,
        roles: [SYSTEM_ROLES.CUSTOMER, SYSTEM_ROLES.FULL_OWNER]
      });
      const owner2 = await h.store.seedUser({
        name: 'Owner Two',
        username: 'ws_owner2',
        email: 'wsowner2@haxtanx.test',
        passwordHash: hash,
        roles: [SYSTEM_ROLES.CUSTOMER, SYSTEM_ROLES.FULL_OWNER]
      });
      const custA = await h.store.seedUser({
        name: 'WS Customer A',
        username: 'ws_custa',
        email: 'wscusta@haxtanx.test',
        passwordHash: hash,
        roles: [SYSTEM_ROLES.CUSTOMER]
      });
      const custB = await h.store.seedUser({
        name: 'WS Customer B',
        username: 'ws_custb',
        email: 'wscustb@haxtanx.test',
        passwordHash: hash,
        roles: [SYSTEM_ROLES.CUSTOMER]
      });

      const owner1Auth = await loginUser(h.baseUrl, 'ws_owner1', pw);
      const owner2Auth = await loginUser(h.baseUrl, 'ws_owner2', pw);
      const custAAuth = await loginUser(h.baseUrl, 'ws_custa', pw);
      const custBAuth = await loginUser(h.baseUrl, 'ws_custb', pw);

      const botA = await h.store.createBot({
        ownerUserId: custA.id,
        actorUserId: custA.id,
        name: 'WS Bot A',
        isAdminAction: false
      });
      const botB = await h.store.createBot({
        ownerUserId: custB.id,
        actorUserId: custB.id,
        name: 'WS Bot B',
        isAdminAction: false
      });

      // 1. Unauthenticated upgrade rejected with 401
      await expect(connectWs(h.wsUrl)).rejects.toMatchObject({ statusCode: 401 });

      // 2. Query-string userId or token rejected with 401
      await expect(
        connectWs(`${h.wsUrl}?userId=${custA.id}`, {
          headers: { Authorization: `Bearer ${custAAuth.accessToken}` }
        })
      ).rejects.toMatchObject({ statusCode: 401 });
      await expect(
        connectWs(`${h.wsUrl}?token=${custAAuth.accessToken}`)
      ).rejects.toMatchObject({ statusCode: 401 });

      // 3. Untrusted browser Origin rejected with 403
      await expect(
        connectWs(h.wsUrl, {
          headers: {
            Origin: UNTRUSTED_ORIGIN,
            Authorization: `Bearer ${custAAuth.accessToken}`
          }
        })
      ).rejects.toMatchObject({ statusCode: 403 });

      // 4. Long-lived JWT in Sec-WebSocket-Protocol (bearer.<jwt>) is rejected with 401;
      //    Customer A mints a single-use WS ticket and connects via ticket.<opaque> with trusted Origin
      await expect(
        connectWs(h.wsUrl, {
          headers: { Origin: TRUSTED_ORIGIN },
          protocols: [WS_SUBPROTOCOL, `bearer.${custAAuth.accessToken}`]
        })
      ).rejects.toMatchObject({ statusCode: 401 });

      const ticketRes = await fetch(`${h.baseUrl}/api/v2/auth/ws-ticket`, {
        method: 'POST',
        headers: {
          Origin: TRUSTED_ORIGIN,
          Authorization: `Bearer ${custAAuth.accessToken}`
        }
      });
      expect(ticketRes.status).toBe(201);
      const ticketBody = (await ticketRes.json()) as { data: { ticket: string } };

      const connA = await connectWs(h.wsUrl, {
        headers: { Origin: TRUSTED_ORIGIN },
        protocols: [WS_SUBPROTOCOL, `ticket.${ticketBody.data.ticket}`]
      });
      const connectedA = await connA.nextMessage();
      expect(connectedA.type).toBe('connected');
      expect(connectedA.userId).toBe(custA.id);
      expect(connA.ws.protocol).toBe(WS_SUBPROTOCOL);

      // Customer A subscribes to own botA
      connA.ws.send(JSON.stringify({ type: 'subscribe', channel: 'bot', botId: botA.id }));
      const subAckA = await connA.nextMessage();
      expect(subAckA).toMatchObject({ type: 'subscribed', channel: 'bot', botId: botA.id });

      // Customer A CANNOT subscribe to Customer B's bot even with spoofed userId/ownerId/roles in payload
      connA.ws.send(
        JSON.stringify({
          type: 'subscribe',
          channel: 'bot',
          botId: botB.id,
          userId: custB.id,
          ownerId: custB.id,
          roles: ['full_owner']
        })
      );
      const subDeniedB = await connA.nextMessage();
      expect(subDeniedB).toMatchObject({ type: 'error', code: 'BOT_NOT_FOUND' });
      expect(
        h.store.auditLogs.some(
          (l) =>
            l.action === 'ws.unauthorized_subscription_attempt' &&
            l.actorUserId === custA.id &&
            l.targetId === botB.id
        )
      ).toBe(true);

      // Customer A CANNOT subscribe to admin:bots
      connA.ws.send(JSON.stringify({ type: 'subscribe', channel: 'admin:bots' }));
      const subDeniedAdmin = await connA.nextMessage();
      expect(subDeniedAdmin).toMatchObject({ type: 'error', code: 'FORBIDDEN' });
      expect(
        h.store.auditLogs.some(
          (l) =>
            l.action === 'ws.unauthorized_admin_subscription' && l.actorUserId === custA.id
        )
      ).toBe(true);

      // Customer A CANNOT publish events from client
      connA.ws.send(JSON.stringify({ type: 'publish' }));
      const pubDenied = await connA.nextMessage();
      expect(pubDenied).toMatchObject({ type: 'error', code: 'CLIENT_PUBLISH_FORBIDDEN' });

      // Full Owner 2 connects via Authorization Bearer header and subscribes to admin:bots + botB
      const connOwner2 = await connectWs(h.wsUrl, {
        headers: {
          Origin: TRUSTED_ORIGIN,
          Authorization: `Bearer ${owner2Auth.accessToken}`
        }
      });
      expect((await connOwner2.nextMessage()).type).toBe('connected');

      connOwner2.ws.send(JSON.stringify({ type: 'subscribe', channel: 'admin:bots' }));
      expect(await connOwner2.nextMessage()).toMatchObject({
        type: 'subscribed',
        channel: 'admin:bots'
      });

      connOwner2.ws.send(JSON.stringify({ type: 'subscribe', channel: 'bot', botId: botB.id }));
      expect(await connOwner2.nextMessage()).toMatchObject({
        type: 'subscribed',
        channel: 'bot',
        botId: botB.id
      });

      // Publish event on botB containing sensitive fields -> Customer A receives NOTHING, Owner 2 receives sanitized event
      h.wsGateway.publishBotEvent({
        botId: botB.id,
        eventType: 'bot.status_changed',
        payload: {
          status: 'inactive',
          accessToken: 'secret-jwt-should-be-stripped',
          password: 'secret-password',
          privateMessage: 'Confidential customer WhatsApp text'
        }
      });

      const ownerBotEvent = await connOwner2.nextMessage();
      const ownerAdminEvent = await connOwner2.nextMessage();
      const receivedEvents = [ownerBotEvent, ownerAdminEvent];
      for (const evt of receivedEvents) {
        expect(evt.type).toBe('event');
        expect(evt.botId).toBe(botB.id);
        const data = evt.data as Record<string, unknown>;
        expect(data.status).toBe('inactive');
        expect(data.accessToken).toBeUndefined();
        expect(data.password).toBeUndefined();
        expect(data.privateMessage).toBeUndefined();
      }

      // Send ping on connA -> next message must be pong (proving no leaked botB event arrived on connA!)
      connA.ws.send(JSON.stringify({ type: 'ping' }));
      const pongA = await connA.nextMessage();
      expect(pongA.type).toBe('pong');

      // Validate unsubscribe on connA
      connA.ws.send(JSON.stringify({ type: 'unsubscribe', channel: 'bot', botId: botA.id }));
      expect(await connA.nextMessage()).toMatchObject({
        type: 'unsubscribed',
        channel: 'bot',
        botId: botA.id
      });

      // Role revocation: Owner 1 revokes Owner 2's Full Owner role -> Owner 2's admin:bots and botB subscriptions are immediately revoked!
      const revokeOwner2 = await fetch(`${h.baseUrl}/api/v2/admin/roles/full-owner/revoke`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${owner1Auth.accessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ userId: owner2.id, reason: 'role_rotation' })
      });
      expect(revokeOwner2.status).toBe(200);

      const revoked1 = await connOwner2.nextMessage();
      const revoked2 = await connOwner2.nextMessage();
      expect([revoked1.type, revoked2.type]).toEqual([
        'subscription_revoked',
        'subscription_revoked'
      ]);

      // Logout immediately disconnects Customer A's WebSocket!
      const closePromiseA = waitForClose(connA.ws);
      const logoutRes = await fetch(`${h.baseUrl}/api/v2/auth/logout`, {
        method: 'POST',
        headers: {
          Origin: TRUSTED_ORIGIN,
          Authorization: `Bearer ${custAAuth.accessToken}`,
          Cookie: custAAuth.cookie
        }
      });
      expect(logoutRes.status).toBe(200);
      const closeA = await closePromiseA;
      expect(closeA.code).toBe(4401);

      // Reconnecting with logged-out token is rejected with 401
      await expect(
        connectWs(h.wsUrl, {
          headers: { Authorization: `Bearer ${custAAuth.accessToken}` }
        })
      ).rejects.toMatchObject({ statusCode: 401 });

      // Account suspension immediately disconnects Customer B's active WebSocket with 4403
      const connB = await connectWs(h.wsUrl, {
        headers: { Authorization: `Bearer ${custBAuth.accessToken}` }
      });
      expect((await connB.nextMessage()).type).toBe('connected');
      const closePromiseB = waitForClose(connB.ws);

      const suspendB = await fetch(`${h.baseUrl}/api/v2/admin/users/${custB.id}/status`, {
        method: 'PATCH',
        headers: {
          Authorization: `Bearer ${owner1Auth.accessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ accountStatus: 'suspended', reason: 'policy_violation' })
      });
      expect(suspendB.status).toBe(200);
      const closeB = await closePromiseB;
      expect(closeB.code).toBe(4403);

      // Suspended user cannot reconnect WebSocket
      await expect(
        connectWs(h.wsUrl, {
          headers: { Authorization: `Bearer ${custBAuth.accessToken}` }
        })
      ).rejects.toMatchObject({ statusCode: 401 });

      connOwner2.ws.close();
      expect(owner1.id).toBeTruthy();
    });
  });

  describe('4. Audit Enforcement, Secret Stripping & Immutability', () => {
    it('allows Full Owner read-only audit access, blocks customer audit access, strips sensitive fields, and rejects audit mutations/deletions', async () => {
      const h = await startHarness();
      const pw = 'StrongAuditPass#2026';
      const hash = await h.hasher.hash(pw);

      await h.store.seedUser({
        name: 'Audit Owner',
        username: 'audit_owner',
        email: 'auditowner@haxtanx.test',
        passwordHash: hash,
        roles: [SYSTEM_ROLES.CUSTOMER, SYSTEM_ROLES.FULL_OWNER]
      });
      const customer = await h.store.seedUser({
        name: 'Audit Customer',
        username: 'audit_cust',
        email: 'auditcust@haxtanx.test',
        passwordHash: hash,
        roles: [SYSTEM_ROLES.CUSTOMER]
      });

      const ownerAuth = await loginUser(h.baseUrl, 'audit_owner', pw);
      const custAuth = await loginUser(h.baseUrl, 'audit_cust', pw);

      // Record an audit event containing sensitive keys to verify strict sanitization
      await h.store.recordAuditEvent({
        actorUserId: customer.id,
        action: 'test.sanitization_check',
        targetType: 'bot',
        targetId: crypto.randomUUID(),
        metadata: {
          safeField: 'visible',
          password: 'do-not-store-password',
          refreshToken: 'do-not-store-token',
          cookie: 'haxtanx_refresh=secret',
          privateMessage: 'customer whatsapp content',
          nested: {
            apiKey: 'secret-key',
            ok: true
          }
        }
      });

      // Customers cannot read audit logs
      const custAuditRes = await fetch(`${h.baseUrl}/api/v2/admin/audit-logs`, {
        headers: { Authorization: `Bearer ${custAuth.accessToken}` }
      });
      expect(custAuditRes.status).toBe(403);

      // Full Owner can read paginated audit logs and secrets are stripped
      const ownerAuditRes = await fetch(
        `${h.baseUrl}/api/v2/admin/audit-logs?action=test.sanitization_check`,
        {
          headers: { Authorization: `Bearer ${ownerAuth.accessToken}` }
        }
      );
      expect(ownerAuditRes.status).toBe(200);
      const auditBody = (await ownerAuditRes.json()) as {
        data: PaginatedResponse<AuditLogRecord>;
      };
      expect(auditBody.data.items).toHaveLength(1);
      const meta = auditBody.data.items[0].metadata;
      expect(meta.safeField).toBe('visible');
      expect(meta.password).toBeUndefined();
      expect(meta.refreshToken).toBeUndefined();
      expect(meta.cookie).toBeUndefined();
      expect(meta.privateMessage).toBeUndefined();
      expect((meta.nested as Record<string, unknown>).apiKey).toBeUndefined();
      expect((meta.nested as Record<string, unknown>).ok).toBe(true);

      // Audit logs cannot be modified or deleted even by a Full Owner (405 + tamper audit entry)
      const auditId = auditBody.data.items[0].id;
      const deleteAudit = await fetch(`${h.baseUrl}/api/v2/admin/audit-logs/${auditId}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${ownerAuth.accessToken}` }
      });
      expect(deleteAudit.status).toBe(405);

      const patchAudit = await fetch(`${h.baseUrl}/api/v2/admin/audit-logs/${auditId}`, {
        method: 'PATCH',
        headers: {
          Authorization: `Bearer ${ownerAuth.accessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ action: 'tampered' })
      });
      expect(patchAudit.status).toBe(405);

      const postAudit = await fetch(`${h.baseUrl}/api/v2/admin/audit-logs`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ownerAuth.accessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ action: 'forged' })
      });
      expect(postAudit.status).toBe(405);

      expect(
        h.store.auditLogs.filter((l) => l.action === 'security.audit_log_tamper_attempt').length
      ).toBe(3);
    });
  });
});
