import crypto from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { Duplex, PassThrough } from 'node:stream';
import express, { type Request, type Response } from 'express';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { WebSocket } from 'ws';
import { validateApiConfig, type ApiConfig } from '@haxtanx/config';
import { createLogger } from '@haxtanx/logger';
import {
  buildFailFastRedisOptions,
  createFailFastRedisConnection,
  createRedisConnection
} from '@haxtanx/queue';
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
import {
  FailClosedRedisRateLimitStore,
  PHASE2B_RATE_LIMIT_KEY_PREFIX,
  createFailClosedRateLimitMiddleware,
  createPhase2BRateLimiters,
  getTrustedRequestIp,
  type RateLimitRedisClient
} from '../rbac/rateLimiter.js';
import { WS_ENDPOINT_PATH, WS_SUBPROTOCOL } from '../ws/gateway.js';
import {
  RedisWsTicketStore,
  WS_TICKET_ATOMIC_GETDEL_LUA,
  WS_TICKET_DEFAULT_TTL_SECONDS,
  WS_TICKET_KEY_PREFIX,
  type WsTicketRedisClient
} from '../ws/ticketStore.js';

const TRUSTED_ORIGIN = 'http://localhost:5173';
const SECOND_TRUSTED_ORIGIN = 'http://localhost:5174';
const UNTRUSTED_ORIGIN = 'https://evil.example.net';
const ACCESS_SECRET = 'K8mN2pQ9rS4tV7wX1yZ5aB3cD6eF0gH2jL4mN8pQ';
const HASH_SECRET = 'Z9yX6wV3uT0sR7qP4oN1mL8kJ5iH2gF9eD6cB3aA';
const PREVIOUS_HASH_SECRET = 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0';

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
    CORS_ORIGINS: `${TRUSTED_ORIGIN},${SECOND_TRUSTED_ORIGIN}`,
    AUTH_ALLOWED_ORIGINS: `${TRUSTED_ORIGIN},${SECOND_TRUSTED_ORIGIN}`,
    EMAIL_PROVIDER: 'none',
    ARGON2_MEMORY_COST: '4096',
    ARGON2_TIME_COST: '2',
    ARGON2_PARALLELISM: '1',
    ARGON2_MAX_CONCURRENCY: '4',
    ...overrides
  });
}

const silentLogger = createLogger({
  service: 'haxtanx-api-step3-test',
  level: 'silent',
  environment: 'test'
});

/**
 * Deterministic in-process mock Redis client supporting atomic single-key Lua fixed-window
 * counters and GETDEL / Lua GET-and-DEL ticket consumption.
 * Explicitly forbids non-atomic `get`/`del` calls to verify ticket atomicity invariants.
 * NOTE: This is a mocked Redis test double — NOT live Redis integration testing.
 */
class MockAtomicRedis implements RateLimitRedisClient, WsTicketRedisClient {
  public status: 'wait' | 'ready' | 'reconnecting' | 'close' | 'end' = 'ready';
  public options: { enableOfflineQueue?: boolean; maxRetriesPerRequest?: number | null } = {
    enableOfflineQueue: false,
    maxRetriesPerRequest: 0
  };
  public failWithError: Error | null = null;
  public simulateUnknownGetDel = false;
  public hangEvalForever = false;
  public hangSetForever = false;
  public customEvalResult: { enabled: boolean; value: unknown } = {
    enabled: false,
    value: undefined
  };
  public readonly kv = new Map<string, { value: string; expiresAtMs: number }>();
  public readonly counters = new Map<string, { count: number; expiresAtMs: number }>();
  public readonly commands: Array<{ command: string; key: string; numkeys?: number }> = [];
  private readonly now: () => Date;

  constructor(options: { now?: () => Date } = {}) {
    this.now = options.now ?? (() => new Date());
  }

  public async connect(): Promise<void> {
    if (this.failWithError) {
      throw this.failWithError;
    }
    this.status = 'ready';
  }

  // Non-atomic get/del must NEVER be called by WsTicketStore.
  public async get(): Promise<never> {
    throw new Error('Non-atomic redis.get() must never be called by WsTicketStore');
  }

  public async del(): Promise<never> {
    throw new Error('Non-atomic redis.del() must never be called by WsTicketStore');
  }

  public async set(
    key: string,
    value: string,
    expiryMode: 'EX',
    ttlSeconds: number
  ): Promise<'OK'> {
    if (this.status !== 'ready' && this.options.enableOfflineQueue === false) {
      throw new Error("Stream isn't writeable and enableOfflineQueue options is false");
    }
    this.commands.push({ command: 'SET', key });
    if (this.hangSetForever) {
      return new Promise(() => undefined);
    }
    if (this.failWithError) {
      throw this.failWithError;
    }
    const ttlMs = expiryMode === 'EX' ? ttlSeconds * 1000 : 60_000;
    this.kv.set(key, { value, expiresAtMs: this.now().getTime() + ttlMs });
    return 'OK';
  }

  public async getdel(key: string): Promise<string | null> {
    if (this.status !== 'ready' && this.options.enableOfflineQueue === false) {
      throw new Error("Stream isn't writeable and enableOfflineQueue options is false");
    }
    this.commands.push({ command: 'GETDEL', key });
    if (this.failWithError) {
      throw this.failWithError;
    }
    if (this.simulateUnknownGetDel) {
      throw new Error("ERR unknown command 'GETDEL', with args beginning with: 'key'");
    }
    const entry = this.kv.get(key);
    this.kv.delete(key);
    if (!entry || entry.expiresAtMs <= this.now().getTime()) {
      return null;
    }
    return entry.value;
  }

  public async eval(script: string, numkeys: number, ...args: string[]): Promise<unknown> {
    if (this.status !== 'ready' && this.options.enableOfflineQueue === false) {
      throw new Error("Stream isn't writeable and enableOfflineQueue options is false");
    }
    const key = args[0] ?? '';
    const arg1 = args[1];
    this.commands.push({ command: 'EVAL', key, numkeys });
    if (this.hangEvalForever) {
      return new Promise(() => undefined);
    }
    if (this.failWithError) {
      throw this.failWithError;
    }
    if (this.customEvalResult.enabled) {
      return this.customEvalResult.value;
    }
    if (script.includes("redis.call('INCR'")) {
      const windowMs = Math.max(1000, Number(arg1 ?? 60_000));
      const nowMs = this.now().getTime();
      const existing = this.counters.get(key);
      if (!existing || existing.expiresAtMs <= nowMs) {
        this.counters.set(key, { count: 1, expiresAtMs: nowMs + windowMs });
        return [1, windowMs];
      }
      existing.count += 1;
      return [existing.count, Math.max(1000, existing.expiresAtMs - nowMs)];
    }
    if (script.trim() === WS_TICKET_ATOMIC_GETDEL_LUA.trim()) {
      const entry = this.kv.get(key);
      this.kv.delete(key);
      if (!entry || entry.expiresAtMs <= this.now().getTime()) {
        return null;
      }
      return entry.value;
    }
    throw new Error('Unexpected Lua script in MockAtomicRedis');
  }
}

class InMemoryStep3Store
  implements AuthRepository, BotsRepository, AdminRepository, AuditLogRepository
{
  public readonly users = new Map<string, UserWithRolesRecord>();
  public readonly sessions = new Map<string, AuthSessionRecord>();
  public readonly bots = new Map<string, BotResource>();
  public readonly auditLogs: AuditLogRecord[] = [];
  public failAuditWithError: Error | null = null;
  public onAuditAttempt: ((event: AuditEventInput) => void) | null = null;
  public auditAttemptCount = 0;
  public findBotByIdCalls = 0;
  public isSessionActiveCalls = 0;
  public findUserByIdCalls = 0;

  public async seedUser(input: {
    name: string;
    username: string;
    email?: string | null;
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
      phoneNumber: null,
      passwordHash: input.passwordHash,
      emailVerified: true,
      emailVerifiedAt: now,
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

  public async findUserByPhoneNumber(): Promise<UserWithRolesRecord | null> {
    return null;
  }

  public async findUserByAnyIdentity(input: {
    email?: string | null;
    username: string;
  }): Promise<UserWithRolesRecord | null> {
    if (input.email) {
      const byEmail = await this.findUserByEmail(input.email);
      if (byEmail) return byEmail;
    }
    return this.findUserByUsername(input.username);
  }

  public async findUserById(userId: string): Promise<UserWithRolesRecord | null> {
    this.findUserByIdCalls += 1;
    const user = this.users.get(userId);
    return user ? { ...user, roles: [...user.roles] } : null;
  }

  public async createCustomerWithVerificationToken(
    input: CreateCustomerInput
  ): Promise<CreateCustomerResult> {
    const user = await this.seedUser({
      name: input.name,
      username: input.username,
      email: input.email,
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
    return session;
  }

  public async isSessionActive(sessionId: string, userId: string, now: Date): Promise<boolean> {
    this.isSessionActiveCalls += 1;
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

  public async revokeSessionFamilyOnReuse(): Promise<void> {}

  public async revokeSessionByRefreshTokenHash(
    tokenHashes: string | string[],
    reason: string
  ): Promise<RevokedSessionInfo | null> {
    const list = Array.isArray(tokenHashes) ? tokenHashes : [tokenHashes];
    const matched = [...this.sessions.values()].find((s) => list.includes(s.refreshTokenHash));
    if (!matched || matched.revokedAt !== null) return null;
    matched.revokedAt = new Date();
    matched.revokedReason = reason;
    return { sessionId: matched.id, userId: matched.userId, familyId: matched.familyId };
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
    return { sessionId: session.id, userId: session.userId, familyId: session.familyId };
  }

  public async consumeEmailVerificationToken(): Promise<ConsumeVerificationTokenResult> {
    return { outcome: 'invalid' };
  }

  public async replaceVerificationToken(): Promise<void> {}

  public async recordAuditEvent(event: AuditEventInput): Promise<void> {
    this.auditAttemptCount += 1;
    this.onAuditAttempt?.(event);
    if (this.failAuditWithError) {
      throw this.failAuditWithError;
    }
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

  public async listAuditLogs(
    filter: ListAuditLogsFilter
  ): Promise<PaginatedResponse<AuditLogRecord>> {
    const total = this.auditLogs.length;
    const offset = (filter.page - 1) * filter.pageSize;
    return {
      items: this.auditLogs.slice(offset, offset + filter.pageSize),
      meta: {
        page: filter.page,
        pageSize: filter.pageSize,
        total,
        totalPages: total === 0 ? 0 : Math.ceil(total / filter.pageSize)
      }
    };
  }

  public async listBots(filter: ListBotsFilter): Promise<PaginatedResponse<BotResource>> {
    let items = Array.from(this.bots.values());
    if (filter.ownerUserId) items = items.filter((b) => b.ownerUserId === filter.ownerUserId);
    if (filter.status) items = items.filter((b) => b.status === filter.status);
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
    this.findBotByIdCalls += 1;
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
    return { ...bot };
  }

  public async updateBot(input: UpdateBotInput): Promise<BotResource | null> {
    const existing = this.bots.get(input.botId);
    if (!existing) return null;
    if (input.name !== undefined) existing.name = input.name;
    if (input.status !== undefined) existing.status = input.status;
    existing.updatedAt = new Date().toISOString();
    return { ...existing };
  }

  public async deleteBot(input: DeleteBotInput): Promise<BotResource | null> {
    const existing = this.bots.get(input.botId);
    if (!existing) return null;
    this.bots.delete(input.botId);
    return { ...existing };
  }

  public async transferBotOwnership(
    input: TransferBotOwnershipInput
  ): Promise<TransferBotOwnershipResult> {
    const existing = this.bots.get(input.botId);
    if (!existing) return { outcome: 'not_found' };
    const previousOwnerUserId = existing.ownerUserId;
    existing.ownerUserId = input.nextOwnerUserId;
    return { outcome: 'transferred', bot: { ...existing }, previousOwnerUserId };
  }

  public async listUsers(filter: ListUsersFilter): Promise<PaginatedResponse<AuthenticatedUser>> {
    const items = Array.from(this.users.values()).map(toAuthenticatedUser);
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

  public async findUserSummaryById(userId: string): Promise<AuthenticatedUser | null> {
    const user = this.users.get(userId);
    return user ? toAuthenticatedUser(user) : null;
  }

  public async getUserById(userId: string): Promise<AuthenticatedUser | null> {
    return this.findUserSummaryById(userId);
  }

  public async updateUserAccountStatus(
    input: UpdateUserStatusInput
  ): Promise<UpdateUserStatusResult> {
    const user = this.users.get(input.targetUserId);
    if (!user) return { outcome: 'not_found' };
    const previousStatus = user.accountStatus;
    user.accountStatus = input.nextStatus;
    return { outcome: 'updated', user: toAuthenticatedUser(user), previousStatus };
  }

  public async grantFullOwner(input: MutateFullOwnerRoleInput): Promise<GrantFullOwnerResult> {
    const user = this.users.get(input.targetUserId);
    if (!user) return { outcome: 'not_found' };
    if (!user.roles.includes(SYSTEM_ROLES.FULL_OWNER)) {
      user.roles.push(SYSTEM_ROLES.FULL_OWNER);
    }
    return { outcome: 'granted', user: toAuthenticatedUser(user) };
  }

  public async revokeFullOwner(input: MutateFullOwnerRoleInput): Promise<RevokeFullOwnerResult> {
    const user = this.users.get(input.targetUserId);
    if (!user) return { outcome: 'not_found' };
    user.roles = user.roles.filter((r) => r !== SYSTEM_ROLES.FULL_OWNER);
    return { outcome: 'revoked', user: toAuthenticatedUser(user) };
  }
}

const cleanupFns: Array<() => Promise<void>> = [];

afterEach(async () => {
  while (cleanupFns.length > 0) {
    const fn = cleanupFns.pop();
    if (fn) {
      await fn();
    }
  }
});

async function startServer(
  app: ReturnType<typeof createApiRuntime>['app'],
  wsGateway: ReturnType<typeof createApiRuntime>['wsGateway']
): Promise<{ baseUrl: string; wsUrl: string }> {
  const server = http.createServer(app);
  wsGateway?.attach(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  cleanupFns.push(async () => {
    if (wsGateway) {
      await wsGateway.close();
    }
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });
  const port = (server.address() as AddressInfo).port;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    wsUrl: `ws://127.0.0.1:${port}${WS_ENDPOINT_PATH}`
  };
}

async function login(
  baseUrl: string,
  identifier: string,
  password: string
): Promise<{ accessToken: string; user: AuthenticatedUser }> {
  const res = await fetch(`${baseUrl}/api/v2/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
    body: JSON.stringify({ identifier, password })
  });
  expect(res.status).toBe(200);
  const body = (await res.json()) as { data: { accessToken: string; user: AuthenticatedUser } };
  return body.data;
}

function connectWs(
  url: string,
  options: { headers?: Record<string, string>; protocols?: string[] } = {}
): Promise<{ ws: WebSocket; firstMessage: Promise<Record<string, unknown>> }> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, options.protocols, { headers: options.headers });
    let settled = false;
    const firstMessage = new Promise<Record<string, unknown>>((resolveMsg) => {
      ws.once('message', (raw) => {
        resolveMsg(JSON.parse(raw.toString()) as Record<string, unknown>);
      });
    });

    ws.once('open', () => {
      settled = true;
      resolve({ ws, firstMessage });
    });

    ws.once('unexpected-response', (_req, res) => {
      if (settled) return;
      settled = true;
      const chunks: Buffer[] = [];
      res.on('data', (chunk: Buffer) => chunks.push(chunk));
      res.on('end', () => {
        reject({
          statusCode: res.statusCode,
          body: Buffer.concat(chunks).toString('utf8')
        });
      });
    });

    ws.once('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

describe('Phase 2B Step 3 — Uniform 404, Fail-Closed Rate Limiters, Atomic WS Tickets & Admin Skeleton Gate (mocked Redis / in-memory store)', () => {
  describe('1. Uniform HTTP 404 Bot Access Policy (AUD-2B-010)', () => {
    it('returns identical 404 BOT_NOT_FOUND for unauthorized non-owners and missing bots while preserving audit logs, owner access, and Full Owner access', async () => {
      const store = new InMemoryStep3Store();
      const fakeRedis = new MockAtomicRedis();
      const config = makeConfig();
      const hasher = new Argon2idPasswordHasher({
        memoryCost: 4096,
        timeCost: 2,
        parallelism: 1,
        maxConcurrency: 4
      });
      const password = 'Step3BotPolicy#2026';
      const pwHash = await hasher.hash(password);

      const owner = await store.seedUser({
        name: 'Full Owner',
        username: 'step3_owner',
        email: 'step3owner@haxtanx.test',
        passwordHash: pwHash,
        roles: [SYSTEM_ROLES.CUSTOMER, SYSTEM_ROLES.FULL_OWNER]
      });
      const custA = await store.seedUser({
        name: 'Customer A',
        username: 'step3_custa',
        email: 'step3a@haxtanx.test',
        passwordHash: pwHash,
        roles: [SYSTEM_ROLES.CUSTOMER]
      });
      const custB = await store.seedUser({
        name: 'Customer B',
        username: 'step3_custb',
        email: 'step3b@haxtanx.test',
        passwordHash: pwHash,
        roles: [SYSTEM_ROLES.CUSTOMER]
      });

      const botB = await store.createBot({
        ownerUserId: custB.id,
        actorUserId: custB.id,
        name: 'Private Tenant B Bot',
        isAdminAction: false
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

      const { baseUrl } = await startServer(app, wsGateway);
      const authOwner = await login(baseUrl, 'step3_owner', password);
      const authA = await login(baseUrl, 'step3_custa', password);
      const authB = await login(baseUrl, 'step3_custb', password);

      // Compare missing bot response vs existing another-tenant bot response: must be identical.
      const missingRes = await fetch(`${baseUrl}/api/v2/bots/${crypto.randomUUID()}`, {
        headers: { Authorization: `Bearer ${authA.accessToken}` }
      });
      const crossRes = await fetch(`${baseUrl}/api/v2/bots/${botB.id}`, {
        headers: { Authorization: `Bearer ${authA.accessToken}` }
      });

      expect(missingRes.status).toBe(404);
      expect(crossRes.status).toBe(404);
      const missingBody = await missingRes.json();
      const crossBody = await crossRes.json();
      expect(crossBody).toEqual(missingBody);
      expect(crossBody).toEqual({
        success: false,
        error: {
          code: 'BOT_NOT_FOUND',
          message: 'Bot not found'
        }
      });

      // Audit log MUST still record security.unauthorized_bot_access for existing cross-tenant bot.
      const unauthorizedLogs = store.auditLogs.filter(
        (l) =>
          l.action === 'security.unauthorized_bot_access' &&
          l.actorUserId === custA.id &&
          l.targetId === botB.id
      );
      expect(unauthorizedLogs).toHaveLength(1);
      expect(unauthorizedLogs[0]?.metadata.operation).toBe('read_bot');

      // Legitimate owner retains full access.
      const ownRes = await fetch(`${baseUrl}/api/v2/bots/${botB.id}`, {
        headers: { Authorization: `Bearer ${authB.accessToken}` }
      });
      expect(ownRes.status).toBe(200);

      // Full Owner retains cross-tenant administrative access.
      const adminRes = await fetch(`${baseUrl}/api/v2/bots/${botB.id}`, {
        headers: { Authorization: `Bearer ${authOwner.accessToken}` }
      });
      expect(adminRes.status).toBe(200);
      expect(owner.id).toBeTruthy();
    });
  });

  describe('2. Fail-Closed Phase 2B HTTP Rate Limiters (AUD-2B-002 HTTP)', () => {
    it('enforces single-key atomic Lua fixed-window limits across replicas and runs before DB/audit work', async () => {
      const store = new InMemoryStep3Store();
      const sharedRedis = new MockAtomicRedis();
      const config = makeConfig({
        BOTS_RATE_LIMIT_IP_MAX: '10',
        BOTS_RATE_LIMIT_USER_READ_MAX: '10',
        ADMIN_RATE_LIMIT_IP_MAX: '5',
        ADMIN_RATE_LIMIT_USER_READ_MAX: '5',
        WS_TICKET_RATE_LIMIT_IP_MAX: '5',
        WS_TICKET_RATE_LIMIT_USER_MAX: '5'
      });
      const hasher = new Argon2idPasswordHasher({
        memoryCost: 4096,
        timeCost: 2,
        parallelism: 1,
        maxConcurrency: 4
      });
      const password = 'Step3RateLimit#2026';
      const pwHash = await hasher.hash(password);

      const custA = await store.seedUser({
        name: 'RL Customer A',
        username: 'rl_custa',
        email: 'rlcusta@haxtanx.test',
        passwordHash: pwHash,
        roles: [SYSTEM_ROLES.CUSTOMER]
      });
      const custB = await store.seedUser({
        name: 'RL Customer B',
        username: 'rl_custb',
        email: 'rlcustb@haxtanx.test',
        passwordHash: pwHash,
        roles: [SYSTEM_ROLES.CUSTOMER]
      });
      const botB = await store.createBot({
        ownerUserId: custB.id,
        actorUserId: custB.id,
        name: 'Protected Bot B',
        isAdminAction: false
      });

      // Boot TWO independent API replicas sharing the same mocked Redis instance.
      const makeReplica = () =>
        createApiRuntime({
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
            redis: sharedRedis,
            logger: silentLogger
          }),
          wsTicketStore: new RedisWsTicketStore({
            redis: sharedRedis,
            tokenHashSecret: config.TOKEN_HASH_SECRET,
            ttlSeconds: config.WS_TICKET_TTL_SECONDS,
            logger: silentLogger
          })
        });

      const replicaA = makeReplica();
      const replicaB = makeReplica();
      const srvA = await startServer(replicaA.app, replicaA.wsGateway);
      const srvB = await startServer(replicaB.app, replicaB.wsGateway);

      const authA = await login(srvA.baseUrl, 'rl_custa', password);

      // 1) Distributed /api/v2/admin/* rate limit across Replica A and Replica B (max = 5)
      //    Customer A is non-owner -> gets 403 + audit log for first 5, then 429 BEFORE requireRole/audit!
      const auditCountBeforeAdmin = store.auditLogs.filter(
        (l) => l.action === 'rbac.privileged_action_denied'
      ).length;

      for (let i = 0; i < 5; i += 1) {
        const targetUrl = i % 2 === 0 ? srvA.baseUrl : srvB.baseUrl;
        const res = await fetch(`${targetUrl}/api/v2/admin/users`, {
          headers: { Authorization: `Bearer ${authA.accessToken}` }
        });
        expect(res.status).toBe(403);
      }

      const auditCountAfterFiveAdmin = store.auditLogs.filter(
        (l) => l.action === 'rbac.privileged_action_denied'
      ).length;
      expect(auditCountAfterFiveAdmin - auditCountBeforeAdmin).toBe(5);

      const sessionChecksBeforeAdminThrottled = store.isSessionActiveCalls;
      // 6th request hits IP cap (5) BEFORE requireAuth (no DB lookup) AND BEFORE requireRole (no audit write)!
      const throttledAdmin = await fetch(`${srvB.baseUrl}/api/v2/admin/users`, {
        headers: { Authorization: `Bearer ${authA.accessToken}` }
      });
      expect(throttledAdmin.status).toBe(429);
      expect(throttledAdmin.headers.get('retry-after')).toBeTruthy();
      expect(store.isSessionActiveCalls).toBe(sessionChecksBeforeAdminThrottled);
      expect(
        store.auditLogs.filter((l) => l.action === 'rbac.privileged_action_denied').length
      ).toBe(auditCountAfterFiveAdmin);

      // 2) /api/v2/bots/:botId rate limit runs BEFORE findBotById and BEFORE unauthorized_bot_access audit writes
      for (let i = 0; i < 10; i += 1) {
        const res = await fetch(`${srvA.baseUrl}/api/v2/bots/${botB.id}`, {
          headers: { Authorization: `Bearer ${authA.accessToken}` }
        });
        expect(res.status).toBe(404);
      }
      const botLookupsBeforeThrottled = store.findBotByIdCalls;
      const botAuditsBeforeThrottled = store.auditLogs.filter(
        (l) => l.action === 'security.unauthorized_bot_access'
      ).length;

      const throttledBot = await fetch(`${srvB.baseUrl}/api/v2/bots/${botB.id}`, {
        headers: { Authorization: `Bearer ${authA.accessToken}` }
      });
      expect(throttledBot.status).toBe(429);
      expect(store.findBotByIdCalls).toBe(botLookupsBeforeThrottled);
      expect(
        store.auditLogs.filter((l) => l.action === 'security.unauthorized_bot_access').length
      ).toBe(botAuditsBeforeThrottled);

      // 3) POST /api/v2/auth/ws-ticket rate limit (max = 5)
      for (let i = 0; i < 5; i += 1) {
        const res = await fetch(`${srvA.baseUrl}/api/v2/auth/ws-ticket`, {
          method: 'POST',
          headers: {
            Origin: TRUSTED_ORIGIN,
            Authorization: `Bearer ${authA.accessToken}`
          }
        });
        expect(res.status).toBe(201);
      }
      const throttledTicket = await fetch(`${srvB.baseUrl}/api/v2/auth/ws-ticket`, {
        method: 'POST',
        headers: {
          Origin: TRUSTED_ORIGIN,
          Authorization: `Bearer ${authA.accessToken}`
        }
      });
      expect(throttledTicket.status).toBe(429);

      // Verify all Redis rate limit commands used single-key EVAL under haxtanx:v2:rl:* with hashed dimensions (no raw userId or IP)
      const evalCommands = sharedRedis.commands.filter((c) => c.command === 'EVAL');
      expect(evalCommands.length).toBeGreaterThan(0);
      for (const cmd of evalCommands) {
        expect(cmd.numkeys).toBe(1);
        expect(cmd.key.startsWith(PHASE2B_RATE_LIMIT_KEY_PREFIX)).toBe(true);
        expect(cmd.key).not.toContain('127.0.0.1');
        expect(cmd.key).not.toContain(custA.id);
      }
    });

    it('fails closed with HTTP 503 when Redis is unconfigured, disconnected, errors, or times out — BEFORE DB/audit work', async () => {
      const store = new InMemoryStep3Store();
      const config = makeConfig();
      const hasher = new Argon2idPasswordHasher({
        memoryCost: 4096,
        timeCost: 2,
        parallelism: 1,
        maxConcurrency: 4
      });
      const password = 'Step3FailClosed#2026';
      const pwHash = await hasher.hash(password);
      await store.seedUser({
        name: 'Outage User',
        username: 'outage_user',
        email: 'outage@haxtanx.test',
        passwordHash: pwHash,
        roles: [SYSTEM_ROLES.CUSTOMER, SYSTEM_ROLES.FULL_OWNER]
      });

      // Case A: Redis omitted entirely (must fail closed with 503, never fall back to memory)
      const noRedisRuntime = createApiRuntime({
        config,
        logger: silentLogger,
        checkDatabase: async () => ({ status: 'up', latencyMs: 1 }),
        checkRedis: async () => ({ status: 'down', message: 'not configured' }),
        authRepository: store,
        botsRepository: store,
        adminRepository: store,
        auditLogRepository: store,
        passwordHasher: hasher
      });
      const noRedisSrv = await startServer(noRedisRuntime.app, noRedisRuntime.wsGateway);
      const auth = await login(noRedisSrv.baseUrl, 'outage_user', password);

      const sessionChecksBefore = store.isSessionActiveCalls;
      const botsNoRedis = await fetch(`${noRedisSrv.baseUrl}/api/v2/bots`, {
        headers: { Authorization: `Bearer ${auth.accessToken}` }
      });
      const adminNoRedis = await fetch(`${noRedisSrv.baseUrl}/api/v2/admin/status`, {
        headers: { Authorization: `Bearer ${auth.accessToken}` }
      });
      const ticketNoRedis = await fetch(`${noRedisSrv.baseUrl}/api/v2/auth/ws-ticket`, {
        method: 'POST',
        headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
      });

      expect(botsNoRedis.status).toBe(503);
      expect(adminNoRedis.status).toBe(503);
      expect(ticketNoRedis.status).toBe(503);
      // Zero DB session checks performed because IP fail-closed limiter rejected first.
      expect(store.isSessionActiveCalls).toBe(sessionChecksBefore);

      // Case B: Redis status !== 'ready' (e.g. reconnecting) and command errors
      const flakyRedis = new MockAtomicRedis();
      const flakyStore = new FailClosedRedisRateLimitStore({
        redis: flakyRedis,
        logger: silentLogger,
        commandTimeoutMs: 120
      });

      flakyRedis.status = 'reconnecting';
      await expect(flakyStore.increment('bots:ip:ip_abcd1234', 60)).rejects.toMatchObject({
        statusCode: 503,
        code: 'RATE_LIMITER_UNAVAILABLE'
      });

      flakyRedis.status = 'ready';
      flakyRedis.failWithError = new Error('READONLY You cannot write against a read only replica');
      await expect(flakyStore.increment('bots:ip:ip_abcd1234', 60)).rejects.toMatchObject({
        statusCode: 503,
        code: 'RATE_LIMITER_UNAVAILABLE'
      });

      // Case C: Command timeout fails closed cleanly without hanging
      flakyRedis.failWithError = null;
      flakyRedis.hangEvalForever = true;
      await expect(flakyStore.increment('bots:ip:ip_abcd1234', 60)).rejects.toMatchObject({
        statusCode: 503,
        code: 'RATE_LIMITER_UNAVAILABLE'
      });

      // Case D: Unsafe/unbounded keys and unsupported scopes are rejected
      flakyRedis.hangEvalForever = false;
      await expect(flakyStore.increment('bad key with spaces/*', 60)).rejects.toMatchObject({
        statusCode: 503,
        code: 'RATE_LIMITER_UNAVAILABLE'
      });
      expect(() =>
        createFailClosedRateLimitMiddleware(flakyStore, [
          {
            scope: 'user:arbitrary:evil' as never,
            max: 10,
            windowSeconds: 60,
            keyBuilder: () => 'k'
          }
        ])
      ).toThrow(/Unsupported Phase 2B rate limit scope/);
    });

    it('ignores spoofed X-Forwarded-For when TRUST_PROXY=false', async () => {
      const store = new InMemoryStep3Store();
      const fakeRedis = new MockAtomicRedis();
      const config = makeConfig({
        TRUST_PROXY: 'false',
        WS_TICKET_RATE_LIMIT_IP_MAX: '5',
        WS_TICKET_RATE_LIMIT_USER_MAX: '50'
      });
      const hasher = new Argon2idPasswordHasher({
        memoryCost: 4096,
        timeCost: 2,
        parallelism: 1,
        maxConcurrency: 4
      });
      const password = 'Step3IpSpoof#2026';
      await store.seedUser({
        name: 'Spoof Tester',
        username: 'spoof_tester',
        email: 'spoof@haxtanx.test',
        passwordHash: await hasher.hash(password),
        roles: [SYSTEM_ROLES.CUSTOMER]
      });

      const runtime = createApiRuntime({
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
      const srv = await startServer(runtime.app, runtime.wsGateway);
      const auth = await login(srv.baseUrl, 'spoof_tester', password);

      // Rotating X-Forwarded-For headers must NOT bypass the IP rate limit when TRUST_PROXY=false.
      for (let i = 0; i < 5; i += 1) {
        const res = await fetch(`${srv.baseUrl}/api/v2/auth/ws-ticket`, {
          method: 'POST',
          headers: {
            Origin: TRUSTED_ORIGIN,
            Authorization: `Bearer ${auth.accessToken}`,
            'X-Forwarded-For': `203.0.113.${i + 1}`
          }
        });
        expect(res.status).toBe(201);
      }

      const sixthRes = await fetch(`${srv.baseUrl}/api/v2/auth/ws-ticket`, {
        method: 'POST',
        headers: {
          Origin: TRUSTED_ORIGIN,
          Authorization: `Bearer ${auth.accessToken}`,
          'X-Forwarded-For': '198.51.100.99'
        }
      });
      expect(sixthRes.status).toBe(429);
    });
  });

  describe('3. Atomic Single-Use WebSocket Tickets (AUD-2B-006)', () => {
    it('issues HMAC-stored 30s tickets with Origin/auth enforcement, single-use & concurrent consumption, GETDEL + atomic Lua fallback, and raw-ticket secret hygiene', async () => {
      let currentTimeMs = Date.UTC(2026, 11, 6, 12, 0, 0);
      const now = () => new Date(currentTimeMs);

      const store = new InMemoryStep3Store();
      const fakeRedis = new MockAtomicRedis({ now });
      const getSpy = vi.spyOn(fakeRedis, 'get');
      const delSpy = vi.spyOn(fakeRedis, 'del');

      const logChunks: string[] = [];
      const logSink = new PassThrough();
      logSink.on('data', (chunk: Buffer) => logChunks.push(chunk.toString('utf8')));
      const capturingLogger = createLogger({
        service: 'haxtanx-api-step3-hygiene',
        level: 'info',
        environment: 'test',
        destination: logSink
      });

      const config = makeConfig({
        TOKEN_HASH_SECRET: HASH_SECRET,
        TOKEN_HASH_SECRET_PREVIOUS: PREVIOUS_HASH_SECRET
      });
      const hasher = new Argon2idPasswordHasher({
        memoryCost: 4096,
        timeCost: 2,
        parallelism: 1,
        maxConcurrency: 4
      });
      const password = 'Step3TicketPass#2026';
      const user = await store.seedUser({
        name: 'Ticket User',
        username: 'ticket_user',
        email: 'ticketuser@haxtanx.test',
        passwordHash: await hasher.hash(password),
        roles: [SYSTEM_ROLES.CUSTOMER]
      });

      const ticketStore = new RedisWsTicketStore({
        redis: fakeRedis,
        tokenHashSecret: config.TOKEN_HASH_SECRET,
        tokenHashSecretPrevious: config.TOKEN_HASH_SECRET_PREVIOUS,
        ttlSeconds: config.WS_TICKET_TTL_SECONDS,
        logger: capturingLogger,
        now
      });

      const runtime = createApiRuntime({
        config,
        logger: capturingLogger,
        checkDatabase: async () => ({ status: 'up', latencyMs: 1 }),
        checkRedis: async () => ({ status: 'up', latencyMs: 1 }),
        authRepository: store,
        botsRepository: store,
        adminRepository: store,
        auditLogRepository: store,
        passwordHasher: hasher,
        phase2bRateLimitStore: new FailClosedRedisRateLimitStore({
          redis: fakeRedis,
          logger: capturingLogger
        }),
        wsTicketStore: ticketStore,
        now
      });
      const srv = await startServer(runtime.app, runtime.wsGateway);
      const auth = await login(srv.baseUrl, 'ticket_user', password);

      // 1) Ticket issuance requires valid Origin and authentication
      const missingOriginRes = await fetch(`${srv.baseUrl}/api/v2/auth/ws-ticket`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${auth.accessToken}` }
      });
      expect(missingOriginRes.status).toBe(403);

      const untrustedOriginRes = await fetch(`${srv.baseUrl}/api/v2/auth/ws-ticket`, {
        method: 'POST',
        headers: { Origin: UNTRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
      });
      expect(untrustedOriginRes.status).toBe(403);

      const unauthRes = await fetch(`${srv.baseUrl}/api/v2/auth/ws-ticket`, {
        method: 'POST',
        headers: { Origin: TRUSTED_ORIGIN }
      });
      expect(unauthRes.status).toBe(401);

      // 2) Valid ticket issuance: default 30s TTL, Cache-Control: no-store, HMAC-only in Redis
      const issuedRes = await fetch(`${srv.baseUrl}/api/v2/auth/ws-ticket`, {
        method: 'POST',
        headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
      });
      expect(issuedRes.status).toBe(201);
      expect(issuedRes.headers.get('cache-control')).toContain('no-store');
      const issuedBody = (await issuedRes.json()) as {
        data: { ticket: string; expiresInSeconds: number; expiresAt: string };
      };
      const rawTicket1 = issuedBody.data.ticket;
      expect(issuedBody.data.expiresInSeconds).toBe(WS_TICKET_DEFAULT_TTL_SECONDS);
      expect(rawTicket1.length).toBeGreaterThanOrEqual(32);

      // Raw ticket MUST NOT appear in any Redis key or stored Redis value
      const storedEntries = Array.from(fakeRedis.kv.entries());
      expect(storedEntries).toHaveLength(1);
      const [redisKey, redisEntry] = storedEntries[0]!;
      expect(redisKey.startsWith(WS_TICKET_KEY_PREFIX)).toBe(true);
      expect(redisKey).not.toContain(rawTicket1);
      expect(redisEntry.value).not.toContain(rawTicket1);

      // 3) Reject long-lived JWT in Sec-WebSocket-Protocol and ticket in query string
      await expect(
        connectWs(srv.wsUrl, {
          headers: { Origin: TRUSTED_ORIGIN },
          protocols: [WS_SUBPROTOCOL, `bearer.${auth.accessToken}`]
        })
      ).rejects.toMatchObject({ statusCode: 401 });

      await expect(
        connectWs(`${srv.wsUrl}?ticket=${rawTicket1}`, {
          headers: { Origin: TRUSTED_ORIGIN }
        })
      ).rejects.toMatchObject({ statusCode: 401 });

      // 4) Single-use consumption via WS upgrade succeeds ONCE and echoes ONLY haxtanx.v2
      const wsConn = await connectWs(srv.wsUrl, {
        headers: { Origin: TRUSTED_ORIGIN },
        protocols: [WS_SUBPROTOCOL, `ticket.${rawTicket1}`]
      });
      const connectedMsg = await wsConn.firstMessage;
      expect(connectedMsg.type).toBe('connected');
      expect(connectedMsg.userId).toBe(user.id);
      expect(wsConn.ws.protocol).toBe(WS_SUBPROTOCOL);
      wsConn.ws.close();

      // Replaying the same ticket fails with 401
      await expect(
        connectWs(srv.wsUrl, {
          headers: { Origin: TRUSTED_ORIGIN },
          protocols: [WS_SUBPROTOCOL, `ticket.${rawTicket1}`]
        })
      ).rejects.toMatchObject({ statusCode: 401 });

      // 5) Concurrent replay on WS upgrade: EXACTLY ONE succeeds
      const issuedRes2 = await fetch(`${srv.baseUrl}/api/v2/auth/ws-ticket`, {
        method: 'POST',
        headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
      });
      const rawTicket2 = ((await issuedRes2.json()) as { data: { ticket: string } }).data.ticket;

      const raceResults = await Promise.allSettled(
        Array.from({ length: 6 }, () =>
          connectWs(srv.wsUrl, {
            headers: { Origin: TRUSTED_ORIGIN },
            protocols: [WS_SUBPROTOCOL, `ticket.${rawTicket2}`]
          })
        )
      );
      const fulfilled = raceResults.filter((r) => r.status === 'fulfilled');
      const rejected = raceResults.filter((r) => r.status === 'rejected');
      expect(fulfilled).toHaveLength(1);
      expect(rejected).toHaveLength(5);
      for (const r of fulfilled) {
        if (r.status === 'fulfilled') r.value.ws.close();
      }

      // 6) Origin binding mismatch (even for a second allowlisted origin) rejects with 403 and burns ticket
      const issuedRes3 = await fetch(`${srv.baseUrl}/api/v2/auth/ws-ticket`, {
        method: 'POST',
        headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
      });
      const rawTicket3 = ((await issuedRes3.json()) as { data: { ticket: string } }).data.ticket;

      await expect(
        connectWs(srv.wsUrl, {
          headers: { Origin: SECOND_TRUSTED_ORIGIN },
          protocols: [WS_SUBPROTOCOL, `ticket.${rawTicket3}`]
        })
      ).rejects.toMatchObject({ statusCode: 403 });

      // Even retrying with the original origin fails because ticket was atomically burned
      await expect(
        connectWs(srv.wsUrl, {
          headers: { Origin: TRUSTED_ORIGIN },
          protocols: [WS_SUBPROTOCOL, `ticket.${rawTicket3}`]
        })
      ).rejects.toMatchObject({ statusCode: 401 });

      // 7) Expired ticket rejected with 401
      const issuedRes4 = await fetch(`${srv.baseUrl}/api/v2/auth/ws-ticket`, {
        method: 'POST',
        headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
      });
      const rawTicket4 = ((await issuedRes4.json()) as { data: { ticket: string } }).data.ticket;
      currentTimeMs += 31_000;
      await expect(
        connectWs(srv.wsUrl, {
          headers: { Origin: TRUSTED_ORIGIN },
          protocols: [WS_SUBPROTOCOL, `ticket.${rawTicket4}`]
        })
      ).rejects.toMatchObject({ statusCode: 401 });

      // 8) GETDEL unknown command triggers transparent atomic Lua GET-and-DEL fallback (never separate GET + DEL)
      fakeRedis.simulateUnknownGetDel = true;
      expect(ticketStore.isUsingLuaFallback()).toBe(false);
      const issuedRes5 = await fetch(`${srv.baseUrl}/api/v2/auth/ws-ticket`, {
        method: 'POST',
        headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
      });
      const rawTicket5 = ((await issuedRes5.json()) as { data: { ticket: string } }).data.ticket;

      const luaRace = await Promise.all(
        Array.from({ length: 8 }, () =>
          ticketStore.consume(rawTicket5, {
            expectedOrigin: TRUSTED_ORIGIN,
            expectedUserId: user.id
          })
        )
      );
      expect(ticketStore.isUsingLuaFallback()).toBe(true);
      expect(luaRace.filter((r) => r.outcome === 'valid')).toHaveLength(1);
      expect(luaRace.filter((r) => r.outcome === 'invalid')).toHaveLength(7);

      // Verify separate GET and DEL were NEVER called anywhere
      expect(getSpy).not.toHaveBeenCalled();
      expect(delSpy).not.toHaveBeenCalled();

      // 9) Binding mismatch (wrong expectedUserId / expectedSessionId) rejected
      const boundTicket = await ticketStore.issue({
        userId: user.id,
        sessionId: crypto.randomUUID(),
        origin: TRUSTED_ORIGIN
      });
      const wrongUserConsume = await ticketStore.consume(boundTicket.ticket, {
        expectedOrigin: TRUSTED_ORIGIN,
        expectedUserId: crypto.randomUUID()
      });
      expect(wrongUserConsume.outcome).toBe('binding_mismatch');

      // 10) Key rotation: ticket minted with TOKEN_HASH_SECRET_PREVIOUS can still be consumed
      const previousSecretStore = new RedisWsTicketStore({
        redis: fakeRedis,
        tokenHashSecret: PREVIOUS_HASH_SECRET,
        ttlSeconds: 30,
        logger: silentLogger,
        now
      });
      const rotatedIssued = await previousSecretStore.issue({
        userId: user.id,
        sessionId: crypto.randomUUID(),
        origin: TRUSTED_ORIGIN
      });
      const rotatedConsumed = await ticketStore.consume(rotatedIssued.ticket, {
        expectedOrigin: TRUSTED_ORIGIN
      });
      expect(rotatedConsumed.outcome).toBe('valid');

      // 11) Redis outage during ticket consume fails closed with 503 (never in-memory fallback)
      const issuedRes6 = await fetch(`${srv.baseUrl}/api/v2/auth/ws-ticket`, {
        method: 'POST',
        headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
      });
      const rawTicket6 = ((await issuedRes6.json()) as { data: { ticket: string } }).data.ticket;
      fakeRedis.failWithError = new Error('ECONNREFUSED redis down');
      await expect(
        connectWs(srv.wsUrl, {
          headers: { Origin: TRUSTED_ORIGIN },
          protocols: [WS_SUBPROTOCOL, `ticket.${rawTicket6}`]
        })
      ).rejects.toMatchObject({ statusCode: 503 });
      fakeRedis.failWithError = null;

      // 12) Secret hygiene: ZERO raw tickets in Pino logs or audit_logs
      await new Promise((resolve) => setTimeout(resolve, 25));
      const allLogs = logChunks.join('\n');
      const allAuditJson = JSON.stringify(store.auditLogs);
      for (const secretTicket of [
        rawTicket1,
        rawTicket2,
        rawTicket3,
        rawTicket4,
        rawTicket5,
        rawTicket6,
        boundTicket.ticket,
        rotatedIssued.ticket
      ]) {
        expect(allLogs).not.toContain(secretTicket);
        expect(allAuditJson).not.toContain(secretTicket);
      }
    });

    it('rejects WebSocket ticket upgrade if the bound session was revoked before upgrade', async () => {
      const store = new InMemoryStep3Store();
      const fakeRedis = new MockAtomicRedis();
      const config = makeConfig();
      const hasher = new Argon2idPasswordHasher({
        memoryCost: 4096,
        timeCost: 2,
        parallelism: 1,
        maxConcurrency: 4
      });
      const password = 'Step3RevokedSess#2026';
      await store.seedUser({
        name: 'Revoked Session User',
        username: 'revoked_sess_user',
        email: 'revokedsess@haxtanx.test',
        passwordHash: await hasher.hash(password),
        roles: [SYSTEM_ROLES.CUSTOMER]
      });

      const runtime = createApiRuntime({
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
      const srv = await startServer(runtime.app, runtime.wsGateway);
      const auth = await login(srv.baseUrl, 'revoked_sess_user', password);

      const ticketRes = await fetch(`${srv.baseUrl}/api/v2/auth/ws-ticket`, {
        method: 'POST',
        headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
      });
      expect(ticketRes.status).toBe(201);
      const ticket = ((await ticketRes.json()) as { data: { ticket: string } }).data.ticket;

      // Logout revokes the session before the ticket is used
      const logoutRes = await fetch(`${srv.baseUrl}/api/v2/auth/logout`, {
        method: 'POST',
        headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
      });
      expect(logoutRes.status).toBe(200);

      // Ticket upgrade must be rejected with 401 because the bound session is revoked
      await expect(
        connectWs(srv.wsUrl, {
          headers: { Origin: TRUSTED_ORIGIN },
          protocols: [WS_SUBPROTOCOL, `ticket.${ticket}`]
        })
      ).rejects.toMatchObject({ statusCode: 401 });
    });
  });

  describe('4. Admin Test Skeleton Gate (AUD-2B-009)', () => {
    it('fails closed with 503 by default and ignores test opt-in outside NODE_ENV=test while preserving authenticated Full Owner admin routes', async () => {
      // Case 1: Default NODE_ENV=test without opt-in -> 503
      const defaultTestRuntime = createApiRuntime({
        config: makeConfig({ NODE_ENV: 'test' }),
        logger: silentLogger,
        checkDatabase: async () => ({ status: 'up', latencyMs: 1 }),
        checkRedis: async () => ({ status: 'up', latencyMs: 1 })
      });
      const defaultSrv = await startServer(defaultTestRuntime.app, defaultTestRuntime.wsGateway);
      const defaultRes = await fetch(`${defaultSrv.baseUrl}/api/v2/admin/status`);
      expect(defaultRes.status).toBe(503);

      // Case 2: Production config EVEN WITH allowUnauthenticatedAdminSkeletonForTests: true -> STILL 503
      const prodConfig = makeConfig({
        NODE_ENV: 'production',
        AUTH_COOKIE_SECURE: 'true',
        CORS_ORIGINS: 'https://app.haxtanx.test',
        AUTH_ALLOWED_ORIGINS: 'https://app.haxtanx.test',
        ARGON2_MEMORY_COST: '19456'
      });
      const prodRuntime = createApiRuntime({
        config: prodConfig,
        logger: silentLogger,
        checkDatabase: async () => ({ status: 'up', latencyMs: 1 }),
        checkRedis: async () => ({ status: 'up', latencyMs: 1 }),
        allowUnauthenticatedAdminSkeletonForTests: true
      });
      const prodSrv = await startServer(prodRuntime.app, prodRuntime.wsGateway);
      const prodRes = await fetch(`${prodSrv.baseUrl}/api/v2/admin/status`);
      expect(prodRes.status).toBe(503);

      // Case 3: Explicit opt-in in NODE_ENV=test without authRepository -> 200
      const optInRuntime = createApiRuntime({
        config: makeConfig({ NODE_ENV: 'test' }),
        logger: silentLogger,
        checkDatabase: async () => ({ status: 'up', latencyMs: 1 }),
        checkRedis: async () => ({ status: 'up', latencyMs: 1 }),
        allowUnauthenticatedAdminSkeletonForTests: true
      });
      const optInSrv = await startServer(optInRuntime.app, optInRuntime.wsGateway);
      const optInRes = await fetch(`${optInSrv.baseUrl}/api/v2/admin/status`);
      expect(optInRes.status).toBe(200);

      // Case 4: Real authenticated admin routes remain strictly protected even if test opt-in is passed
      const store = new InMemoryStep3Store();
      const fakeRedis = new MockAtomicRedis();
      const hasher = new Argon2idPasswordHasher({
        memoryCost: 4096,
        timeCost: 2,
        parallelism: 1,
        maxConcurrency: 4
      });
      const password = 'Step3AdminGate#2026';
      const pwHash = await hasher.hash(password);
      await store.seedUser({
        name: 'Gate Owner',
        username: 'gate_owner',
        email: 'gateowner@haxtanx.test',
        passwordHash: pwHash,
        roles: [SYSTEM_ROLES.CUSTOMER, SYSTEM_ROLES.FULL_OWNER]
      });
      await store.seedUser({
        name: 'Gate Customer',
        username: 'gate_cust',
        email: 'gatecust@haxtanx.test',
        passwordHash: pwHash,
        roles: [SYSTEM_ROLES.CUSTOMER]
      });

      const realRuntime = createApiRuntime({
        config: makeConfig({ NODE_ENV: 'test' }),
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
          tokenHashSecret: HASH_SECRET,
          ttlSeconds: 30,
          logger: silentLogger
        }),
        allowUnauthenticatedAdminSkeletonForTests: true
      });
      const realSrv = await startServer(realRuntime.app, realRuntime.wsGateway);
      const ownerAuth = await login(realSrv.baseUrl, 'gate_owner', password);
      const custAuth = await login(realSrv.baseUrl, 'gate_cust', password);

      expect((await fetch(`${realSrv.baseUrl}/api/v2/admin/status`)).status).toBe(401);
      expect(
        (
          await fetch(`${realSrv.baseUrl}/api/v2/admin/status`, {
            headers: { Authorization: `Bearer ${custAuth.accessToken}` }
          })
        ).status
      ).toBe(403);
      expect(
        (
          await fetch(`${realSrv.baseUrl}/api/v2/admin/status`, {
            headers: { Authorization: `Bearer ${ownerAuth.accessToken}` }
          })
        ).status
      ).toBe(200);
    });
  });

  describe('5. F-S3-01 — WebSocket Upgrade Audit Failure Safety', () => {
    it('completes fail-closed HTTP rejections with zero unhandled rejections across all upgrade rejection branches when auditRecorder throws', async () => {
      let currentTimeMs = Date.UTC(2026, 11, 6, 14, 0, 0);
      const now = () => new Date(currentTimeMs);

      const store = new InMemoryStep3Store();
      const fakeRedis = new MockAtomicRedis({ now });
      const logChunks: string[] = [];
      const logSink = new PassThrough();
      logSink.on('data', (chunk: Buffer) => logChunks.push(chunk.toString('utf8')));
      const capturingLogger = createLogger({
        service: 'haxtanx-api-step3-f-s3-01',
        level: 'warn',
        environment: 'test',
        destination: logSink
      });

      const config = makeConfig();
      const hasher = new Argon2idPasswordHasher({
        memoryCost: 4096,
        timeCost: 2,
        parallelism: 1,
        maxConcurrency: 4
      });
      const password = 'Step3AuditFail#2026';
      await store.seedUser({
        name: 'Audit Failure User',
        username: 'audit_fail_user',
        email: 'auditfail@haxtanx.test',
        passwordHash: await hasher.hash(password),
        roles: [SYSTEM_ROLES.CUSTOMER]
      });

      const runtime = createApiRuntime({
        config,
        logger: capturingLogger,
        checkDatabase: async () => ({ status: 'up', latencyMs: 1 }),
        checkRedis: async () => ({ status: 'up', latencyMs: 1 }),
        authRepository: store,
        botsRepository: store,
        adminRepository: store,
        auditLogRepository: store,
        passwordHasher: hasher,
        phase2bRateLimitStore: new FailClosedRedisRateLimitStore({
          redis: fakeRedis,
          logger: capturingLogger
        }),
        wsTicketStore: new RedisWsTicketStore({
          redis: fakeRedis,
          tokenHashSecret: config.TOKEN_HASH_SECRET,
          ttlSeconds: config.WS_TICKET_TTL_SECONDS,
          logger: capturingLogger,
          now
        }),
        now
      });
      const srv = await startServer(runtime.app, runtime.wsGateway);
      const auth = await login(srv.baseUrl, 'audit_fail_user', password);

      const issueTicket = async (): Promise<string> => {
        const res = await fetch(`${srv.baseUrl}/api/v2/auth/ws-ticket`, {
          method: 'POST',
          headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
        });
        expect(res.status).toBe(201);
        return ((await res.json()) as { data: { ticket: string } }).data.ticket;
      };

      const mismatchTicket = await issueTicket();
      const expiredTicket = await issueTicket();
      const missingOriginTicket = await issueTicket();
      const revokedSessionTicket = await issueTicket();

      // Capture any unhandled rejections globally for this test and always clean up.
      const unhandledRejections: unknown[] = [];
      const onUnhandledRejection = (reason: unknown) => {
        unhandledRejections.push(reason);
      };
      process.on('unhandledRejection', onUnhandledRejection);

      try {
        // Turn on audit failure before exercising every WS upgrade rejection path.
        store.failAuditWithError = new Error('Simulated audit_logs DB write failure');
        const expectAuditAttemptDelta = async (run: () => Promise<void>): Promise<void> => {
          const before = store.auditAttemptCount;
          await run();
          expect(store.auditAttemptCount - before).toBe(1);
        };

        // 1) Browser JWT subprotocol rejection (bearer.<jwt>) -> 401
        await expectAuditAttemptDelta(async () => {
          await expect(
            connectWs(srv.wsUrl, {
              headers: { Origin: TRUSTED_ORIGIN },
              protocols: [WS_SUBPROTOCOL, `bearer.${auth.accessToken}`]
            })
          ).rejects.toMatchObject({ statusCode: 401 });
        });

        // 2) Invalid ticket rejection -> 401
        const invalidTicket = 'InvalidTicketValueThatIsDefinitelyLongEnough12345';
        await expectAuditAttemptDelta(async () => {
          await expect(
            connectWs(srv.wsUrl, {
              headers: { Origin: TRUSTED_ORIGIN },
              protocols: [WS_SUBPROTOCOL, `ticket.${invalidTicket}`]
            })
          ).rejects.toMatchObject({ statusCode: 401 });
        });

        // 3) Untrusted origin rejection -> 403
        await expectAuditAttemptDelta(async () => {
          await expect(
            connectWs(srv.wsUrl, {
              headers: { Origin: UNTRUSTED_ORIGIN },
              protocols: [WS_SUBPROTOCOL, `ticket.${invalidTicket}`]
            })
          ).rejects.toMatchObject({ statusCode: 403 });
        });

        // 4) Missing origin for ticket upgrade -> 403
        await expectAuditAttemptDelta(async () => {
          await expect(
            connectWs(srv.wsUrl, {
              protocols: [WS_SUBPROTOCOL, `ticket.${missingOriginTicket}`]
            })
          ).rejects.toMatchObject({ statusCode: 403 });
        });

        // 5) Ticket origin mismatch -> 403
        await expectAuditAttemptDelta(async () => {
          await expect(
            connectWs(srv.wsUrl, {
              headers: { Origin: SECOND_TRUSTED_ORIGIN },
              protocols: [WS_SUBPROTOCOL, `ticket.${mismatchTicket}`]
            })
          ).rejects.toMatchObject({ statusCode: 403 });
        });

        // 6) Expired ticket rejection -> 401
        currentTimeMs += 35_000;
        await expectAuditAttemptDelta(async () => {
          await expect(
            connectWs(srv.wsUrl, {
              headers: { Origin: TRUSTED_ORIGIN },
              protocols: [WS_SUBPROTOCOL, `ticket.${expiredTicket}`]
            })
          ).rejects.toMatchObject({ statusCode: 401 });
        });
        currentTimeMs -= 35_000;

        // 7) Pre-existing forbidden query parameter rejection -> 401
        await expectAuditAttemptDelta(async () => {
          await expect(
            connectWs(`${srv.wsUrl}?token=query_secret_value_12345`, {
              headers: { Origin: TRUSTED_ORIGIN }
            })
          ).rejects.toMatchObject({ statusCode: 401 });
        });

        // 8) Pre-existing missing credential rejection -> 401
        await expectAuditAttemptDelta(async () => {
          await expect(
            connectWs(srv.wsUrl, {
              headers: { Origin: TRUSTED_ORIGIN }
            })
          ).rejects.toMatchObject({ statusCode: 401 });
        });

        // 9) Post-consumption authentication failure (revoked session after valid ticket consume) -> 401
        for (const sess of store.sessions.values()) {
          sess.revokedAt = new Date();
          sess.revokedReason = 'logout';
        }
        await expectAuditAttemptDelta(async () => {
          await expect(
            connectWs(srv.wsUrl, {
              headers: { Origin: TRUSTED_ORIGIN },
              protocols: [WS_SUBPROTOCOL, `ticket.${revokedSessionTicket}`]
            })
          ).rejects.toMatchObject({ statusCode: 401 });
        });

        // Allow microtasks/timers to flush so any leaked rejection surfaces immediately.
        await new Promise((resolve) => setTimeout(resolve, 30));

        expect(unhandledRejections).toHaveLength(0);
        expect(runtime.wsGateway?.getActiveConnectionCount()).toBe(0);

        const logs = logChunks.join('\n');
        expect(logs).toContain('ws.upgrade_audit_failed');
        for (const secret of [
          auth.accessToken,
          invalidTicket,
          mismatchTicket,
          expiredTicket,
          missingOriginTicket,
          revokedSessionTicket,
          'query_secret_value_12345'
        ]) {
          expect(logs).not.toContain(secret);
        }
      } finally {
        process.off('unhandledRejection', onUnhandledRejection);
        store.failAuditWithError = null;
      }
    });

    it('handles already-destroyed or ended sockets during async upgrade audit failure without double-write or secondary errors', async () => {
      const store = new InMemoryStep3Store();
      const fakeRedis = new MockAtomicRedis();
      const config = makeConfig();
      const runtime = createApiRuntime({
        config,
        logger: silentLogger,
        checkDatabase: async () => ({ status: 'up', latencyMs: 1 }),
        checkRedis: async () => ({ status: 'up', latencyMs: 1 }),
        authRepository: store,
        botsRepository: store,
        adminRepository: store,
        auditLogRepository: store,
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

      const server = http.createServer(runtime.app);
      runtime.wsGateway?.attach(server);
      cleanupFns.push(async () => {
        if (runtime.wsGateway) {
          await runtime.wsGateway.close();
        }
        await new Promise<void>((resolve) => server.close(() => resolve()));
      });

      const unhandledRejections: unknown[] = [];
      const onUnhandledRejection = (reason: unknown) => {
        unhandledRejections.push(reason);
      };
      process.on('unhandledRejection', onUnhandledRejection);

      try {
        let writeCount = 0;
        const fakeSocket = new Duplex({
          read() {},
          write(_chunk, _encoding, callback) {
            writeCount += 1;
            callback();
          }
        });

        store.onAuditAttempt = () => {
          // Simulate client disconnecting and ending/destroying socket while audit DB call is in flight.
          fakeSocket.end();
          fakeSocket.destroy();
        };
        store.failAuditWithError = new Error('Audit write failed while client disconnected');

        const fakeReq = {
          url: WS_ENDPOINT_PATH,
          headers: { origin: UNTRUSTED_ORIGIN },
          socket: { remoteAddress: '127.0.0.1' }
        } as unknown as http.IncomingMessage;

        server.emit('upgrade', fakeReq, fakeSocket, Buffer.alloc(0));
        await new Promise((resolve) => setTimeout(resolve, 40));

        expect(unhandledRejections).toHaveLength(0);
        expect(writeCount).toBe(0);
        expect(fakeSocket.destroyed).toBe(true);
        expect(runtime.wsGateway?.getActiveConnectionCount()).toBe(0);
      } finally {
        process.off('unhandledRejection', onUnhandledRejection);
        store.onAuditAttempt = null;
        store.failAuditWithError = null;
      }
    });
  });

  describe('6. F-S3-02 — Fail-Closed Null Rate-Limit Key', () => {
    it('fails closed with 503 RATE_LIMITER_UNAVAILABLE when auth context is missing, userId is blank, or keyBuilder returns null/throws', async () => {
      const incrementSpy = vi.fn(async () => ({ count: 1, retryAfterSeconds: 60 }));
      const mockStore = { increment: incrementSpy };
      const config = makeConfig();
      const limiters = createPhase2BRateLimiters({
        config,
        store: mockStore,
        logger: silentLogger
      });

      const invokeMiddleware = (
        mw: ReturnType<typeof createFailClosedRateLimitMiddleware>,
        locals: Record<string, unknown> = {}
      ) =>
        new Promise<{ err?: unknown; headers: Record<string, string> }>((resolve) => {
          const headers: Record<string, string> = {};
          const req = { ip: '127.0.0.1', socket: { remoteAddress: '127.0.0.1' } } as Request;
          const res = {
            locals,
            setHeader: (name: string, value: string) => {
              headers[name] = value;
            }
          } as unknown as Response;
          mw(req, res, (err?: unknown) => resolve({ err, headers }));
        });

      // 1) Missing res.locals.auth on authenticated user rate limiter -> 503 fail closed
      const missingAuth = await invokeMiddleware(limiters.bots.userRead, {});
      expect(missingAuth.err).toMatchObject({
        statusCode: 503,
        code: 'RATE_LIMITER_UNAVAILABLE'
      });
      expect((missingAuth.err as Error).message).not.toMatch(/auth|userId|keyBuilder/i);

      // 2) Empty or whitespace-only user.id -> 503 fail closed
      const emptyUser = await invokeMiddleware(limiters.bots.userRead, {
        auth: { user: { id: '' } }
      });
      expect(emptyUser.err).toMatchObject({
        statusCode: 503,
        code: 'RATE_LIMITER_UNAVAILABLE'
      });

      const whitespaceUser = await invokeMiddleware(limiters.bots.userRead, {
        auth: { user: { id: '   \t  ' } }
      });
      expect(whitespaceUser.err).toMatchObject({
        statusCode: 503,
        code: 'RATE_LIMITER_UNAVAILABLE'
      });

      // 3) Custom keyBuilder returning null -> 503 fail closed
      const nullKeyMw = createFailClosedRateLimitMiddleware(
        mockStore,
        [{ scope: 'bots:user:read', max: 10, windowSeconds: 60, keyBuilder: () => null }],
        silentLogger
      );
      const nullKeyResult = await invokeMiddleware(nullKeyMw);
      expect(nullKeyResult.err).toMatchObject({
        statusCode: 503,
        code: 'RATE_LIMITER_UNAVAILABLE'
      });

      // 4) Custom keyBuilder throwing -> 503 fail closed without leaking thrown message
      const throwingKeyMw = createFailClosedRateLimitMiddleware(
        mockStore,
        [
          {
            scope: 'bots:user:read',
            max: 10,
            windowSeconds: 60,
            keyBuilder: () => {
              throw new Error('secret internal auth state failure');
            }
          }
        ],
        silentLogger
      );
      const throwingResult = await invokeMiddleware(throwingKeyMw);
      expect(throwingResult.err).toMatchObject({
        statusCode: 503,
        code: 'RATE_LIMITER_UNAVAILABLE'
      });
      expect((throwingResult.err as Error).message).not.toContain('secret internal');

      // Zero store increments should have been executed on any fail-closed key failure.
      expect(incrementSpy).not.toHaveBeenCalled();

      // 5) Valid authenticated user continues to work normally
      const validResult = await invokeMiddleware(limiters.bots.userRead, {
        auth: { user: { id: crypto.randomUUID() } }
      });
      expect(validResult.err).toBeUndefined();
      expect(incrementSpy).toHaveBeenCalledTimes(1);
      expect(validResult.headers['RateLimit-Limit']).toBe(String(config.BOTS_RATE_LIMIT_USER_READ_MAX));

      // 6) End-to-end Express wiring: misordered route without requireAuth fails closed with HTTP 503
      const misorderedApp = express();
      misorderedApp.get('/misordered', limiters.bots.userRead, (_req, res) => {
        res.status(200).json({ ok: true });
      });
      misorderedApp.use(
        (
          err: { statusCode?: number; code?: string; message?: string },
          _req: Request,
          res: Response,
          _next: () => void
        ) => {
          res.status(err.statusCode ?? 500).json({
            success: false,
            error: { code: err.code ?? 'INTERNAL_ERROR', message: err.message ?? 'Error' }
          });
        }
      );
      const srv = await startServer(misorderedApp, null);
      const res = await fetch(`${srv.baseUrl}/misordered`);
      expect(res.status).toBe(503);
      const body = (await res.json()) as { error: { code: string; message: string } };
      expect(body.error.code).toBe('RATE_LIMITER_UNAVAILABLE');
      expect(body.error.message).not.toMatch(/auth|userId|keyBuilder/i);
    });
  });

  describe('7. F-S3-03 — Fail-Fast Security Redis Client & Command Replay Prevention', () => {
    it('configures fail-fast Redis options (enableOfflineQueue: false, maxRetriesPerRequest: 0, bounded commandTimeout) while preserving BullMQ client defaults', () => {
      const failFastOpts = buildFailFastRedisOptions({
        lazyConnect: true,
        connectTimeoutMs: 2000,
        commandTimeoutMs: 2000
      });
      expect(failFastOpts.enableOfflineQueue).toBe(false);
      expect(failFastOpts.maxRetriesPerRequest).toBe(0);
      expect(failFastOpts.commandTimeout).toBe(2000);
      expect(failFastOpts.connectTimeout).toBe(2000);
      expect(failFastOpts.enableReadyCheck).toBe(true);
      expect(failFastOpts.lazyConnect).toBe(true);

      const failFastRetryOne = buildFailFastRedisOptions({ maxRetriesPerRequest: 1 });
      expect(failFastRetryOne.maxRetriesPerRequest).toBe(1);

      const securityClient = createFailFastRedisConnection({
        redisUrl: 'redis://127.0.0.1:6379',
        lazyConnect: true,
        connectTimeoutMs: 2000,
        commandTimeoutMs: 2000
      });
      const bullMqClient = createRedisConnection({
        redisUrl: 'redis://127.0.0.1:6379',
        lazyConnect: true
      });
      try {
        expect(securityClient.options.enableOfflineQueue).toBe(false);
        expect(securityClient.options.maxRetriesPerRequest).toBe(0);
        expect(securityClient.options.commandTimeout).toBe(2000);
        expect(securityClient.options.enableReadyCheck).toBe(true);
        // BullMQ worker connection retains maxRetriesPerRequest: null
        expect(bullMqClient.options.maxRetriesPerRequest).toBeNull();
      } finally {
        securityClient.disconnect();
        bullMqClient.disconnect();
      }
    });

    it('prevents disconnected rate-limit increments and ticket consumptions from queueing or replaying on reconnect and warns if offline queueing is enabled', async () => {
      const failFastRedis = new MockAtomicRedis();
      const rateLimitStore = new FailClosedRedisRateLimitStore({
        redis: failFastRedis,
        logger: silentLogger,
        commandTimeoutMs: 250
      });
      const ticketStore = new RedisWsTicketStore({
        redis: failFastRedis,
        tokenHashSecret: HASH_SECRET,
        ttlSeconds: 30,
        logger: silentLogger,
        commandTimeoutMs: 250
      });

      // Mint a valid ticket while Redis is healthy.
      const issued = await ticketStore.issue({
        userId: crypto.randomUUID(),
        sessionId: crypto.randomUUID(),
        origin: TRUSTED_ORIGIN
      });

      // Simulate Redis disconnect: fail-fast client must fail closed immediately with 503
      // and NEVER queue EVAL or GETDEL for post-reconnect replay.
      failFastRedis.status = 'reconnecting';
      const commandsBeforeOutage = failFastRedis.commands.length;

      await expect(rateLimitStore.increment('bots:ip:ip_noreplay01', 60)).rejects.toMatchObject({
        statusCode: 503,
        code: 'RATE_LIMITER_UNAVAILABLE'
      });
      await expect(
        ticketStore.consume(issued.ticket, { expectedOrigin: TRUSTED_ORIGIN })
      ).rejects.toMatchObject({
        statusCode: 503,
        code: 'WS_TICKET_STORE_UNAVAILABLE'
      });

      // Zero commands executed or queued while disconnected.
      expect(failFastRedis.commands.length).toBe(commandsBeforeOutage);

      // Reconnect Redis: neither counter nor ticket should have been mutated by replay.
      failFastRedis.status = 'ready';
      const postReconnectIncrement = await rateLimitStore.increment('bots:ip:ip_noreplay01', 60);
      expect(postReconnectIncrement.count).toBe(1);

      const postReconnectConsume = await ticketStore.consume(issued.ticket, {
        expectedOrigin: TRUSTED_ORIGIN
      });
      expect(postReconnectConsume.outcome).toBe('valid');

      // Second consume after legitimate consumption is rejected as invalid.
      const replayConsume = await ticketStore.consume(issued.ticket, {
        expectedOrigin: TRUSTED_ORIGIN
      });
      expect(replayConsume.outcome).toBe('invalid');

      // Defense-in-depth warning when a caller passes an offline-queueing Redis client.
      const warnChunks: string[] = [];
      const warnSink = new PassThrough();
      warnSink.on('data', (chunk: Buffer) => warnChunks.push(chunk.toString('utf8')));
      const warnLogger = createLogger({
        service: 'haxtanx-api-step3-offline-queue-warn',
        level: 'warn',
        environment: 'test',
        destination: warnSink
      });
      const offlineQueueRedis = new MockAtomicRedis();
      offlineQueueRedis.options = { enableOfflineQueue: true, maxRetriesPerRequest: null };
      new FailClosedRedisRateLimitStore({ redis: offlineQueueRedis, logger: warnLogger });
      new RedisWsTicketStore({
        redis: offlineQueueRedis,
        tokenHashSecret: HASH_SECRET,
        logger: warnLogger
      });
      await new Promise((resolve) => setTimeout(resolve, 15));
      const warnOutput = warnChunks.join('\n');
      expect(warnOutput).toContain('rate_limiter.redis_offline_queue_enabled');
      expect(warnOutput).toContain('ws_ticket.redis_offline_queue_enabled');
    });
  });

  describe('8. F-S3-04 — Step 3 Edge-Case Coverage', () => {
    it('rate limiter: handles TRUST_PROXY=1 trusted hops, IPv4-mapped IPv6 normalization, malformed Lua responses, wait lazy-connect, and window expiry reset', async () => {
      let currentTimeMs = Date.UTC(2026, 11, 6, 15, 0, 0);
      const now = () => new Date(currentTimeMs);

      // 1) IPv4-mapped IPv6 normalization shares identical bucket with IPv4
      expect(
        getTrustedRequestIp({
          ip: '::ffff:127.0.0.1',
          socket: { remoteAddress: '::ffff:127.0.0.1' }
        } as Request)
      ).toBe('127.0.0.1');
      expect(
        getTrustedRequestIp({
          ip: '127.0.0.1',
          socket: { remoteAddress: '127.0.0.1' }
        } as Request)
      ).toBe('127.0.0.1');

      const ipv6Redis = new MockAtomicRedis({ now });
      const ipv6Store = new FailClosedRedisRateLimitStore({
        redis: ipv6Redis,
        logger: silentLogger
      });
      const ipv6Limiters = createPhase2BRateLimiters({
        config: makeConfig({ BOTS_RATE_LIMIT_IP_MAX: '10' }),
        store: ipv6Store,
        logger: silentLogger
      });
      const runIpMw = (ip: string) =>
        new Promise<unknown>((resolve) => {
          const req = { ip, socket: { remoteAddress: ip } } as Request;
          const res = { locals: {}, setHeader: () => {} } as unknown as Response;
          ipv6Limiters.bots.ip(req, res, (err?: unknown) => resolve(err));
        });

      // 6 calls from IPv4 + 4 calls from ::ffff:IPv4 exhaust the shared bucket of 10
      for (let i = 0; i < 6; i += 1) {
        expect(await runIpMw('198.51.100.7')).toBeUndefined();
      }
      for (let i = 0; i < 4; i += 1) {
        expect(await runIpMw('::ffff:198.51.100.7')).toBeUndefined();
      }
      expect(await runIpMw('::ffff:198.51.100.7')).toMatchObject({
        statusCode: 429,
        code: 'RATE_LIMITED'
      });

      // 2) Window expiry & counter reset after advancing mock clock
      currentTimeMs += 61_000;
      expect(await runIpMw('198.51.100.7')).toBeUndefined();

      // 3) TRUST_PROXY=1 extracts rightmost trusted hop and prevents leftmost XFF spoofing
      const store = new InMemoryStep3Store();
      const proxyRedis = new MockAtomicRedis({ now });
      const proxyConfig = makeConfig({
        TRUST_PROXY: '1',
        WS_TICKET_RATE_LIMIT_IP_MAX: '5',
        WS_TICKET_RATE_LIMIT_USER_MAX: '50'
      });
      const hasher = new Argon2idPasswordHasher({
        memoryCost: 4096,
        timeCost: 2,
        parallelism: 1,
        maxConcurrency: 4
      });
      const password = 'Step3ProxyHop#2026';
      await store.seedUser({
        name: 'Proxy User',
        username: 'proxy_hop_user',
        email: 'proxyhop@haxtanx.test',
        passwordHash: await hasher.hash(password),
        roles: [SYSTEM_ROLES.CUSTOMER]
      });
      const proxyRuntime = createApiRuntime({
        config: proxyConfig,
        logger: silentLogger,
        checkDatabase: async () => ({ status: 'up', latencyMs: 1 }),
        checkRedis: async () => ({ status: 'up', latencyMs: 1 }),
        authRepository: store,
        botsRepository: store,
        adminRepository: store,
        auditLogRepository: store,
        passwordHasher: hasher,
        phase2bRateLimitStore: new FailClosedRedisRateLimitStore({
          redis: proxyRedis,
          logger: silentLogger
        }),
        wsTicketStore: new RedisWsTicketStore({
          redis: proxyRedis,
          tokenHashSecret: proxyConfig.TOKEN_HASH_SECRET,
          ttlSeconds: proxyConfig.WS_TICKET_TTL_SECONDS,
          logger: silentLogger,
          now
        }),
        now
      });
      const proxySrv = await startServer(proxyRuntime.app, proxyRuntime.wsGateway);
      const proxyAuth = await login(proxySrv.baseUrl, 'proxy_hop_user', password);

      // Client A behind 1 proxy hop: rotating spoofed leftmost XFF entries cannot bypass its 5-request cap
      for (let i = 0; i < 5; i += 1) {
        const res = await fetch(`${proxySrv.baseUrl}/api/v2/auth/ws-ticket`, {
          method: 'POST',
          headers: {
            Origin: TRUSTED_ORIGIN,
            Authorization: `Bearer ${proxyAuth.accessToken}`,
            'X-Forwarded-For': `203.0.113.${i + 1}, 198.51.100.10`
          }
        });
        expect(res.status).toBe(201);
      }
      const clientAThrottled = await fetch(`${proxySrv.baseUrl}/api/v2/auth/ws-ticket`, {
        method: 'POST',
        headers: {
          Origin: TRUSTED_ORIGIN,
          Authorization: `Bearer ${proxyAuth.accessToken}`,
          'X-Forwarded-For': '203.0.113.250, 198.51.100.10'
        }
      });
      expect(clientAThrottled.status).toBe(429);

      // Client B (different rightmost trusted hop IP) gets its own independent bucket
      const clientBAllowed = await fetch(`${proxySrv.baseUrl}/api/v2/auth/ws-ticket`, {
        method: 'POST',
        headers: {
          Origin: TRUSTED_ORIGIN,
          Authorization: `Bearer ${proxyAuth.accessToken}`,
          'X-Forwarded-For': '198.51.100.20'
        }
      });
      expect(clientBAllowed.status).toBe(201);

      // 4) Malformed Lua return values all fail closed with 503
      const malformedRedis = new MockAtomicRedis({ now });
      const malformedStore = new FailClosedRedisRateLimitStore({
        redis: malformedRedis,
        logger: silentLogger
      });
      const badPayloads: unknown[] = [
        null,
        'bad',
        [],
        [1],
        [Number.NaN, 1000],
        [0, 1000],
        [-1, 1000],
        [1.5, 1000],
        [true, 1000],
        [1, Number.NaN],
        [1, '']
      ];
      for (const payload of badPayloads) {
        malformedRedis.customEvalResult = { enabled: true, value: payload };
        await expect(malformedStore.increment('bots:ip:ip_malformed01', 60)).rejects.toMatchObject({
          statusCode: 503,
          code: 'RATE_LIMITER_UNAVAILABLE'
        });
      }
      malformedRedis.customEvalResult = { enabled: false, value: undefined };

      // 5) status === 'wait' lazy-connect path: success and failure
      const waitRedis = new MockAtomicRedis({ now });
      const waitStore = new FailClosedRedisRateLimitStore({
        redis: waitRedis,
        logger: silentLogger
      });
      waitRedis.status = 'wait';
      const connectedResult = await waitStore.increment('bots:ip:ip_lazywait01', 60);
      expect(connectedResult.count).toBe(1);
      expect(waitRedis.status).toBe('ready');

      waitRedis.status = 'wait';
      waitRedis.failWithError = new Error('ECONNREFUSED lazy connect failed');
      await expect(waitStore.increment('bots:ip:ip_lazywait01', 60)).rejects.toMatchObject({
        statusCode: 503,
        code: 'RATE_LIMITER_UNAVAILABLE'
      });
    });

    it('WS ticket store & endpoint: non-GETDEL errors do not flip Lua fallback; SET failure/timeout return 503; audit failure returns 500 with zero ticket exposure', async () => {
      const store = new InMemoryStep3Store();
      const fakeRedis = new MockAtomicRedis();
      const logChunks: string[] = [];
      const logSink = new PassThrough();
      logSink.on('data', (chunk: Buffer) => logChunks.push(chunk.toString('utf8')));
      const capturingLogger = createLogger({
        service: 'haxtanx-api-step3-ticket-edge',
        level: 'info',
        environment: 'test',
        destination: logSink
      });

      const config = makeConfig();
      const hasher = new Argon2idPasswordHasher({
        memoryCost: 4096,
        timeCost: 2,
        parallelism: 1,
        maxConcurrency: 4
      });
      const password = 'Step3TicketEdge#2026';
      await store.seedUser({
        name: 'Ticket Edge User',
        username: 'ticket_edge_user',
        email: 'ticketedge@haxtanx.test',
        passwordHash: await hasher.hash(password),
        roles: [SYSTEM_ROLES.CUSTOMER]
      });

      const ticketStore = new RedisWsTicketStore({
        redis: fakeRedis,
        tokenHashSecret: config.TOKEN_HASH_SECRET,
        ttlSeconds: config.WS_TICKET_TTL_SECONDS,
        logger: capturingLogger,
        commandTimeoutMs: 120
      });

      // 1) Non-GETDEL Redis error (READONLY / ECONNREFUSED) during consume() fails closed 503
      //    and must NOT permanently flip isUsingLuaFallback() to true.
      expect(ticketStore.isUsingLuaFallback()).toBe(false);
      const validTicket = await ticketStore.issue({
        userId: crypto.randomUUID(),
        sessionId: crypto.randomUUID(),
        origin: TRUSTED_ORIGIN
      });
      fakeRedis.failWithError = new Error('READONLY You cannot write against a read only replica');
      await expect(
        ticketStore.consume(validTicket.ticket, { expectedOrigin: TRUSTED_ORIGIN })
      ).rejects.toMatchObject({
        statusCode: 503,
        code: 'WS_TICKET_STORE_UNAVAILABLE'
      });
      expect(ticketStore.isUsingLuaFallback()).toBe(false);
      fakeRedis.failWithError = null;

      // Consume succeeds via native GETDEL once Redis recovers
      const recoveredConsume = await ticketStore.consume(validTicket.ticket, {
        expectedOrigin: TRUSTED_ORIGIN
      });
      expect(recoveredConsume.outcome).toBe('valid');
      expect(ticketStore.isUsingLuaFallback()).toBe(false);

      // Wire full runtime with separate rateLimitRedis so rate limiter passes while ticket SET fails/times out
      const rateLimitRedis = new MockAtomicRedis();
      const runtime = createApiRuntime({
        config,
        logger: capturingLogger,
        checkDatabase: async () => ({ status: 'up', latencyMs: 1 }),
        checkRedis: async () => ({ status: 'up', latencyMs: 1 }),
        authRepository: store,
        botsRepository: store,
        adminRepository: store,
        auditLogRepository: store,
        passwordHasher: hasher,
        phase2bRateLimitStore: new FailClosedRedisRateLimitStore({
          redis: rateLimitRedis,
          logger: capturingLogger
        }),
        wsTicketStore: ticketStore
      });
      const srv = await startServer(runtime.app, runtime.wsGateway);
      const auth = await login(srv.baseUrl, 'ticket_edge_user', password);

      // 2) Redis SET failure during POST /api/v2/auth/ws-ticket -> HTTP 503
      fakeRedis.failWithError = new Error('ECONNREFUSED Redis write failed');
      const setFailRes = await fetch(`${srv.baseUrl}/api/v2/auth/ws-ticket`, {
        method: 'POST',
        headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
      });
      expect(setFailRes.status).toBe(503);
      const setFailBody = (await setFailRes.json()) as { error: { code: string } };
      expect(setFailBody.error.code).toBe('WS_TICKET_STORE_UNAVAILABLE');
      fakeRedis.failWithError = null;

      // 3) Redis SET timeout during POST /api/v2/auth/ws-ticket -> HTTP 503
      fakeRedis.hangSetForever = true;
      const setTimeoutRes = await fetch(`${srv.baseUrl}/api/v2/auth/ws-ticket`, {
        method: 'POST',
        headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
      });
      expect(setTimeoutRes.status).toBe(503);
      const setTimeoutBody = (await setTimeoutRes.json()) as { error: { code: string } };
      expect(setTimeoutBody.error.code).toBe('WS_TICKET_STORE_UNAVAILABLE');
      fakeRedis.hangSetForever = false;

      // 4) auditRecorder failure during POST /api/v2/auth/ws-ticket -> HTTP 500 with NO raw ticket in body or logs
      const issuedTickets: string[] = [];
      const origIssue = ticketStore.issue.bind(ticketStore);
      vi.spyOn(ticketStore, 'issue').mockImplementation(async (input) => {
        const res = await origIssue(input);
        issuedTickets.push(res.ticket);
        return res;
      });
      store.failAuditWithError = new Error('Simulated audit failure on ws-ticket issuance');
      try {
        const auditFailRes = await fetch(`${srv.baseUrl}/api/v2/auth/ws-ticket`, {
          method: 'POST',
          headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
        });
        expect(auditFailRes.status).toBe(500);
        const auditFailText = await auditFailRes.text();
        expect(issuedTickets).toHaveLength(1);
        const leakedCandidate = issuedTickets[0]!;
        expect(auditFailText).not.toContain(leakedCandidate);
        expect(auditFailText).not.toContain('"ticket"');

        await new Promise((resolve) => setTimeout(resolve, 20));
        const logs = logChunks.join('\n');
        expect(logs).not.toContain(leakedCandidate);
        expect(logs).not.toContain(validTicket.ticket);
      } finally {
        store.failAuditWithError = null;
      }
    });

    it('admin skeleton gate: returns 503 ADMIN_SERVICE_UNAVAILABLE in development, staging, and production even when test opt-in is true', async () => {
      const envCases: Array<{ name: string; overrides: Record<string, string> }> = [
        {
          name: 'development',
          overrides: {
            NODE_ENV: 'development',
            AUTH_COOKIE_SECURE: 'false'
          }
        },
        {
          name: 'staging',
          overrides: {
            NODE_ENV: 'staging',
            AUTH_COOKIE_SECURE: 'true',
            CORS_ORIGINS: 'https://staging.haxtanx.test',
            AUTH_ALLOWED_ORIGINS: 'https://staging.haxtanx.test',
            ARGON2_MEMORY_COST: '19456'
          }
        },
        {
          name: 'production',
          overrides: {
            NODE_ENV: 'production',
            AUTH_COOKIE_SECURE: 'true',
            CORS_ORIGINS: 'https://app.haxtanx.test',
            AUTH_ALLOWED_ORIGINS: 'https://app.haxtanx.test',
            ARGON2_MEMORY_COST: '19456'
          }
        }
      ];

      for (const envCase of envCases) {
        const runtime = createApiRuntime({
          config: makeConfig(envCase.overrides),
          logger: silentLogger,
          checkDatabase: async () => ({ status: 'up', latencyMs: 1 }),
          checkRedis: async () => ({ status: 'up', latencyMs: 1 }),
          allowUnauthenticatedAdminSkeletonForTests: true
        });
        const srv = await startServer(runtime.app, runtime.wsGateway);
        const res = await fetch(`${srv.baseUrl}/api/v2/admin/status`);
        expect(res.status, `NODE_ENV=${envCase.name} must fail closed with 503`).toBe(503);
        const body = (await res.json()) as { error: { code: string } };
        expect(body.error.code).toBe('ADMIN_SERVICE_UNAVAILABLE');
      }
    });
  });
});
