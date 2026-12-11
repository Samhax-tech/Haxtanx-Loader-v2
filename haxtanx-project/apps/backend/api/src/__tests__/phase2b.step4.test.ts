import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { WebSocket } from 'ws';
import { validateApiConfig, type ApiConfig } from '@haxtanx/config';
import { createLogger } from '@haxtanx/logger';
import { createRedisSubscriberConnection } from '@haxtanx/queue';
import {
  hasPermission,
  PERMISSIONS,
  SYSTEM_ROLES,
  type AuditLogRecord,
  type BotResource,
  type PaginatedResponse,
  type UserAccountStatus
} from '@haxtanx/shared';
import type { AdminRepository } from '../admin/repository.js';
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
  type SocketAuthorizationVerification,
  type UserWithRolesRecord
} from '../auth/repository.js';
import type { BotsRepository } from '../bots/repository.js';
import type { AuditLogRepository, ListAuditLogsFilter } from '../rbac/audit.js';
import {
  FailClosedRedisRateLimitStore,
  PHASE2B_ATOMIC_FIXED_WINDOW_LUA,
  resolveTrustedUpgradeIp,
  type RateLimitRedisClient
} from '../rbac/rateLimiter.js';
import {
  WS_LEASE_ACQUIRE_LUA,
  WS_LEASE_KEY_PREFIX,
  WS_LEASE_RELEASE_LUA,
  WS_LEASE_RENEW_LUA,
  WS_REPLICA_HEARTBEAT_LUA,
  WsConnectionLeaseStore,
  type WsLeaseRedisClient
} from '../ws/connectionLeaseStore.js';
import {
  AuthenticatedWebSocketGateway,
  WS_CLOSE_CODE_CONTROL_PLANE_UNAVAILABLE,
  WS_CLOSE_CODE_MESSAGE_TOO_BIG,
  WS_CLOSE_CODE_POLICY_VIOLATION,
  WS_CLOSE_CODE_SERVER_ERROR,
  WS_CLOSE_CODE_UNAUTHORIZED,
  WS_ENDPOINT_PATH,
  WS_SUBPROTOCOL
} from '../ws/gateway.js';
import {
  BoundedEventDeduplicator,
  PG_SECURITY_REVOCATIONS_CHANNEL,
  PgRevocationListener,
  PgRevocationSigner,
  type PgListenerClientLike,
  type PgNotificationMessage
} from '../ws/pgRevocationListener.js';
import {
  WS_CONTROL_CHANNEL,
  WS_EVENTS_CHANNEL,
  WsPubSubBus,
  WsPubSubSigner,
  type PubSubPublisherClient,
  type PubSubSubscriberClient
} from '../ws/pubsub.js';
import { RedisWsTicketStore, type WsTicketRedisClient } from '../ws/ticketStore.js';

const TRUSTED_ORIGIN = 'http://localhost:5173';
const ACCESS_SECRET = 'K8mN2pQ9rS4tV7wX1yZ5aB3cD6eF0gH2jL4mN8pQ';
const HASH_SECRET_V1 = 'Z9yX6wV3uT0sR7qP4oN1mL8kJ5iH2gF9eD6cB3aA';
const HASH_SECRET_V2 = 'M4nB7vC0xZ3lK6jH9gF2dS5aP8oI1uY4tR7eW0qA';

const silentLogger = createLogger({
  service: 'haxtanx-api-step4-test',
  level: 'silent',
  environment: 'test'
});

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
    TOKEN_HASH_SECRET: HASH_SECRET_V1,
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
    WS_SESSION_REVALIDATION_INTERVAL_SECONDS: '15',
    WS_AUTH_LEASE_TTL_SECONDS: '10',
    WS_ADMIN_AUTH_LEASE_TTL_SECONDS: '0',
    WS_AUTH_CHECK_TIMEOUT_MS: '1500',
    WS_TICKET_TTL_SECONDS: '30',
    WS_REPLICA_HEARTBEAT_INTERVAL_SECONDS: '3',
    WS_REPLICA_HEARTBEAT_TTL_SECONDS: '10',
    WS_MAX_CONNECTIONS_PER_USER: '5',
    WS_MAX_CONNECTIONS_PER_IP: '20',
    WS_MAX_TOTAL_CONNECTIONS: '100',
    WS_CONNECTION_LEASE_TTL_SECONDS: '60',
    WS_CONNECTION_LEASE_RENEW_INTERVAL_SECONDS: '20',
    WS_REVALIDATION_CONCURRENCY: '4',
    WS_FRAME_RATE_LIMIT_MAX: '20',
    WS_FRAME_RATE_LIMIT_WINDOW_SECONDS: '10',
    WS_UPGRADE_RATE_LIMIT_IP_MAX: '30',
    WS_UPGRADE_RATE_LIMIT_IP_WINDOW_SECONDS: '60',
    ...overrides
  });
}

class InMemoryPubSubBroker {
  private readonly subscribers = new Map<string, Set<FakePubSubSubscriber>>();

  public attachSubscriber(channel: string, sub: FakePubSubSubscriber): void {
    let set = this.subscribers.get(channel);
    if (!set) {
      set = new Set();
      this.subscribers.set(channel, set);
    }
    set.add(sub);
  }

  public detachSubscriber(channel: string, sub: FakePubSubSubscriber): void {
    this.subscribers.get(channel)?.delete(sub);
  }

  public publish(channel: string, message: string): number {
    const subs = this.subscribers.get(channel);
    if (!subs) return 0;
    let delivered = 0;
    for (const sub of subs) {
      if (sub.status === 'ready') {
        delivered += 1;
        sub.emit('message', channel, message);
      }
    }
    return delivered;
  }
}

class FakePubSubSubscriber extends EventEmitter implements PubSubSubscriberClient {
  public status = 'wait';
  public readonly options = { enableOfflineQueue: false, maxRetriesPerRequest: 0 };
  public failConnectWith: Error | null = null;
  public failSubscribeWith: Error | null = null;
  public subscribeCalls: string[][] = [];
  public quitCalls = 0;
  private readonly broker: InMemoryPubSubBroker;
  private readonly subscribedChannels = new Set<string>();

  constructor(broker: InMemoryPubSubBroker) {
    super();
    this.broker = broker;
  }

  public async connect(): Promise<void> {
    if (this.failConnectWith) {
      throw this.failConnectWith;
    }
    this.status = 'ready';
    this.emit('ready');
  }

  public async subscribe(...channels: string[]): Promise<unknown> {
    this.subscribeCalls.push(channels);
    if (this.failSubscribeWith) {
      throw this.failSubscribeWith;
    }
    if (this.status !== 'ready') {
      throw new Error(`Subscriber not ready (${this.status})`);
    }
    for (const ch of channels) {
      this.subscribedChannels.add(ch);
      this.broker.attachSubscriber(ch, this);
    }
    return channels.length;
  }

  public async unsubscribe(...channels: string[]): Promise<unknown> {
    for (const ch of channels) {
      this.subscribedChannels.delete(ch);
      this.broker.detachSubscriber(ch, this);
    }
    return channels.length;
  }

  public async quit(): Promise<unknown> {
    this.quitCalls += 1;
    for (const ch of this.subscribedChannels) {
      this.broker.detachSubscriber(ch, this);
    }
    this.subscribedChannels.clear();
    this.status = 'end';
    return 'OK';
  }

  public disconnect(_reconnect?: boolean): void {
    for (const ch of this.subscribedChannels) {
      this.broker.detachSubscriber(ch, this);
    }
    this.subscribedChannels.clear();
    this.status = 'end';
  }

  public simulateDrop(reason: 'error' | 'end' | 'close', message = 'Redis subscriber lost'): void {
    for (const ch of this.subscribedChannels) {
      this.broker.detachSubscriber(ch, this);
    }
    this.subscribedChannels.clear();
    this.status = 'reconnecting';
    if (reason === 'error') {
      this.emit('error', new Error(message));
    } else if (reason === 'end') {
      this.emit('end');
    } else {
      this.emit('close');
    }
  }
}

class FakeSecurityRedis
  implements RateLimitRedisClient, WsTicketRedisClient, WsLeaseRedisClient, PubSubPublisherClient
{
  public status = 'ready';
  public readonly options = { enableOfflineQueue: false, maxRetriesPerRequest: 0 };
  public failWithError: Error | null = null;
  public failEvalWith: Error | null = null;
  public delayMs = 0;
  public readonly counters = new Map<string, { count: number; expiresAt: number }>();
  public readonly kv = new Map<string, { value: string; expiresAt: number }>();
  public readonly zsets = new Map<string, Map<string, number>>();
  public readonly broker: InMemoryPubSubBroker;
  private readonly now: () => Date;

  constructor(options?: { broker?: InMemoryPubSubBroker; now?: () => Date }) {
    this.broker = options?.broker ?? new InMemoryPubSubBroker();
    this.now = options?.now ?? (() => new Date());
  }

  public pingCalls = 0;

  public async connect(): Promise<void> {
    if (this.failWithError) throw this.failWithError;
    this.status = 'ready';
  }

  public async ping(): Promise<string> {
    this.pingCalls += 1;
    if (this.failWithError) throw this.failWithError;
    if (this.status !== 'ready') {
      throw new Error(`Redis not ready (${this.status})`);
    }
    return 'PONG';
  }

  public async publish(channel: string, message: string): Promise<number> {
    if (this.delayMs > 0) {
      await new Promise((r) => setTimeout(r, this.delayMs));
    }
    if (this.failWithError) throw this.failWithError;
    if (this.status !== 'ready') {
      throw new Error(`Redis publisher not ready (${this.status})`);
    }
    return this.broker.publish(channel, message);
  }

  public async set(
    key: string,
    value: string,
    mode: 'EX',
    ttlSeconds: number,
    nx: 'NX'
  ): Promise<'OK' | null> {
    void mode;
    void nx;
    if (this.failWithError) throw this.failWithError;
    const nowMs = this.now().getTime();
    const existing = this.kv.get(key);
    if (existing && existing.expiresAt > nowMs) {
      return null;
    }
    this.kv.set(key, { value, expiresAt: nowMs + ttlSeconds * 1000 });
    return 'OK';
  }

  public async getdel(key: string): Promise<string | null> {
    if (this.failWithError) throw this.failWithError;
    const nowMs = this.now().getTime();
    const existing = this.kv.get(key);
    this.kv.delete(key);
    if (!existing || existing.expiresAt <= nowMs) return null;
    return existing.value;
  }

  public async del(key: string): Promise<number> {
    if (this.failWithError) throw this.failWithError;
    return this.kv.delete(key) ? 1 : 0;
  }

  public async zrem(key: string, ...members: string[]): Promise<number> {
    if (this.failWithError) throw this.failWithError;
    const zset = this.zsets.get(key);
    if (!zset) return 0;
    let removed = 0;
    for (const m of members) {
      if (zset.delete(m)) removed += 1;
    }
    return removed;
  }

  public async eval(script: string, numkeys: number, ...args: string[]): Promise<unknown> {
    if (this.delayMs > 0) {
      await new Promise((r) => setTimeout(r, this.delayMs));
    }
    if (this.failWithError) throw this.failWithError;
    if (this.failEvalWith) throw this.failEvalWith;
    if (this.status !== 'ready') {
      throw new Error(`Redis not ready (${this.status})`);
    }

    const keys = args.slice(0, numkeys);
    const argv = args.slice(numkeys);

    if (script === PHASE2B_ATOMIC_FIXED_WINDOW_LUA) {
      const key = keys[0]!;
      const windowMs = Number(argv[0]);
      const nowMs = this.now().getTime();
      const existing = this.counters.get(key);
      if (!existing || existing.expiresAt <= nowMs) {
        this.counters.set(key, { count: 1, expiresAt: nowMs + windowMs });
        return [1, windowMs];
      }
      existing.count += 1;
      return [existing.count, Math.max(0, existing.expiresAt - nowMs)];
    }

    if (script === WS_LEASE_ACQUIRE_LUA) {
      const [gKey, iKey, uKey] = keys;
      const nowMs = Number(argv[0]);
      const expiresAtMs = Number(argv[1]);
      const member = argv[2]!;
      const maxGlobal = Number(argv[3]);
      const maxIp = Number(argv[4]);
      const maxUser = Number(argv[5]);

      const purge = (k: string): Map<string, number> => {
        let z = this.zsets.get(k);
        if (!z) {
          z = new Map();
          this.zsets.set(k, z);
        }
        for (const [m, score] of z.entries()) {
          if (score <= nowMs) z.delete(m);
        }
        return z;
      };

      const gZ = purge(gKey!);
      const iZ = purge(iKey!);
      const uZ = purge(uKey!);

      if (gZ.size >= maxGlobal) return 'global_cap';
      if (iZ.size >= maxIp) return 'ip_cap';
      if (uZ.size >= maxUser) return 'user_cap';

      gZ.set(member, expiresAtMs);
      iZ.set(member, expiresAtMs);
      uZ.set(member, expiresAtMs);
      return 'ok';
    }

    if (script === WS_LEASE_RENEW_LUA) {
      const [gKey, iKey, uKey] = keys;
      const nowMs = Number(argv[0]);
      const newExpiresAtMs = Number(argv[1]);
      const member = argv[2]!;

      const getOrCreate = (k: string): Map<string, number> => {
        let z = this.zsets.get(k);
        if (!z) {
          z = new Map();
          this.zsets.set(k, z);
        }
        for (const [m, score] of z.entries()) {
          if (score <= nowMs) z.delete(m);
        }
        return z;
      };

      const gZ = getOrCreate(gKey!);
      const iZ = getOrCreate(iKey!);
      const uZ = getOrCreate(uKey!);

      const gScore = gZ.get(member);
      const iScore = iZ.get(member);
      const uScore = uZ.get(member);
      if (
        gScore === undefined ||
        iScore === undefined ||
        uScore === undefined ||
        gScore <= nowMs ||
        iScore <= nowMs ||
        uScore <= nowMs
      ) {
        gZ.delete(member);
        iZ.delete(member);
        uZ.delete(member);
        return 'expired';
      }

      gZ.set(member, newExpiresAtMs);
      iZ.set(member, newExpiresAtMs);
      uZ.set(member, newExpiresAtMs);
      return 'ok';
    }

    if (script === WS_LEASE_RELEASE_LUA) {
      const member = argv[0]!;
      for (const k of keys) {
        this.zsets.get(k)?.delete(member);
      }
      return 1;
    }

    if (script === WS_REPLICA_HEARTBEAT_LUA) {
      const key = keys[0]!;
      const nowMs = Number(argv[0]);
      const expiresAtMs = Number(argv[1]);
      const selfId = argv[2]!;

      let z = this.zsets.get(key);
      if (!z) {
        z = new Map();
        this.zsets.set(key, z);
      }

      const expired: string[] = [];
      for (const [m, score] of z.entries()) {
        if (score <= nowMs) {
          expired.push(m);
          z.delete(m);
        }
      }

      z.set(selfId, expiresAtMs);
      const active: string[] = [];
      for (const [m, score] of z.entries()) {
        if (score > nowMs) active.push(m);
      }
      return [expired, active];
    }

    // Consume ticket fallback if Lua consume is enabled
    const key = keys[0]!;
    const raw = await this.getdel(key);
    return raw;
  }
}

class InMemoryStep4Store
  implements AuthRepository, BotsRepository, AdminRepository, AuditLogRepository
{
  public readonly users = new Map<string, UserWithRolesRecord>();
  public readonly sessions = new Map<string, AuthSessionRecord>();
  public readonly bots = new Map<string, BotResource>();
  public readonly auditLogs: AuditLogRecord[] = [];
  public failVerifySocketWith: Error | null = null;
  public verifySocketDelayMs = 0;
  public verifySocketAuthorizationCalls = 0;
  public lastVerifySocketInputs: Array<{
    userId: string;
    sessionId: string;
    subscribedBotIds: string[];
  }> = [];

  public async seedUser(input: {
    id?: string;
    name: string;
    username: string;
    email?: string | null;
    passwordHash: string;
    roles: string[];
    accountStatus?: UserAccountStatus;
  }): Promise<UserWithRolesRecord> {
    const now = new Date();
    const record: UserWithRolesRecord = {
      id: input.id ?? crypto.randomUUID(),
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
      roles: [...input.roles],
      createdAt: now,
      updatedAt: now,
      lastLoginAt: null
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
    return this.findUserByUsername(input.username);
  }

  public async findUserById(userId: string): Promise<UserWithRolesRecord | null> {
    const user = this.users.get(userId);
    return user ? { ...user, roles: [...user.roles] } : null;
  }

  public async createCustomerWithVerificationToken(
    input: CreateCustomerInput
  ): Promise<CreateCustomerResult> {
    const user = await this.seedUser({
      name: input.name,
      username: input.username,
      email: input.email ?? `${input.username}@haxtanx.test`,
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
      replacedBySessionId: null,
      expiresAt: input.expiresAt,
      revokedAt: null,
      revokedReason: null,
      createdAt: now,
      lastUsedAt: now,
      userAgent: input.userAgent ?? null,
      ipAddress: input.ipAddress ?? null,
      deviceMetadata: null
    };
    this.sessions.set(session.id, session);
    return session;
  }

  public async isSessionActive(sessionId: string, userId: string, now: Date): Promise<boolean> {
    const sess = this.sessions.get(sessionId);
    if (!sess || sess.userId !== userId) return false;
    return sess.revokedAt === null && sess.expiresAt.getTime() > now.getTime();
  }

  public async verifySocketAuthorization(input: {
    userId: string;
    sessionId: string;
    subscribedBotIds: string[];
    now: Date;
  }): Promise<SocketAuthorizationVerification> {
    this.verifySocketAuthorizationCalls += 1;
    this.lastVerifySocketInputs.push({
      userId: input.userId,
      sessionId: input.sessionId,
      subscribedBotIds: [...input.subscribedBotIds]
    });

    if (this.verifySocketDelayMs > 0) {
      await new Promise((r) => setTimeout(r, this.verifySocketDelayMs));
    }
    if (this.failVerifySocketWith) {
      throw this.failVerifySocketWith;
    }

    const userRecord = this.users.get(input.userId);
    const sess = this.sessions.get(input.sessionId);
    if (!userRecord) {
      return {
        sessionActive: false,
        accountStatus: null,
        user: null,
        authorizedBotIds: [],
        botOwnershipVerified: true
      };
    }

    const user = { ...userRecord, roles: [...userRecord.roles] };
    const sessionActive =
      Boolean(sess) &&
      sess!.userId === user.id &&
      sess!.revokedAt === null &&
      sess!.expiresAt.getTime() > input.now.getTime();

    const canSubscribeAny = hasPermission(user.roles, PERMISSIONS.WS_SUBSCRIBE_ANY_BOT);
    const authorizedBotIds: string[] = [];
    for (const botId of input.subscribedBotIds) {
      const bot = this.bots.get(botId);
      if (bot && (canSubscribeAny || bot.ownerUserId === user.id)) {
        authorizedBotIds.push(botId);
      }
    }

    return {
      sessionActive,
      accountStatus: user.accountStatus,
      user: toAuthenticatedUser(user),
      authorizedBotIds,
      botOwnershipVerified: true
    };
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
    for (const sess of this.sessions.values()) {
      if (list.includes(sess.refreshTokenHash)) {
        const alreadyRevoked = sess.revokedAt !== null;
        if (!alreadyRevoked) {
          sess.revokedAt = new Date();
          sess.revokedReason = reason;
        }
        return {
          sessionId: sess.id,
          userId: sess.userId,
          familyId: sess.familyId,
          alreadyRevoked
        };
      }
    }
    return null;
  }

  public async revokeSessionById(
    sessionId: string,
    userId: string,
    reason: string
  ): Promise<RevokedSessionInfo | null> {
    const sess = this.sessions.get(sessionId);
    if (!sess || sess.userId !== userId) return null;
    const alreadyRevoked = sess.revokedAt !== null;
    if (!alreadyRevoked) {
      sess.revokedAt = new Date();
      sess.revokedReason = reason;
    }
    return {
      sessionId: sess.id,
      userId: sess.userId,
      familyId: sess.familyId,
      alreadyRevoked
    };
  }

  public async consumeEmailVerificationToken(): Promise<ConsumeVerificationTokenResult> {
    return { outcome: 'invalid' };
  }

  public async replaceVerificationToken(): Promise<void> {}

  public async recordAuditEvent(event: AuditEventInput): Promise<void> {
    this.auditLogs.push({
      id: crypto.randomUUID(),
      actorUserId: event.actorUserId,
      action: event.action,
      targetType: event.targetType,
      targetId: event.targetId,
      metadata: event.metadata ?? {},
      ipAddress: event.ipAddress,
      createdAt: new Date().toISOString()
    });
  }

  public async createBot(input: {
    ownerUserId: string;
    actorUserId: string;
    name: string;
    isAdminAction: boolean;
  }): Promise<BotResource> {
    const now = new Date().toISOString();
    const bot: BotResource = {
      id: crypto.randomUUID(),
      ownerUserId: input.ownerUserId,
      name: input.name,
      whatsappPhone: null,
      status: 'offline',
      createdAt: now,
      updatedAt: now
    };
    this.bots.set(bot.id, bot);
    return bot;
  }

  public async findBotById(botId: string): Promise<BotResource | null> {
    return this.bots.get(botId) ?? null;
  }

  public async listBots(filter: {
    ownerUserId?: string;
    page: number;
    pageSize: number;
  }): Promise<PaginatedResponse<BotResource>> {
    let items = Array.from(this.bots.values());
    if (filter.ownerUserId) {
      items = items.filter((b) => b.ownerUserId === filter.ownerUserId);
    }
    return {
      items,
      meta: { page: filter.page, pageSize: filter.pageSize, total: items.length, totalPages: 1 }
    };
  }

  public async updateBot(input: {
    botId: string;
    ownerUserId?: string;
    name?: string;
  }): Promise<BotResource | null> {
    const existing = this.bots.get(input.botId);
    if (!existing) return null;
    if (input.ownerUserId && existing.ownerUserId !== input.ownerUserId) return null;
    if (input.name !== undefined) existing.name = input.name;
    existing.updatedAt = new Date().toISOString();
    return existing;
  }

  public async deleteBot(input: { botId: string; ownerUserId?: string }): Promise<boolean> {
    const existing = this.bots.get(input.botId);
    if (!existing) return false;
    if (input.ownerUserId && existing.ownerUserId !== input.ownerUserId) return false;
    this.bots.delete(input.botId);
    return true;
  }

  public async listUsers(): Promise<
    PaginatedResponse<{
      id: string;
      name: string;
      username: string;
      email: string | null;
      phoneNumber: string | null;
      accountStatus: UserAccountStatus;
      emailVerified: boolean;
      roles: string[];
      createdAt: string;
      updatedAt: string;
    }>
  > {
    return {
      items: [],
      pagination: { page: 1, limit: 20, total: 0, totalPages: 0 }
    };
  }

  public async updateAccountStatus(input: {
    targetUserId: string;
    accountStatus: UserAccountStatus;
  }): Promise<{ updated: boolean; revokedSessionIds: string[] }> {
    const u = this.users.get(input.targetUserId);
    if (!u) return { updated: false, revokedSessionIds: [] };
    u.accountStatus = input.accountStatus;
    return { updated: true, revokedSessionIds: [] };
  }

  public async assignFullOwner(input: { targetUserId: string }) {
    const u = this.users.get(input.targetUserId);
    if (!u) return 'user_not_found' as const;
    if (!u.roles.includes(SYSTEM_ROLES.FULL_OWNER)) {
      u.roles.push(SYSTEM_ROLES.FULL_OWNER);
      return 'assigned' as const;
    }
    return 'already_assigned' as const;
  }

  public async revokeFullOwner(input: { targetUserId: string }) {
    const u = this.users.get(input.targetUserId);
    if (!u) return 'user_not_found' as const;
    u.roles = u.roles.filter((r) => r !== SYSTEM_ROLES.FULL_OWNER);
    return 'revoked' as const;
  }

  public async transferBotOwnership() {
    return { status: 'bot_not_found' as const };
  }

  public async listAuditLogs(
    _filter: ListAuditLogsFilter
  ): Promise<PaginatedResponse<AuditLogRecord>> {
    return {
      items: this.auditLogs,
      meta: { page: 1, pageSize: 20, total: this.auditLogs.length, totalPages: 1 }
    };
  }
}

class FakePgListenerClient extends EventEmitter implements PgListenerClientLike {
  public queries: string[] = [];
  public failConnectWith: Error | null = null;
  public closed = false;

  public async connect(): Promise<void> {
    if (this.failConnectWith) throw this.failConnectWith;
  }

  public async query(text: string): Promise<unknown> {
    this.queries.push(text);
    return {};
  }

  public async end(): Promise<void> {
    this.closed = true;
  }
}

async function connectWs(
  url: string,
  options: {
    headers?: Record<string, string>;
    protocols?: string[];
  } = {}
): Promise<{
  ws: WebSocket;
  messages: Array<Record<string, unknown>>;
  nextMessage: (timeoutMs?: number) => Promise<Record<string, unknown>>;
  waitForClose: (timeoutMs?: number) => Promise<{ code: number; reason: string }>;
}> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, options.protocols, {
      headers: options.headers
    });
    const queue: Array<Record<string, unknown>> = [];
    const waiters: Array<(msg: Record<string, unknown>) => void> = [];
    let closedState: { code: number; reason: string } | null = null;
    const closeWaiters: Array<(res: { code: number; reason: string }) => void> = [];
    let settled = false;

    ws.on('message', (data) => {
      const parsed = JSON.parse(data.toString()) as Record<string, unknown>;
      const waiter = waiters.shift();
      if (waiter) {
        waiter(parsed);
      } else {
        queue.push(parsed);
      }
    });

    ws.on('close', (code, reasonBuf) => {
      closedState = { code, reason: reasonBuf.toString('utf8') };
      while (closeWaiters.length > 0) {
        closeWaiters.shift()!(closedState);
      }
    });

    ws.once('open', () => {
      if (settled) return;
      settled = true;
      resolve({
        ws,
        messages: queue,
        nextMessage(timeoutMs = 2000) {
          if (queue.length > 0) {
            return Promise.resolve(queue.shift()!);
          }
          return new Promise((res, rej) => {
            const t = setTimeout(
              () => rej(new Error(`Timed out waiting for WS message (${timeoutMs}ms)`)),
              timeoutMs
            );
            waiters.push((msg) => {
              clearTimeout(t);
              res(msg);
            });
          });
        },
        waitForClose(timeoutMs = 2000) {
          if (closedState) {
            return Promise.resolve(closedState);
          }
          return new Promise((res, rej) => {
            const t = setTimeout(
              () => rej(new Error(`Timed out waiting for WS close (${timeoutMs}ms)`)),
              timeoutMs
            );
            closeWaiters.push((evt) => {
              clearTimeout(t);
              res(evt);
            });
          });
        }
      });
    });

    ws.once('unexpected-response', (_req, res) => {
      if (settled) return;
      settled = true;
      const chunks: Buffer[] = [];
      res.on('data', (c: Buffer) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let body: Record<string, unknown> | undefined;
        try {
          body = JSON.parse(text) as Record<string, unknown>;
        } catch {
          body = undefined;
        }
        reject({
          statusCode: res.statusCode,
          headers: res.headers,
          body
        });
      });
    });

    ws.once('error', (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

describe('Haxtanx V2 — Phase 2B Step 4 Security Hardening', () => {
  const serversToClose: Array<{
    server: http.Server;
    wsGateway: AuthenticatedWebSocketGateway | null;
    cleanup?: () => Promise<void>;
  }> = [];

  afterEach(async () => {
    vi.useRealTimers();
    while (serversToClose.length > 0) {
      const entry = serversToClose.pop()!;
      if (entry.cleanup) {
        await entry.cleanup().catch(() => undefined);
      }
      if (entry.wsGateway) {
        await entry.wsGateway.close();
      }
      await new Promise<void>((resolve) => entry.server.close(() => resolve()));
    }
  });

  async function startHarness(options?: {
    configOverrides?: Record<string, string | undefined>;
    now?: () => Date;
    failRedisOnInit?: boolean;
    reconnectBaseMs?: number;
    reconnectMaxMs?: number;
    recoveryBaseMs?: number;
    recoveryMaxMs?: number;
  }) {
    const config = makeConfig(options?.configOverrides);
    const store = new InMemoryStep4Store();
    const broker = new InMemoryPubSubBroker();
    const fakeRedis = new FakeSecurityRedis({ broker, now: options?.now });
    if (options?.failRedisOnInit) {
      fakeRedis.status = 'reconnecting';
    }
    const subRedis = new FakePubSubSubscriber(broker);
    const dedup = new BoundedEventDeduplicator(10_000, 5 * 60_000, options?.now);
    const instanceId = `inst_${crypto.randomUUID()}`;
    const hasher = new Argon2idPasswordHasher({
      memoryCost: 4096,
      timeCost: 2,
      parallelism: 1,
      maxConcurrency: 2
    });

    let gatewayRef: AuthenticatedWebSocketGateway | null = null;

    const pubSubSigner = new WsPubSubSigner({
      tokenHashSecret: config.TOKEN_HASH_SECRET,
      tokenHashSecretPrevious: config.TOKEN_HASH_SECRET_PREVIOUS,
      instanceId,
      now: options?.now
    });

    const wsPubSubBus = new WsPubSubBus({
      publisher: fakeRedis,
      subscriber: subRedis,
      signer: pubSubSigner,
      logger: silentLogger,
      deduplicator: dedup,
      reconnectBaseMs: options?.reconnectBaseMs,
      reconnectMaxMs: options?.reconnectMaxMs,
      onControlEvent: (event) => {
        gatewayRef?.applySecurityRevocationEvent(event);
      },
      onBotEvent: (event) => {
        gatewayRef?.applyRemoteBotEvent(event);
      },
      onDegraded: (reason) => {
        gatewayRef?.setControlPlaneDegraded(true, reason);
      },
      onRecovered: async () => {
        if (gatewayRef) {
          await gatewayRef.handleControlPlaneRecovered();
        }
      },
      now: options?.now
    });

    const wsConnectionLeaseStore = new WsConnectionLeaseStore({
      redis: fakeRedis,
      config,
      logger: silentLogger,
      instanceId,
      recoveryBaseMs: options?.recoveryBaseMs,
      recoveryMaxMs: options?.recoveryMaxMs,
      onPeerReplicaExpired: () => {
        gatewayRef?.invalidateAllLocalLeases('peer_replica_heartbeat_expired');
      },
      onDegraded: (reason) => {
        gatewayRef?.setLeaseStoreDegraded(true, reason);
      },
      onRecovered: async () => {
        if (gatewayRef) {
          await gatewayRef.handleLeaseStoreRecovered();
        }
      },
      now: options?.now
    });

    const rateLimitStore = new FailClosedRedisRateLimitStore({
      redis: fakeRedis,
      logger: silentLogger
    });

    const wsTicketStore = new RedisWsTicketStore({
      redis: fakeRedis,
      tokenHashSecret: config.TOKEN_HASH_SECRET,
      tokenHashSecretPrevious: config.TOKEN_HASH_SECRET_PREVIOUS,
      ttlSeconds: config.WS_TICKET_TTL_SECONDS,
      logger: silentLogger,
      now: options?.now
    });

    const runtime = createApiRuntime({
      config,
      logger: silentLogger,
      checkDatabase: async () => ({ status: 'up', latencyMs: 1 }),
      checkRedis: async () => ({ status: 'up', latencyMs: 1 }),
      securityRedis: fakeRedis as unknown as never,
      authRepository: store,
      botsRepository: store,
      adminRepository: store,
      auditLogRepository: store,
      passwordHasher: hasher,
      phase2bRateLimitStore: rateLimitStore,
      wsTicketStore,
      wsPubSubBus,
      wsConnectionLeaseStore,
      requireWsControlPlane: true,
      requirePgListenerHealth: false,
      instanceId,
      now: options?.now
    });

    gatewayRef = runtime.wsGateway;

    const server = http.createServer(runtime.app);
    runtime.wsGateway!.attach(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));

    await wsPubSubBus.start();
    wsConnectionLeaseStore.startHeartbeat();

    serversToClose.push({
      server,
      wsGateway: runtime.wsGateway,
      cleanup: async () => {
        await wsConnectionLeaseStore.stop();
        await wsPubSubBus.stop();
      }
    });

    const port = (server.address() as AddressInfo).port;
    return {
      config,
      store,
      broker,
      fakeRedis,
      subRedis,
      dedup,
      hasher,
      wsPubSubBus,
      wsConnectionLeaseStore,
      wsGateway: runtime.wsGateway!,
      app: runtime.app,
      server,
      baseUrl: `http://127.0.0.1:${port}`,
      wsUrl: `ws://127.0.0.1:${port}${WS_ENDPOINT_PATH}`,
      async loginUser(username: string, password: string) {
        const res = await fetch(`http://127.0.0.1:${port}/api/v2/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
          body: JSON.stringify({ identifier: username, password })
        });
        expect(res.status).toBe(200);
        const body = (await res.json()) as {
          data: { accessToken: string; user: { id: string } };
        };
        return body.data;
      }
    };
  }

  it('configures dedicated subscriber connection with offline queue disabled, maxRetriesPerRequest=0, and no idle commandTimeout', async () => {
    const sub = createRedisSubscriberConnection({
      redisUrl: 'redis://localhost:6379',
      lazyConnect: true,
      connectTimeoutMs: 1500
    });
    expect(sub.options.enableOfflineQueue).toBe(false);
    expect(sub.options.maxRetriesPerRequest).toBe(0);
    expect(sub.options.connectTimeout).toBe(1500);
    expect(sub.options.commandTimeout).toBeUndefined();
    await sub.quit().catch(() => sub.disconnect());
  });

  it('enforces HMAC-SHA-256 signing, key rotation, skew bounds, strict schemas, size caps, and secret stripping on WsPubSubBus', () => {
    let nowMs = Date.parse('2026-12-09T10:00:00.000Z');
    const clock = () => new Date(nowMs);

    const oldSigner = new WsPubSubSigner({
      tokenHashSecret: HASH_SECRET_V1,
      instanceId: 'replica-old',
      now: clock
    });
    const rotatedVerifier = new WsPubSubSigner({
      tokenHashSecret: HASH_SECRET_V2,
      tokenHashSecretPrevious: HASH_SECRET_V1,
      instanceId: 'replica-new',
      now: clock
    });
    const unrelatedVerifier = new WsPubSubSigner({
      tokenHashSecret: HASH_SECRET_V2,
      instanceId: 'replica-wrong',
      now: clock
    });

    const controlMsg = oldSigner.signControl({
      type: 'session_revoked',
      userId: 'user-1',
      sessionId: 'sess-1',
      reason: 'user_logout'
    });
    expect(rotatedVerifier.verifyControl(JSON.stringify(controlMsg))).toMatchObject({ ok: true });
    expect(unrelatedVerifier.verifyControl(JSON.stringify(controlMsg))).toEqual({
      ok: false,
      reason: 'invalid_signature'
    });

    // Tampered payload rejected
    const tampered = { ...controlMsg, sessionId: 'sess-2' };
    expect(rotatedVerifier.verifyControl(JSON.stringify(tampered))).toEqual({
      ok: false,
      reason: 'invalid_signature'
    });

    // Strict extra property rejected
    const extraField = { ...controlMsg, role: 'full_owner' };
    expect(rotatedVerifier.verifyControl(JSON.stringify(extraField))).toEqual({
      ok: false,
      reason: 'schema_rejected'
    });

    // Clock skew > 60s rejected
    nowMs += 65_000;
    expect(rotatedVerifier.verifyControl(JSON.stringify(controlMsg))).toEqual({
      ok: false,
      reason: 'clock_skew_exceeded'
    });
    nowMs -= 65_000;

    // Bot event strips secret-bearing keys & inline JWTs before HMAC verification
    const botEvt = oldSigner.signBotEvent({
      botId: crypto.randomUUID(),
      eventType: 'status_changed',
      payload: {
        status: 'connected',
        accessToken: 'super-secret-leak',
        private_key: '-----BEGIN KEY-----',
        nested: { note: 'Bearer eyJhbGciOi.secret.token' }
      }
    });
    expect(botEvt.payload).not.toHaveProperty('accessToken');
    expect(botEvt.payload).not.toHaveProperty('private_key');
    expect(JSON.stringify(botEvt)).not.toContain('super-secret-leak');
    expect(rotatedVerifier.verifyBotEvent(JSON.stringify(botEvt))).toMatchObject({ ok: true });

    // Oversized message rejected
    expect(rotatedVerifier.verifyBotEvent('x'.repeat(9000))).toEqual({
      ok: false,
      reason: 'payload_too_large'
    });
  });

  it('propagates bot events and control revocations across two replicas and deduplicates shared Redis+PG eventIds', async () => {
    const broker = new InMemoryPubSubBroker();
    const redisA = new FakeSecurityRedis({ broker });
    const subA = new FakePubSubSubscriber(broker);
    const subB = new FakePubSubSubscriber(broker);
    const dedupB = new BoundedEventDeduplicator(1000, 60_000);

    const receivedControlB: string[] = [];
    const receivedEventsB: string[] = [];
    const receivedEventsA: string[] = [];

    const busA = new WsPubSubBus({
      publisher: redisA,
      subscriber: subA,
      signer: new WsPubSubSigner({ tokenHashSecret: HASH_SECRET_V1, instanceId: 'replica-a' }),
      logger: silentLogger,
      onControlEvent: () => undefined,
      onBotEvent: (ev) => {
        receivedEventsA.push(ev.eventId);
      }
    });
    const busB = new WsPubSubBus({
      publisher: redisA,
      subscriber: subB,
      signer: new WsPubSubSigner({ tokenHashSecret: HASH_SECRET_V1, instanceId: 'replica-b' }),
      logger: silentLogger,
      deduplicator: dedupB,
      onControlEvent: (ev) => {
        receivedControlB.push(`${ev.type}:${ev.eventId}`);
      },
      onBotEvent: (ev) => {
        receivedEventsB.push(ev.eventId);
      }
    });

    await busA.start();
    await busB.start();
    expect(subB.subscribeCalls[0]).toEqual([WS_CONTROL_CHANNEL, WS_EVENTS_CHANNEL]);

    const evt = await busA.publishBotEvent({
      botId: crypto.randomUUID(),
      eventType: 'status_changed',
      payload: { status: 'online' }
    });
    expect(receivedEventsB).toEqual([evt.eventId]);
    expect(receivedEventsA).toEqual([]); // self-echo suppressed

    // Shared deduplication between PgRevocationListener & WsPubSubBus on Replica B:
    const pgSigner = new PgRevocationSigner({
      tokenHashSecret: HASH_SECRET_V1,
      instanceId: 'replica-a'
    });
    const fakePgClient = new FakePgListenerClient();
    const invalidatedReasons: string[] = [];
    const pgListenerB = new PgRevocationListener({
      connectionString: 'postgres://localhost/test',
      signer: pgSigner,
      logger: silentLogger,
      deduplicator: dedupB,
      clientFactory: () => fakePgClient,
      onEvent: (ev) => {
        receivedControlB.push(`${ev.type}:${ev.eventId}`);
      },
      onInvalidateLocalLeases: (reason) => {
        invalidatedReasons.push(reason);
      }
    });
    await pgListenerB.start();

    // First arrives via PostgreSQL LISTEN/NOTIFY with a valid HMAC signature
    const pgSigned = pgSigner.sign({
      type: 'session_revoked',
      userId: 'u-1',
      sessionId: 's-1',
      reason: 'logout'
    });
    const msg: PgNotificationMessage = {
      channel: PG_SECURITY_REVOCATIONS_CHANNEL,
      payload: JSON.stringify(pgSigned)
    };
    fakePgClient.emit('notification', msg);
    expect(receivedControlB).toEqual([`session_revoked:${pgSigned.eventId}`]);

    // Same eventId arriving via Redis Pub/Sub passes HMAC verification and is suppressed by shared dedupB
    await busA.publishControl(
      {
        type: 'session_revoked',
        userId: 'u-1',
        sessionId: 's-1',
        reason: 'logout'
      },
      { eventId: pgSigned.eventId }
    );
    expect(receivedControlB).toEqual([`session_revoked:${pgSigned.eventId}`]);

    // Disconnect PG client -> triggers explicit onInvalidateLocalLeases hook
    fakePgClient.emit('error', new Error('pg connection reset'));
    expect(invalidatedReasons.some((r) => r.startsWith('pg_listener:'))).toBe(true);

    await pgListenerB.stop();
    await busA.stop();
    await busB.stop();
  });

  it('closes active sockets with 4503 and rejects upgrades with 503 on Redis Pub/Sub drop, gating recovery on SUBSCRIBE ack and PG sweep', async () => {
    const h = await startHarness();
    const pw = 'Step4PubSubGate#2026';
    const pwHash = await h.hasher.hash(pw);
    const cust = await h.store.seedUser({
      name: 'Customer',
      username: 's4_pubsub_cust',
      email: 's4pubsub@haxtanx.test',
      passwordHash: pwHash,
      roles: [SYSTEM_ROLES.CUSTOMER]
    });
    const bot = await h.store.createBot({
      ownerUserId: cust.id,
      actorUserId: cust.id,
      name: 'PubSub Bot',
      isAdminAction: false
    });
    const auth = await h.loginUser('s4_pubsub_cust', pw);
    const conn = await connectWs(h.wsUrl, {
      headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` },
      protocols: [WS_SUBPROTOCOL]
    });
    expect(conn.ws.protocol).toBe(WS_SUBPROTOCOL);
    expect((await conn.nextMessage()).type).toBe('connected');
    conn.ws.send(JSON.stringify({ type: 'subscribe', channel: 'bot', botId: bot.id }));
    expect((await conn.nextMessage()).type).toBe('subscribed');

    // Simulate Redis Pub/Sub subscriber drop -> immediate 4503 close and 503 on upgrade
    h.subRedis.simulateDrop('error', 'ECONNRESET subscriber');
    const closeEvt = await conn.waitForClose();
    expect(closeEvt.code).toBe(WS_CLOSE_CODE_CONTROL_PLANE_UNAVAILABLE);
    expect(closeEvt.reason).toBe('CONTROL_PLANE_UNAVAILABLE');
    expect(h.wsGateway.isControlPlaneDegraded()).toBe(true);

    await expect(
      connectWs(h.wsUrl, {
        headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
      })
    ).rejects.toMatchObject({ statusCode: 503 });

    // Without SUBSCRIBE ack, recovery MUST fail closed even if subscriber socket status looks ready
    h.subRedis.status = 'ready';
    await expect(h.wsGateway.handleControlPlaneRecovered()).rejects.toThrow(/SUBSCRIBE/i);
    expect(h.wsGateway.isControlPlaneDegraded()).toBe(true);

    await h.wsPubSubBus.stop();
    // Restart fresh bus & verify upgrades work once SUBSCRIBE ack completes
    h.subRedis.status = 'wait';
    await h.wsPubSubBus.start();
    const conn2 = await connectWs(h.wsUrl, {
      headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
    });
    expect((await conn2.nextMessage()).type).toBe('connected');
    conn2.ws.close();
  });

  it('requires SUBSCRIBE ack BEFORE clearing control-plane degradation on recovery', async () => {
    const h = await startHarness();
    // Force degraded with active subscribe missing
    h.subRedis.simulateDrop('end');
    h.subRedis.failSubscribeWith = new Error('SUBSCRIBE denied');
    await expect(h.wsGateway.handleControlPlaneRecovered()).rejects.toThrow(/SUBSCRIBE/i);
    expect(h.wsGateway.isControlPlaneDegraded()).toBe(true);
  });

  it('enforces distributed Redis ZSET {ws-leases} caps, never recreates expired leases on renew, invalidates local caches on peer expiry, and fails closed 503 on Redis error', async () => {
    let nowMs = Date.parse('2026-12-09T12:00:00.000Z');
    const clock = () => new Date(nowMs);
    const config = makeConfig({
      WS_MAX_CONNECTIONS_PER_USER: '2',
      WS_MAX_CONNECTIONS_PER_IP: '3',
      WS_MAX_TOTAL_CONNECTIONS: '10',
      WS_CONNECTION_LEASE_TTL_SECONDS: '30',
      WS_CONNECTION_LEASE_RENEW_INTERVAL_SECONDS: '10',
      WS_REPLICA_HEARTBEAT_INTERVAL_SECONDS: '3',
      WS_REPLICA_HEARTBEAT_TTL_SECONDS: '10'
    });
    const fakeRedis = new FakeSecurityRedis({ now: clock });
    const expiredPeersHook: string[][] = [];
    const degradedReasons: string[] = [];

    const leaseStore = new WsConnectionLeaseStore({
      redis: fakeRedis,
      config,
      logger: silentLogger,
      instanceId: 'replica-1',
      onPeerReplicaExpired: (peers) => expiredPeersHook.push(peers),
      onDegraded: (reason) => degradedReasons.push(reason),
      now: clock
    });

    const a1 = await leaseStore.acquireLease({
      connectionId: 'c1',
      userId: 'user-a',
      ipAddress: '::ffff:198.51.100.10'
    });
    const a2 = await leaseStore.acquireLease({
      connectionId: 'c2',
      userId: 'user-a',
      ipAddress: '198.51.100.10'
    });
    const a3 = await leaseStore.acquireLease({
      connectionId: 'c3',
      userId: 'user-a',
      ipAddress: '198.51.100.10'
    });

    expect(a1.outcome).toBe('acquired');
    expect(a2.outcome).toBe('acquired');
    expect(a3).toMatchObject({
      outcome: 'rejected',
      statusCode: 429,
      code: 'WS_USER_CONNECTION_LIMIT'
    });

    // IPv4-mapped ::ffff: and raw IPv4 share the same hash-tagged IP ZSET bucket; 3rd IP conn hits IP cap (max=3)
    const b1 = await leaseStore.acquireLease({
      connectionId: 'c4',
      userId: 'user-b',
      ipAddress: '198.51.100.10'
    });
    expect(b1.outcome).toBe('acquired');
    const c1 = await leaseStore.acquireLease({
      connectionId: 'c5',
      userId: 'user-c',
      ipAddress: '198.51.100.10'
    });
    expect(c1).toMatchObject({
      outcome: 'rejected',
      statusCode: 429,
      code: 'WS_IP_CONNECTION_LIMIT'
    });

    // Verify all keys use `{ws-leases}` hash tag
    for (const k of fakeRedis.zsets.keys()) {
      expect(k.startsWith(`${WS_LEASE_KEY_PREFIX}:`)).toBe(true);
      expect(k).toContain('{ws-leases}');
    }

    // Renewal within TTL succeeds; advance past TTL -> renew returns 'expired' and NEVER recreates!
    if (a1.outcome !== 'acquired') throw new Error('expected lease');
    const renewed = await leaseStore.renewLease(a1.lease);
    expect(renewed.outcome).toBe('renewed');

    nowMs += 31_000;
    const expiredRenew = await leaseStore.renewLease(a1.lease);
    expect(expiredRenew).toEqual({ outcome: 'expired' });
    // Still absent from global ZSET
    expect(fakeRedis.zsets.get(`${WS_LEASE_KEY_PREFIX}:global`)?.has(a1.lease.leaseMember)).toBe(false);

    // Idempotent release works cleanly
    await leaseStore.releaseLease(a1.lease);
    await leaseStore.releaseLease(a1.lease);

    // Peer replica heartbeat monitoring: register replica-2 at nowMs + 5000, advance past expiry, run beat -> detects peer expiry!
    const replicasKey = `${WS_LEASE_KEY_PREFIX}:replicas`;
    fakeRedis.zsets.set(replicasKey, new Map([['replica-2', nowMs + 5000]]));
    await leaseStore.checkReplicaHeartbeatsOnce();
    expect(expiredPeersHook).toHaveLength(0);

    nowMs += 6000;
    const hbResult = await leaseStore.checkReplicaHeartbeatsOnce();
    expect(hbResult.expiredPeers).toContain('replica-2');
    expect(expiredPeersHook).toEqual([['replica-2']]);

    // Redis outage -> acquire fails closed with 503, renew returns unavailable
    fakeRedis.failWithError = new Error('ECONNREFUSED');
    const downAcquire = await leaseStore.acquireLease({
      connectionId: 'c-down',
      userId: 'user-d',
      ipAddress: '203.0.113.5'
    });
    expect(downAcquire).toMatchObject({
      outcome: 'rejected',
      statusCode: 503,
      code: 'WS_CONTROL_PLANE_UNAVAILABLE'
    });
    const downRenew = await leaseStore.renewLease(a1.lease);
    expect(downRenew.outcome).toBe('unavailable');
    await leaseStore.stop();
  });

  it('closes WebSocket connection with 4503 LEASE_EXPIRED when Redis lease expires before renewal', async () => {
    let nowMs = Date.parse('2026-12-09T12:00:00.000Z');
    const h = await startHarness({
      now: () => new Date(nowMs),
      configOverrides: {
        WS_CONNECTION_LEASE_TTL_SECONDS: '20',
        WS_CONNECTION_LEASE_RENEW_INTERVAL_SECONDS: '5'
      }
    });

    const pw = 'Step4LeaseExpire#2026';
    const pwHash = await h.hasher.hash(pw);
    await h.store.seedUser({
      name: 'Lease User',
      username: 's4_lease_user',
      email: 's4lease@haxtanx.test',
      passwordHash: pwHash,
      roles: [SYSTEM_ROLES.CUSTOMER]
    });

    const auth = await h.loginUser('s4_lease_user', pw);
    const conn = await connectWs(h.wsUrl, {
      headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
    });
    expect((await conn.nextMessage()).type).toBe('connected');

    // Expire lease in Redis beyond TTL, then run renewal cycle
    nowMs += 25_000;
    await (h.wsGateway as unknown as { renewActiveLeases(): Promise<void> }).renewActiveLeases();

    const closeEvt = await conn.waitForClose();
    expect(closeEvt.code).toBe(WS_CLOSE_CODE_CONTROL_PLANE_UNAVAILABLE);
    expect(closeEvt.reason).toBe('LEASE_EXPIRED');
  });

  it('enforces admin:bots 0s synchronous PG check and bounded bot:* auth lease with immediate invalidation on PG drop', async () => {
    let nowMs = Date.parse('2026-12-09T13:00:00.000Z');
    const h = await startHarness({
      now: () => new Date(nowMs),
      configOverrides: {
        WS_AUTH_LEASE_TTL_SECONDS: '10',
        WS_ADMIN_AUTH_LEASE_TTL_SECONDS: '0'
      }
    });

    const pw = 'Step4AuthLease#2026';
    const pwHash = await h.hasher.hash(pw);
    const cust = await h.store.seedUser({
      name: 'Customer',
      username: 's4_cust',
      email: 's4cust@haxtanx.test',
      passwordHash: pwHash,
      roles: [SYSTEM_ROLES.CUSTOMER]
    });
    const owner = await h.store.seedUser({
      name: 'Owner',
      username: 's4_owner',
      email: 's4owner@haxtanx.test',
      passwordHash: pwHash,
      roles: [SYSTEM_ROLES.CUSTOMER, SYSTEM_ROLES.FULL_OWNER]
    });
    const bot = await h.store.createBot({
      ownerUserId: cust.id,
      actorUserId: cust.id,
      name: 'Customer Bot',
      isAdminAction: false
    });

    const custAuth = await h.loginUser('s4_cust', pw);
    const ownerAuth = await h.loginUser('s4_owner', pw);

    const custConn = await connectWs(h.wsUrl, {
      headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${custAuth.accessToken}` }
    });
    await custConn.nextMessage();
    custConn.ws.send(JSON.stringify({ type: 'subscribe', channel: 'bot', botId: bot.id }));
    await custConn.nextMessage();

    const ownerConn = await connectWs(h.wsUrl, {
      headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${ownerAuth.accessToken}` }
    });
    await ownerConn.nextMessage();
    ownerConn.ws.send(JSON.stringify({ type: 'subscribe', channel: 'admin:bots' }));
    await ownerConn.nextMessage();

    h.store.verifySocketAuthorizationCalls = 0;

    // Publish event within bot:* lease window:
    // - Customer uses valid 10s lease -> 0 extra DB calls
    // - Owner subscribed to admin:bots (0s lease) -> 1 synchronous PG verify
    h.wsGateway.publishBotEvent({
      botId: bot.id,
      eventType: 'status_changed',
      payload: { status: 'connected' }
    });
    expect(await custConn.nextMessage()).toMatchObject({ channel: 'bot', eventType: 'status_changed' });
    expect(await ownerConn.nextMessage()).toMatchObject({
      channel: 'admin:bots',
      eventType: 'status_changed'
    });
    expect(h.store.verifySocketAuthorizationCalls).toBe(1);

    // Demote Full Owner silently in DB (without calling revokeFullOwner HTTP yet!) -> admin:bots 0s sync check evicts immediately with 4401 ROLE_REVOKED and NEVER delivers event!
    owner.roles = [SYSTEM_ROLES.CUSTOMER];
    h.wsGateway.publishBotEvent({
      botId: bot.id,
      eventType: 'qr_code',
      payload: { step: 2 }
    });
    expect(await custConn.nextMessage()).toMatchObject({ channel: 'bot', eventType: 'qr_code' });
    const ownerClose = await ownerConn.waitForClose();
    expect(ownerClose.code).toBe(WS_CLOSE_CODE_UNAUTHORIZED);
    expect(ownerClose.reason).toBe('ROLE_REVOKED');
    expect(ownerConn.messages).toHaveLength(0);

    // Advance past 10s bot:* lease -> next event triggers PG verification
    h.store.verifySocketAuthorizationCalls = 0;
    nowMs += 11_000;
    h.wsGateway.publishBotEvent({
      botId: bot.id,
      eventType: 'ping_ack',
      payload: { ok: true }
    });
    expect(await custConn.nextMessage()).toMatchObject({ channel: 'bot', eventType: 'ping_ack' });
    expect(h.store.verifySocketAuthorizationCalls).toBe(1);

    // Invalidate local leases explicitly (simulating PG listener drop -> recover cycle) -> immediately triggers re-check even within 1s
    h.store.verifySocketAuthorizationCalls = 0;
    h.wsGateway.invalidateAllLocalLeases('pg_drop');
    h.wsGateway.publishBotEvent({
      botId: bot.id,
      eventType: 'after_invalidation',
      payload: { ok: true }
    });
    expect(await custConn.nextMessage()).toMatchObject({
      channel: 'bot',
      eventType: 'after_invalidation'
    });
    expect(h.store.verifySocketAuthorizationCalls).toBe(1);

    custConn.ws.close();
  });

  it('coalesces concurrent revalidation checks per (userId, sessionId) and pauses delivery on DB error before 3-strike 1011 SERVER_ERROR', async () => {
    const h = await startHarness({
      configOverrides: {
        WS_REVALIDATION_CONCURRENCY: '4'
      }
    });
    const pw = 'Step4Coalesce#2026';
    const pwHash = await h.hasher.hash(pw);
    const cust = await h.store.seedUser({
      name: 'Multi Conn User',
      username: 's4_multi',
      email: 's4multi@haxtanx.test',
      passwordHash: pwHash,
      roles: [SYSTEM_ROLES.CUSTOMER]
    });
    const bot1 = await h.store.createBot({
      ownerUserId: cust.id,
      actorUserId: cust.id,
      name: 'Bot 1',
      isAdminAction: false
    });
    const bot2 = await h.store.createBot({
      ownerUserId: cust.id,
      actorUserId: cust.id,
      name: 'Bot 2',
      isAdminAction: false
    });
    const auth = await h.loginUser('s4_multi', pw);

    // Open 5 connections sharing 1 session, subscribed across bot1 and bot2
    const conns = [];
    for (let i = 0; i < 5; i += 1) {
      const c = await connectWs(h.wsUrl, {
        headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
      });
      await c.nextMessage();
      c.ws.send(
        JSON.stringify({
          type: 'subscribe',
          channel: 'bot',
          botId: i % 2 === 0 ? bot1.id : bot2.id
        })
      );
      await c.nextMessage();
      conns.push(c);
    }

    // Slow down DB slightly so all 4 workers enter runSessionVerificationCheck concurrently
    h.store.verifySocketDelayMs = 25;
    h.store.verifySocketAuthorizationCalls = 0;
    h.store.lastVerifySocketInputs = [];

    await h.wsGateway.revalidateAllConnections();

    // 5 sockets sharing 1 (userId, sessionId) coalesced into ONE DB call checking BOTH bots!
    expect(h.store.verifySocketAuthorizationCalls).toBe(1);
    expect(h.store.lastVerifySocketInputs[0]?.subscribedBotIds.sort()).toEqual(
      [bot1.id, bot2.id].sort()
    );
    h.store.verifySocketDelayMs = 0;

    // 1st DB error strike -> socket enters unverified_db_error (stays open, pauses delivery!)
    h.store.failVerifySocketWith = new Error('transient PG timeout');
    await expect(h.wsGateway.revalidateAllConnections()).rejects.toThrow(/revalidation sweep failed/i);
    expect(h.wsGateway.getActiveConnectionCount()).toBe(5);

    // Clear error on sweep #2 -> recovers and resumes delivery
    h.store.failVerifySocketWith = null;
    await h.wsGateway.revalidateAllConnections();
    h.wsGateway.publishBotEvent({
      botId: bot1.id,
      eventType: 'resumed_event',
      payload: { ok: true }
    });
    expect(await conns[0]!.nextMessage()).toMatchObject({ eventType: 'resumed_event' });

    // Now simulate 3 consecutive DB errors -> 3rd consecutive failure closes all sockets with 1011 SERVER_ERROR
    h.store.failVerifySocketWith = new Error('persistent DB down');
    await expect(h.wsGateway.revalidateAllConnections()).rejects.toThrow();
    expect(h.wsGateway.getActiveConnectionCount()).toBe(5);
    await expect(h.wsGateway.revalidateAllConnections()).rejects.toThrow();
    expect(h.wsGateway.getActiveConnectionCount()).toBe(5);
    await expect(h.wsGateway.revalidateAllConnections()).rejects.toThrow();
    expect(h.wsGateway.getActiveConnectionCount()).toBe(0);

    const closeEvt = await conns[0]!.waitForClose();
    expect(closeEvt.code).toBe(WS_CLOSE_CODE_SERVER_ERROR);
    expect(closeEvt.reason).toBe('SERVER_ERROR');
  });

  it('enforces bounded WS_AUTH_CHECK_TIMEOUT_MS on slow DB auth checks during upgrade', async () => {
    const h = await startHarness({
      configOverrides: {
        WS_AUTH_CHECK_TIMEOUT_MS: '500'
      }
    });
    const pw = 'Step4Timeout#2026';
    const pwHash = await h.hasher.hash(pw);
    await h.store.seedUser({
      name: 'Timeout User',
      username: 's4_timeout',
      email: 's4timeout@haxtanx.test',
      passwordHash: pwHash,
      roles: [SYSTEM_ROLES.CUSTOMER]
    });
    const auth = await h.loginUser('s4_timeout', pw);

    const origFind = h.store.findUserById.bind(h.store);
    h.store.findUserById = async (id: string) => {
      await new Promise((r) => setTimeout(r, 800));
      return origFind(id);
    };

    await expect(
      connectWs(h.wsUrl, {
        headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
      })
    ).rejects.toMatchObject({ statusCode: 503 });
  });

  it('enforces /ws/v2 upgrade IP rate limit BEFORE DB/audit with TRUST_PROXY hop resolution & ::ffff: normalization', async () => {
    // Verify resolveTrustedUpgradeIp directly first
    const spoofReq = {
      socket: { remoteAddress: '::ffff:198.51.100.77' },
      headers: { 'x-forwarded-for': '203.0.113.1, 203.0.113.2' }
    } as unknown as http.IncomingMessage;
    expect(resolveTrustedUpgradeIp(spoofReq, false)).toBe('198.51.100.77');
    expect(resolveTrustedUpgradeIp(spoofReq, 0)).toBe('198.51.100.77');
    expect(resolveTrustedUpgradeIp(spoofReq, 1)).toBe('203.0.113.2');
    expect(resolveTrustedUpgradeIp(spoofReq, 2)).toBe('203.0.113.1');

    const malformedXffReq = {
      socket: { remoteAddress: '10.0.0.1' },
      headers: { 'x-forwarded-for': '203.0.113.5, invalid-ip' }
    } as unknown as http.IncomingMessage;
    expect(resolveTrustedUpgradeIp(malformedXffReq, 2)).toBe('10.0.0.1');

    // End-to-end upgrade rate limit test with TRUST_PROXY=1
    const h = await startHarness({
      configOverrides: {
        TRUST_PROXY: '1',
        WS_UPGRADE_RATE_LIMIT_IP_MAX: '5',
        WS_UPGRADE_RATE_LIMIT_IP_WINDOW_SECONDS: '60'
      }
    });

    const beforeAuditCount = h.store.auditLogs.length;
    const beforeVerifyCount = h.store.verifySocketAuthorizationCalls;

    for (let i = 0; i < 5; i += 1) {
      await expect(
        connectWs(h.wsUrl, {
          headers: {
            Origin: TRUSTED_ORIGIN,
            'X-Forwarded-For': `1.2.3.${i}, 198.51.100.88`
          }
        })
      ).rejects.toMatchObject({ statusCode: 401 });
    }

    const auditsAfter5 = h.store.auditLogs.length;
    expect(auditsAfter5).toBe(beforeAuditCount + 5);

    // 6th upgrade with matching rightmost XFF IP (including spoofed left IP!) -> 429 BEFORE DB/audit
    await expect(
      connectWs(h.wsUrl, {
        headers: {
          Origin: TRUSTED_ORIGIN,
          'X-Forwarded-For': '9.9.9.9, ::ffff:198.51.100.88'
        }
      })
    ).rejects.toMatchObject({ statusCode: 429 });

    expect(h.store.auditLogs.length).toBe(auditsAfter5);
    expect(h.store.verifySocketAuthorizationCalls).toBe(beforeVerifyCount);

    // Redis down during upgrade rate limit -> fail closed 503 BEFORE DB/audit
    h.fakeRedis.failWithError = new Error('Redis down');
    await expect(
      connectWs(h.wsUrl, {
        headers: { Origin: TRUSTED_ORIGIN }
      })
    ).rejects.toMatchObject({ statusCode: 503 });
    expect(h.store.auditLogs.length).toBe(auditsAfter5);
  });

  it('closes connections with 1009 on >16KiB frame and 1008 on inbound frame flood', async () => {
    const h = await startHarness({
      configOverrides: {
        WS_FRAME_RATE_LIMIT_MAX: '5',
        WS_FRAME_RATE_LIMIT_WINDOW_SECONDS: '10'
      }
    });
    const pw = 'Step4FrameGuard#2026';
    const pwHash = await h.hasher.hash(pw);
    await h.store.seedUser({
      name: 'Frame User',
      username: 's4_frame',
      email: 's4frame@haxtanx.test',
      passwordHash: pwHash,
      roles: [SYSTEM_ROLES.CUSTOMER]
    });
    const auth = await h.loginUser('s4_frame', pw);

    // Frame rate limit (> 5 frames in 10s -> 1008 POLICY_VIOLATION)
    const connFlood = await connectWs(h.wsUrl, {
      headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
    });
    await connFlood.nextMessage();
    for (let i = 0; i < 6; i += 1) {
      connFlood.ws.send(JSON.stringify({ type: 'ping' }));
    }
    const floodClose = await connFlood.waitForClose();
    expect(floodClose.code).toBe(WS_CLOSE_CODE_POLICY_VIOLATION);
    expect(
      h.store.auditLogs.some((l) => l.action === 'ws.frame_rate_limit_exceeded')
    ).toBe(true);

    // Oversized frame > 16 KiB -> 1009 MESSAGE_TOO_BIG
    const connBig = await connectWs(h.wsUrl, {
      headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
    });
    await connBig.nextMessage();
    connBig.ws.send(JSON.stringify({ type: 'ping', pad: 'a'.repeat(17 * 1024) }));
    const bigClose = await connBig.waitForClose();
    expect(bigClose.code).toBe(WS_CLOSE_CODE_MESSAGE_TOO_BIG);
  });

  it('returns uniform BOT_NOT_FOUND for unauthorized cross-tenant WS bot subscribe while preserving audit log', async () => {
    const h = await startHarness();
    const pw = 'Step4Uniform404#2026';
    const pwHash = await h.hasher.hash(pw);
    const custA = await h.store.seedUser({
      name: 'Tenant A',
      username: 's4_tA',
      email: 's4ta@haxtanx.test',
      passwordHash: pwHash,
      roles: [SYSTEM_ROLES.CUSTOMER]
    });
    const custB = await h.store.seedUser({
      name: 'Tenant B',
      username: 's4_tB',
      email: 's4tb@haxtanx.test',
      passwordHash: pwHash,
      roles: [SYSTEM_ROLES.CUSTOMER]
    });
    const botB = await h.store.createBot({
      ownerUserId: custB.id,
      actorUserId: custB.id,
      name: 'Tenant B Private Bot',
      isAdminAction: false
    });
    const authA = await h.loginUser('s4_tA', pw);
    const connA = await connectWs(h.wsUrl, {
      headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${authA.accessToken}` }
    });
    await connA.nextMessage();

    // Nonexistent bot response
    connA.ws.send(
      JSON.stringify({ type: 'subscribe', channel: 'bot', botId: crypto.randomUUID() })
    );
    const missingErr = await connA.nextMessage();

    // Existing another-tenant bot response MUST be byte-for-byte identical
    connA.ws.send(JSON.stringify({ type: 'subscribe', channel: 'bot', botId: botB.id }));
    const crossErr = await connA.nextMessage();

    expect(crossErr).toEqual(missingErr);
    expect(crossErr).toEqual({
      type: 'error',
      code: 'BOT_NOT_FOUND',
      message: 'Bot not found'
    });
    expect(
      h.store.auditLogs.some(
        (l) =>
          l.action === 'ws.unauthorized_subscription_attempt' &&
          l.actorUserId === custA.id &&
          l.targetId === botB.id
      )
    ).toBe(true);

    connA.ws.close();
  });

  it('disconnects WS on logout and marks degraded_control_plane cleanly if Redis control publish fails', async () => {
    const h = await startHarness();
    const pw = 'Step4LogoutProp#2026';
    const pwHash = await h.hasher.hash(pw);
    await h.store.seedUser({
      name: 'Logout User',
      username: 's4_logout',
      email: 's4logout@haxtanx.test',
      passwordHash: pwHash,
      roles: [SYSTEM_ROLES.CUSTOMER]
    });
    const auth = await h.loginUser('s4_logout', pw);
    const conn = await connectWs(h.wsUrl, {
      headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
    });
    await conn.nextMessage();

    // Break Redis publisher before logout
    h.fakeRedis.status = 'reconnecting';
    const logoutRes = await fetch(`${h.baseUrl}/api/v2/auth/logout`, {
      method: 'POST',
      headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
    });
    expect(logoutRes.status).toBe(200);
    const body = (await logoutRes.json()) as {
      data: { loggedOut: boolean; realtimeRevocation?: string };
    };
    expect(body.data.loggedOut).toBe(true);
    expect(body.data.realtimeRevocation).toBe('degraded_control_plane');

    // Local socket STILL disconnected
    const closeEvt = await conn.waitForClose();
    expect([WS_CLOSE_CODE_UNAUTHORIZED, WS_CLOSE_CODE_CONTROL_PLANE_UNAVAILABLE]).toContain(
      closeEvt.code
    );
    expect(
      h.store.auditLogs.some((l) => l.action === 'auth.logout_realtime_revocation_degraded')
    ).toBe(true);
  });

  it('F-S4-01: aborts Pub/Sub recovery cleanly when subscriber drops mid-sweep and enforces a fresh sweep on next reconnect', async () => {
    const h = await startHarness({ reconnectBaseMs: 30, reconnectMaxMs: 60 });
    const pw = 'Step4RacePubSub#2026';
    const pwHash = await h.hasher.hash(pw);
    await h.store.seedUser({
      name: 'Race PubSub',
      username: 's4_race_pubsub',
      email: 's4racepubsub@haxtanx.test',
      passwordHash: pwHash,
      roles: [SYSTEM_ROLES.CUSTOMER]
    });
    const auth = await h.loginUser('s4_race_pubsub', pw);
    const conn = await connectWs(h.wsUrl, {
      headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
    });
    expect((await conn.nextMessage()).type).toBe('connected');

    // Intercept revalidation sweep so recovery pauses mid-await
    let releaseFirstSweep!: () => void;
    let sweepCount = 0;
    const origRevalidate = h.wsGateway.revalidateAllConnections.bind(h.wsGateway);
    h.wsGateway.revalidateAllConnections = async (opts) => {
      sweepCount += 1;
      if (sweepCount === 1) {
        await new Promise<void>((resolve) => {
          releaseFirstSweep = resolve;
        });
      }
      return origRevalidate(opts);
    };

    // Trigger subscriber drop -> reconnect starts when status turns ready
    h.subRedis.simulateDrop('end');
    h.subRedis.status = 'ready';
    await conn.waitForClose();

    // Wait for attempt #1 to subscribe & enter first PG sweep
    await vi.waitFor(() => {
      expect(sweepCount).toBe(1);
    });

    // Drop subscriber AGAIN while attempt #1's sweep is suspended
    h.subRedis.simulateDrop('error', 'mid-sweep subscriber drop');
    releaseFirstSweep();

    // Wait briefly for attempt #1 to abort and stay degraded without clearing state
    await new Promise((r) => setTimeout(r, 20));
    expect(h.wsPubSubBus.isHealthy()).toBe(false);
    expect(h.wsGateway.isControlPlaneDegraded()).toBe(true);

    // Next clean reconnect MUST run sweep #2 before allowing upgrades
    h.subRedis.status = 'ready';
    await vi.waitFor(() => {
      expect(sweepCount).toBeGreaterThanOrEqual(2);
      expect(h.wsPubSubBus.isHealthy()).toBe(true);
      expect(h.wsGateway.isControlPlaneDegraded()).toBe(false);
    });

    const recoveredConn = await connectWs(h.wsUrl, {
      headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
    });
    expect((await recoveredConn.nextMessage()).type).toBe('connected');
    recoveredConn.ws.close();
  });

  it('F-S4-02a: recovers WsPubSubBus and gateway automatically after independent securityRedis publish outage without subscriber disconnect', async () => {
    const h = await startHarness({
      reconnectBaseMs: 30,
      reconnectMaxMs: 60,
      recoveryBaseMs: 30,
      recoveryMaxMs: 60
    });
    const pw = 'Step4PubOutage#2026';
    const pwHash = await h.hasher.hash(pw);
    const user = await h.store.seedUser({
      name: 'Publish Recovery',
      username: 's4_pub_rec',
      email: 's4pubrec@haxtanx.test',
      passwordHash: pwHash,
      roles: [SYSTEM_ROLES.CUSTOMER]
    });
    const auth = await h.loginUser('s4_pub_rec', pw);
    const conn = await connectWs(h.wsUrl, {
      headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
    });
    expect((await conn.nextMessage()).type).toBe('connected');

    // Break ONLY securityRedis (publisher) while keeping wsSubRedis subscribed
    h.fakeRedis.status = 'reconnecting';
    await expect(
      h.wsPubSubBus.publishControl({
        type: 'session_revoked',
        userId: user.id,
        sessionId: 'sess-missing',
        reason: 'admin_revoke'
      })
    ).rejects.toMatchObject({ statusCode: 503 });

    expect(h.wsPubSubBus.isControlSubscribed()).toBe(true);
    expect(h.wsPubSubBus.isHealthy()).toBe(false);
    expect(h.wsGateway.isControlPlaneDegraded()).toBe(true);
    expect((await conn.waitForClose()).code).toBe(WS_CLOSE_CODE_CONTROL_PLANE_UNAVAILABLE);

    // Verify /ws/v2 rejects fail closed while securityRedis is down
    await expect(
      connectWs(h.wsUrl, {
        headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
      })
    ).rejects.toMatchObject({ statusCode: 503 });

    // Restore securityRedis -> bounded probe checks ping(), runs PG sweep, and restores service
    const pingBefore = h.fakeRedis.pingCalls;
    const sweepSpy = vi.spyOn(h.wsGateway, 'revalidateAllConnections');
    h.fakeRedis.status = 'ready';

    await vi.waitFor(() => {
      expect(h.wsPubSubBus.isHealthy()).toBe(true);
      expect(h.wsGateway.isControlPlaneDegraded()).toBe(false);
    });
    expect(h.fakeRedis.pingCalls).toBeGreaterThan(pingBefore);
    expect(sweepSpy).toHaveBeenCalledWith({ requireFreshSweep: true });

    const recoveredConn = await connectWs(h.wsUrl, {
      headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
    });
    expect((await recoveredConn.nextMessage()).type).toBe('connected');
    recoveredConn.ws.close();
  });

  it('F-S4-02b & F-S4-02c: recovers lease store independently after renewal/heartbeat failure, isolates PubSub recovery, and serializes overlapping probes', async () => {
    const h = await startHarness({
      reconnectBaseMs: 30,
      reconnectMaxMs: 60,
      recoveryBaseMs: 35,
      recoveryMaxMs: 70
    });
    const pw = 'Step4LeaseRec#2026';
    const pwHash = await h.hasher.hash(pw);
    await h.store.seedUser({
      name: 'Lease Recovery',
      username: 's4_lease_rec',
      email: 's4leaserec@haxtanx.test',
      passwordHash: pwHash,
      roles: [SYSTEM_ROLES.CUSTOMER]
    });
    const auth = await h.loginUser('s4_lease_rec', pw);
    const conn = await connectWs(h.wsUrl, {
      headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
    });
    expect((await conn.nextMessage()).type).toBe('connected');

    // Break eval (lease renewal + heartbeat) while subscriber/pubsub has NOT failed via publish yet
    h.fakeRedis.failEvalWith = new Error('transient script failure');
    await (h.wsGateway as unknown as { renewActiveLeases(): Promise<void> }).renewActiveLeases();

    expect((await conn.waitForClose()).code).toBe(WS_CLOSE_CODE_CONTROL_PLANE_UNAVAILABLE);
    expect(h.wsGateway.isLeaseStoreDegraded()).toBe(true);
    expect(h.wsGateway.isControlPlaneDegraded()).toBe(true);

    // Concurrent Pub/Sub recovery CANNOT falsely clear active leaseStoreDegraded state
    await h.wsGateway.handleControlPlaneRecovered();
    expect(h.wsGateway.isLeaseStoreDegraded()).toBe(true);
    expect(h.wsGateway.isControlPlaneDegraded()).toBe(true);

    // Overlapping checkReplicaHeartbeatsOnce calls coalesce cleanly onto a single eval invocation
    h.fakeRedis.failEvalWith = null;
    h.fakeRedis.delayMs = 20;
    const evalSpy = vi.spyOn(h.fakeRedis, 'eval');
    const sweepSpy = vi.spyOn(h.wsGateway, 'revalidateAllConnections');

    await Promise.all([
      h.wsConnectionLeaseStore.checkReplicaHeartbeatsOnce(),
      h.wsConnectionLeaseStore.checkReplicaHeartbeatsOnce(),
      h.wsConnectionLeaseStore.checkReplicaHeartbeatsOnce()
    ]);
    h.fakeRedis.delayMs = 0;

    expect(evalSpy).toHaveBeenCalledTimes(1);
    expect(sweepSpy).toHaveBeenCalledWith({ requireFreshSweep: true });
    expect(h.wsConnectionLeaseStore.isHealthy()).toBe(true);
    expect(h.wsGateway.isLeaseStoreDegraded()).toBe(false);
    expect(h.wsGateway.isControlPlaneDegraded()).toBe(false);

    const conn2 = await connectWs(h.wsUrl, {
      headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
    });
    expect((await conn2.nextMessage()).type).toBe('connected');
    conn2.ws.close();
  });

  it('F-S4-03: prevents PgRevocationListener drop mid-recovery from calling onReady or clearing gateway pgListenerDegraded', async () => {
    const h = await startHarness();
    const pw = 'Step4PgRace#2026';
    const pwHash = await h.hasher.hash(pw);
    await h.store.seedUser({
      name: 'PG Race User',
      username: 's4_pgrace',
      email: 's4pgrace@haxtanx.test',
      passwordHash: pwHash,
      roles: [SYSTEM_ROLES.CUSTOMER]
    });
    const auth = await h.loginUser('s4_pgrace', pw);

    const clients: FakePgListenerClient[] = [];
    let releaseFirstSweep!: () => void;
    let sweepCall = 0;
    let readyCalls = 0;

    const pgSigner = new PgRevocationSigner({
      tokenHashSecret: HASH_SECRET_V1,
      instanceId: 'pg-race-inst'
    });
    const listener = new PgRevocationListener({
      connectionString: 'postgresql://localhost/test',
      signer: pgSigner,
      logger: silentLogger,
      reconnectBaseMs: 30,
      reconnectMaxMs: 60,
      clientFactory: () => {
        const c = new FakePgListenerClient();
        clients.push(c);
        return c;
      },
      onEvent: (ev) => {
        h.wsGateway.applySecurityRevocationEvent(ev);
      },
      onInvalidateLocalLeases: (reason) => {
        h.wsGateway.invalidateAllLocalLeases(reason);
      },
      onDegraded: () => {
        h.wsGateway.setPgListenerDegraded(true);
      },
      onRecovered: async () => {
        sweepCall += 1;
        if (sweepCall === 1) {
          await new Promise<void>((resolve) => {
            releaseFirstSweep = resolve;
          });
        }
        await h.wsGateway.revalidateAllConnections({ requireFreshSweep: true });
      },
      onReady: () => {
        readyCalls += 1;
        h.wsGateway.setPgListenerDegraded(false);
      }
    });

    h.wsGateway.setPgListenerHealthCheck(() => listener.isHealthy());
    h.wsGateway.setPgListenerDegraded(true);

    const startPromise = listener.start();
    await vi.waitFor(() => {
      expect(sweepCall).toBe(1);
    });

    // Drop PG listener socket mid-sweep!
    clients[0]!.emit('error', new Error('PG socket drop mid-sweep'));
    releaseFirstSweep();
    await startPromise;

    // Attempt #1 must NOT mark listener or gateway healthy
    expect(readyCalls).toBe(0);
    expect(listener.isHealthy()).toBe(false);
    expect(h.wsGateway.isPgListenerDegraded()).toBe(true);
    expect(h.wsGateway.isControlPlaneDegraded()).toBe(true);

    await expect(
      connectWs(h.wsUrl, {
        headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
      })
    ).rejects.toMatchObject({ statusCode: 503 });

    // Next clean reconnect invokes onReady and unblocks upgrades
    await vi.waitFor(() => {
      expect(readyCalls).toBe(1);
      expect(listener.isHealthy()).toBe(true);
      expect(h.wsGateway.isPgListenerDegraded()).toBe(false);
      expect(h.wsGateway.isControlPlaneDegraded()).toBe(false);
    });

    const okConn = await connectWs(h.wsUrl, {
      headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
    });
    expect((await okConn.nextMessage()).type).toBe('connected');
    okConn.ws.close();
    await listener.stop();
  });

  it('F-S4-04: handles async socket error events emitted during WsPubSubBus.stop() and PgRevocationListener.stop() without throwing', async () => {
    const broker = new InMemoryPubSubBroker();
    const pub = new FakeSecurityRedis({ broker });
    const sub = new FakePubSubSubscriber(broker);
    const signer = new WsPubSubSigner({ tokenHashSecret: HASH_SECRET_V1, instanceId: 'stop-err' });
    const degradedReasons: string[] = [];

    // Emit 'error' asynchronously during unsubscribe/quit before shutdown settles
    sub.unsubscribe = async () => {
      sub.emit('error', new Error('async socket error during unsubscribe'));
      return 2;
    };
    sub.quit = async () => {
      sub.emit('error', new Error('async socket error during quit'));
      sub.status = 'end';
      return 'OK';
    };

    const bus = new WsPubSubBus({
      publisher: pub,
      subscriber: sub,
      signer,
      logger: silentLogger,
      onControlEvent: () => undefined,
      onBotEvent: () => undefined,
      onDegraded: (r) => {
        degradedReasons.push(r);
      }
    });
    await bus.start();
    await expect(bus.stop()).resolves.toBeUndefined();
    expect(degradedReasons).toEqual([]);
    expect(sub.listenerCount('error')).toBe(0);

    const pgClient = new FakePgListenerClient();
    pgClient.end = async () => {
      pgClient.emit('error', new Error('async PG socket error during end()'));
      pgClient.closed = true;
    };
    const pgSigner = new PgRevocationSigner({
      tokenHashSecret: HASH_SECRET_V1,
      instanceId: 'pg-stop-err'
    });
    const pgDegraded: string[] = [];
    const pgListener = new PgRevocationListener({
      connectionString: 'postgresql://localhost/test',
      signer: pgSigner,
      logger: silentLogger,
      clientFactory: () => pgClient,
      onEvent: () => undefined,
      onDegraded: (r) => {
        pgDegraded.push(r);
      }
    });
    await pgListener.start();
    pgDegraded.length = 0; // ignore initial_startup
    await expect(pgListener.stop()).resolves.toBeUndefined();
    expect(pgDegraded).toEqual([]);
    expect(pgClient.listenerCount('error')).toBe(0);
  });

  it('F-S4-05: rejects upgrade fail-closed 503 and immediately releases acquired lease when control plane degrades mid-handshake', async () => {
    const h = await startHarness();
    const pw = 'Step4Toctou#2026';
    const pwHash = await h.hasher.hash(pw);
    await h.store.seedUser({
      name: 'TOCTOU User',
      username: 's4_toctou',
      email: 's4toctou@haxtanx.test',
      passwordHash: pwHash,
      roles: [SYSTEM_ROLES.CUSTOMER]
    });
    const auth = await h.loginUser('s4_toctou', pw);

    // Degrade WsPubSubBus INSIDE acquireLease so control plane looks healthy at entry
    // and flips degraded immediately before wss.handleUpgrade runs!
    const origAcquire = h.wsConnectionLeaseStore.acquireLease.bind(h.wsConnectionLeaseStore);
    const releaseSpy = vi.spyOn(h.wsConnectionLeaseStore, 'releaseLease');
    h.wsConnectionLeaseStore.acquireLease = async (input) => {
      const result = await origAcquire(input);
      h.subRedis.simulateDrop('error', 'drop right after lease acquire');
      return result;
    };

    await expect(
      connectWs(h.wsUrl, {
        headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
      })
    ).rejects.toMatchObject({ statusCode: 503 });

    expect(releaseSpy).toHaveBeenCalledTimes(1);
    expect(h.fakeRedis.zsets.get(`${WS_LEASE_KEY_PREFIX}:global`)?.size ?? 0).toBe(0);
    expect(h.wsGateway.getActiveConnectionCount()).toBe(0);
  });

  it('C-S4-01: enforces exact user, IP, and global connection lease caps under concurrent Promise.all bursts', async () => {
    const config = makeConfig({
      WS_MAX_CONNECTIONS_PER_USER: '3',
      WS_MAX_CONNECTIONS_PER_IP: '5',
      WS_MAX_TOTAL_CONNECTIONS: '10'
    });
    const fakeRedis = new FakeSecurityRedis();
    const store = new WsConnectionLeaseStore({
      redis: fakeRedis,
      config,
      logger: silentLogger,
      instanceId: 'burst-replica'
    });

    // 6 concurrent attempts for same user + IP -> exactly 3 acquired, 3 rejected with 429 user cap
    const userBurst = await Promise.all(
      Array.from({ length: 6 }, (_, idx) =>
        store.acquireLease({
          connectionId: `u-burst-${idx}`,
          userId: 'burst-user-1',
          ipAddress: '198.51.100.55'
        })
      )
    );
    expect(userBurst.filter((r) => r.outcome === 'acquired')).toHaveLength(3);
    expect(
      userBurst.filter((r) => r.outcome === 'rejected' && r.code === 'WS_USER_CONNECTION_LIMIT')
    ).toHaveLength(3);

    // 5 concurrent attempts from different users sharing same IP (IP cap 5, already 3 used -> 2 acquired, 3 rejected 429 IP cap)
    const ipBurst = await Promise.all(
      Array.from({ length: 5 }, (_, idx) =>
        store.acquireLease({
          connectionId: `ip-burst-${idx}`,
          userId: `burst-user-other-${idx}`,
          ipAddress: '::ffff:198.51.100.55'
        })
      )
    );
    expect(ipBurst.filter((r) => r.outcome === 'acquired')).toHaveLength(2);
    expect(
      ipBurst.filter((r) => r.outcome === 'rejected' && r.code === 'WS_IP_CONNECTION_LIMIT')
    ).toHaveLength(3);

    // 8 concurrent attempts from distinct IPs/users against global cap 10 (5 used -> 5 acquired, 3 rejected 503 global cap)
    const globalBurst = await Promise.all(
      Array.from({ length: 8 }, (_, idx) =>
        store.acquireLease({
          connectionId: `g-burst-${idx}`,
          userId: `global-user-${idx}`,
          ipAddress: `203.0.113.${10 + idx}`
        })
      )
    );
    expect(globalBurst.filter((r) => r.outcome === 'acquired')).toHaveLength(5);
    expect(
      globalBurst.filter((r) => r.outcome === 'rejected' && r.code === 'WS_GLOBAL_CONNECTION_LIMIT')
    ).toHaveLength(3);
    expect(fakeRedis.zsets.get(`${WS_LEASE_KEY_PREFIX}:global`)?.size).toBe(10);
  });

  it('C-S4-02 & C-S4-03: executes timer-driven lease renewal and releases all active Redis leases on wsGateway.close()', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    let nowMs = Date.parse('2026-12-09T14:00:00.000Z');
    const h = await startHarness({
      now: () => new Date(nowMs),
      configOverrides: {
        WS_CONNECTION_LEASE_TTL_SECONDS: '20',
        WS_CONNECTION_LEASE_RENEW_INTERVAL_SECONDS: '5',
        WS_SESSION_REVALIDATION_INTERVAL_SECONDS: '30'
      }
    });

    const pw = 'Step4TimerLease#2026';
    const pwHash = await h.hasher.hash(pw);
    await h.store.seedUser({
      name: 'Timer Lease User',
      username: 's4_timer_lease',
      email: 's4timerlease@haxtanx.test',
      passwordHash: pwHash,
      roles: [SYSTEM_ROLES.CUSTOMER]
    });
    const auth = await h.loginUser('s4_timer_lease', pw);

    const conn1 = await connectWs(h.wsUrl, {
      headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
    });
    const conn2 = await connectWs(h.wsUrl, {
      headers: { Origin: TRUSTED_ORIGIN, Authorization: `Bearer ${auth.accessToken}` }
    });
    await conn1.nextMessage();
    await conn2.nextMessage();

    const globalZset = h.fakeRedis.zsets.get(`${WS_LEASE_KEY_PREFIX}:global`)!;
    expect(globalZset.size).toBe(2);
    const initialExpiry = Math.max(...Array.from(globalZset.values()));

    // Advance virtual clock by 5s and fire the real 5s leaseRenewTimer interval
    nowMs += 5_000;
    await vi.advanceTimersByTimeAsync(5_000);
    await vi.waitFor(() => {
      const renewedExpiry = Math.max(...Array.from(globalZset.values()));
      expect(renewedExpiry).toBeGreaterThan(initialExpiry);
    });

    // Evict one lease directly in Redis -> next interval tick closes only that connection with 4503 LEASE_EXPIRED
    const leaseMembers = Array.from(globalZset.keys());
    const evictedMember = leaseMembers[0]!;
    for (const zset of h.fakeRedis.zsets.values()) {
      zset.delete(evictedMember);
    }
    await vi.advanceTimersByTimeAsync(5_000);
    await vi.waitFor(() => {
      expect(h.wsGateway.getActiveConnectionCount()).toBe(1);
    });

    // Graceful gateway close releases remaining active lease from Redis
    await h.wsGateway.close();
    expect(globalZset.size).toBe(0);
    expect(h.wsGateway.getActiveConnectionCount()).toBe(0);
    vi.useRealTimers();
  });
});
