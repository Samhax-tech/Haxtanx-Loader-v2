import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { WebSocket } from 'ws';
import { validateApiConfig, type ApiConfig } from '@haxtanx/config';
import { bootstrapFullOwner, createDb, FULL_OWNER_ADVISORY_LOCK_KEY, type Database } from '@haxtanx/database';
import { createLogger } from '@haxtanx/logger';
import {
  hasPermission,
  isSensitiveMetadataKey,
  PERMISSIONS,
  resolvePermissionsForRoles,
  sanitizeFreeText,
  sanitizeSecurityMetadata,
  SYSTEM_ROLES,
  type AuditLogRecord,
  type AuthenticatedUser,
  type BotResource,
  type PaginatedResponse,
  type UserAccountStatus
} from '@haxtanx/shared';
import {
  PostgresAdminRepository,
  type AdminRepository,
  type GrantFullOwnerResult,
  type ListUsersFilter,
  type MutateFullOwnerRoleInput,
  type RevokeFullOwnerResult,
  type UpdateUserStatusInput,
  type UpdateUserStatusResult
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
  type SocketAuthorizationVerification,
  type UserWithRolesRecord
} from '../auth/repository.js';
import { TokenService } from '../auth/tokens.js';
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
  PostgresAuditLogRepository,
  type AuditLogRepository,
  type ListAuditLogsFilter
} from '../rbac/audit.js';
import {
  getTrustedRequestIp,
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
  MAX_WS_PAYLOAD_BYTES,
  WS_CLOSE_CODE_CONTROL_PLANE_UNAVAILABLE,
  WS_CLOSE_CODE_MESSAGE_TOO_BIG,
  WS_CLOSE_CODE_POLICY_VIOLATION,
  WS_CLOSE_CODE_SERVER_ERROR,
  WS_CLOSE_CODE_TRY_AGAIN_LATER,
  WS_CLOSE_CODE_UNAUTHORIZED,
  WS_ENDPOINT_PATH,
  WS_SUBPROTOCOL
} from '../ws/gateway.js';
import {
  BoundedEventDeduplicator,
  createPgPostCommitRevocationEmitter,
  PG_SECURITY_REVOCATIONS_CHANNEL,
  PgRevocationListener,
  PgRevocationSigner,
  type PgListenerClientLike,
  type PgNotificationMessage
} from '../ws/pgRevocationListener.js';
import {
  WS_CONTROL_CHANNEL,
  WsPubSubBus,
  WsPubSubSigner,
  type PubSubPublisherClient,
  type PubSubSubscriberClient
} from '../ws/pubsub.js';
import type { WsTicketRedisClient } from '../ws/ticketStore.js';

/**
 * NOTE ON TEST BOUNDARIES:
 * These regression and integration tests execute real Express HTTP routing, real
 * Argon2id/JWT/HKDF/HMAC cryptography, real Drizzle SQL generation, and real
 * loopback TCP WebSocket connections, while using in-memory / mock Redis and
 * PostgreSQL doubles (no live Redis or PostgreSQL server daemon in sandbox).
 */

const TRUSTED_ORIGIN = 'http://localhost:5173';
const SECOND_TRUSTED_ORIGIN = 'http://localhost:5174';
const UNTRUSTED_ORIGIN = 'https://attacker.example.com';
const ACCESS_SECRET = 'K8mN2pQ9rS4tV7wX1yZ5aB3cD6eF0gH2jL4mN8pQ';
const HASH_SECRET_V1 = 'Z9yX6wV3uT0sR7qP4oN1mL8kJ5iH2gF9eD6cB3aA';
const HASH_SECRET_V2 = 'M4nB7vC0xZ3lK6jH9gF2dS5aP8oI1uY4tR7eW0qA';

const silentLogger = createLogger({
  service: 'haxtanx-api-step5-test',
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
    CORS_ORIGINS: `${TRUSTED_ORIGIN},${SECOND_TRUSTED_ORIGIN}`,
    AUTH_ALLOWED_ORIGINS: `${TRUSTED_ORIGIN},${SECOND_TRUSTED_ORIGIN}`,
    EMAIL_PROVIDER: 'none',
    ARGON2_MEMORY_COST: '4096',
    ARGON2_TIME_COST: '2',
    ARGON2_PARALLELISM: '1',
    ARGON2_MAX_CONCURRENCY: '4',
    WS_SESSION_REVALIDATION_INTERVAL_SECONDS: '15',
    WS_AUTH_LEASE_TTL_SECONDS: '10',
    WS_ADMIN_AUTH_LEASE_TTL_SECONDS: '0',
    WS_AUTH_CHECK_TIMEOUT_MS: '1000',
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

function createSqlCapturingDrizzleDb(
  handler: (sqlText: string, values: unknown[], index: number) => { rows: unknown[] }
): {
  db: Database;
  queries: Array<{ text: string; values: unknown[] }>;
} {
  const queries: Array<{ text: string; values: unknown[] }> = [];

  const runQuery = async (queryInput: unknown, valuesArg?: unknown[]) => {
    const text =
      typeof queryInput === 'string'
        ? queryInput
        : typeof queryInput === 'object' && queryInput !== null && 'text' in queryInput
          ? String((queryInput as { text: unknown }).text)
          : '';
    const values =
      typeof queryInput === 'object' &&
      queryInput !== null &&
      'values' in queryInput &&
      Array.isArray((queryInput as { values: unknown }).values)
        ? ((queryInput as { values: unknown[] }).values ?? [])
        : (valuesArg ?? []);

    const idx = queries.length;
    queries.push({ text, values });
    const result = handler(text, values, idx);

    if (
      typeof queryInput === 'object' &&
      queryInput !== null &&
      'rowMode' in queryInput &&
      (queryInput as { rowMode?: string }).rowMode === 'array'
    ) {
      return {
        rows: result.rows.map((row) =>
          Array.isArray(row) ? row : Object.values(row as Record<string, unknown>)
        ),
        rowCount: result.rows.length
      };
    }

    return {
      rows: result.rows,
      rowCount: result.rows.length
    };
  };

  const fakeClient = {
    query: runQuery,
    release: () => undefined
  };

  const fakePool = {
    query: runQuery,
    connect: async () => fakeClient
  };

  const db = createDb(fakePool as never);
  return { db, queries };
}

class InMemoryPubSubBroker {
  private readonly subscribers = new Map<string, Set<FakePubSubSubscriber>>();

  public attach(channel: string, sub: FakePubSubSubscriber): void {
    let set = this.subscribers.get(channel);
    if (!set) {
      set = new Set();
      this.subscribers.set(channel, set);
    }
    set.add(sub);
  }

  public detach(channel: string, sub: FakePubSubSubscriber): void {
    this.subscribers.get(channel)?.delete(sub);
  }

  public publish(channel: string, message: string): number {
    const subs = this.subscribers.get(channel);
    if (!subs) return 0;
    let count = 0;
    for (const sub of subs) {
      if (sub.status === 'ready') {
        count += 1;
        sub.emit('message', channel, message);
      }
    }
    return count;
  }
}

class FakePubSubSubscriber extends EventEmitter implements PubSubSubscriberClient {
  public status = 'wait';
  public readonly options = { enableOfflineQueue: false, maxRetriesPerRequest: 0 };
  public failConnectWith: Error | null = null;
  public failSubscribeWith: Error | null = null;
  public quitDelayMs = 0;
  public quitError: Error | null = null;
  public throwDelayedErrorDuringQuit = false;
  public readonly subscribeCalls: string[][] = [];
  private readonly broker: InMemoryPubSubBroker;
  private readonly channels = new Set<string>();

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
      this.channels.add(ch);
      this.broker.attach(ch, this);
    }
    return channels.length;
  }

  public async unsubscribe(...channels: string[]): Promise<unknown> {
    for (const ch of channels) {
      this.channels.delete(ch);
      this.broker.detach(ch, this);
    }
    return channels.length;
  }

  public async quit(): Promise<unknown> {
    if (this.throwDelayedErrorDuringQuit) {
      setTimeout(() => {
        if (this.listenerCount('error') === 0) {
          throw new Error('Unhandled error listener trap missing during quit');
        }
        this.emit('error', new Error('Delayed Redis socket error during shutdown'));
      }, 5);
    }
    if (this.quitDelayMs > 0) {
      await new Promise((r) => setTimeout(r, this.quitDelayMs));
    }
    for (const ch of this.channels) {
      this.broker.detach(ch, this);
    }
    this.channels.clear();
    this.status = 'end';
    if (this.quitError) {
      throw this.quitError;
    }
    return 'OK';
  }

  public disconnect(): void {
    for (const ch of this.channels) {
      this.broker.detach(ch, this);
    }
    this.channels.clear();
    this.status = 'end';
  }

  public simulateDrop(reason: 'error' | 'end' | 'close', message = 'Subscriber dropped'): void {
    for (const ch of this.channels) {
      this.broker.detach(ch, this);
    }
    this.channels.clear();
    this.status = 'wait';
    if (reason === 'error') {
      this.emit('error', new Error(message));
    } else if (reason === 'end') {
      this.emit('end');
    } else {
      this.emit('close');
    }
  }
}

class FakePgListenerClient extends EventEmitter implements PgListenerClientLike {
  public readonly queries: string[] = [];
  public failConnectWith: Error | null = null;
  public failQueryWith: Error | null = null;
  public endDelayMs = 0;
  public throwDelayedErrorDuringEnd = false;

  public async connect(): Promise<void> {
    if (this.failConnectWith) {
      throw this.failConnectWith;
    }
  }

  public async query(sqlText: string): Promise<unknown> {
    this.queries.push(sqlText);
    if (this.failQueryWith) {
      throw this.failQueryWith;
    }
    return { rows: [] };
  }

  public async end(): Promise<void> {
    if (this.throwDelayedErrorDuringEnd) {
      setTimeout(() => {
        if (this.listenerCount('error') === 0) {
          throw new Error('Unhandled PG error trap missing during shutdown');
        }
        this.emit('error', new Error('Delayed PostgreSQL socket error during end()'));
      }, 5);
    }
    if (this.endDelayMs > 0) {
      await new Promise((r) => setTimeout(r, this.endDelayMs));
    }
  }

  public emitNotification(msg: PgNotificationMessage): void {
    this.emit('notification', msg);
  }
}

class FakeSecurityRedis
  implements RateLimitRedisClient, WsTicketRedisClient, WsLeaseRedisClient, PubSubPublisherClient
{
  public status = 'ready';
  public readonly options = { enableOfflineQueue: false, maxRetriesPerRequest: 0 };
  public failWithError: Error | null = null;
  public failEvalWith: Error | null = null;
  public failPublishWith: Error | null = null;
  public delayMs = 0;
  public readonly counters = new Map<string, { count: number; expiresAt: number }>();
  public readonly kv = new Map<string, { value: string; expiresAt: number }>();
  public readonly zsets = new Map<string, Map<string, number>>();
  public readonly broker: InMemoryPubSubBroker;
  public readonly evalScripts: string[] = [];
  private readonly now: () => Date;

  constructor(options?: { broker?: InMemoryPubSubBroker; now?: () => Date }) {
    this.broker = options?.broker ?? new InMemoryPubSubBroker();
    this.now = options?.now ?? (() => new Date());
  }

  public async connect(): Promise<void> {
    if (this.failWithError) throw this.failWithError;
    this.status = 'ready';
  }

  public async ping(): Promise<string> {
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
    if (this.failPublishWith) throw this.failPublishWith;
    if (this.status !== 'ready') {
      throw new Error(`Redis publisher not ready (${this.status})`);
    }
    return this.broker.publish(channel, message);
  }

  public async set(
    key: string,
    value: string,
    _mode: 'EX',
    ttlSeconds: number
  ): Promise<'OK' | null> {
    if (this.failWithError) throw this.failWithError;
    if (this.status !== 'ready') throw new Error(`Redis not ready (${this.status})`);
    const nowMs = this.now().getTime();
    this.kv.set(key, { value, expiresAt: nowMs + ttlSeconds * 1000 });
    return 'OK';
  }

  public async getdel(key: string): Promise<string | null> {
    if (this.failWithError) throw this.failWithError;
    if (this.status !== 'ready') throw new Error(`Redis not ready (${this.status})`);
    const nowMs = this.now().getTime();
    const existing = this.kv.get(key);
    this.kv.delete(key);
    if (!existing || existing.expiresAt <= nowMs) return null;
    return existing.value;
  }

  public async eval(script: string, numkeys: number, ...args: string[]): Promise<unknown> {
    this.evalScripts.push(script);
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

    return this.getdel(keys[0]!);
  }
}

interface VerificationTokenRecord {
  userId: string;
  tokenHash: string;
  expiresAt: Date;
  usedAt: Date | null;
}

class InMemoryStep5Store
  implements AuthRepository, BotsRepository, AdminRepository, AuditLogRepository
{
  public readonly users = new Map<string, UserWithRolesRecord>();
  public readonly sessions = new Map<string, AuthSessionRecord>();
  public readonly verificationTokens = new Map<string, VerificationTokenRecord>();
  public readonly bots = new Map<string, BotResource>();
  public readonly auditLogs: AuditLogRecord[] = [];
  public failVerifySocketWith: Error | null = null;
  public failAuditInsertWith: Error | null = null;
  public verifySocketDelayMs = 0;
  public verifySocketAuthorizationCalls = 0;
  public verifiedBotIdHistory: string[][] = [];
  private readonly now: () => Date;

  constructor(options?: { now?: () => Date }) {
    this.now = options?.now ?? (() => new Date());
  }

  public seedUser(input: {
    id?: string;
    name: string;
    username: string;
    email?: string | null;
    phoneNumber?: string | null;
    passwordHash: string;
    roles?: string[];
    emailVerified?: boolean;
    accountStatus?: UserAccountStatus;
  }): UserWithRolesRecord {
    const now = this.now();
    const record: UserWithRolesRecord = {
      id: input.id ?? crypto.randomUUID(),
      name: input.name,
      username: input.username,
      email: input.email ?? null,
      phoneNumber: input.phoneNumber ?? null,
      passwordHash: input.passwordHash,
      emailVerified: input.emailVerified ?? Boolean(input.email),
      emailVerifiedAt: input.emailVerified ? now : null,
      phoneVerified: false,
      phoneVerifiedAt: null,
      accountStatus: input.accountStatus ?? 'active',
      roles: [...(input.roles ?? [SYSTEM_ROLES.CUSTOMER])],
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
      if (user.email?.toLowerCase() === lower) {
        return { ...user, roles: [...user.roles] };
      }
    }
    return null;
  }

  public async findUserByUsername(username: string): Promise<UserWithRolesRecord | null> {
    const lower = username.toLowerCase();
    for (const user of this.users.values()) {
      if (user.username?.toLowerCase() === lower) {
        return { ...user, roles: [...user.roles] };
      }
    }
    return null;
  }

  public async findUserByPhoneNumber(phoneNumber: string): Promise<UserWithRolesRecord | null> {
    for (const user of this.users.values()) {
      if (user.phoneNumber === phoneNumber) {
        return { ...user, roles: [...user.roles] };
      }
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
    if (input.phoneNumber) {
      const byPhone = await this.findUserByPhoneNumber(input.phoneNumber);
      if (byPhone) return byPhone;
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
    const dup = await this.findUserByAnyIdentity({
      email: input.email,
      username: input.username,
      phoneNumber: input.phoneNumber
    });
    if (dup) {
      return { status: 'duplicate_identity' };
    }
    const now = this.now();
    const user: UserWithRolesRecord = {
      id: crypto.randomUUID(),
      name: input.name,
      username: input.username,
      email: input.email,
      phoneNumber: input.phoneNumber,
      passwordHash: input.passwordHash,
      emailVerified: false,
      emailVerifiedAt: null,
      phoneVerified: false,
      phoneVerifiedAt: null,
      accountStatus: 'active',
      roles: [SYSTEM_ROLES.CUSTOMER],
      createdAt: now,
      updatedAt: now,
      lastLoginAt: null
    };
    this.users.set(user.id, user);
    if (input.verificationTokenHash && input.verificationExpiresAt) {
      this.verificationTokens.set(input.verificationTokenHash, {
        userId: user.id,
        tokenHash: input.verificationTokenHash,
        expiresAt: input.verificationExpiresAt,
        usedAt: null
      });
    }
    return { status: 'created', user: { ...user, roles: [...user.roles] } };
  }

  public async createSessionAndUpdateLastLogin(
    input: CreateSessionInput
  ): Promise<AuthSessionRecord> {
    const now = this.now();
    const user = this.users.get(input.userId);
    if (user) {
      user.lastLoginAt = now;
    }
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
      deviceMetadata: input.deviceMetadata ?? null
    };
    this.sessions.set(session.id, session);
    return session;
  }

  public async rotateRefreshSession(
    input: RotateRefreshSessionInput
  ): Promise<RotateRefreshSessionResult> {
    let matched: AuthSessionRecord | undefined;
    for (const sess of this.sessions.values()) {
      if (input.currentTokenHashes.includes(sess.refreshTokenHash)) {
        matched = sess;
        break;
      }
    }
    if (!matched) {
      return { outcome: 'not_found' };
    }

    const user = this.users.get(matched.userId);
    if (!user) {
      return { outcome: 'not_found' };
    }

    if (user.accountStatus !== 'active') {
      return { outcome: 'account_inactive', accountStatus: user.accountStatus };
    }

    if (matched.revokedAt !== null) {
      if (
        matched.revokedReason === 'rotated' &&
        matched.replacedBySessionId &&
        input.now.getTime() - matched.revokedAt.getTime() <= input.graceWindowMs
      ) {
        const successor = this.sessions.get(matched.replacedBySessionId);
        if (
          successor &&
          successor.revokedAt === null &&
          successor.expiresAt.getTime() > input.now.getTime()
        ) {
          return {
            outcome: 'grace_candidate',
            matchedTokenHash: matched.refreshTokenHash,
            previousSessionId: matched.id,
            user: { ...user, roles: [...user.roles] },
            successorSession: successor
          };
        }
      }
      return { outcome: 'reused', userId: matched.userId, familyId: matched.familyId };
    }

    if (matched.expiresAt.getTime() <= input.now.getTime()) {
      return { outcome: 'expired' };
    }

    const successor: AuthSessionRecord = {
      id: crypto.randomUUID(),
      userId: matched.userId,
      familyId: matched.familyId,
      refreshTokenHash: input.nextTokenHash,
      replacedBySessionId: null,
      expiresAt: input.nextExpiresAt,
      revokedAt: null,
      revokedReason: null,
      createdAt: input.now,
      lastUsedAt: input.now,
      userAgent: input.userAgent ?? null,
      ipAddress: input.ipAddress ?? null,
      deviceMetadata: input.deviceMetadata ?? null
    };
    matched.revokedAt = input.now;
    matched.revokedReason = 'rotated';
    matched.replacedBySessionId = successor.id;
    this.sessions.set(successor.id, successor);

    if (input.onRotated) {
      await input.onRotated({
        previousTokenHash: matched.refreshTokenHash,
        successorSession: successor
      });
    }

    return {
      outcome: 'rotated',
      user: { ...user, roles: [...user.roles] },
      session: successor
    };
  }

  public async revokeSessionFamilyOnReuse(input: {
    familyId: string;
    userId: string;
    compromisedSessionId: string;
    now: Date;
    ipAddress?: string;
  }): Promise<void> {
    for (const sess of this.sessions.values()) {
      if (sess.familyId === input.familyId && sess.revokedAt === null) {
        sess.revokedAt = input.now;
        sess.revokedReason = 'reuse_detected';
      }
    }
    await this.recordAuditEvent({
      actorUserId: input.userId,
      action: 'auth.refresh_token_reused',
      targetType: 'session_family',
      targetId: input.familyId,
      metadata: { compromisedSessionId: input.compromisedSessionId },
      ipAddress: input.ipAddress ?? null
    });
  }

  public async revokeSessionByRefreshTokenHash(
    tokenHashes: string | string[],
    reason: string
  ): Promise<RevokedSessionInfo | null> {
    const list = Array.isArray(tokenHashes) ? tokenHashes : [tokenHashes];
    for (const sess of this.sessions.values()) {
      if (list.includes(sess.refreshTokenHash)) {
        const alreadyRevoked = sess.revokedAt !== null;
        if (!alreadyRevoked) {
          sess.revokedAt = this.now();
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
      sess.revokedAt = this.now();
      sess.revokedReason = reason;
    }
    return {
      sessionId: sess.id,
      userId: sess.userId,
      familyId: sess.familyId,
      alreadyRevoked
    };
  }

  public async isSessionActive(sessionId: string, userId: string, now: Date): Promise<boolean> {
    const sess = this.sessions.get(sessionId);
    if (!sess || sess.userId !== userId) return false;
    return sess.revokedAt === null && sess.expiresAt.getTime() > now.getTime();
  }

  public async verifySocketAuthorization(input: {
    userId: string;
    sessionId: string;
    subscribedBotIds?: string[];
    now: Date;
  }): Promise<SocketAuthorizationVerification> {
    this.verifySocketAuthorizationCalls += 1;
    this.verifiedBotIdHistory.push([...(input.subscribedBotIds ?? [])]);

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
    for (const botId of input.subscribedBotIds ?? []) {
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

  public async consumeEmailVerificationToken(
    tokenHashes: string | string[],
    now: Date
  ): Promise<ConsumeVerificationTokenResult> {
    const list = Array.isArray(tokenHashes) ? tokenHashes : [tokenHashes];
    let found: VerificationTokenRecord | undefined;
    for (const h of list) {
      const candidate = this.verificationTokens.get(h);
      if (candidate) {
        found = candidate;
        break;
      }
    }
    if (!found) return { outcome: 'invalid' };
    if (found.usedAt !== null) return { outcome: 'already_used' };
    if (found.expiresAt.getTime() <= now.getTime()) return { outcome: 'expired' };
    const user = this.users.get(found.userId);
    if (!user || user.accountStatus !== 'active') return { outcome: 'account_inactive' };
    found.usedAt = now;
    user.emailVerified = true;
    user.emailVerifiedAt = now;
    return { outcome: 'verified', user: { ...user, roles: [...user.roles] } };
  }

  public async replaceVerificationToken(input: {
    userId: string;
    tokenHash: string;
    expiresAt: Date;
    now: Date;
  }): Promise<void> {
    for (const token of this.verificationTokens.values()) {
      if (token.userId === input.userId && token.usedAt === null) {
        token.usedAt = input.now;
      }
    }
    this.verificationTokens.set(input.tokenHash, {
      userId: input.userId,
      tokenHash: input.tokenHash,
      expiresAt: input.expiresAt,
      usedAt: null
    });
  }

  public async recordAuditEvent(event: AuditEventInput): Promise<void> {
    if (this.failAuditInsertWith) {
      throw this.failAuditInsertWith;
    }
    this.auditLogs.push({
      id: crypto.randomUUID(),
      actorUserId: event.actorUserId ?? null,
      action: event.action,
      targetType: event.targetType,
      targetId: event.targetId ?? null,
      metadata: sanitizeSecurityMetadata(event.metadata),
      ipAddress: event.ipAddress ?? null,
      createdAt: this.now().toISOString()
    });
  }

  public async listBots(filter: ListBotsFilter): Promise<PaginatedResponse<BotResource>> {
    let items = Array.from(this.bots.values());
    if (filter.ownerUserId) {
      items = items.filter((b) => b.ownerUserId === filter.ownerUserId);
    }
    if (filter.status) {
      items = items.filter((b) => b.status === filter.status);
    }
    return {
      items: items.slice((filter.page - 1) * filter.pageSize, filter.page * filter.pageSize),
      meta: {
        page: filter.page,
        pageSize: filter.pageSize,
        total: items.length,
        totalPages: items.length === 0 ? 0 : Math.ceil(items.length / filter.pageSize)
      }
    };
  }

  public async findBotById(botId: string): Promise<BotResource | null> {
    return this.bots.get(botId) ?? null;
  }

  public async createBot(input: CreateBotInput): Promise<BotResource> {
    const now = this.now().toISOString();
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
      metadata: { correlationId: input.correlationId },
      ipAddress: input.ipAddress ?? null
    });
    return bot;
  }

  public async updateBot(input: UpdateBotInput): Promise<BotResource | null> {
    const bot = this.bots.get(input.botId);
    if (!bot) return null;
    if (input.name !== undefined) bot.name = input.name;
    if (input.status !== undefined) bot.status = input.status;
    bot.updatedAt = this.now().toISOString();
    await this.recordAuditEvent({
      actorUserId: input.actorUserId,
      action: input.auditAction,
      targetType: 'bot',
      targetId: bot.id,
      metadata: { reason: input.reason, correlationId: input.correlationId },
      ipAddress: input.ipAddress ?? null
    });
    return { ...bot };
  }

  public async transferBotOwnership(
    input: TransferBotOwnershipInput
  ): Promise<TransferBotOwnershipResult> {
    const bot = this.bots.get(input.botId);
    if (!bot) return { outcome: 'not_found' };
    const nextOwner = this.users.get(input.nextOwnerUserId);
    if (!nextOwner) return { outcome: 'target_user_not_found' };
    if (nextOwner.accountStatus !== 'active') return { outcome: 'target_user_inactive' };
    if (bot.ownerUserId === nextOwner.id) return { outcome: 'same_owner', bot: { ...bot } };
    const previousOwnerUserId = bot.ownerUserId;
    bot.ownerUserId = nextOwner.id;
    bot.updatedAt = this.now().toISOString();
    await this.recordAuditEvent({
      actorUserId: input.actorUserId,
      action: 'admin.bot_ownership_transferred',
      targetType: 'bot',
      targetId: bot.id,
      metadata: {
        previousOwnerUserId,
        nextOwnerUserId: nextOwner.id,
        reason: input.reason,
        correlationId: input.correlationId
      },
      ipAddress: input.ipAddress ?? null
    });
    return { outcome: 'transferred', bot: { ...bot }, previousOwnerUserId };
  }

  public async deleteBot(input: DeleteBotInput): Promise<BotResource | null> {
    const bot = this.bots.get(input.botId);
    if (!bot) return null;
    this.bots.delete(bot.id);
    await this.recordAuditEvent({
      actorUserId: input.actorUserId,
      action: input.isAdminAction ? 'admin.bot_deleted' : 'bot.deleted',
      targetType: 'bot',
      targetId: bot.id,
      metadata: { correlationId: input.correlationId },
      ipAddress: input.ipAddress ?? null
    });
    return { ...bot };
  }

  public async findUserSummaryById(
    userId: string
  ): Promise<{ id: string; accountStatus: string } | null> {
    const user = this.users.get(userId);
    return user ? { id: user.id, accountStatus: user.accountStatus } : null;
  }

  public async listUsers(filter: ListUsersFilter): Promise<PaginatedResponse<AuthenticatedUser>> {
    let items = Array.from(this.users.values()).map((u) => toAuthenticatedUser(u));
    if (filter.status) {
      items = items.filter((u) => u.accountStatus === filter.status);
    }
    if (filter.role) {
      items = items.filter((u) => u.roles.includes(filter.role!));
    }
    return {
      items: items.slice((filter.page - 1) * filter.pageSize, filter.page * filter.pageSize),
      meta: {
        page: filter.page,
        pageSize: filter.pageSize,
        total: items.length,
        totalPages: items.length === 0 ? 0 : Math.ceil(items.length / filter.pageSize)
      }
    };
  }

  public async getUserById(userId: string): Promise<AuthenticatedUser | null> {
    const user = this.users.get(userId);
    return user ? toAuthenticatedUser(user) : null;
  }

  private countActiveFullOwners(): number {
    let total = 0;
    for (const user of this.users.values()) {
      if (user.accountStatus === 'active' && user.roles.includes(SYSTEM_ROLES.FULL_OWNER)) {
        total += 1;
      }
    }
    return total;
  }

  public async updateUserAccountStatus(
    input: UpdateUserStatusInput
  ): Promise<UpdateUserStatusResult> {
    const target = this.users.get(input.targetUserId);
    if (!target) return { outcome: 'not_found' };
    const previousStatus = target.accountStatus;
    if (previousStatus === input.nextStatus) {
      return { outcome: 'unchanged', user: toAuthenticatedUser(target) };
    }
    if (
      previousStatus === 'active' &&
      input.nextStatus !== 'active' &&
      target.roles.includes(SYSTEM_ROLES.FULL_OWNER) &&
      this.countActiveFullOwners() <= 1
    ) {
      await this.recordAuditEvent({
        actorUserId: input.actorUserId,
        action: 'rbac.full_owner_revoke_blocked',
        targetType: 'user',
        targetId: target.id,
        metadata: { reason: input.reason ?? 'last_active_full_owner', correlationId: input.correlationId },
        ipAddress: input.ipAddress ?? null
      });
      return { outcome: 'last_full_owner_protected' };
    }

    target.accountStatus = input.nextStatus;
    target.updatedAt = this.now();
    if (input.nextStatus !== 'active') {
      for (const sess of this.sessions.values()) {
        if (sess.userId === target.id && sess.revokedAt === null) {
          sess.revokedAt = this.now();
          sess.revokedReason = `account_${input.nextStatus}`;
        }
      }
    }
    await this.recordAuditEvent({
      actorUserId: input.actorUserId,
      action: 'admin.user_status_changed',
      targetType: 'user',
      targetId: target.id,
      metadata: { previousStatus, nextStatus: input.nextStatus, correlationId: input.correlationId },
      ipAddress: input.ipAddress ?? null
    });
    return { outcome: 'updated', user: toAuthenticatedUser(target), previousStatus };
  }

  public async grantFullOwner(input: MutateFullOwnerRoleInput): Promise<GrantFullOwnerResult> {
    const target = this.users.get(input.targetUserId);
    if (!target) return { outcome: 'not_found' };
    if (target.accountStatus !== 'active') return { outcome: 'user_inactive' };
    if (target.roles.includes(SYSTEM_ROLES.FULL_OWNER)) {
      return { outcome: 'already_assigned', user: toAuthenticatedUser(target) };
    }
    target.roles.push(SYSTEM_ROLES.FULL_OWNER);
    target.updatedAt = this.now();
    await this.recordAuditEvent({
      actorUserId: input.actorUserId,
      action: 'rbac.full_owner_granted',
      targetType: 'user',
      targetId: target.id,
      metadata: { reason: input.reason, correlationId: input.correlationId },
      ipAddress: input.ipAddress ?? null
    });
    return { outcome: 'granted', user: toAuthenticatedUser(target) };
  }

  public async revokeFullOwner(input: MutateFullOwnerRoleInput): Promise<RevokeFullOwnerResult> {
    const target = this.users.get(input.targetUserId);
    if (!target) return { outcome: 'not_found' };
    if (!target.roles.includes(SYSTEM_ROLES.FULL_OWNER)) {
      return { outcome: 'not_assigned', user: toAuthenticatedUser(target) };
    }
    if (target.accountStatus === 'active' && this.countActiveFullOwners() <= 1) {
      await this.recordAuditEvent({
        actorUserId: input.actorUserId,
        action: 'rbac.full_owner_revoke_blocked',
        targetType: 'user',
        targetId: target.id,
        metadata: { reason: input.reason ?? 'last_active_full_owner', correlationId: input.correlationId },
        ipAddress: input.ipAddress ?? null
      });
      return { outcome: 'last_full_owner_protected' };
    }
    target.roles = target.roles.filter((r) => r !== SYSTEM_ROLES.FULL_OWNER);
    target.updatedAt = this.now();
    await this.recordAuditEvent({
      actorUserId: input.actorUserId,
      action: 'rbac.full_owner_revoked',
      targetType: 'user',
      targetId: target.id,
      metadata: { reason: input.reason, correlationId: input.correlationId },
      ipAddress: input.ipAddress ?? null
    });
    return { outcome: 'revoked', user: toAuthenticatedUser(target) };
  }

  public async listAuditLogs(
    filter: ListAuditLogsFilter
  ): Promise<PaginatedResponse<AuditLogRecord>> {
    let items = [...this.auditLogs];
    if (filter.action) items = items.filter((a) => a.action === filter.action);
    if (filter.actorUserId) items = items.filter((a) => a.actorUserId === filter.actorUserId);
    if (filter.targetType) items = items.filter((a) => a.targetType === filter.targetType);
    if (filter.targetId) items = items.filter((a) => a.targetId === filter.targetId);
    items = items.reverse();
    return {
      items: items.slice((filter.page - 1) * filter.pageSize, filter.page * filter.pageSize),
      meta: {
        page: filter.page,
        pageSize: filter.pageSize,
        total: items.length,
        totalPages: items.length === 0 ? 0 : Math.ceil(items.length / filter.pageSize)
      }
    };
  }
}

async function startServer(
  server: http.Server
): Promise<{ baseUrl: string; wsUrl: string }> {
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address() as AddressInfo;
  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    wsUrl: `ws://127.0.0.1:${addr.port}${WS_ENDPOINT_PATH}`
  };
}

async function closeServer(
  server: http.Server | null,
  wsGateway?: AuthenticatedWebSocketGateway | null
): Promise<void> {
  if (wsGateway) {
    await wsGateway.close();
  }
  if (server && server.listening) {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

async function createSessionForUser(
  store: InMemoryStep5Store,
  tokenService: TokenService,
  user: UserWithRolesRecord
): Promise<{ accessToken: string; sessionId: string; rawRefresh: string }> {
  const rawRefresh = tokenService.generateOpaqueToken();
  const sess = await store.createSessionAndUpdateLastLogin({
    userId: user.id,
    refreshTokenHash: tokenService.hashOpaqueToken(rawRefresh, 'refresh'),
    expiresAt: new Date(Date.now() + 86_400_000)
  });
  const accessToken = await tokenService.issueAccessToken({
    userId: user.id,
    sessionId: sess.id,
    roles: [...user.roles],
    emailVerified: user.emailVerified
  });
  return { accessToken, sessionId: sess.id, rawRefresh };
}

async function mintWsTicket(
  baseUrl: string,
  accessToken: string,
  origin: string = TRUSTED_ORIGIN
): Promise<string> {
  const res = await fetch(`${baseUrl}/api/v2/auth/ws-ticket`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${accessToken}`,
      origin
    }
  });
  if (res.status !== 201) {
    throw new Error(`Expected 201 from /ws-ticket, got ${res.status}`);
  }
  const body = (await res.json()) as { data: { ticket: string } };
  return body.data.ticket;
}

async function openWsWithTicket(
  wsUrl: string,
  ticket: string,
  origin: string = TRUSTED_ORIGIN
): Promise<{ ws: WebSocket; frames: Array<Record<string, unknown>> }> {
  const frames: Array<Record<string, unknown>> = [];
  const ws = new WebSocket(wsUrl, [WS_SUBPROTOCOL, `ticket.${ticket}`], {
    headers: { Origin: origin }
  });
  ws.on('message', (data) => {
    frames.push(JSON.parse(data.toString()) as Record<string, unknown>);
  });

  await new Promise<void>((resolve, reject) => {
    ws.once('open', () => resolve());
    ws.once('unexpected-response', (_req, res) => {
      reject(new Error(`Unexpected WS response ${res.statusCode}`));
    });
    ws.once('error', (err) => reject(err));
  });

  await vi.waitFor(() => {
    expect(frames.some((f) => f.type === 'connected')).toBe(true);
  });

  return { ws, frames };
}

async function expectWsUpgradeStatus(
  url: string,
  options: { headers?: Record<string, string>; protocols?: string[] }
): Promise<{ statusCode: number; bodyText: string }> {
  return new Promise((resolve, reject) => {
    const ws = options.protocols
      ? new WebSocket(url, options.protocols, { headers: options.headers })
      : new WebSocket(url, { headers: options.headers });

    ws.once('unexpected-response', (_req, res) => {
      const chunks: Buffer[] = [];
      res.on('data', (chunk: Buffer) => chunks.push(chunk));
      res.on('end', () => {
        ws.terminate();
        resolve({
          statusCode: res.statusCode ?? 0,
          bodyText: Buffer.concat(chunks).toString('utf8')
        });
      });
    });
    ws.once('open', () => {
      ws.close();
      reject(new Error('Expected WebSocket upgrade to be rejected, but it opened'));
    });
    ws.once('error', () => {
      // ignore after unexpected-response
    });
  });
}

describe('Phase 2B Step 5 — Comprehensive 16-Area Security Regression & Integration Suite', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    vi.useRealTimers();
    while (cleanups.length > 0) {
      const fn = cleanups.pop()!;
      await fn();
    }
  });

  // =========================================================================
  // AREA 1: Shared Security Primitives
  // =========================================================================
  describe('Area 01: Shared Security Primitives', () => {
    it('strips camelCase, snake_case, kebab-case, spaced, and uppercase sensitive keys across nested structures', () => {
      expect(isSensitiveMetadataKey('apiKey')).toBe(true);
      expect(isSensitiveMetadataKey('api_key')).toBe(true);
      expect(isSensitiveMetadataKey('API-KEY')).toBe(true);
      expect(isSensitiveMetadataKey('private_message')).toBe(true);
      expect(isSensitiveMetadataKey('Signed_Identity_Key')).toBe(true);
      expect(isSensitiveMetadataKey('correlationId')).toBe(false);

      const nestedMap = new Map<string, unknown>([
        ['session_key', 'secret-session'],
        ['safeMetric', 42]
      ]);

      const output = sanitizeSecurityMetadata({
        safeNote: 'bot updated',
        password: 'p1',
        passwd: 'p2',
        pwd: 'p3',
        passphrase: 'p4',
        apiKey: 'sk-camel',
        api_key: 'sk-snake',
        'Auth-State': { creds: { noise_key: 'n1' } },
        private_message: 'hello',
        chatBody: 'body',
        wsTicket: 'tkt',
        items: [
          {
            label: 'ok',
            jwt: 'secret-jwt',
            raw_message: 'raw',
            message_content: 'secret text'
          }
        ],
        tags: new Set(['tag1', { confirm_password: 'cp', publicTag: 'ok' }]),
        mapData: nestedMap
      });

      expect(output).toEqual({
        safeNote: 'bot updated',
        items: [{ label: 'ok' }],
        tags: ['tag1', { publicTag: 'ok' }],
        mapData: { safeMetric: 42 }
      });
    });

    it('redacts binary buffers, blocks prototype pollution keys, detects cycles/maxDepth, and scrubs inline tokens', () => {
      const circular: Record<string, unknown> = { ok: 'yes' };
      circular.self = circular;

      const withProto = JSON.parse('{"__proto__":{"polluted":true},"safe":"val"}') as Record<
        string,
        unknown
      >;
      Object.defineProperty(withProto, 'constructor', { value: 'bad', enumerable: true });

      const deep = { a: { b: { c: { d: 'too-deep' } } } };

      const output = sanitizeSecurityMetadata(
        {
          buf: Buffer.from('raw-creds'),
          u8: new Uint8Array([1, 2, 3]),
          ab: new ArrayBuffer(8),
          circular,
          withProto,
          deep,
          note: 'line1\r\nline2\u0000 Bearer abcdefgh123456 eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.sig123456'
        },
        { maxDepth: 3 }
      );

      expect(output.buf).toBe('[REDACTED_BINARY]');
      expect(output.u8).toBe('[REDACTED_BINARY]');
      expect(output.ab).toBe('[REDACTED_BINARY]');
      expect((output.circular as Record<string, unknown>).self).toBe('[CIRCULAR]');
      expect(Object.hasOwn(output.withProto as object, 'constructor')).toBe(false);
      expect((output.withProto as Record<string, unknown>).safe).toBe('val');
      expect(((output.deep as Record<string, unknown>).a as Record<string, unknown>).b).toBe(
        '[MAX_DEPTH]'
      );
      expect(output.note).toBe('line1 line2  Bearer [REDACTED] [REDACTED_JWT]');
      expect(sanitizeSecurityMetadata([] as unknown as Record<string, unknown>)).toEqual({});
      expect(sanitizeFreeText('hello\u0007world', 5)).toBe('hello');
    });
  });

  // =========================================================================
  // AREA 2: RBAC & Authorization
  // =========================================================================
  describe('Area 02: RBAC & Authorization', () => {
    it('enforces deny-by-default for empty/unknown roles and separates customer vs full_owner permissions', () => {
      expect(resolvePermissionsForRoles([]).size).toBe(0);
      expect(resolvePermissionsForRoles(['super_admin', 'owner', 'moderator']).size).toBe(0);
      expect(hasPermission([SYSTEM_ROLES.CUSTOMER], PERMISSIONS.BOTS_CREATE_OWN)).toBe(true);
      expect(hasPermission([SYSTEM_ROLES.CUSTOMER], PERMISSIONS.BOTS_READ_ANY)).toBe(false);
      expect(hasPermission([SYSTEM_ROLES.CUSTOMER], PERMISSIONS.WS_SUBSCRIBE_ADMIN)).toBe(false);
      expect(hasPermission([SYSTEM_ROLES.FULL_OWNER], PERMISSIONS.ROLES_FULL_OWNER_GRANT)).toBe(
        true
      );
      expect(hasPermission([SYSTEM_ROLES.FULL_OWNER], PERMISSIONS.WS_SUBSCRIBE_ADMIN)).toBe(true);
    });

    it('rejects client role spoofing headers/bodies, denies customer admin access, and reflects live DB role revocation immediately', async () => {
      const config = makeConfig();
      const store = new InMemoryStep5Store();
      const redis = new FakeSecurityRedis();
      const passwordHasher = new Argon2idPasswordHasher({
        memoryCost: 4096,
        timeCost: 2,
        parallelism: 1,
        maxConcurrency: 4
      });
      const pwHash = await passwordHasher.hash('StrongPass!2026');

      const customer = store.seedUser({
        name: 'Customer One',
        username: 'cust_one',
        email: 'cust1@example.com',
        passwordHash: pwHash,
        roles: [SYSTEM_ROLES.CUSTOMER]
      });
      const owner = store.seedUser({
        name: 'Owner Two',
        username: 'owner_two',
        email: 'owner2@example.com',
        passwordHash: pwHash,
        roles: [SYSTEM_ROLES.CUSTOMER, SYSTEM_ROLES.FULL_OWNER]
      });
      // Keep an extra owner so owner2 can be revoked
      store.seedUser({
        name: 'Root Owner',
        username: 'root_owner',
        email: 'root@example.com',
        passwordHash: pwHash,
        roles: [SYSTEM_ROLES.CUSTOMER, SYSTEM_ROLES.FULL_OWNER]
      });

      const runtime = createApiRuntime({
        config,
        logger: silentLogger,
        checkDatabase: async () => ({ status: 'up' }),
        checkRedis: async () => ({ status: 'up' }),
        redis: redis as never,
        securityRedis: redis as never,
        authRepository: store,
        botsRepository: store,
        adminRepository: store,
        auditLogRepository: store,
        passwordHasher
      });
      const server = http.createServer(runtime.app);
      const { baseUrl } = await startServer(server);
      cleanups.push(() => closeServer(server, runtime.wsGateway));

      const tokenService = new TokenService({
        accessTokenSecret: ACCESS_SECRET,
        tokenHashSecret: HASH_SECRET_V1,
        accessTokenTtlSeconds: 900
      });

      const custAuth = await createSessionForUser(store, tokenService, customer);
      const ownerAuth = await createSessionForUser(store, tokenService, owner);

      // Customer tries admin endpoint with spoofed X-Role and body.roles
      const deniedRes = await fetch(`${baseUrl}/api/v2/admin/users`, {
        headers: {
          authorization: `Bearer ${custAuth.accessToken}`,
          'x-role': 'full_owner',
          'x-user-id': owner.id
        }
      });
      expect(deniedRes.status).toBe(403);
      expect(store.auditLogs.some((a) => a.action === 'rbac.privileged_action_denied')).toBe(true);

      // Owner can access admin status initially
      const okBefore = await fetch(`${baseUrl}/api/v2/admin/status`, {
        headers: { authorization: `Bearer ${ownerAuth.accessToken}` }
      });
      expect(okBefore.status).toBe(200);

      // Live DB role revocation even while JWT still contains ['customer', 'full_owner']
      owner.roles = [SYSTEM_ROLES.CUSTOMER];
      const deniedAfter = await fetch(`${baseUrl}/api/v2/admin/status`, {
        headers: { authorization: `Bearer ${ownerAuth.accessToken}` }
      });
      expect(deniedAfter.status).toBe(403);
    });
  });

  // =========================================================================
  // AREA 3: Bot Isolation
  // =========================================================================
  describe('Area 03: Bot Isolation & Uniform BOT_NOT_FOUND Policy', () => {
    it('enforces uniform 404 BOT_NOT_FOUND across HTTP and WS for cross-tenant access and audits tampering', async () => {
      const config = makeConfig();
      const store = new InMemoryStep5Store();
      const redis = new FakeSecurityRedis();
      const broker = redis.broker;
      const signer = new WsPubSubSigner({ tokenHashSecret: HASH_SECRET_V1, instanceId: 'api-a' });
      const sub = new FakePubSubSubscriber(broker);
      let gwRef: AuthenticatedWebSocketGateway | null = null;
      const wsPubSubBus = new WsPubSubBus({
        publisher: redis,
        subscriber: sub,
        signer,
        logger: silentLogger,
        deduplicator: new BoundedEventDeduplicator(),
        onControlEvent: (ev) => gwRef?.applySecurityRevocationEvent(ev),
        onBotEvent: (ev) => gwRef?.applyRemoteBotEvent(ev),
        onDegraded: (reason) => gwRef?.setControlPlaneDegraded(true, reason),
        onRecovered: async () => {
          await gwRef?.handleControlPlaneRecovered();
        }
      });

      const passwordHasher = new Argon2idPasswordHasher({
        memoryCost: 4096,
        timeCost: 2,
        parallelism: 1,
        maxConcurrency: 4
      });
      const pwHash = await passwordHasher.hash('StrongPass!2026');

      const tenantA = store.seedUser({
        name: 'Tenant A',
        username: 'tenant_a',
        email: 'ta@example.com',
        passwordHash: pwHash
      });
      const tenantB = store.seedUser({
        name: 'Tenant B',
        username: 'tenant_b',
        email: 'tb@example.com',
        passwordHash: pwHash
      });

      const botB = await store.createBot({
        ownerUserId: tenantB.id,
        actorUserId: tenantB.id,
        name: 'Tenant B Bot',
        isAdminAction: false
      });

      await wsPubSubBus.start();
      const runtime = createApiRuntime({
        config,
        logger: silentLogger,
        checkDatabase: async () => ({ status: 'up' }),
        checkRedis: async () => ({ status: 'up' }),
        redis: redis as never,
        securityRedis: redis as never,
        authRepository: store,
        botsRepository: store,
        adminRepository: store,
        auditLogRepository: store,
        passwordHasher,
        wsPubSubBus
      });
      gwRef = runtime.wsGateway!;
      const server = http.createServer(runtime.app);
      runtime.wsGateway!.attach(server);
      const { baseUrl, wsUrl } = await startServer(server);
      cleanups.push(async () => {
        await wsPubSubBus.stop();
        await closeServer(server, runtime.wsGateway);
      });

      const tokenService = new TokenService({
        accessTokenSecret: ACCESS_SECRET,
        tokenHashSecret: HASH_SECRET_V1,
        accessTokenTtlSeconds: 900
      });
      const authA = await createSessionForUser(store, tokenService, tenantA);

      // Cross-tenant attempts on Tenant B's bot vs random missing UUID yield identical 404 BOT_NOT_FOUND
      const missingId = crypto.randomUUID();
      const crossCalls: Array<Promise<globalThis.Response>> = [
        fetch(`${baseUrl}/api/v2/bots/${botB.id}`, {
          headers: { authorization: `Bearer ${authA.accessToken}` }
        }),
        fetch(`${baseUrl}/api/v2/bots/${botB.id}`, {
          method: 'PATCH',
          headers: {
            authorization: `Bearer ${authA.accessToken}`,
            'content-type': 'application/json'
          },
          body: JSON.stringify({ name: 'Hijacked' })
        }),
        fetch(`${baseUrl}/api/v2/bots/${botB.id}`, {
          method: 'DELETE',
          headers: { authorization: `Bearer ${authA.accessToken}` }
        }),
        fetch(`${baseUrl}/api/v2/bots/${botB.id}/lifecycle`, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${authA.accessToken}`,
            'content-type': 'application/json'
          },
          body: JSON.stringify({ action: 'deactivate' })
        }),
        fetch(`${baseUrl}/api/v2/bots/${botB.id}/config`, {
          headers: { authorization: `Bearer ${authA.accessToken}` }
        }),
        fetch(`${baseUrl}/api/v2/bots/${botB.id}/session`, {
          headers: { authorization: `Bearer ${authA.accessToken}` }
        }),
        fetch(`${baseUrl}/api/v2/bots/${botB.id}/logs`, {
          headers: { authorization: `Bearer ${authA.accessToken}` }
        }),
        fetch(`${baseUrl}/api/v2/bots/${botB.id}/analytics`, {
          headers: { authorization: `Bearer ${authA.accessToken}` }
        })
      ];

      for (const promise of crossCalls) {
        const res = await promise;
        expect(res.status).toBe(404);
        const json = (await res.json()) as { error: { code: string } };
        expect(json.error.code).toBe('BOT_NOT_FOUND');
      }

      const missingRes = await fetch(`${baseUrl}/api/v2/bots/${missingId}`, {
        headers: { authorization: `Bearer ${authA.accessToken}` }
      });
      expect(missingRes.status).toBe(404);
      expect(
        store.auditLogs.filter((a) => a.action === 'security.unauthorized_bot_access').length
      ).toBe(8);

      // Ownership spoofing rejection
      const spoofCreate = await fetch(`${baseUrl}/api/v2/bots`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${authA.accessToken}`,
          'content-type': 'application/json'
        },
        body: JSON.stringify({ name: 'Spoofed', ownerId: tenantB.id })
      });
      expect(spoofCreate.status).toBe(403);
      expect(
        store.auditLogs.some((a) => a.action === 'security.ownership_override_attempt')
      ).toBe(true);

      // Owner creates own bot & exercises allowed lifecycle vs forbidden suspend vs deferred start
      const createOwn = await fetch(`${baseUrl}/api/v2/bots`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${authA.accessToken}`,
          'content-type': 'application/json'
        },
        body: JSON.stringify({ name: 'Tenant A Own Bot' })
      });
      expect(createOwn.status).toBe(201);
      const botA = ((await createOwn.json()) as { data: { bot: BotResource } }).data.bot;

      const suspendAttempt = await fetch(`${baseUrl}/api/v2/bots/${botA.id}/lifecycle`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${authA.accessToken}`,
          'content-type': 'application/json'
        },
        body: JSON.stringify({ action: 'suspend' })
      });
      expect(suspendAttempt.status).toBe(403);

      const startDeferred = await fetch(`${baseUrl}/api/v2/bots/${botA.id}/lifecycle`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${authA.accessToken}`,
          'content-type': 'application/json'
        },
        body: JSON.stringify({ action: 'start' })
      });
      expect(startDeferred.status).toBe(501);

      const archiveRes = await fetch(`${baseUrl}/api/v2/bots/${botA.id}/lifecycle`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${authA.accessToken}`,
          'content-type': 'application/json'
        },
        body: JSON.stringify({ action: 'archive' })
      });
      expect(archiveRes.status).toBe(200);

      // WS cross-tenant subscribe also returns uniform BOT_NOT_FOUND
      const ticket = await mintWsTicket(baseUrl, authA.accessToken);
      const { ws, frames } = await openWsWithTicket(wsUrl, ticket);
      ws.send(JSON.stringify({ type: 'subscribe', channel: 'bot', botId: botB.id }));
      await vi.waitFor(() => {
        expect(frames.some((f) => f.type === 'error' && f.code === 'BOT_NOT_FOUND')).toBe(true);
      });
      ws.close();
    });

    it('delivers remote Pub/Sub control revocations to the receiving gateway via applySecurityRevocationEvent, deduplicates repeats, and preserves local revocation', async () => {
      const config = makeConfig();
      const store = new InMemoryStep5Store();
      const broker = new InMemoryPubSubBroker();
      const redis = new FakeSecurityRedis({ broker });
      const sharedDedupLocal = new BoundedEventDeduplicator(100, 60_000);
      const remoteSigner = new WsPubSubSigner({
        tokenHashSecret: HASH_SECRET_V1,
        instanceId: 'api-remote'
      });
      const localSigner = new WsPubSubSigner({
        tokenHashSecret: HASH_SECRET_V1,
        instanceId: 'api-local'
      });
      const pgSignerRemote = new PgRevocationSigner({
        tokenHashSecret: HASH_SECRET_V1,
        instanceId: 'api-remote'
      });
      const pgSignerLocal = new PgRevocationSigner({
        tokenHashSecret: HASH_SECRET_V1,
        instanceId: 'api-local'
      });

      const remotePubSubBus = new WsPubSubBus({
        publisher: redis,
        subscriber: new FakePubSubSubscriber(broker),
        signer: remoteSigner,
        logger: silentLogger,
        deduplicator: new BoundedEventDeduplicator(100, 60_000),
        onControlEvent: () => undefined,
        onBotEvent: () => undefined
      });

      let gwRef: AuthenticatedWebSocketGateway | null = null;
      const deliveredControlTypes: string[] = [];
      const localPubSubBus = new WsPubSubBus({
        publisher: redis,
        subscriber: new FakePubSubSubscriber(broker),
        signer: localSigner,
        logger: silentLogger,
        deduplicator: sharedDedupLocal,
        onControlEvent: (ev) => {
          deliveredControlTypes.push(`${ev.type}:${ev.eventId}`);
          gwRef?.applySecurityRevocationEvent(ev);
        },
        onBotEvent: (ev) => gwRef?.applyRemoteBotEvent(ev),
        onDegraded: (reason) => gwRef?.setControlPlaneDegraded(true, reason),
        onRecovered: async () => {
          await gwRef?.handleControlPlaneRecovered();
        }
      });

      let pgClientLocal!: FakePgListenerClient;
      const pgListenerLocal = new PgRevocationListener({
        connectionString: 'postgresql://user:pass@localhost:5432/haxtanx',
        signer: pgSignerLocal,
        logger: silentLogger,
        deduplicator: sharedDedupLocal,
        clientFactory: () => {
          pgClientLocal = new FakePgListenerClient();
          return pgClientLocal;
        },
        onEvent: (ev) => {
          deliveredControlTypes.push(`pg:${ev.type}:${ev.eventId}`);
          gwRef?.applySecurityRevocationEvent(ev);
        }
      });

      const passwordHasher = new Argon2idPasswordHasher({
        memoryCost: 4096,
        timeCost: 2,
        parallelism: 1,
        maxConcurrency: 4
      });
      const pwHash = await passwordHasher.hash('StrongPass!2026');
      const ownerA = store.seedUser({
        name: 'Owner A',
        username: 'remote_owner_a',
        email: 'roa@example.com',
        passwordHash: pwHash
      });
      const ownerB = store.seedUser({
        name: 'Owner B',
        username: 'remote_owner_b',
        email: 'rob@example.com',
        passwordHash: pwHash
      });

      const botA = await store.createBot({
        ownerUserId: ownerA.id,
        actorUserId: ownerA.id,
        name: 'Remote Test Bot A',
        isAdminAction: false
      });
      const botB = await store.createBot({
        ownerUserId: ownerB.id,
        actorUserId: ownerB.id,
        name: 'Remote Test Bot B',
        isAdminAction: false
      });

      await remotePubSubBus.start();
      await localPubSubBus.start();
      await pgListenerLocal.start();

      const runtime = createApiRuntime({
        config,
        logger: silentLogger,
        checkDatabase: async () => ({ status: 'up' }),
        checkRedis: async () => ({ status: 'up' }),
        redis: redis as never,
        securityRedis: redis as never,
        authRepository: store,
        botsRepository: store,
        adminRepository: store,
        auditLogRepository: store,
        passwordHasher,
        wsPubSubBus: localPubSubBus
      });
      const gw = runtime.wsGateway!;
      gwRef = gw;
      const applySpy = vi.spyOn(gw, 'applySecurityRevocationEvent');
      const server = http.createServer(runtime.app);
      gw.attach(server);
      const { baseUrl, wsUrl } = await startServer(server);
      cleanups.push(async () => {
        await pgListenerLocal.stop();
        await localPubSubBus.stop();
        await remotePubSubBus.stop();
        await closeServer(server, gw);
      });

      const tokenService = new TokenService({
        accessTokenSecret: ACCESS_SECRET,
        tokenHashSecret: HASH_SECRET_V1,
        accessTokenTtlSeconds: 900
      });
      const authA = await createSessionForUser(store, tokenService, ownerA);
      const authB = await createSessionForUser(store, tokenService, ownerB);

      const ticketA = await mintWsTicket(baseUrl, authA.accessToken);
      const ticketB = await mintWsTicket(baseUrl, authB.accessToken);
      const connA = await openWsWithTicket(wsUrl, ticketA);
      const connB = await openWsWithTicket(wsUrl, ticketB);

      connA.ws.send(JSON.stringify({ type: 'subscribe', channel: 'bot', botId: botA.id }));
      connB.ws.send(JSON.stringify({ type: 'subscribe', channel: 'bot', botId: botB.id }));
      await vi.waitFor(() => {
        expect(connA.frames.some((f) => f.type === 'subscribed' && f.botId === botA.id)).toBe(true);
        expect(connB.frames.some((f) => f.type === 'subscribed' && f.botId === botB.id)).toBe(true);
      });

      // 1. Remote Pub/Sub bot_deleted arrives on subscriber callback -> invokes applySecurityRevocationEvent
      //    and revokes Owner B's active subscription without affecting Owner A.
      const pgDuplicate = pgSignerRemote.sign({ type: 'bot_deleted', botId: botB.id });
      const botDeletedEvent = await remotePubSubBus.publishControl(
        {
          type: 'bot_deleted',
          botId: botB.id
        },
        { eventId: pgDuplicate.eventId }
      );

      await vi.waitFor(() => {
        expect(
          connB.frames.some(
            (f) =>
              f.type === 'subscription_revoked' &&
              f.botId === botB.id &&
              f.reason === 'bot_deleted'
          )
        ).toBe(true);
      });
      expect(deliveredControlTypes).toContain(`bot_deleted:${botDeletedEvent.eventId}`);
      expect(applySpy).toHaveBeenCalledTimes(1);
      expect(applySpy).toHaveBeenLastCalledWith(
        expect.objectContaining({
          type: 'bot_deleted',
          botId: botB.id,
          eventId: botDeletedEvent.eventId
        })
      );
      expect(connA.frames.some((f) => f.type === 'subscription_revoked')).toBe(false);

      // 2. Duplicate delivery (same eventId replayed over Pub/Sub & PG NOTIFY) is deduplicated cleanly
      broker.publish(WS_CONTROL_CHANNEL, JSON.stringify(botDeletedEvent));
      pgClientLocal.emitNotification({
        channel: PG_SECURITY_REVOCATIONS_CHANNEL,
        payload: JSON.stringify(pgDuplicate)
      });
      await new Promise((resolve) => setTimeout(resolve, 25));
      expect(applySpy).toHaveBeenCalledTimes(1);
      expect(deliveredControlTypes).toEqual([`bot_deleted:${botDeletedEvent.eventId}`]);

      // 3. Remote Pub/Sub session_revoked disconnects Owner B's socket (4401) while Owner A stays open
      const closeBPromise = new Promise<number>((resolve) => {
        connB.ws.once('close', (code) => resolve(code));
      });
      const sessionRevokedEvent = await remotePubSubBus.publishControl({
        type: 'session_revoked',
        userId: ownerB.id,
        sessionId: authB.sessionId,
        reason: 'remote_logout'
      });
      expect(await closeBPromise).toBe(WS_CLOSE_CODE_UNAUTHORIZED);
      expect(applySpy).toHaveBeenCalledTimes(2);
      expect(applySpy).toHaveBeenLastCalledWith(
        expect.objectContaining({
          type: 'session_revoked',
          sessionId: authB.sessionId,
          eventId: sessionRevokedEvent.eventId
        })
      );
      expect(connA.ws.readyState).toBe(WebSocket.OPEN);

      // 4. Local deletion via HTTP API still revokes Owner A's subscription cleanly
      const deleteARes = await fetch(`${baseUrl}/api/v2/bots/${botA.id}`, {
        method: 'DELETE',
        headers: { authorization: `Bearer ${authA.accessToken}` }
      });
      expect(deleteARes.status).toBe(200);
      await vi.waitFor(() => {
        expect(
          connA.frames.some(
            (f) => f.type === 'subscription_revoked' && f.botId === botA.id
          )
        ).toBe(true);
      });
      connA.ws.close();
    });
  });

  // =========================================================================
  // AREA 4: Full Owner Protection
  // =========================================================================
  describe('Area 04: Full Owner Protection & Advisory Lock Serialization', () => {
    it('executes advisory lock SQL in PostgresAdminRepository and blocks last active full_owner revoke/suspend', async () => {
      const ownerId = crypto.randomUUID();
      const roleId = crypto.randomUUID();

      const { db, queries } = createSqlCapturingDrizzleDb((text) => {
        const lower = text.toLowerCase();
        if (lower.includes('from "roles"') && lower.includes('where')) {
          return {
            rows: [
              {
                id: roleId,
                code: SYSTEM_ROLES.FULL_OWNER,
                name: 'Full Owner',
                description: null,
                is_system: true,
                created_at: new Date(),
                updated_at: new Date()
              }
            ]
          };
        }
        if (lower.includes('from "users"') && lower.includes('for update')) {
          return {
            rows: [
              {
                id: ownerId,
                name: 'Sole Owner',
                username: 'sole_owner',
                email: 'sole@example.com',
                phone_number: null,
                password_hash: 'hash',
                email_verified: true,
                email_verified_at: new Date(),
                phone_verified: false,
                phone_verified_at: null,
                account_status: 'active',
                created_at: new Date(),
                updated_at: new Date(),
                last_login_at: null
              }
            ]
          };
        }
        if (lower.includes('inner join "users"') && lower.includes('from "user_roles"')) {
          return {
            rows: [{ user_id: ownerId }]
          };
        }
        if (lower.includes('from "user_roles"') && lower.includes('for update')) {
          return {
            rows: [
              {
                id: crypto.randomUUID(),
                user_id: ownerId,
                role_id: roleId,
                assigned_by_user_id: null,
                assigned_reason: 'bootstrap',
                assigned_at: new Date(),
                revoked_at: null
              }
            ]
          };
        }
        return { rows: [] };
      });

      const repo = new PostgresAdminRepository(db);
      const revokeResult = await repo.revokeFullOwner({
        actorUserId: ownerId,
        targetUserId: ownerId,
        reason: 'attempt_self_revoke'
      });

      expect(revokeResult).toEqual({ outcome: 'last_full_owner_protected' });
      expect(
        queries.some(
          (q) =>
            q.text.includes('pg_advisory_xact_lock') &&
            q.values.includes(FULL_OWNER_ADVISORY_LOCK_KEY)
        )
      ).toBe(true);
      expect(queries.some((q) => q.text.includes('audit_logs'))).toBe(true);
    });

    it('blocks revoking or suspending last full_owner via Admin API, blocks inactive grants, and protects bootstrapFullOwner', async () => {
      const config = makeConfig({
        MAIN_OWNER_WHATSAPP_IDENTITY: '923294288735@s.whatsapp'
      });
      const store = new InMemoryStep5Store();
      const redis = new FakeSecurityRedis();
      const passwordHasher = new Argon2idPasswordHasher({
        memoryCost: 4096,
        timeCost: 2,
        parallelism: 1,
        maxConcurrency: 4
      });
      const pwHash = await passwordHasher.hash('StrongPass!2026');

      const soleOwner = store.seedUser({
        name: 'Sole Owner',
        username: 'sole_owner',
        email: 'sole@example.com',
        passwordHash: pwHash,
        roles: [SYSTEM_ROLES.CUSTOMER, SYSTEM_ROLES.FULL_OWNER]
      });
      const suspendedUser = store.seedUser({
        name: 'Suspended',
        username: 'susp_user',
        email: 'susp@example.com',
        passwordHash: pwHash,
        accountStatus: 'suspended'
      });
      const secondActive = store.seedUser({
        name: 'Second Active',
        username: 'second_active',
        email: 'second@example.com',
        passwordHash: pwHash
      });

      const runtime = createApiRuntime({
        config,
        logger: silentLogger,
        checkDatabase: async () => ({ status: 'up' }),
        checkRedis: async () => ({ status: 'up' }),
        redis: redis as never,
        securityRedis: redis as never,
        authRepository: store,
        botsRepository: store,
        adminRepository: store,
        auditLogRepository: store,
        passwordHasher
      });
      const server = http.createServer(runtime.app);
      const { baseUrl } = await startServer(server);
      cleanups.push(() => closeServer(server, runtime.wsGateway));

      const tokenService = new TokenService({
        accessTokenSecret: ACCESS_SECRET,
        tokenHashSecret: HASH_SECRET_V1,
        accessTokenTtlSeconds: 900
      });
      const ownerAuth = await createSessionForUser(store, tokenService, soleOwner);

      // Admin status confirms WhatsApp identity is strictly unverified metadata
      const statusRes = await fetch(`${baseUrl}/api/v2/admin/status`, {
        headers: { authorization: `Bearer ${ownerAuth.accessToken}` }
      });
      const statusBody = (await statusRes.json()) as {
        data: { mainOwnerWhatsAppIdentity: { configured: boolean; verificationStatus: string } };
      };
      expect(statusBody.data.mainOwnerWhatsAppIdentity.configured).toBe(true);
      expect(statusBody.data.mainOwnerWhatsAppIdentity.verificationStatus).toBe(
        'unverified_metadata_only'
      );

      // Revoking sole owner blocked with 409 LAST_FULL_OWNER_PROTECTED
      const revokeSole = await fetch(`${baseUrl}/api/v2/admin/roles/full-owner/revoke`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${ownerAuth.accessToken}`,
          'content-type': 'application/json'
        },
        body: JSON.stringify({ userId: soleOwner.id })
      });
      expect(revokeSole.status).toBe(409);

      // Suspending sole owner blocked with 409 LAST_FULL_OWNER_PROTECTED
      const suspendSole = await fetch(`${baseUrl}/api/v2/admin/users/${soleOwner.id}/status`, {
        method: 'PATCH',
        headers: {
          authorization: `Bearer ${ownerAuth.accessToken}`,
          'content-type': 'application/json'
        },
        body: JSON.stringify({ accountStatus: 'suspended' })
      });
      expect(suspendSole.status).toBe(409);

      // Granting full_owner to suspended user blocked with 409 TARGET_USER_INACTIVE
      const grantInactive = await fetch(`${baseUrl}/api/v2/admin/roles/full-owner/grant`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${ownerAuth.accessToken}`,
          'content-type': 'application/json'
        },
        body: JSON.stringify({ userId: suspendedUser.id })
      });
      expect(grantInactive.status).toBe(409);

      // Granting & revoking second active owner succeeds and records audit events
      const grantSecond = await fetch(`${baseUrl}/api/v2/admin/roles/full-owner/grant`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${ownerAuth.accessToken}`,
          'content-type': 'application/json'
        },
        body: JSON.stringify({ userId: secondActive.id, reason: 'co-owner' })
      });
      expect(grantSecond.status).toBe(200);
      expect(store.auditLogs.some((a) => a.action === 'rbac.full_owner_granted')).toBe(true);

      const revokeSecond = await fetch(`${baseUrl}/api/v2/admin/roles/full-owner/revoke`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${ownerAuth.accessToken}`,
          'content-type': 'application/json'
        },
        body: JSON.stringify({ userId: secondActive.id, reason: 'step-down' })
      });
      expect(revokeSecond.status).toBe(200);
      expect(store.auditLogs.some((a) => a.action === 'rbac.full_owner_revoked')).toBe(true);

      // bootstrapFullOwner refuses without confirmBootstrap or when active full_owner exists
      const { db } = createSqlCapturingDrizzleDb((text) => {
        if (text.toLowerCase().includes('from "roles"')) {
          return { rows: [{ id: crypto.randomUUID(), code: SYSTEM_ROLES.FULL_OWNER }] };
        }
        if (text.toLowerCase().includes('from "user_roles"')) {
          return { rows: [{ id: crypto.randomUUID() }] };
        }
        return { rows: [] };
      });
      await expect(
        bootstrapFullOwner(db, { targetEmail: 'a@example.com', confirmBootstrap: false })
      ).rejects.toThrow(/confirmation/i);
      await expect(
        bootstrapFullOwner(db, { targetEmail: 'a@example.com', confirmBootstrap: true })
      ).rejects.toThrow(/already exists/i);
    });
  });

  // =========================================================================
  // AREA 5: Audit Logging
  // =========================================================================
  describe('Area 05: Audit Logging & Immutability Enforcement', () => {
    it('sanitizes audit metadata at SQL persistence/read layer, scrubs CRLF request IDs, enforces 405 immutability, and survives audit failure', async () => {
      const { db, queries } = createSqlCapturingDrizzleDb((text) => {
        if (text.toLowerCase().includes('count(')) {
          return { rows: [{ total: 1 }] };
        }
        return {
          rows: [
            {
              id: crypto.randomUUID(),
              actor_user_id: null,
              action: 'ws.test',
              target_type: 'ws',
              target_id: null,
              metadata: {
                safeField: 'ok',
                api_key: 'should-redact-on-read',
                nested: [{ private_key: 'leak', ok: 1 }]
              },
              ip_address: '127.0.0.1',
              created_at: new Date()
            }
          ]
        };
      });

      const auditRepo = new PostgresAuditLogRepository(db);
      await auditRepo.recordAuditEvent({
        actorUserId: null,
        action: 'auth.test',
        targetType: 'session',
        metadata: {
          note: 'Bearer supersecrettoken1234',
          password: 'pw',
          api_key: 'sk-1',
          nested: { auth_state: 'raw', keep: 'yes' }
        },
        ipAddress: '127.0.0.1'
      });

      const insertQuery = queries.find((q) => q.text.toLowerCase().includes('insert into "audit_logs"'));
      expect(insertQuery).toBeDefined();
      const serializedInserted = JSON.stringify(insertQuery!.values);
      expect(serializedInserted).not.toContain('supersecrettoken1234');
      expect(serializedInserted).not.toContain('sk-1');
      expect(serializedInserted).not.toContain('auth_state');
      expect(serializedInserted).toContain('Bearer [REDACTED]');

      const listed = await auditRepo.listAuditLogs({ page: 1, pageSize: 10 });
      expect(listed.items[0]!.metadata).toEqual({
        safeField: 'ok',
        nested: [{ ok: 1 }]
      });

      // Full HTTP immutability & request logging check (req.path only, X-Request-Id sanitization)
      const logLines: string[] = [];
      const capturingLogger = createLogger({
        service: 'audit-test',
        level: 'info',
        environment: 'test',
        destination: {
          write(chunk: string) {
            logLines.push(chunk);
          }
        }
      });

      const config = makeConfig();
      const store = new InMemoryStep5Store();
      const redis = new FakeSecurityRedis();
      const passwordHasher = new Argon2idPasswordHasher({
        memoryCost: 4096,
        timeCost: 2,
        parallelism: 1,
        maxConcurrency: 4
      });
      const pwHash = await passwordHasher.hash('StrongPass!2026');
      const owner = store.seedUser({
        name: 'Audit Owner',
        username: 'audit_owner',
        email: 'auditowner@example.com',
        passwordHash: pwHash,
        roles: [SYSTEM_ROLES.CUSTOMER, SYSTEM_ROLES.FULL_OWNER]
      });

      const runtime = createApiRuntime({
        config,
        logger: capturingLogger,
        checkDatabase: async () => ({ status: 'up' }),
        checkRedis: async () => ({ status: 'up' }),
        redis: redis as never,
        authRepository: store,
        botsRepository: store,
        adminRepository: store,
        auditLogRepository: store,
        passwordHasher,
        requireWsControlPlane: false
      });
      const server = http.createServer(runtime.app);
      runtime.wsGateway!.attach(server);
      const { baseUrl, wsUrl } = await startServer(server);
      cleanups.push(() => closeServer(server, runtime.wsGateway));

      const tokenService = new TokenService({
        accessTokenSecret: ACCESS_SECRET,
        tokenHashSecret: HASH_SECRET_V1,
        accessTokenTtlSeconds: 900
      });
      const ownerAuth = await createSessionForUser(store, tokenService, owner);

      // CRLF / unsafe X-Request-Id is replaced cleanly; query string ?token=... never logged
      const readLogs = await fetch(`${baseUrl}/api/v2/admin/audit-logs?action=x&token=SECRET_Q`, {
        headers: {
          authorization: `Bearer ${ownerAuth.accessToken}`,
          'x-request-id': 'bad id with spaces\r\n'
        }
      });
      expect(readLogs.status).toBe(200);
      expect(readLogs.headers.get('x-request-id')).toMatch(/^[0-9a-f-]{36}$/i);
      const joinedLogs = logLines.join('\n');
      expect(joinedLogs).not.toContain('SECRET_Q');

      for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
        const tamperRes = await fetch(`${baseUrl}/api/v2/admin/audit-logs`, {
          method,
          headers: {
            authorization: `Bearer ${ownerAuth.accessToken}`,
            'x-request-id': 'safe-corr-id-99'
          }
        });
        expect(tamperRes.status).toBe(405);
        expect(tamperRes.headers.get('allow')).toBe('GET');
        const tamperJson = (await tamperRes.json()) as { error: { code: string } };
        expect(tamperJson.error.code).toBe('AUDIT_LOGS_IMMUTABLE');
      }

      const tamperAudit = store.auditLogs.find(
        (a) => a.action === 'security.audit_log_tamper_attempt'
      );
      expect(tamperAudit?.metadata.correlationId).toBe('safe-corr-id-99');

      // Best-effort WS audit failure must not crash rejection path
      store.failAuditInsertWith = new Error('audit DB write unavailable');
      const rejectRes = await expectWsUpgradeStatus(`${wsUrl}?token=bad`, {});
      expect(rejectRes.statusCode).toBe(401);
      store.failAuditInsertWith = null;
    });
  });

  // =========================================================================
  // AREA 6: Authentication & Sessions
  // =========================================================================
  describe('Area 06: Authentication, Sessions, Rotation & Logout Parity', () => {
    it('supports phone/email registration, Argon2id bounds, refresh reuse revocation, email verification, and cookie-only/Bearer logout', async () => {
      const config = makeConfig({ ARGON2_MAX_CONCURRENCY: '2' });
      const store = new InMemoryStep5Store();
      const redis = new FakeSecurityRedis();
      const passwordHasher = new Argon2idPasswordHasher({
        memoryCost: 4096,
        timeCost: 2,
        parallelism: 1,
        maxConcurrency: 2
      });

      const runtime = createApiRuntime({
        config,
        logger: silentLogger,
        checkDatabase: async () => ({ status: 'up' }),
        checkRedis: async () => ({ status: 'up' }),
        redis: redis as never,
        securityRedis: redis as never,
        authRepository: store,
        botsRepository: store,
        adminRepository: store,
        auditLogRepository: store,
        passwordHasher
      });
      const server = http.createServer(runtime.app);
      const { baseUrl } = await startServer(server);
      cleanups.push(() => closeServer(server, runtime.wsGateway));

      // Missing both email and phone -> 400 MISSING_CONTACT_METHOD
      const missingContact = await fetch(`${baseUrl}/api/v2/auth/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: TRUSTED_ORIGIN },
        body: JSON.stringify({
          name: 'No Contact',
          username: 'nocontact_u',
          password: 'StrongPassword#2026',
          confirmPassword: 'StrongPassword#2026'
        })
      });
      expect(missingContact.status).toBe(400);

      // Phone-only registration succeeds with not_applicable emailDelivery
      const regPhone = await fetch(`${baseUrl}/api/v2/auth/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: TRUSTED_ORIGIN },
        body: JSON.stringify({
          name: 'Phone Only',
          username: 'phone_only_user',
          phoneNumber: '+923001112233',
          password: 'StrongPassword#2026',
          confirmPassword: 'StrongPassword#2026'
        })
      });
      expect(regPhone.status).toBe(202);
      const regPhoneJson = (await regPhone.json()) as {
        data: { emailDelivery: { status: string } };
      };
      expect(regPhoneJson.data.emailDelivery.status).toBe('not_applicable');

      // Login via E.164 phone
      const loginPhone = await fetch(`${baseUrl}/api/v2/auth/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: TRUSTED_ORIGIN },
        body: JSON.stringify({
          identifier: '+923001112233',
          password: 'StrongPassword#2026'
        })
      });
      expect(loginPhone.status).toBe(200);
      const cookieHeader = loginPhone.headers.get('set-cookie')!;
      const cookiePair = cookieHeader.split(';')[0]!;
      const loginJson = (await loginPhone.json()) as {
        data: { accessToken: string; user: AuthenticatedUser };
      };
      expect(loginJson.data.user.roles).toEqual(['customer']);

      // Verify /me works with active session
      const meOk = await fetch(`${baseUrl}/api/v2/auth/me`, {
        headers: { authorization: `Bearer ${loginJson.data.accessToken}` }
      });
      expect(meOk.status).toBe(200);

      // Refresh rotation issues new cookie and invalidates old token past grace window
      const refreshRes = await fetch(`${baseUrl}/api/v2/auth/refresh`, {
        method: 'POST',
        headers: { origin: TRUSTED_ORIGIN, cookie: cookiePair }
      });
      expect(refreshRes.status).toBe(200);
      const newCookiePair = refreshRes.headers.get('set-cookie')!.split(';')[0]!;
      const refreshedJson = (await refreshRes.json()) as { data: { accessToken: string } };

      // Replay old cookie after grace window (>=10s simulated by updating session revokedAt)
      for (const s of store.sessions.values()) {
        if (s.revokedReason === 'rotated' && s.revokedAt) {
          s.revokedAt = new Date(Date.now() - 30_000);
        }
      }
      const reuseRes = await fetch(`${baseUrl}/api/v2/auth/refresh`, {
        method: 'POST',
        headers: { origin: TRUSTED_ORIGIN, cookie: cookiePair }
      });
      expect(reuseRes.status).toBe(401);

      // Bearer logout fallback when cookie absent still revokes session
      const secondLogin = await fetch(`${baseUrl}/api/v2/auth/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: TRUSTED_ORIGIN },
        body: JSON.stringify({
          identifier: 'phone_only_user',
          password: 'StrongPassword#2026'
        })
      });
      const secondToken = (
        (await secondLogin.json()) as { data: { accessToken: string } }
      ).data.accessToken;
      const bearerLogout = await fetch(`${baseUrl}/api/v2/auth/logout`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${secondToken}`,
          origin: TRUSTED_ORIGIN
        }
      });
      expect(bearerLogout.status).toBe(200);
      const meAfterLogout = await fetch(`${baseUrl}/api/v2/auth/me`, {
        headers: { authorization: `Bearer ${secondToken}` }
      });
      expect(meAfterLogout.status).toBe(401);

      // Clean up unused variable warning check: ensure newCookiePair was rotated properly
      expect(newCookiePair).not.toBe(cookiePair);
      expect(refreshedJson.data.accessToken.length).toBeGreaterThan(20);

      // Email verification single-use token verification & replay rejection
      const tokenService = new TokenService({
        accessTokenSecret: ACCESS_SECRET,
        tokenHashSecret: HASH_SECRET_V1,
        accessTokenTtlSeconds: 900
      });
      const emailUser = store.seedUser({
        name: 'Verify Email User',
        username: 'verify_email_u',
        email: 'verify@example.com',
        passwordHash: await passwordHasher.hash('StrongPassword#2026'),
        emailVerified: false
      });
      const rawVerifyToken = tokenService.generateOpaqueToken();
      await store.replaceVerificationToken({
        userId: emailUser.id,
        tokenHash: tokenService.hashOpaqueToken(rawVerifyToken, 'email_verification'),
        expiresAt: new Date(Date.now() + 600_000),
        now: new Date()
      });
      const verifyOk = await fetch(`${baseUrl}/api/v2/auth/verify-email`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: TRUSTED_ORIGIN },
        body: JSON.stringify({ token: rawVerifyToken })
      });
      expect(verifyOk.status).toBe(200);
      expect(store.users.get(emailUser.id)?.emailVerified).toBe(true);

      const verifyReplay = await fetch(`${baseUrl}/api/v2/auth/verify-email`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: TRUSTED_ORIGIN },
        body: JSON.stringify({ token: rawVerifyToken })
      });
      expect(verifyReplay.status).toBe(400);

      // ARGON2_MAX_CONCURRENCY saturation throws 503 AUTH_OVERLOADED immediately when queue is full
      let releaseHash!: () => void;
      const busyHasher = new Argon2idPasswordHasher({
        memoryCost: 4096,
        timeCost: 2,
        parallelism: 1,
        maxConcurrency: 1,
        maxQueueSize: 0,
        hashFn: () =>
          new Promise<string>((resolve) => {
            releaseHash = () => resolve('$argon2id$stub');
          })
      });
      const firstHash = busyHasher.hash('StrongPassword#2026');
      await expect(busyHasher.hash('StrongPassword#2026')).rejects.toMatchObject({
        statusCode: 503,
        code: 'AUTH_OVERLOADED'
      });
      releaseHash();
      await firstHash;
    });
  });

  // =========================================================================
  // AREA 7: PostgreSQL Revocation
  // =========================================================================
  describe('Area 07: PostgreSQL Revocation (Signer, Emitter & Listener)', () => {
    it('signs/emits post-commit pg_notify, verifies rotation & rejections, and handles reconnect/recovery sweeps', async () => {
      const nowMs = Date.UTC(2026, 11, 9, 12, 0, 0);
      const signerV1 = new PgRevocationSigner({
        tokenHashSecret: HASH_SECRET_V1,
        instanceId: 'pg-a',
        now: () => new Date(nowMs)
      });
      const signerV2 = new PgRevocationSigner({
        tokenHashSecret: HASH_SECRET_V2,
        tokenHashSecretPrevious: HASH_SECRET_V1,
        instanceId: 'pg-b',
        now: () => new Date(nowMs)
      });

      const emittedQueries: unknown[] = [];
      const emitter = createPgPostCommitRevocationEmitter(signerV1);
      const txMock = {
        execute: async (query: unknown) => {
          emittedQueries.push(query);
          return { rows: [] };
        }
      };

      const signed = await emitter.emitInTransaction(txMock as never, {
        type: 'full_owner_revoked',
        userId: 'u-1'
      });
      expect(emittedQueries.length).toBe(1);
      expect(
        signerV2.verify(JSON.stringify(signed))
      ).toEqual({ ok: true, event: signed });

      // Tampered HMAC, oversized payload, invalid JSON, extra strict field, skewed clock
      const forged = { ...signed, sig: '0'.repeat(64) };
      expect(signerV2.verify(JSON.stringify(forged))).toEqual({
        ok: false,
        reason: 'invalid_signature'
      });
      expect(signerV2.verify('x'.repeat(1025))).toEqual({
        ok: false,
        reason: 'payload_too_large'
      });
      expect(signerV2.verify('{bad-json')).toEqual({ ok: false, reason: 'invalid_json' });
      expect(signerV2.verify(JSON.stringify({ ...signed, extra: 1 }))).toEqual({
        ok: false,
        reason: 'schema_rejected'
      });

      const skewedSigner = new PgRevocationSigner({
        tokenHashSecret: HASH_SECRET_V1,
        now: () => new Date(nowMs + 120_000)
      });
      const skewed = skewedSigner.sign({ type: 'bot_deleted', botId: 'b-1' });
      expect(signerV2.verify(JSON.stringify(skewed))).toEqual({
        ok: false,
        reason: 'clock_skew_exceeded'
      });

      // Listener lifecycle, onReady vs onRecovered, and degraded backoff
      const clients: FakePgListenerClient[] = [];
      const events: string[] = [];
      const listener = new PgRevocationListener({
        connectionString: 'postgresql://user:pass@localhost:5432/haxtanx',
        signer: signerV2,
        logger: silentLogger,
        reconnectBaseMs: 25,
        reconnectMaxMs: 100,
        clientFactory: () => {
          const c = new FakePgListenerClient();
          clients.push(c);
          return c;
        },
        onEvent: (ev) => {
          events.push(`ev:${ev.type}`);
        },
        onInvalidateLocalLeases: (r) => {
          events.push(`inv:${r}`);
        },
        onDegraded: () => {
          events.push('degraded');
        },
        onReady: () => {
          events.push('ready');
        },
        onRecovered: async () => {
          events.push('recovered');
        }
      });

      await listener.start();
      expect(listener.isHealthy()).toBe(true);
      expect(clients[0]!.queries).toEqual([`LISTEN ${PG_SECURITY_REVOCATIONS_CHANNEL}`]);
      expect(events).toEqual([
        'inv:pg_listener:initial_startup',
        'degraded',
        'recovered',
        'ready'
      ]);

      // Simulate connection drop and verify recovery invokes onRecovered then marks healthy
      clients[0]!.emit('error', new Error('pg connection reset'));
      expect(listener.isHealthy()).toBe(false);
      expect(events).toContain('degraded');
      expect(events).toContain('inv:pg_listener:client_error');

      await vi.waitFor(() => {
        expect(clients.length).toBeGreaterThanOrEqual(2);
        expect(listener.isHealthy()).toBe(true);
      });
      expect(events).toContain('recovered');

      // Valid notification triggers onEvent; duplicate eventId delivery is deduplicated
      const remoteSigned = signerV1.sign({ type: 'bot_deleted', botId: 'b-remote' });
      clients[1]!.emitNotification({
        channel: PG_SECURITY_REVOCATIONS_CHANNEL,
        payload: JSON.stringify(remoteSigned)
      });
      clients[1]!.emitNotification({
        channel: PG_SECURITY_REVOCATIONS_CHANNEL,
        payload: JSON.stringify(remoteSigned)
      });
      expect(events.filter((e) => e === 'ev:bot_deleted').length).toBe(1);

      await listener.stop();
    });
  });

  // =========================================================================
  // AREA 8: Redis Pub/Sub Security
  // =========================================================================
  describe('Area 08: Redis Pub/Sub Security (HKDF, Rotation, Caps & Sanitization)', () => {
    it('enforces HKDF separation from PG notify, key rotation, skew/size limits, secret stripping, and cross-replica delivery', async () => {
      const nowMs = Date.UTC(2026, 11, 9, 12, 0, 0);
      const broker = new InMemoryPubSubBroker();
      const pubRedis = new FakeSecurityRedis({ broker });

      const pgSigner = new PgRevocationSigner({
        tokenHashSecret: HASH_SECRET_V1,
        instanceId: 'rep-1',
        now: () => new Date(nowMs)
      });
      const pubSubSigner1 = new WsPubSubSigner({
        tokenHashSecret: HASH_SECRET_V1,
        instanceId: 'rep-1',
        now: () => new Date(nowMs)
      });
      const pubSubSigner2 = new WsPubSubSigner({
        tokenHashSecret: HASH_SECRET_V2,
        tokenHashSecretPrevious: HASH_SECRET_V1,
        instanceId: 'rep-2',
        now: () => new Date(nowMs)
      });

      // Domain-separated HKDF: identical secret + event produces distinct signatures between PG & Redis Pub/Sub
      const pgMsg = pgSigner.sign({ type: 'bot_deleted', botId: 'bot-1' });
      const wsMsg = pubSubSigner1.signControl(
        { type: 'bot_deleted', botId: 'bot-1' },
        { eventId: pgMsg.eventId }
      );
      expect(wsMsg.sig).not.toBe(pgMsg.sig);
      expect(pubSubSigner2.verifyControl(JSON.stringify(wsMsg)).ok).toBe(true);

      // Oversized event rejected by signer (>8 KiB) & forged signature rejected
      expect(() =>
        pubSubSigner1.signBotEvent({
          botId: 'bot-1',
          eventType: 'status',
          payload: { big: 'a'.repeat(9000) }
        })
      ).toThrow();
      expect(
        pubSubSigner2.verifyControl(JSON.stringify({ ...wsMsg, sig: 'f'.repeat(64) }))
      ).toEqual({ ok: false, reason: 'invalid_signature' });
      expect(
        pubSubSigner2.verifyControl(JSON.stringify({ ...wsMsg, unexpectedField: true }))
      ).toEqual({ ok: false, reason: 'schema_rejected' });
      const skewedPubSubSigner = new WsPubSubSigner({
        tokenHashSecret: HASH_SECRET_V1,
        instanceId: 'rep-skew',
        now: () => new Date(nowMs + 120_000)
      });
      const skewedWsMsg = skewedPubSubSigner.signControl({ type: 'bot_deleted', botId: 'b-skew' });
      expect(pubSubSigner2.verifyControl(JSON.stringify(skewedWsMsg))).toEqual({
        ok: false,
        reason: 'clock_skew_exceeded'
      });

      // Bot event signing strips sensitive keys cleanly
      const sanitizedBotMsg = pubSubSigner1.signBotEvent({
        botId: 'bot-1',
        eventType: 'telemetry',
        payload: {
          status: 'active',
          api_key: 'secret-key',
          private_message: 'hi',
          creds: { noise_key: 'n1' }
        }
      });
      expect(sanitizedBotMsg.payload).toEqual({ status: 'active' });

      const receivedOnRep1: string[] = [];
      const receivedOnRep2: string[] = [];
      const bus1 = new WsPubSubBus({
        publisher: pubRedis,
        subscriber: new FakePubSubSubscriber(broker),
        signer: pubSubSigner1,
        logger: silentLogger,
        deduplicator: new BoundedEventDeduplicator(),
        onControlEvent: (ev) => {
          receivedOnRep1.push(`ctl:${ev.type}`);
        },
        onBotEvent: (ev) => {
          receivedOnRep1.push(`bot:${ev.eventType}`);
        }
      });
      const bus2 = new WsPubSubBus({
        publisher: pubRedis,
        subscriber: new FakePubSubSubscriber(broker),
        signer: pubSubSigner2,
        logger: silentLogger,
        deduplicator: new BoundedEventDeduplicator(),
        onControlEvent: (ev) => {
          receivedOnRep2.push(`ctl:${ev.type}`);
        },
        onBotEvent: (ev) => {
          receivedOnRep2.push(`bot:${ev.eventType}:${JSON.stringify(ev.payload)}`);
        }
      });

      await bus1.start();
      await bus2.start();
      cleanups.push(async () => {
        await bus1.stop();
        await bus2.stop();
      });

      await bus1.publishControl({
        type: 'bot_transferred',
        botId: 'b-1',
        newOwnerUserId: 'u-2'
      });
      await bus1.publishBotEvent({
        botId: 'b-1',
        eventType: 'qr_ready',
        payload: { state: 'ok', token: 'leak-attempt' }
      });

      // Self-echo suppressed on publisher replica; remote replica receives verified sanitized payload
      expect(receivedOnRep1).toEqual([]);
      expect(receivedOnRep2).toEqual(['ctl:bot_transferred', 'bot:qr_ready:{"state":"ok"}']);
    });
  });

  // =========================================================================
  // AREA 9: Dual-Transport Revocation
  // =========================================================================
  describe('Area 09: Dual-Transport Cross-Replica Revocation & Deduplication', () => {
    it('delivers all 5 revocation events across replicas once via shared deduplicator and falls back to second transport', async () => {
      const broker = new InMemoryPubSubBroker();
      const redis = new FakeSecurityRedis({ broker });
      const signerA = new WsPubSubSigner({ tokenHashSecret: HASH_SECRET_V1, instanceId: 'rep-a' });
      const signerB = new WsPubSubSigner({ tokenHashSecret: HASH_SECRET_V1, instanceId: 'rep-b' });
      const pgSignerA = new PgRevocationSigner({
        tokenHashSecret: HASH_SECRET_V1,
        instanceId: 'rep-a'
      });
      const pgSignerB = new PgRevocationSigner({
        tokenHashSecret: HASH_SECRET_V1,
        instanceId: 'rep-b'
      });

      const sharedDedupB = new BoundedEventDeduplicator(100, 60_000);
      const appliedEvents: string[] = [];

      const busA = new WsPubSubBus({
        publisher: redis,
        subscriber: new FakePubSubSubscriber(broker),
        signer: signerA,
        logger: silentLogger,
        deduplicator: new BoundedEventDeduplicator(),
        onControlEvent: () => undefined,
        onBotEvent: () => undefined
      });
      const busB = new WsPubSubBus({
        publisher: redis,
        subscriber: new FakePubSubSubscriber(broker),
        signer: signerB,
        logger: silentLogger,
        deduplicator: sharedDedupB,
        onControlEvent: (ev) => {
          appliedEvents.push(`${ev.type}:${ev.eventId}`);
        },
        onBotEvent: () => undefined
      });

      let pgClientB!: FakePgListenerClient;
      const pgListenerB = new PgRevocationListener({
        connectionString: 'postgresql://user:pass@localhost:5432/haxtanx',
        signer: pgSignerB,
        logger: silentLogger,
        deduplicator: sharedDedupB,
        clientFactory: () => {
          pgClientB = new FakePgListenerClient();
          return pgClientB;
        },
        onEvent: (ev) => {
          appliedEvents.push(`${ev.type}:${ev.eventId}`);
        }
      });

      await busA.start();
      await busB.start();
      await pgListenerB.start();
      cleanups.push(async () => {
        await pgListenerB.stop();
        await busA.stop();
        await busB.stop();
      });

      // Same eventId emitted via Redis Pub/Sub AND PG NOTIFY -> applied exactly once
      const pgDuplicate = pgSignerA.sign({
        type: 'session_revoked',
        userId: 'u1',
        sessionId: 's1',
        reason: 'logout'
      });
      const sharedEventId = pgDuplicate.eventId;
      await busA.publishControl(
        { type: 'session_revoked', userId: 'u1', sessionId: 's1', reason: 'logout' },
        { eventId: sharedEventId }
      );
      pgClientB.emitNotification({
        channel: PG_SECURITY_REVOCATIONS_CHANNEL,
        payload: JSON.stringify(pgDuplicate)
      });

      expect(appliedEvents).toEqual([`session_revoked:${sharedEventId}`]);

      // All remaining control event types deliver cleanly across transports (and PG fallback works without Pub/Sub)
      await busA.publishControl({ type: 'user_suspended', userId: 'u-susp', status: 'suspended' });
      const pgOwnerRevoked = pgSignerA.sign({ type: 'full_owner_revoked', userId: 'u2' });
      pgClientB.emitNotification({
        channel: PG_SECURITY_REVOCATIONS_CHANNEL,
        payload: JSON.stringify(pgOwnerRevoked)
      });
      await busA.publishControl({ type: 'bot_deleted', botId: 'b-del' });
      await busA.publishControl({
        type: 'bot_transferred',
        botId: 'b-xfer',
        newOwnerUserId: 'u-new'
      });

      expect(appliedEvents.some((e) => e.startsWith('session_revoked:'))).toBe(true);
      expect(appliedEvents.some((e) => e.startsWith('user_suspended:'))).toBe(true);
      expect(appliedEvents).toContain(`full_owner_revoked:${pgOwnerRevoked.eventId}`);
      expect(appliedEvents.some((e) => e.startsWith('bot_deleted:'))).toBe(true);
      expect(appliedEvents.some((e) => e.startsWith('bot_transferred:'))).toBe(true);
    });
  });

  // =========================================================================
  // AREA 10: Distributed Connection Leases
  // =========================================================================
  describe('Area 10: Distributed Connection Leases & Replica Heartbeats', () => {
    it('enforces cluster-wide hash-tagged ZSET caps under bursts, refuses non-existent renew, releases idempotently, and invalidates on peer expiry', async () => {
      let currentNow = 1_700_000_000_000;
      const nowFn = () => new Date(currentNow);
      const redis = new FakeSecurityRedis({ now: nowFn });
      const config = makeConfig({
        WS_MAX_CONNECTIONS_PER_USER: '2',
        WS_MAX_CONNECTIONS_PER_IP: '3',
        WS_MAX_TOTAL_CONNECTIONS: '10',
        WS_CONNECTION_LEASE_TTL_SECONDS: '30',
        WS_CONNECTION_LEASE_RENEW_INTERVAL_SECONDS: '10',
        WS_REPLICA_HEARTBEAT_TTL_SECONDS: '5',
        WS_REPLICA_HEARTBEAT_INTERVAL_SECONDS: '2'
      });

      const expiredPeers: string[][] = [];
      const store = new WsConnectionLeaseStore({
        redis,
        config,
        logger: silentLogger,
        instanceId: 'rep-1',
        now: nowFn,
        onPeerReplicaExpired: (peers) => expiredPeers.push(peers)
      });
      cleanups.push(() => store.stop());

      // Concurrent acquire burst enforces exact per-user cap = 2
      const burst = await Promise.all([
        store.acquireLease({ connectionId: 'c1', userId: 'u1', ipAddress: '::ffff:203.0.113.10' }),
        store.acquireLease({ connectionId: 'c2', userId: 'u1', ipAddress: '203.0.113.10' }),
        store.acquireLease({ connectionId: 'c3', userId: 'u1', ipAddress: '203.0.113.10' })
      ]);
      const acquired = burst.filter((r) => r.outcome === 'acquired');
      const rejected = burst.filter((r) => r.outcome === 'rejected');
      expect(acquired.length).toBe(2);
      expect(rejected.length).toBe(1);
      expect((rejected[0] as { code: string }).code).toBe('WS_USER_CONNECTION_LIMIT');

      // Keys strictly use {ws-leases} hash tag
      for (const zKey of redis.zsets.keys()) {
        expect(zKey.startsWith(`${WS_LEASE_KEY_PREFIX}:`)).toBe(true);
      }

      // Renew active lease succeeds; renew after expiry returns 'expired' and NEVER recreates ZSET entries
      const firstLease = (acquired[0] as { lease: { leaseMember: string; userId: string; ipHmac: string; expiresAtMs: number } }).lease;
      const renewOk = await store.renewLease(firstLease);
      expect(renewOk.outcome).toBe('renewed');

      currentNow += 40_000;
      const renewExpired = await store.renewLease(firstLease);
      expect(renewExpired).toEqual({ outcome: 'expired' });
      expect(redis.zsets.get(`${WS_LEASE_KEY_PREFIX}:global`)?.has(firstLease.leaseMember)).toBe(
        false
      );

      // Idempotent release never throws
      await store.releaseLease(firstLease);
      await store.releaseLease(firstLease);

      // Replica heartbeat detects expired peer replica and triggers invalidation callback
      const peerStore = new WsConnectionLeaseStore({
        redis,
        config,
        logger: silentLogger,
        instanceId: 'rep-dead',
        now: () => new Date(currentNow - 20_000)
      });
      await peerStore.checkReplicaHeartbeatsOnce();
      await peerStore.stop();

      await store.checkReplicaHeartbeatsOnce();
      expect(expiredPeers.some((list) => list.includes('rep-dead'))).toBe(true);
    });
  });

  // =========================================================================
  // AREA 11: WebSocket Upgrade Security
  // =========================================================================
  describe('Area 11: WebSocket Upgrade Tickets, Origin Binding & TOCTOU Control-Plane Check', () => {
    it('enforces single-use origin-bound tickets, rejects JWTs/query params, rate-limits before DB, and releases lease on TOCTOU drop', async () => {
      const broker = new InMemoryPubSubBroker();
      const redis = new FakeSecurityRedis({ broker });
      const config = makeConfig({
        WS_UPGRADE_RATE_LIMIT_IP_MAX: '8',
        WS_UPGRADE_RATE_LIMIT_IP_WINDOW_SECONDS: '60'
      });
      const store = new InMemoryStep5Store();
      const passwordHasher = new Argon2idPasswordHasher({
        memoryCost: 4096,
        timeCost: 2,
        parallelism: 1,
        maxConcurrency: 4
      });
      const pwHash = await passwordHasher.hash('StrongPass!2026');
      const user = store.seedUser({
        name: 'WS User',
        username: 'ws_user',
        email: 'wsuser@example.com',
        passwordHash: pwHash
      });

      let gwRef: AuthenticatedWebSocketGateway | null = null;
      const leaseStore = new WsConnectionLeaseStore({
        redis,
        config,
        logger: silentLogger,
        instanceId: 'ws-1',
        onDegraded: (reason) => gwRef?.setLeaseStoreDegraded(true, reason),
        onRecovered: async () => {
          await gwRef?.handleLeaseStoreRecovered();
        }
      });
      cleanups.push(() => leaseStore.stop());

      const pubSubBus = new WsPubSubBus({
        publisher: redis,
        subscriber: new FakePubSubSubscriber(broker),
        signer: new WsPubSubSigner({ tokenHashSecret: HASH_SECRET_V1, instanceId: 'ws-1' }),
        logger: silentLogger,
        deduplicator: new BoundedEventDeduplicator(),
        onControlEvent: () => undefined,
        onBotEvent: () => undefined,
        onDegraded: (reason) => gwRef?.setControlPlaneDegraded(true, reason),
        onRecovered: async () => {
          await gwRef?.handleControlPlaneRecovered();
        }
      });
      await pubSubBus.start();

      const runtime = createApiRuntime({
        config,
        logger: silentLogger,
        checkDatabase: async () => ({ status: 'up' }),
        checkRedis: async () => ({ status: 'up' }),
        redis: redis as never,
        securityRedis: redis as never,
        authRepository: store,
        botsRepository: store,
        adminRepository: store,
        auditLogRepository: store,
        passwordHasher,
        wsPubSubBus: pubSubBus,
        wsConnectionLeaseStore: leaseStore,
        requireWsControlPlane: true
      });
      gwRef = runtime.wsGateway!;
      const server = http.createServer(runtime.app);
      runtime.wsGateway!.attach(server);
      const { baseUrl, wsUrl } = await startServer(server);
      cleanups.push(async () => {
        await pubSubBus.stop();
        await closeServer(server, runtime.wsGateway);
      });

      const tokenService = new TokenService({
        accessTokenSecret: ACCESS_SECRET,
        tokenHashSecret: HASH_SECRET_V1,
        accessTokenTtlSeconds: 900
      });
      const auth = await createSessionForUser(store, tokenService, user);

      // 1. Reject bearer.<jwt> in Sec-WebSocket-Protocol
      const bearerSub = await expectWsUpgradeStatus(wsUrl, {
        protocols: [WS_SUBPROTOCOL, `bearer.${auth.accessToken}`],
        headers: { Origin: TRUSTED_ORIGIN }
      });
      expect(bearerSub.statusCode).toBe(401);

      // 2. Reject query-string tokens/identities
      const queryReject = await expectWsUpgradeStatus(`${wsUrl}?ticket=abc`, {
        headers: { Origin: TRUSTED_ORIGIN }
      });
      expect(queryReject.statusCode).toBe(401);

      // 3. Reject untrusted Origin
      const ticketForTrusted = await mintWsTicket(baseUrl, auth.accessToken, TRUSTED_ORIGIN);
      const wrongOrigin = await expectWsUpgradeStatus(wsUrl, {
        protocols: [WS_SUBPROTOCOL, `ticket.${ticketForTrusted}`],
        headers: { Origin: UNTRUSTED_ORIGIN }
      });
      expect(wrongOrigin.statusCode).toBe(403);

      // 4. Reject ticket minted for origin A when replayed from origin B (different allowed origin)
      const crossOriginReplay = await expectWsUpgradeStatus(wsUrl, {
        protocols: [WS_SUBPROTOCOL, `ticket.${ticketForTrusted}`],
        headers: { Origin: SECOND_TRUSTED_ORIGIN }
      });
      expect(crossOriginReplay.statusCode).toBe(403);

      // Ticket is single-use: consumed even on mismatch above, so reuse from TRUSTED_ORIGIN fails 401
      const reused = await expectWsUpgradeStatus(wsUrl, {
        protocols: [WS_SUBPROTOCOL, `ticket.${ticketForTrusted}`],
        headers: { Origin: TRUSTED_ORIGIN }
      });
      expect(reused.statusCode).toBe(401);

      // 5. Valid ticket succeeds and negotiates ONLY haxtanx.v2
      const freshTicket = await mintWsTicket(baseUrl, auth.accessToken, TRUSTED_ORIGIN);
      const { ws } = await openWsWithTicket(wsUrl, freshTicket, TRUSTED_ORIGIN);
      expect(ws.protocol).toBe(WS_SUBPROTOCOL);
      ws.close();

      // 6. Pre-upgrade TOCTOU degradation releases acquired lease cleanly & rejects 503
      const toctouTicket = await mintWsTicket(baseUrl, auth.accessToken, TRUSTED_ORIGIN);
      const origAcquireLease = leaseStore.acquireLease.bind(leaseStore);
      vi.spyOn(leaseStore, 'acquireLease').mockImplementationOnce(async (input) => {
        const res = await origAcquireLease(input);
        gwRef!.setControlPlaneDegraded(true, 'toctou_race');
        return res;
      });
      const toctouRes = await expectWsUpgradeStatus(wsUrl, {
        protocols: [WS_SUBPROTOCOL, `ticket.${toctouTicket}`],
        headers: { Origin: TRUSTED_ORIGIN }
      });
      expect(toctouRes.statusCode).toBe(503);
      expect(redis.zsets.get(`${WS_LEASE_KEY_PREFIX}:global`)?.size ?? 0).toBe(0);
      await gwRef!.handleControlPlaneRecovered();
      vi.restoreAllMocks();

      // 7. Exhaust IP upgrade rate limit -> returns 429 BEFORE creating ws.auth_rejected audit log
      for (let i = 0; i < 5; i += 1) {
        const res = await expectWsUpgradeStatus(wsUrl, { headers: { Origin: TRUSTED_ORIGIN } });
        if (res.statusCode === 429) {
          break;
        }
      }
      const auditsAtFirst429 = store.auditLogs.filter((a) => a.action === 'ws.auth_rejected').length;
      const flooded = await expectWsUpgradeStatus(wsUrl, { headers: { Origin: TRUSTED_ORIGIN } });
      expect(flooded.statusCode).toBe(429);
      const auditsAfterExtra429 = store.auditLogs.filter((a) => a.action === 'ws.auth_rejected').length;
      expect(auditsAfterExtra429).toBe(auditsAtFirst429);
    });
  });

  // =========================================================================
  // AREA 12: WebSocket Authorization Freshness
  // =========================================================================
  describe('Area 12: WebSocket Authorization Freshness, 0s Admin Lease & Single-Flight Coalescing', () => {
    it('enforces 0s admin check, respects local lease invalidation, and coalesces shared (userId, sessionId) checks', async () => {
      const broker = new InMemoryPubSubBroker();
      const redis = new FakeSecurityRedis({ broker });
      const config = makeConfig({
        WS_ADMIN_AUTH_LEASE_TTL_SECONDS: '0',
        WS_AUTH_LEASE_TTL_SECONDS: '12'
      });
      const store = new InMemoryStep5Store();
      const passwordHasher = new Argon2idPasswordHasher({
        memoryCost: 4096,
        timeCost: 2,
        parallelism: 1,
        maxConcurrency: 4
      });
      const pwHash = await passwordHasher.hash('StrongPass!2026');
      const adminUser = store.seedUser({
        name: 'WS Admin',
        username: 'ws_admin',
        email: 'wsadmin@example.com',
        passwordHash: pwHash,
        roles: [SYSTEM_ROLES.CUSTOMER, SYSTEM_ROLES.FULL_OWNER]
      });
      const bot1 = await store.createBot({
        ownerUserId: adminUser.id,
        actorUserId: adminUser.id,
        name: 'Bot 1',
        isAdminAction: false
      });
      const bot2 = await store.createBot({
        ownerUserId: adminUser.id,
        actorUserId: adminUser.id,
        name: 'Bot 2',
        isAdminAction: false
      });

      let gwRef: AuthenticatedWebSocketGateway | null = null;
      const pubSubBus = new WsPubSubBus({
        publisher: redis,
        subscriber: new FakePubSubSubscriber(broker),
        signer: new WsPubSubSigner({ tokenHashSecret: HASH_SECRET_V1, instanceId: 'fresh-1' }),
        logger: silentLogger,
        deduplicator: new BoundedEventDeduplicator(),
        onControlEvent: () => undefined,
        onBotEvent: () => undefined,
        onDegraded: (reason) => gwRef?.setControlPlaneDegraded(true, reason),
        onRecovered: async () => {
          await gwRef?.handleControlPlaneRecovered();
        }
      });
      await pubSubBus.start();

      const runtime = createApiRuntime({
        config,
        logger: silentLogger,
        checkDatabase: async () => ({ status: 'up' }),
        checkRedis: async () => ({ status: 'up' }),
        redis: redis as never,
        securityRedis: redis as never,
        authRepository: store,
        botsRepository: store,
        adminRepository: store,
        auditLogRepository: store,
        passwordHasher,
        wsPubSubBus: pubSubBus,
        requireWsControlPlane: true
      });
      gwRef = runtime.wsGateway!;
      const server = http.createServer(runtime.app);
      runtime.wsGateway!.attach(server);
      const { baseUrl, wsUrl } = await startServer(server);
      cleanups.push(async () => {
        await pubSubBus.stop();
        await closeServer(server, runtime.wsGateway);
      });

      const tokenService = new TokenService({
        accessTokenSecret: ACCESS_SECRET,
        tokenHashSecret: HASH_SECRET_V1,
        accessTokenTtlSeconds: 900
      });
      const auth = await createSessionForUser(store, tokenService, adminUser);

      // Two connections sharing (userId, sessionId) subscribe to different bots
      const t1 = await mintWsTicket(baseUrl, auth.accessToken);
      const t2 = await mintWsTicket(baseUrl, auth.accessToken);
      const conn1 = await openWsWithTicket(wsUrl, t1);
      const conn2 = await openWsWithTicket(wsUrl, t2);

      conn1.ws.send(JSON.stringify({ type: 'subscribe', channel: 'bot', botId: bot1.id }));
      conn2.ws.send(JSON.stringify({ type: 'subscribe', channel: 'bot', botId: bot2.id }));
      conn1.ws.send(JSON.stringify({ type: 'subscribe', channel: 'admin:bots' }));

      await vi.waitFor(() => {
        expect(conn1.frames.some((f) => f.type === 'subscribed' && f.channel === 'admin:bots')).toBe(
          true
        );
        expect(conn2.frames.some((f) => f.type === 'subscribed' && f.botId === bot2.id)).toBe(true);
      });

      // Synchronous 0s admin check detects out-of-band full_owner removal, blocks event delivery, and disconnects with 4401 ROLE_REVOKED
      const conn1ClosePromise = new Promise<number>((resolve) => {
        conn1.ws.once('close', (code) => resolve(code));
      });
      adminUser.roles = [SYSTEM_ROLES.CUSTOMER];
      const foreignBotId = crypto.randomUUID();
      runtime.wsGateway!.publishBotEvent({
        botId: foreignBotId,
        eventType: 'bot.created',
        payload: { secret: 'no' }
      });

      expect(await conn1ClosePromise).toBe(WS_CLOSE_CODE_UNAUTHORIZED);
      expect(conn1.frames.some((f) => f.type === 'event' && f.botId === foreignBotId)).toBe(false);
      conn2.ws.close();
      await vi.waitFor(() => {
        expect(gwRef!.getActiveConnectionCount()).toBe(0);
      });

      // Coalescing on shared (userId, sessionId): two regular-user connections coalesce into ONE verifySocketAuthorization call with union of botIds
      const regularUser = store.seedUser({
        name: 'Regular WS User',
        username: 'reg_ws_user',
        email: 'regws@example.com',
        passwordHash: pwHash
      });
      const rBot1 = await store.createBot({
        ownerUserId: regularUser.id,
        actorUserId: regularUser.id,
        name: 'RBot 1',
        isAdminAction: false
      });
      const rBot2 = await store.createBot({
        ownerUserId: regularUser.id,
        actorUserId: regularUser.id,
        name: 'RBot 2',
        isAdminAction: false
      });
      const regAuth = await createSessionForUser(store, tokenService, regularUser);
      const rt1 = await mintWsTicket(baseUrl, regAuth.accessToken);
      const rt2 = await mintWsTicket(baseUrl, regAuth.accessToken);
      const rConn1 = await openWsWithTicket(wsUrl, rt1);
      const rConn2 = await openWsWithTicket(wsUrl, rt2);
      rConn1.ws.send(JSON.stringify({ type: 'subscribe', channel: 'bot', botId: rBot1.id }));
      rConn2.ws.send(JSON.stringify({ type: 'subscribe', channel: 'bot', botId: rBot2.id }));
      await vi.waitFor(() => {
        expect(rConn1.frames.some((f) => f.type === 'subscribed' && f.botId === rBot1.id)).toBe(
          true
        );
        expect(rConn2.frames.some((f) => f.type === 'subscribed' && f.botId === rBot2.id)).toBe(
          true
        );
      });

      store.verifySocketAuthorizationCalls = 0;
      store.verifiedBotIdHistory = [];
      store.verifySocketDelayMs = 20;
      await runtime.wsGateway!.revalidateAllConnections();
      expect(store.verifySocketAuthorizationCalls).toBe(1);
      expect(new Set(store.verifiedBotIdHistory[0])).toEqual(new Set([rBot1.id, rBot2.id]));

      // Serialized requireFreshSweep bypasses coalescing safely and drops revoked session
      store.sessions.get(regAuth.sessionId)!.revokedAt = new Date();
      await runtime.wsGateway!.revalidateAllConnections({ requireFreshSweep: true });
      await vi.waitFor(() => {
        expect(rConn1.ws.readyState).toBe(WebSocket.CLOSED);
        expect(rConn2.ws.readyState).toBe(WebSocket.CLOSED);
      });
      conn2.ws.close();
    });
  });

  // =========================================================================
  // AREA 13: Control-Plane Failure & Recovery
  // =========================================================================
  describe('Area 13: Control-Plane Failure & Recovery (F-S4-01 to F-S4-03 & 3-Strike Pause)', () => {
    it('fails closed on pubsub/lease/pg drops, guards mid-recovery races, pauses on unverifiedDbError, and closes after 3 strikes', async () => {
      const broker = new InMemoryPubSubBroker();
      const pubRedis = new FakeSecurityRedis({ broker });
      const sub = new FakePubSubSubscriber(broker);
      const config = makeConfig({
        WS_CONNECTION_LEASE_TTL_SECONDS: '30',
        WS_CONNECTION_LEASE_RENEW_INTERVAL_SECONDS: '10',
        WS_REPLICA_HEARTBEAT_INTERVAL_SECONDS: '2',
        WS_REPLICA_HEARTBEAT_TTL_SECONDS: '6'
      });
      const store = new InMemoryStep5Store();
      const passwordHasher = new Argon2idPasswordHasher({
        memoryCost: 4096,
        timeCost: 2,
        parallelism: 1,
        maxConcurrency: 4
      });
      const pwHash = await passwordHasher.hash('StrongPass!2026');
      const user = store.seedUser({
        name: 'Recovery User',
        username: 'rec_user',
        email: 'rec@example.com',
        passwordHash: pwHash
      });
      const bot = await store.createBot({
        ownerUserId: user.id,
        actorUserId: user.id,
        name: 'Recovery Bot',
        isAdminAction: false
      });

      let gwRef: AuthenticatedWebSocketGateway | null = null;
      let injectMidRecoveryDrop = false;
      const pubSubBus = new WsPubSubBus({
        publisher: pubRedis,
        subscriber: sub,
        signer: new WsPubSubSigner({ tokenHashSecret: HASH_SECRET_V1, instanceId: 'rec-1' }),
        logger: silentLogger,
        deduplicator: new BoundedEventDeduplicator(),
        reconnectBaseMs: 20,
        reconnectMaxMs: 60,
        onControlEvent: () => undefined,
        onBotEvent: () => undefined,
        onDegraded: (reason) => gwRef?.setControlPlaneDegraded(true, reason),
        onRecovered: async () => {
          if (injectMidRecoveryDrop) {
            injectMidRecoveryDrop = false;
            sub.simulateDrop('close', 'Mid-recovery subscriber drop');
            return;
          }
          await gwRef?.handleControlPlaneRecovered();
        }
      });

      const leaseStore = new WsConnectionLeaseStore({
        redis: pubRedis,
        config,
        logger: silentLogger,
        instanceId: 'rec-1',
        recoveryBaseMs: 20,
        recoveryMaxMs: 60,
        onDegraded: (reason) => gwRef?.setLeaseStoreDegraded(true, reason),
        onRecovered: async () => {
          await gwRef?.handleLeaseStoreRecovered();
        }
      });

      let pgClient!: FakePgListenerClient;
      const pgListener = new PgRevocationListener({
        connectionString: 'postgresql://user:pass@localhost:5432/haxtanx',
        signer: new PgRevocationSigner({ tokenHashSecret: HASH_SECRET_V1, instanceId: 'rec-1' }),
        logger: silentLogger,
        reconnectBaseMs: 20,
        reconnectMaxMs: 60,
        clientFactory: () => {
          pgClient = new FakePgListenerClient();
          return pgClient;
        },
        onEvent: () => undefined,
        onDegraded: () => gwRef?.setPgListenerDegraded(true),
        onReady: () => gwRef?.setPgListenerDegraded(false),
        onRecovered: async () => {
          await gwRef?.revalidateAllConnections({ requireFreshSweep: true });
        }
      });

      const runtime = createApiRuntime({
        config,
        logger: silentLogger,
        checkDatabase: async () => ({ status: 'up' }),
        checkRedis: async () => ({ status: 'up' }),
        redis: pubRedis as never,
        securityRedis: pubRedis as never,
        authRepository: store,
        botsRepository: store,
        adminRepository: store,
        auditLogRepository: store,
        passwordHasher,
        wsPubSubBus: pubSubBus,
        wsConnectionLeaseStore: leaseStore,
        requirePgListenerHealth: true,
        requireWsControlPlane: true
      });
      gwRef = runtime.wsGateway!;
      gwRef.setPgListenerHealthCheck(() => pgListener.isHealthy());
      const server = http.createServer(runtime.app);
      gwRef.attach(server);
      await pubSubBus.start();
      await pgListener.start();
      const { baseUrl, wsUrl } = await startServer(server);
      cleanups.push(async () => {
        await pgListener.stop();
        await leaseStore.stop();
        await pubSubBus.stop();
        await closeServer(server, gwRef);
      });

      const tokenService = new TokenService({
        accessTokenSecret: ACCESS_SECRET,
        tokenHashSecret: HASH_SECRET_V1,
        accessTokenTtlSeconds: 900
      });
      const auth = await createSessionForUser(store, tokenService, user);

      // 1. Subscribe socket and exercise 3-strike unverifiedDbError delivery pause -> 1011 SERVER_ERROR
      const t1 = await mintWsTicket(baseUrl, auth.accessToken);
      const { ws, frames } = await openWsWithTicket(wsUrl, t1);
      ws.send(JSON.stringify({ type: 'subscribe', channel: 'bot', botId: bot.id }));
      await vi.waitFor(() => {
        expect(frames.some((f) => f.type === 'subscribed' && f.botId === bot.id)).toBe(true);
      });

      const closePromise = new Promise<number>((resolve) => {
        ws.once('close', (code) => resolve(code));
      });

      // Delivery 1 hits DB verify after local lease invalidation -> strike 1 -> pauses delivery; delivery 2 skipped; revalidation hits strike 2 & 3 -> 1011
      store.verifySocketAuthorizationCalls = 0;
      store.failVerifySocketWith = new Error('PG statement timeout');
      gwRef.invalidateAllLocalLeases('force_db_check_for_pause_test');
      gwRef.publishBotEvent({ botId: bot.id, eventType: 'ping', payload: { n: 1 } });
      await vi.waitFor(() => {
        expect(store.verifySocketAuthorizationCalls).toBe(1);
      });
      gwRef.publishBotEvent({ botId: bot.id, eventType: 'ping', payload: { n: 2 } });
      await new Promise((r) => setTimeout(r, 30));
      expect(frames.some((f) => f.type === 'event')).toBe(false);

      await expect(gwRef.revalidateAllConnections()).rejects.toThrow(/PG statement timeout/);
      await expect(gwRef.revalidateAllConnections()).rejects.toThrow(/PG statement timeout/);
      expect(await closePromise).toBe(WS_CLOSE_CODE_SERVER_ERROR);
      store.failVerifySocketWith = null;

      // 2. Pub/Sub drop disconnects active sockets with 4503 and rejects upgrades 503; F-S4-01 mid-recovery drop stays degraded before cleanly recovering
      const t2 = await mintWsTicket(baseUrl, auth.accessToken);
      const conn2 = await openWsWithTicket(wsUrl, t2);
      const close4503 = new Promise<number>((resolve) => {
        conn2.ws.once('close', (code) => resolve(code));
      });
      injectMidRecoveryDrop = true;
      sub.simulateDrop('error', 'Redis sub socket closed');
      expect(await close4503).toBe(WS_CLOSE_CODE_CONTROL_PLANE_UNAVAILABLE);
      expect(gwRef.isControlPlaneDegraded()).toBe(true);

      const tBlocked = await mintWsTicket(baseUrl, auth.accessToken);
      const blocked503 = await expectWsUpgradeStatus(wsUrl, {
        protocols: [WS_SUBPROTOCOL, `ticket.${tBlocked}`],
        headers: { Origin: TRUSTED_ORIGIN }
      });
      expect(blocked503.statusCode).toBe(503);

      // Recovery restores control-plane health only after clean attempt completes without subscriber drop
      await vi.waitFor(() => {
        expect(gwRef!.isControlPlaneDegraded()).toBe(false);
      });

      // 3. Lease store heartbeat failure marks degraded, then bounded probe recovers automatically (F-S4-02)
      pubRedis.failEvalWith = new Error('READONLY Redis');
      await expect(leaseStore.checkReplicaHeartbeatsOnce()).rejects.toThrow(/READONLY Redis/);
      expect(gwRef.isLeaseStoreDegraded()).toBe(true);
      pubRedis.failEvalWith = null;
      await vi.waitFor(() => {
        expect(gwRef!.isLeaseStoreDegraded()).toBe(false);
      });

      // 4. PG listener drop while gateway checks health remains degraded until reconnect finishes (F-S4-03)
      pgClient.emit('end');
      expect(gwRef.isPgListenerDegraded()).toBe(true);
      await vi.waitFor(() => {
        expect(gwRef!.isPgListenerDegraded()).toBe(false);
      });
    });
  });

  // =========================================================================
  // AREA 14: Trusted Proxy & IP Security
  // =========================================================================
  describe('Area 14: Trusted Proxy & IPv4-Mapped IPv6 Normalization', () => {
    it('strictly validates TRUST_PROXY hops, resolves HTTP/WS IPs safely, and merges ::ffff: IPv4 buckets', () => {
      expect(makeConfig({ TRUST_PROXY: 'false' }).TRUST_PROXY_VALUE).toBe(false);
      expect(makeConfig({ TRUST_PROXY: '0' }).TRUST_PROXY_VALUE).toBe(0);
      expect(makeConfig({ TRUST_PROXY: '2' }).TRUST_PROXY_VALUE).toBe(2);

      for (const bad of ['true', 'TRUE', '6', '-1', 'loopback', '127.0.0.1']) {
        expect(() => makeConfig({ TRUST_PROXY: bad })).toThrow();
      }

      const makeUpgradeReq = (remoteAddress: string, xff?: string): http.IncomingMessage =>
        ({
          headers: xff ? { 'x-forwarded-for': xff } : {},
          socket: { remoteAddress }
        }) as unknown as http.IncomingMessage;

      // When TRUST_PROXY=false, XFF is ignored completely (even ::ffff: normalized)
      expect(
        resolveTrustedUpgradeIp(
          makeUpgradeReq('::ffff:10.0.0.5', '198.51.100.99'),
          false
        )
      ).toBe('10.0.0.5');

      // With TRUST_PROXY=2, walks 2 hops from right; ignores earlier spoofed entries
      expect(
        resolveTrustedUpgradeIp(
          makeUpgradeReq('10.0.0.5', '1.1.1.1, 203.0.113.50, 172.16.0.10'),
          2
        )
      ).toBe('203.0.113.50');

      // Stops cleanly on malformed XFF entry
      expect(
        resolveTrustedUpgradeIp(
          makeUpgradeReq('10.0.0.5', 'not-an-ip, ::ffff:192.0.2.44'),
          2
        )
      ).toBe('192.0.2.44');

      // Express request helper normalizes ::ffff: prefix
      expect(
        getTrustedRequestIp({
          ip: '::ffff:198.51.100.7',
          socket: { remoteAddress: '::ffff:198.51.100.7' }
        } as never)
      ).toBe('198.51.100.7');
    });
  });

  // =========================================================================
  // AREA 15: WebSocket Frame & Abuse Protection
  // =========================================================================
  describe('Area 15: WebSocket Frame Limits, Client Publish Denial & Auth Timeouts', () => {
    it('enforces 16 KiB maxPayload (1009), frame rate limit (1008), publish denial, and DB check timeouts', async () => {
      const broker = new InMemoryPubSubBroker();
      const redis = new FakeSecurityRedis({ broker });
      const config = makeConfig({
        WS_FRAME_RATE_LIMIT_MAX: '5',
        WS_FRAME_RATE_LIMIT_WINDOW_SECONDS: '10',
        WS_AUTH_CHECK_TIMEOUT_MS: '500'
      });
      const store = new InMemoryStep5Store();
      const passwordHasher = new Argon2idPasswordHasher({
        memoryCost: 4096,
        timeCost: 2,
        parallelism: 1,
        maxConcurrency: 4
      });
      const pwHash = await passwordHasher.hash('StrongPass!2026');
      const user = store.seedUser({
        name: 'Abuse Test User',
        username: 'abuse_user',
        email: 'abuse@example.com',
        passwordHash: pwHash
      });

      let gwRef: AuthenticatedWebSocketGateway | null = null;
      const pubSubBus = new WsPubSubBus({
        publisher: redis,
        subscriber: new FakePubSubSubscriber(broker),
        signer: new WsPubSubSigner({ tokenHashSecret: HASH_SECRET_V1, instanceId: 'abuse-1' }),
        logger: silentLogger,
        deduplicator: new BoundedEventDeduplicator(),
        onControlEvent: () => undefined,
        onBotEvent: () => undefined,
        onDegraded: (reason) => gwRef?.setControlPlaneDegraded(true, reason),
        onRecovered: async () => {
          await gwRef?.handleControlPlaneRecovered();
        }
      });
      await pubSubBus.start();

      const runtime = createApiRuntime({
        config,
        logger: silentLogger,
        checkDatabase: async () => ({ status: 'up' }),
        checkRedis: async () => ({ status: 'up' }),
        redis: redis as never,
        securityRedis: redis as never,
        authRepository: store,
        botsRepository: store,
        adminRepository: store,
        auditLogRepository: store,
        passwordHasher,
        wsPubSubBus: pubSubBus,
        requireWsControlPlane: true
      });
      gwRef = runtime.wsGateway!;
      const server = http.createServer(runtime.app);
      runtime.wsGateway!.attach(server);
      const { baseUrl, wsUrl } = await startServer(server);
      cleanups.push(async () => {
        await pubSubBus.stop();
        await closeServer(server, runtime.wsGateway);
      });

      const tokenService = new TokenService({
        accessTokenSecret: ACCESS_SECRET,
        tokenHashSecret: HASH_SECRET_V1,
        accessTokenTtlSeconds: 900
      });
      const auth = await createSessionForUser(store, tokenService, user);

      // 1. Client publish rejected & malformed frames ignored safely
      const t1 = await mintWsTicket(baseUrl, auth.accessToken);
      const conn1 = await openWsWithTicket(wsUrl, t1);
      conn1.ws.send('not json');
      conn1.ws.send(JSON.stringify({ type: 'publish', channel: 'bot', botId: crypto.randomUUID() }));
      await vi.waitFor(() => {
        expect(conn1.frames.some((f) => f.code === 'INVALID_JSON')).toBe(true);
        expect(conn1.frames.some((f) => f.code === 'CLIENT_PUBLISH_FORBIDDEN')).toBe(true);
      });
      expect(
        store.auditLogs.some((a) => a.action === 'ws.client_publish_rejected')
      ).toBe(true);

      // 2. Exceeding WS_FRAME_RATE_LIMIT_MAX closes socket with 1008 POLICY_VIOLATION
      const close1008 = new Promise<number>((resolve) => {
        conn1.ws.once('close', (code) => resolve(code));
      });
      for (let i = 0; i < 6; i += 1) {
        if (conn1.ws.readyState === WebSocket.OPEN) {
          conn1.ws.send(JSON.stringify({ type: 'ping' }));
        }
      }
      expect(await close1008).toBe(WS_CLOSE_CODE_POLICY_VIOLATION);
      expect(
        store.auditLogs.some((a) => a.action === 'ws.frame_rate_limit_exceeded')
      ).toBe(true);

      // 3. Oversized payload (> 16 KiB) closes with 1009 MESSAGE_TOO_BIG
      const t2 = await mintWsTicket(baseUrl, auth.accessToken);
      const conn2 = await openWsWithTicket(wsUrl, t2);
      const close1009 = new Promise<number>((resolve) => {
        conn2.ws.once('close', (code) => resolve(code));
      });
      conn2.ws.send(
        JSON.stringify({ type: 'ping', pad: 'x'.repeat(MAX_WS_PAYLOAD_BYTES + 128) })
      );
      expect(await close1009).toBe(WS_CLOSE_CODE_MESSAGE_TOO_BIG);

      // 4. Auth timeout fail-closed (upgrade -> 503; subscribe -> 1013 TRY_AGAIN_LATER)
      const tSlow = await mintWsTicket(baseUrl, auth.accessToken);
      const findUserSpy = vi
        .spyOn(store, 'findUserById')
        .mockImplementationOnce(
          () => new Promise((r) => setTimeout(() => r(null), 700))
        );
      const slowUpgrade = await expectWsUpgradeStatus(wsUrl, {
        protocols: [WS_SUBPROTOCOL, `ticket.${tSlow}`],
        headers: { Origin: TRUSTED_ORIGIN }
      });
      expect(slowUpgrade.statusCode).toBe(503);
      findUserSpy.mockRestore();

      // Subscribe bot lookup timeout -> 1013
      const t3 = await mintWsTicket(baseUrl, auth.accessToken);
      const conn3 = await openWsWithTicket(wsUrl, t3);
      vi.spyOn(store, 'findBotById').mockImplementation(
        () => new Promise((r) => setTimeout(() => r(null), 700))
      );
      const close1013 = new Promise<number>((resolve) => {
        conn3.ws.once('close', (code) => resolve(code));
      });
      conn3.ws.send(
        JSON.stringify({ type: 'subscribe', channel: 'bot', botId: crypto.randomUUID() })
      );
      expect(await close1013).toBe(WS_CLOSE_CODE_TRY_AGAIN_LATER);
    });
  });

  // =========================================================================
  // AREA 16: Lifecycle, Shutdown & Cross-Step End-to-End Regression
  // =========================================================================
  describe('Area 16: Startup Readiness, Shutdown Listener Safety (F-S4-04) & End-to-End Cross-Step Flow', () => {
    it('holds upgrades 503 until subscribed, traps async errors during stop(), releases leases on close, and runs full phone-user lifecycle', async () => {
      const broker = new InMemoryPubSubBroker();
      const redis = new FakeSecurityRedis({ broker });
      const sub = new FakePubSubSubscriber(broker);
      const config = makeConfig();
      const store = new InMemoryStep5Store();
      const passwordHasher = new Argon2idPasswordHasher({
        memoryCost: 4096,
        timeCost: 2,
        parallelism: 1,
        maxConcurrency: 4
      });

      let gwRef: AuthenticatedWebSocketGateway | null = null;
      const pubSubBus = new WsPubSubBus({
        publisher: redis,
        subscriber: sub,
        signer: new WsPubSubSigner({ tokenHashSecret: HASH_SECRET_V1, instanceId: 'e2e-1' }),
        logger: silentLogger,
        deduplicator: new BoundedEventDeduplicator(),
        onControlEvent: () => undefined,
        onBotEvent: () => undefined,
        onDegraded: (reason) => gwRef?.setControlPlaneDegraded(true, reason),
        onRecovered: async () => {
          await gwRef?.handleControlPlaneRecovered();
        }
      });

      // Subscriber errors/delays during stop() must NOT trigger unhandled error events (F-S4-04)
      sub.quitDelayMs = 20;
      sub.throwDelayedErrorDuringQuit = true;

      let pgClient!: FakePgListenerClient;
      const pgListener = new PgRevocationListener({
        connectionString: 'postgresql://user:pass@localhost:5432/haxtanx',
        signer: new PgRevocationSigner({ tokenHashSecret: HASH_SECRET_V1, instanceId: 'e2e-1' }),
        logger: silentLogger,
        clientFactory: () => {
          pgClient = new FakePgListenerClient();
          pgClient.endDelayMs = 20;
          pgClient.throwDelayedErrorDuringEnd = true;
          return pgClient;
        },
        onEvent: () => undefined,
        onDegraded: () => gwRef?.setPgListenerDegraded(true),
        onReady: () => gwRef?.setPgListenerDegraded(false),
        onRecovered: async () => {
          await gwRef?.revalidateAllConnections({ requireFreshSweep: true });
        }
      });

      const runtime = createApiRuntime({
        config,
        logger: silentLogger,
        checkDatabase: async () => ({ status: 'up' }),
        checkRedis: async () => ({ status: 'up' }),
        redis: redis as never,
        securityRedis: redis as never,
        authRepository: store,
        botsRepository: store,
        adminRepository: store,
        auditLogRepository: store,
        passwordHasher,
        wsPubSubBus: pubSubBus,
        requirePgListenerHealth: true,
        requireWsControlPlane: true
      });
      const gw = runtime.wsGateway!;
      gwRef = gw;
      gw.setPgListenerHealthCheck(() => pgListener.isHealthy());
      const server = http.createServer(runtime.app);
      gw.attach(server);
      const { baseUrl, wsUrl } = await startServer(server);
      cleanups.push(async () => {
        await pgListener.stop();
        await pubSubBus.stop();
        await closeServer(server, gw);
      });

      // Register & login a phone-only user
      await fetch(`${baseUrl}/api/v2/auth/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: TRUSTED_ORIGIN },
        body: JSON.stringify({
          name: 'E2E User',
          username: 'e2e_phone_user',
          phoneNumber: '+923009998877',
          password: 'StrongPassword#2026',
          confirmPassword: 'StrongPassword#2026'
        })
      });

      const loginRes = await fetch(`${baseUrl}/api/v2/auth/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: TRUSTED_ORIGIN },
        body: JSON.stringify({
          identifier: '+923009998877',
          password: 'StrongPassword#2026'
        })
      });
      const refreshCookie = loginRes.headers.get('set-cookie')!.split(';')[0]!;
      const accessToken = ((await loginRes.json()) as { data: { accessToken: string } }).data
        .accessToken;

      // Before Pub/Sub & PG listener finish starting -> upgrade rejected 503
      const preStartTicket = await mintWsTicket(baseUrl, accessToken);
      const preStartReject = await expectWsUpgradeStatus(wsUrl, {
        protocols: [WS_SUBPROTOCOL, `ticket.${preStartTicket}`],
        headers: { Origin: TRUSTED_ORIGIN }
      });
      expect(preStartReject.statusCode).toBe(503);

      // Start control-plane listeners
      await pubSubBus.start();
      await pgListener.start();
      expect(gw.isControlPlaneDegraded()).toBe(false);

      // Create bot, mint ticket, open WS, subscribe, receive sanitized event
      const botRes = await fetch(`${baseUrl}/api/v2/bots`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${accessToken}`,
          'content-type': 'application/json'
        },
        body: JSON.stringify({ name: 'E2E Bot' })
      });
      expect(botRes.status).toBe(201);
      const bot = ((await botRes.json()) as { data: { bot: BotResource } }).data.bot;

      const liveTicket = await mintWsTicket(baseUrl, accessToken);
      const { ws, frames } = await openWsWithTicket(wsUrl, liveTicket);
      ws.send(JSON.stringify({ type: 'subscribe', channel: 'bot', botId: bot.id }));
      await vi.waitFor(() => {
        expect(frames.some((f) => f.type === 'subscribed' && f.botId === bot.id)).toBe(true);
      });

      gw.publishBotEvent({
        botId: bot.id,
        eventType: 'bot.status',
        payload: { status: 'ready', api_key: 'strip-me', private_message: 'secret' }
      });
      await vi.waitFor(() => {
        expect(frames.some((f) => f.type === 'event' && f.botId === bot.id)).toBe(true);
      });
      const delivered = frames.find((f) => f.type === 'event' && f.botId === bot.id)!;
      expect(delivered.data).toEqual({ status: 'ready' });

      // Cookie-only logout (NO Authorization header) immediately disconnects WS with 4401
      const closeOnLogout = new Promise<number>((resolve) => {
        ws.once('close', (code) => resolve(code));
      });
      const logoutRes = await fetch(`${baseUrl}/api/v2/auth/logout`, {
        method: 'POST',
        headers: { origin: TRUSTED_ORIGIN, cookie: refreshCookie }
      });
      expect(logoutRes.status).toBe(200);
      expect(await closeOnLogout).toBe(WS_CLOSE_CODE_UNAUTHORIZED);
      expect(redis.zsets.get(`${WS_LEASE_KEY_PREFIX}:global`)?.size ?? 0).toBe(0);

      // Clean shutdown traps delayed socket errors on both Pub/Sub and PG listener
      await expect(pgListener.stop()).resolves.toBeUndefined();
      await expect(pubSubBus.stop()).resolves.toBeUndefined();
      await expect(gw.close()).resolves.toBeUndefined();
      expect(gw.getActiveConnectionCount()).toBe(0);
    });
  });
});

// Keep explicit typed imports referenced to verify repository interface compatibility cleanly.
export type Step5VerifiedInterfaces = {
  auth: AuthRepository;
  bots: BotsRepository;
  admin: AdminRepository;
  audit: AuditLogRepository;
  grantResult: GrantFullOwnerResult;
  revokeResult: RevokeFullOwnerResult;
  statusResult: UpdateUserStatusResult;
};
