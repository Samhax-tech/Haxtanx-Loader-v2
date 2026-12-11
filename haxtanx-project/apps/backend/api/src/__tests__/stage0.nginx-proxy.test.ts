import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { WebSocket } from 'ws';
import { validateApiConfig, type ApiConfig } from '@haxtanx/config';
import { createLogger } from '@haxtanx/logger';
import {
  SYSTEM_ROLES,
  type AuditLogRecord,
  type BotResource,
  type PaginatedResponse
} from '@haxtanx/shared';
import { createApiRuntime } from '../app.js';
import { Argon2idPasswordHasher } from '../auth/password.js';
import type { RateLimitIncrementResult, RateLimitStore } from '../auth/rateLimiter.js';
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
  AuthenticatedWebSocketGateway,
  WS_ENDPOINT_PATH,
  WS_SUBPROTOCOL
} from '../ws/gateway.js';
import { BoundedEventDeduplicator } from '../ws/pgRevocationListener.js';
import {
  WsPubSubBus,
  WsPubSubSigner,
  type PubSubPublisherClient,
  type PubSubSubscriberClient
} from '../ws/pubsub.js';
import type {
  ConsumeWsTicketOptions,
  ConsumeWsTicketResult,
  IssuedWsTicket,
  WsTicketStore
} from '../ws/ticketStore.js';
import type {
  AcquireWsLeaseResult,
  RenewWsLeaseResult,
  WsConnectionLeaseManager
} from '../ws/connectionLeaseStore.js';

/**
 * STAGE 0 REAL NGINX REVERSE PROXY INTEGRATION TEST
 *
 * Spawns two real Express + AuthenticatedWebSocketGateway Node HTTP servers
 * behind a real `nginx` process with `TRUST_PROXY=1` and strict single-hop
 * `X-Forwarded-For $remote_addr` overwriting.
 *
 * NOTE ON TEST BOUNDARIES:
 * Database, Redis ticket/PubSub/lease/rate-limit stores are shared in-memory
 * test doubles here so this suite verifies real Nginx reverse-proxy behavior
 * (IP spoofing resistance, upstream balancing, Origin forwarding, /ws/v2 upgrades)
 * even when PostgreSQL/Redis daemons are absent. Real PostgreSQL 16 and Redis 7
 * verification lives in `stage0.live-infra.test.ts` (`pnpm test:live`).
 */

const PANEL_ORIGIN = 'http://localhost:5174';
const UNTRUSTED_ORIGIN = 'https://attacker.invalid';
const ACCESS_SECRET = 'S0ngX_9vP2mK4rT7wY1zC5bN8dF3hJ6lQ0pR2tV';
const HASH_SECRET = 'H9aX3cV6bN1mK4jL7pQ0rS2tU5wY8zA3dF6gH9jK';

function resolveNginxBinary(): string | null {
  for (const candidate of ['/usr/sbin/nginx', 'nginx']) {
    try {
      execFileSync(candidate, ['-v'], { stdio: 'ignore' });
      return candidate;
    } catch {
      // try next candidate
    }
  }
  return null;
}

async function allocateFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close(() => reject(new Error('Failed to resolve allocated port')));
        return;
      }
      const { port } = addr;
      srv.close((err) => {
        if (err) reject(err);
        else resolve(port);
      });
    });
  });
}

function makeProxyApiConfig(): ApiConfig {
  return validateApiConfig({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: 'postgresql://user:pass@localhost:5432/haxtanx',
    REDIS_URL: 'redis://localhost:6379',
    API_PORT: '4000',
    TRUST_PROXY: '1',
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
    CORS_ORIGINS: PANEL_ORIGIN,
    AUTH_ALLOWED_ORIGINS: PANEL_ORIGIN,
    EMAIL_PROVIDER: 'none',
    ARGON2_MEMORY_COST: '4096',
    ARGON2_TIME_COST: '2',
    ARGON2_PARALLELISM: '1',
    ARGON2_MAX_CONCURRENCY: '2',
    BOTS_RATE_LIMIT_IP_MAX: '50',
    BOTS_RATE_LIMIT_IP_WINDOW_SECONDS: '60',
    WS_TICKET_RATE_LIMIT_IP_MAX: '20',
    WS_TICKET_RATE_LIMIT_IP_WINDOW_SECONDS: '60',
    WS_UPGRADE_RATE_LIMIT_IP_MAX: '20',
    WS_UPGRADE_RATE_LIMIT_IP_WINDOW_SECONDS: '60'
  });
}

class SharedInMemoryState {
  public readonly users = new Map<string, UserWithRolesRecord>();
  public readonly sessions = new Map<string, AuthSessionRecord>();
  public readonly bots = new Map<string, BotResource>();
  public readonly auditLogs: AuditLogRecord[] = [];
  public readonly tickets = new Map<
    string,
    { userId: string; sessionId: string; origin: string; issuedAt: number; expiresAt: number }
  >();
  public readonly rateCounts = new Map<string, { count: number; resetAt: number }>();
  public readonly pubSubListeners = new Map<string, Set<(channel: string, message: string) => void>>();
}

function createSharedRepositories(state: SharedInMemoryState): {
  authRepository: AuthRepository;
  botsRepository: BotsRepository;
  auditLogRepository: AuditLogRepository;
  ticketStore: WsTicketStore;
  rateLimitStore: RateLimitStore;
  leaseStore: WsConnectionLeaseManager;
  createPubSubClients: () => {
    publisher: PubSubPublisherClient;
    subscriber: PubSubSubscriberClient;
  };
} {
  const authRepository: AuthRepository = {
    async findUserByEmail(normalizedEmail: string) {
      const lower = normalizedEmail.toLowerCase();
      for (const user of state.users.values()) {
        if (user.email?.toLowerCase() === lower) return { ...user, roles: [...user.roles] };
      }
      return null;
    },
    async findUserByUsername(normalizedUsername: string) {
      const lower = normalizedUsername.toLowerCase();
      for (const user of state.users.values()) {
        if (user.username?.toLowerCase() === lower) return { ...user, roles: [...user.roles] };
      }
      return null;
    },
    async findUserByPhoneNumber(normalizedPhoneE164: string) {
      for (const user of state.users.values()) {
        if (user.phoneNumber === normalizedPhoneE164) return { ...user, roles: [...user.roles] };
      }
      return null;
    },
    async findUserByAnyIdentity(input) {
      if (input.email) {
        const byEmail = await authRepository.findUserByEmail(input.email);
        if (byEmail) return byEmail;
      }
      const byUsername = await authRepository.findUserByUsername(input.username);
      if (byUsername) return byUsername;
      if (input.phoneNumber) {
        const byPhone = await authRepository.findUserByPhoneNumber(input.phoneNumber);
        if (byPhone) return byPhone;
      }
      return null;
    },
    async findUserById(userId: string) {
      const user = state.users.get(userId);
      return user ? { ...user, roles: [...user.roles] } : null;
    },
    async createCustomerWithVerificationToken(
      input: CreateCustomerInput
    ): Promise<CreateCustomerResult> {
      const existing = await authRepository.findUserByAnyIdentity({
        email: input.email,
        username: input.username,
        phoneNumber: input.phoneNumber
      });
      if (existing) return { status: 'duplicate_identity' };

      const now = new Date();
      const user: UserWithRolesRecord = {
        id: crypto.randomUUID(),
        name: input.name,
        username: input.username,
        email: input.email,
        phoneNumber: input.phoneNumber,
        passwordHash: input.passwordHash,
        emailVerified: Boolean(input.email),
        emailVerifiedAt: input.email ? now : null,
        phoneVerified: Boolean(input.phoneNumber),
        phoneVerifiedAt: input.phoneNumber ? now : null,
        accountStatus: 'active',
        roles: [SYSTEM_ROLES.CUSTOMER],
        createdAt: now,
        updatedAt: now,
        lastLoginAt: null
      };
      state.users.set(user.id, user);
      return { status: 'created', user };
    },
    async createSessionAndUpdateLastLogin(input: CreateSessionInput): Promise<AuthSessionRecord> {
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
      state.sessions.set(session.id, session);
      const user = state.users.get(input.userId);
      if (user) {
        user.lastLoginAt = now;
      }
      return session;
    },
    async rotateRefreshSession(_input: RotateRefreshSessionInput): Promise<RotateRefreshSessionResult> {
      return { outcome: 'not_found' };
    },
    async revokeSessionFamilyOnReuse(): Promise<void> {
      return;
    },
    async revokeSessionByRefreshTokenHash(
      tokenHashes: string | string[],
      reason: string
    ): Promise<RevokedSessionInfo | null> {
      const list = Array.isArray(tokenHashes) ? tokenHashes : [tokenHashes];
      for (const sess of state.sessions.values()) {
        if (list.includes(sess.refreshTokenHash) && sess.revokedAt === null) {
          sess.revokedAt = new Date();
          sess.revokedReason = reason;
          return { sessionId: sess.id, userId: sess.userId, familyId: sess.familyId };
        }
      }
      return null;
    },
    async revokeSessionById(
      sessionId: string,
      userId: string,
      reason: string
    ): Promise<RevokedSessionInfo | null> {
      const sess = state.sessions.get(sessionId);
      if (!sess || sess.userId !== userId || sess.revokedAt !== null) return null;
      sess.revokedAt = new Date();
      sess.revokedReason = reason;
      return { sessionId: sess.id, userId: sess.userId, familyId: sess.familyId };
    },
    async isSessionActive(sessionId: string, userId: string, now: Date): Promise<boolean> {
      const sess = state.sessions.get(sessionId);
      return Boolean(sess && sess.userId === userId && sess.revokedAt === null && sess.expiresAt > now);
    },
    async verifySocketAuthorization(input): Promise<SocketAuthorizationVerification> {
      const user = state.users.get(input.userId);
      const sess = state.sessions.get(input.sessionId);
      if (!user || user.accountStatus !== 'active') {
        return {
          sessionActive: false,
          accountStatus: user?.accountStatus ?? null,
          user: null,
          authorizedBotIds: []
        };
      }
      if (!sess || sess.userId !== input.userId || sess.revokedAt !== null || sess.expiresAt <= input.now) {
        return {
          sessionActive: false,
          accountStatus: user.accountStatus,
          user: toAuthenticatedUser(user),
          authorizedBotIds: []
        };
      }
      const authorizedBotIds = (input.subscribedBotIds ?? []).filter((botId) => {
        const bot = state.bots.get(botId);
        return Boolean(bot && bot.ownerUserId === input.userId);
      });
      return {
        sessionActive: true,
        accountStatus: user.accountStatus,
        user: toAuthenticatedUser(user),
        authorizedBotIds,
        botOwnershipVerified: true
      };
    },
    async consumeEmailVerificationToken(): Promise<ConsumeVerificationTokenResult> {
      return { outcome: 'invalid' };
    },
    async replaceVerificationToken(): Promise<void> {
      return;
    },
    async recordAuditEvent(event: AuditEventInput): Promise<void> {
      state.auditLogs.unshift({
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
  };

  const botsRepository: BotsRepository = {
    async listBots(filter: ListBotsFilter): Promise<PaginatedResponse<BotResource>> {
      let items = Array.from(state.bots.values());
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
    },
    async findBotById(botId: string) {
      const b = state.bots.get(botId);
      return b ? { ...b } : null;
    },
    async createBot(input: CreateBotInput): Promise<BotResource> {
      const now = new Date().toISOString();
      const bot: BotResource = {
        id: crypto.randomUUID(),
        ownerUserId: input.ownerUserId,
        name: input.name,
        status: input.status ?? 'inactive',
        createdAt: now,
        updatedAt: now
      };
      state.bots.set(bot.id, bot);
      return { ...bot };
    },
    async updateBot(input: UpdateBotInput): Promise<BotResource | null> {
      const bot = state.bots.get(input.botId);
      if (!bot) return null;
      if (input.name !== undefined) bot.name = input.name;
      if (input.status !== undefined) bot.status = input.status;
      bot.updatedAt = new Date().toISOString();
      return { ...bot };
    },
    async transferBotOwnership(_input: TransferBotOwnershipInput): Promise<TransferBotOwnershipResult> {
      return { outcome: 'not_found' };
    },
    async deleteBot(input: DeleteBotInput): Promise<BotResource | null> {
      const existing = state.bots.get(input.botId);
      if (!existing) return null;
      state.bots.delete(input.botId);
      return { ...existing };
    }
  };

  const auditLogRepository: AuditLogRepository = {
    async recordAuditEvent(event: AuditEventInput) {
      await authRepository.recordAuditEvent(event);
    },
    async listAuditLogs(filter: ListAuditLogsFilter): Promise<PaginatedResponse<AuditLogRecord>> {
      const total = state.auditLogs.length;
      const offset = (filter.page - 1) * filter.pageSize;
      return {
        items: state.auditLogs.slice(offset, offset + filter.pageSize),
        meta: {
          page: filter.page,
          pageSize: filter.pageSize,
          total,
          totalPages: total === 0 ? 0 : Math.ceil(total / filter.pageSize)
        }
      };
    }
  };

  const ticketStore: WsTicketStore = {
    async issue(input): Promise<IssuedWsTicket> {
      const raw = crypto.randomBytes(32).toString('base64url');
      const now = Date.now();
      state.tickets.set(raw, {
        userId: input.userId,
        sessionId: input.sessionId,
        origin: input.origin,
        issuedAt: now,
        expiresAt: now + 30_000
      });
      return {
        ticket: raw,
        expiresInSeconds: 30,
        expiresAt: new Date(now + 30_000).toISOString()
      };
    },
    async consume(rawTicket: string, options: ConsumeWsTicketOptions): Promise<ConsumeWsTicketResult> {
      const found = state.tickets.get(rawTicket);
      if (!found) return { outcome: 'invalid' };
      state.tickets.delete(rawTicket);
      if (found.origin !== options.expectedOrigin) return { outcome: 'origin_mismatch' };
      return { outcome: 'valid', ticket: found };
    }
  };

  const rateLimitStore: RateLimitStore = {
    async increment(key: string, windowSeconds: number): Promise<RateLimitIncrementResult> {
      const now = Date.now();
      const existing = state.rateCounts.get(key);
      if (!existing || existing.resetAt <= now) {
        const entry = { count: 1, resetAt: now + windowSeconds * 1000 };
        state.rateCounts.set(key, entry);
        return { count: 1, retryAfterSeconds: windowSeconds };
      }
      existing.count += 1;
      return {
        count: existing.count,
        retryAfterSeconds: Math.max(1, Math.ceil((existing.resetAt - now) / 1000))
      };
    }
  };

  const leaseStore: WsConnectionLeaseManager = {
    async acquireLease(input): Promise<AcquireWsLeaseResult> {
      return {
        outcome: 'acquired',
        lease: {
          leaseMember: `${input.connectionId}:inst`,
          userId: input.userId,
          ipHmac: input.ipAddress ?? 'unknown',
          expiresAtMs: Date.now() + 60_000
        }
      };
    },
    async renewLease(): Promise<RenewWsLeaseResult> {
      return { outcome: 'renewed', expiresAtMs: Date.now() + 60_000 };
    },
    async releaseLease() {
      return;
    },
    startHeartbeat() {
      return;
    },
    async stop() {
      return;
    },
    isHealthy() {
      return true;
    },
    isRedisReady() {
      return true;
    }
  };

  const createPubSubClients = (): {
    publisher: PubSubPublisherClient;
    subscriber: PubSubSubscriberClient;
  } => {
    const callbacks = new Set<(channel: string, message: string) => void>();
    const publisher: PubSubPublisherClient = {
      status: 'ready',
      async connect() {
        return;
      },
      async publish(channel: string, message: string) {
        const set = state.pubSubListeners.get(channel);
        if (!set) return 0;
        for (const cb of set) {
          queueMicrotask(() => cb(channel, message));
        }
        return set.size;
      }
    };

    class InMemoryPubSubSubscriber extends EventEmitter implements PubSubSubscriberClient {
      public status = 'ready';
      public async connect() {
        return;
      }
      public async subscribe(...channels: string[]) {
        for (const ch of channels) {
          let set = state.pubSubListeners.get(ch);
          if (!set) {
            set = new Set();
            state.pubSubListeners.set(ch, set);
          }
          for (const cb of callbacks) set.add(cb);
        }
        return channels.length;
      }
      public async unsubscribe(...channels: string[]) {
        for (const ch of channels) {
          const set = state.pubSubListeners.get(ch);
          if (set) {
            for (const cb of callbacks) set.delete(cb);
          }
        }
        return 0;
      }
      public async quit() {
        this.status = 'end';
        return 'OK';
      }
      public disconnect(_reconnect?: boolean) {
        this.status = 'end';
      }
    }

    const subscriber = new InMemoryPubSubSubscriber();
    const dispatchMessage = (channel: string, message: string) => {
      subscriber.emit('message', channel, message);
    };
    callbacks.add(dispatchMessage);
    return { publisher, subscriber };
  };

  return {
    authRepository,
    botsRepository,
    auditLogRepository,
    ticketStore,
    rateLimitStore,
    leaseStore,
    createPubSubClients
  };
}

describe('Stage 0 real Nginx reverse-proxy verification (TRUST_PROXY=1 & /ws/v2)', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      if (fn) await fn();
    }
  });

  const nginxBinary = resolveNginxBinary();

  it.skipIf(!nginxBinary)(
    'runs real nginx in front of 2 API instances, strips spoofed X-Forwarded-For under TRUST_PROXY=1, and upgrades /ws/v2 across instances',
    async () => {
      const config = makeProxyApiConfig();
      const logger = createLogger({ service: 'stage0-nginx-test', level: 'silent', environment: 'test' });
      const state = new SharedInMemoryState();
      const shared = createSharedRepositories(state);

      const createReplica = async (name: string): Promise<{
        port: number;
        server: http.Server;
        gateway: AuthenticatedWebSocketGateway;
        bus: WsPubSubBus;
      }> => {
        const { publisher, subscriber } = shared.createPubSubClients();
        let gatewayRef: AuthenticatedWebSocketGateway | null = null;
        const bus = new WsPubSubBus({
          publisher,
          subscriber,
          signer: new WsPubSubSigner({ tokenHashSecret: HASH_SECRET, instanceId: name }),
          logger,
          deduplicator: new BoundedEventDeduplicator(1000, 60_000),
          onControlEvent: (ev) => gatewayRef?.applySecurityRevocationEvent(ev),
          onBotEvent: (ev) => gatewayRef?.applyRemoteBotEvent(ev),
          onDegraded: (reason) => gatewayRef?.setControlPlaneDegraded(true, reason),
          onRecovered: async () => {
            if (gatewayRef) {
              await gatewayRef.handleControlPlaneRecovered();
            }
          }
        });

        const { app, wsGateway } = createApiRuntime({
          config,
          logger,
          checkDatabase: async () => ({ status: 'up', latencyMs: 1 }),
          checkRedis: async () => ({ status: 'up', latencyMs: 1 }),
          authRepository: shared.authRepository,
          botsRepository: shared.botsRepository,
          auditLogRepository: shared.auditLogRepository,
          rateLimitStore: shared.rateLimitStore,
          phase2bRateLimitStore: shared.rateLimitStore,
          wsTicketStore: shared.ticketStore,
          wsPubSubBus: bus,
          wsConnectionLeaseStore: shared.leaseStore,
          requireWsControlPlane: true,
          instanceId: name
        });

        if (!wsGateway) throw new Error('Expected WS gateway');
        gatewayRef = wsGateway;
        await bus.start();

        const server = http.createServer((req, res) => {
          res.setHeader('X-Stage0-Replica', name);
          app(req, res);
        });
        wsGateway.attach(server);
        await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
        const addr = server.address() as net.AddressInfo;
        return { port: addr.port, server, gateway: wsGateway, bus };
      };

      const replicaA = await createReplica('api-1');
      const replicaB = await createReplica('api-2');
      cleanups.push(async () => {
        await replicaA.bus.stop();
        await replicaB.bus.stop();
        await replicaA.gateway.close();
        await replicaB.gateway.close();
        await new Promise<void>((r) => replicaA.server.close(() => r()));
        await new Promise<void>((r) => replicaB.server.close(() => r()));
      });

      const proxyPort = await allocateFreePort();
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'haxtanx-stage0-nginx-'));
      const nginxConfPath = path.join(tmpDir, 'nginx.conf');
      const nginxPidPath = path.join(tmpDir, 'nginx.pid');

      const nginxConf = `
worker_processes 1;
pid ${nginxPidPath};
error_log ${path.join(tmpDir, 'error.log')} warn;

events {
  worker_connections 256;
}

http {
  access_log ${path.join(tmpDir, 'access.log')};
  client_body_temp_path ${path.join(tmpDir, 'client_body')};
  proxy_temp_path ${path.join(tmpDir, 'proxy_temp')};
  fastcgi_temp_path ${path.join(tmpDir, 'fastcgi_temp')};
  uwsgi_temp_path ${path.join(tmpDir, 'uwsgi_temp')};
  scgi_temp_path ${path.join(tmpDir, 'scgi_temp')};

  map $http_upgrade $connection_upgrade {
    default upgrade;
    '' close;
  }

  upstream haxtanx_stage0_api {
    server 127.0.0.1:${replicaA.port};
    server 127.0.0.1:${replicaB.port};
  }

  server {
    listen 127.0.0.1:${proxyPort};
    server_name localhost;

    location / {
      proxy_pass http://haxtanx_stage0_api;
      proxy_http_version 1.1;
      proxy_set_header Host $http_host;
      proxy_set_header Origin $http_origin;
      proxy_set_header X-Real-IP $remote_addr;
      proxy_set_header X-Forwarded-For $remote_addr;
      proxy_set_header X-Forwarded-Proto $scheme;
      proxy_set_header Upgrade $http_upgrade;
      proxy_set_header Connection $connection_upgrade;
    }
  }
}
`;
      fs.writeFileSync(nginxConfPath, nginxConf, 'utf8');
      execFileSync(nginxBinary!, ['-t', '-c', nginxConfPath, '-p', tmpDir], { stdio: 'pipe' });

      const nginxProc: ChildProcess = spawn(
        nginxBinary!,
        ['-g', 'daemon off;', '-c', nginxConfPath, '-p', tmpDir],
        { stdio: 'pipe' }
      );
      cleanups.push(async () => {
        if (!nginxProc.killed) {
          nginxProc.kill('SIGTERM');
          await new Promise<void>((resolve) => {
            nginxProc.once('exit', () => resolve());
            setTimeout(() => resolve(), 1500);
          });
        }
        fs.rmSync(tmpDir, { recursive: true, force: true });
      });

      const proxyBase = `http://127.0.0.1:${proxyPort}`;
      for (let i = 0; i < 30; i += 1) {
        try {
          const res = await fetch(`${proxyBase}/health`);
          if (res.ok) break;
        } catch {
          await new Promise((r) => setTimeout(r, 50));
        }
      }

      // 1. Verify Nginx load-balances across both API replicas via X-Stage0-Replica
      const health1 = await fetch(`${proxyBase}/health`);
      const health2 = await fetch(`${proxyBase}/health`);
      expect(health1.status).toBe(200);
      expect(health2.status).toBe(200);
      expect(
        new Set([health1.headers.get('x-stage0-replica'), health2.headers.get('x-stage0-replica')])
      ).toEqual(new Set(['api-1', 'api-2']));

      // 2. Register user and verify TRUST_PROXY=1 + Nginx X-Forwarded-For $remote_addr strips spoofed IPs
      const hasher = new Argon2idPasswordHasher({
        memoryCost: 4096,
        timeCost: 2,
        parallelism: 1,
        maxConcurrency: 2
      });
      const passwordHash = await hasher.hash('StrongProxyPass!99');
      const created = await shared.authRepository.createCustomerWithVerificationToken({
        name: 'Proxy Tester',
        username: 'proxytester',
        email: 'proxy@example.com',
        phoneNumber: null,
        passwordHash
      });
      expect(created.status).toBe('created');
      if (created.status !== 'created') throw new Error('expected created');

      const loginRes = await fetch(`${proxyBase}/api/v2/auth/login`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: PANEL_ORIGIN,
          'X-Forwarded-For': '203.0.113.99, 198.51.100.44'
        },
        body: JSON.stringify({
          identifier: 'proxy@example.com',
          password: 'StrongProxyPass!99'
        })
      });
      expect(loginRes.status).toBe(200);
      const createdSessions = [...state.sessions.values()];
      expect(createdSessions).toHaveLength(1);
      expect(createdSessions[0]?.ipAddress).not.toContain('203.0.113.99');
      expect(['127.0.0.1', '::ffff:127.0.0.1']).toContain(createdSessions[0]?.ipAddress);

      const loginJson = (await loginRes.json()) as {
        success: boolean;
        data: { accessToken: string };
      };
      const accessToken = loginJson.data.accessToken;

      const botRes = await fetch(`${proxyBase}/api/v2/bots`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${accessToken}`
        },
        body: JSON.stringify({ name: 'Proxy Test Bot' })
      });
      expect(botRes.status).toBe(201);
      const botJson = (await botRes.json()) as { data: { bot: { id: string } } };
      const botId = botJson.data.bot.id;

      // Mint ticket through Nginx (hits one replica)
      const ticketRes = await fetch(`${proxyBase}/api/v2/auth/ws-ticket`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${accessToken}`,
          Origin: PANEL_ORIGIN
        }
      });
      expect(ticketRes.status).toBe(201);
      const ticketJson = (await ticketRes.json()) as { data: { ticket: string } };

      // Connect WS through Nginx (next round-robin hits the other replica)
      const ws = new WebSocket(
        `ws://127.0.0.1:${proxyPort}${WS_ENDPOINT_PATH}`,
        [WS_SUBPROTOCOL, `ticket.${ticketJson.data.ticket}`],
        { headers: { Origin: PANEL_ORIGIN } }
      );
      cleanups.push(async () => {
        if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
          ws.close();
        }
      });

      const receivedMessages: Array<Record<string, unknown>> = [];
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('WS connected timeout via Nginx')), 5000);
        ws.on('error', (err) => {
          clearTimeout(timer);
          reject(err);
        });
        ws.on('message', (data) => {
          const parsed = JSON.parse(data.toString()) as Record<string, unknown>;
          receivedMessages.push(parsed);
          if (parsed.type === 'connected') {
            clearTimeout(timer);
            resolve();
          }
        });
      });

      ws.send(JSON.stringify({ type: 'subscribe', channel: 'bot', botId }));
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('WS subscribe timeout via Nginx')), 5000);
        const check = () => {
          if (receivedMessages.some((m) => m.type === 'subscribed' && m.botId === botId)) {
            clearTimeout(timer);
            resolve();
            return true;
          }
          return false;
        };
        if (check()) return;
        ws.on('message', () => {
          check();
        });
      });

      // Publish a bot telemetry event from replicaA and confirm it reaches the WS client
      // proxied through Nginx (whether Nginx routed the WS to api-1 or api-2 via Pub/Sub)
      replicaA.gateway.publishBotEvent({
        botId,
        eventType: 'bot.status',
        payload: { state: 'stage0_proxy_ok' }
      });
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('WS bot event timeout via Nginx')), 5000);
        const check = () => {
          if (
            receivedMessages.some(
              (m) =>
                m.type === 'event' &&
                m.channel === 'bot' &&
                m.botId === botId &&
                m.eventType === 'bot.status'
            )
          ) {
            clearTimeout(timer);
            resolve();
            return true;
          }
          return false;
        };
        if (check()) return;
        ws.on('message', () => {
          check();
        });
      });

      // Untrusted Origin upgrade via Nginx must still fail closed with 403
      const badTicketRes = await fetch(`${proxyBase}/api/v2/auth/ws-ticket`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${accessToken}`,
          Origin: PANEL_ORIGIN
        }
      });
      const badTicketJson = (await badTicketRes.json()) as { data: { ticket: string } };

      await new Promise<void>((resolve, reject) => {
        const badWs = new WebSocket(
          `ws://127.0.0.1:${proxyPort}${WS_ENDPOINT_PATH}`,
          [WS_SUBPROTOCOL, `ticket.${badTicketJson.data.ticket}`],
          { headers: { Origin: UNTRUSTED_ORIGIN } }
        );
        badWs.on('unexpected-response', (_req, res) => {
          expect(res.statusCode).toBe(403);
          resolve();
        });
        badWs.on('open', () => {
          badWs.close();
          reject(new Error('Untrusted origin WebSocket upgrade unexpectedly succeeded through Nginx'));
        });
      });

    },
    15_000
  );
});
