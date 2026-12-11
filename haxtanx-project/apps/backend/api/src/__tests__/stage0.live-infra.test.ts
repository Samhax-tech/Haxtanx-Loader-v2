import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { WebSocket } from 'ws';
import { validateApiConfig, type ApiConfig } from '@haxtanx/config';
import {
  bootstrapFullOwner,
  checkDatabaseHealth,
  closeDatabasePool,
  createDatabasePool,
  createDb,
  createDedicatedListenerClient,
  runMigrations,
  schema,
  sql,
  type Database
} from '@haxtanx/database';
import { createLogger } from '@haxtanx/logger';
import {
  checkRedisHealth,
  closeRedisConnection,
  createFailFastRedisConnection,
  createRedisConnection,
  createRedisSubscriberConnection,
  type RedisClient
} from '@haxtanx/queue';
import { SYSTEM_ROLES } from '@haxtanx/shared';
import { PostgresAdminRepository } from '../admin/repository.js';
import { createApiRuntime } from '../app.js';
import { Argon2idPasswordHasher } from '../auth/password.js';
import { PostgresAuthRepository } from '../auth/repository.js';
import { PostgresBotsRepository } from '../bots/repository.js';
import { PostgresAuditLogRepository } from '../rbac/audit.js';
import { FailClosedRedisRateLimitStore } from '../rbac/rateLimiter.js';
import { WsConnectionLeaseStore } from '../ws/connectionLeaseStore.js';
import {
  AuthenticatedWebSocketGateway,
  WS_CLOSE_CODE_CONTROL_PLANE_UNAVAILABLE,
  WS_CLOSE_CODE_UNAUTHORIZED,
  WS_ENDPOINT_PATH,
  WS_SUBPROTOCOL
} from '../ws/gateway.js';
import {
  BoundedEventDeduplicator,
  createPgPostCommitRevocationEmitter,
  PgRevocationListener,
  PgRevocationSigner,
  type PgListenerClientLike,
  type SignedSecurityRevocationNotification
} from '../ws/pgRevocationListener.js';
import { WsPubSubBus, WsPubSubSigner } from '../ws/pubsub.js';
import { RedisWsTicketStore } from '../ws/ticketStore.js';

/**
 * STAGE 0 LIVE INFRASTRUCTURE INTEGRATION SUITE (`pnpm test:live`)
 *
 * Requires real PostgreSQL 16 (`DATABASE_URL`) and real Redis >= 6.2 (`REDIS_URL`).
 * Never uses in-memory DB/Redis doubles or silent fallbacks; fails loudly if live
 * infrastructure is unavailable.
 */

const PANEL_ORIGIN = 'http://localhost:5174';
const ACCESS_SECRET = 'Stage0_Live_Access_Secret_MustBe_32Chars_Min!';
const HASH_SECRET = 'Stage0_Live_Token_Hash_Secret_Distinct_32Chars!';

function requireEnv(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) {
    throw new Error(
      `Stage 0 live infrastructure test requires ${name}. Start Postgres 16 + Redis 7 (or run scripts/verify-live-infra.sh).`
    );
  }
  return value;
}

async function waitForCondition(
  predicate: () => boolean | Promise<boolean>,
  timeoutMs: number,
  description: string
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) {
      return;
    }
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for: ${description}`);
}

function makeLiveConfig(
  databaseUrl: string,
  redisUrl: string,
  overrides: Record<string, string | undefined> = {}
): ApiConfig {
  return validateApiConfig({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: databaseUrl,
    REDIS_URL: redisUrl,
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
    ARGON2_MAX_CONCURRENCY: '4',
    WS_MAX_CONNECTIONS_PER_USER: '2',
    WS_MAX_CONNECTIONS_PER_IP: '10',
    WS_MAX_TOTAL_CONNECTIONS: '100',
    WS_CONNECTION_LEASE_TTL_SECONDS: '30',
    WS_CONNECTION_LEASE_RENEW_INTERVAL_SECONDS: '10',
    WS_REPLICA_HEARTBEAT_INTERVAL_SECONDS: '2',
    WS_REPLICA_HEARTBEAT_TTL_SECONDS: '6',
    ...overrides
  });
}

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
        srv.close(() => reject(new Error('Failed to resolve port')));
        return;
      }
      const { port } = addr;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

async function connectAndSubscribeWs(options: {
  wsUrl: string;
  ticket: string;
  origin: string;
  botId?: string;
}): Promise<{
  ws: WebSocket;
  messages: Array<Record<string, unknown>>;
}> {
  const ws = new WebSocket(options.wsUrl, [WS_SUBPROTOCOL, `ticket.${options.ticket}`], {
    headers: { Origin: options.origin }
  });
  const messages: Array<Record<string, unknown>> = [];

  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('WS connected timeout')), 5000);
    ws.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    ws.on('unexpected-response', (_req, res) => {
      clearTimeout(timer);
      reject(new Error(`Unexpected HTTP ${res.statusCode ?? 'unknown'} during WS upgrade`));
    });
    ws.on('message', (raw) => {
      const parsed = JSON.parse(raw.toString()) as Record<string, unknown>;
      messages.push(parsed);
      if (parsed.type === 'connected') {
        clearTimeout(timer);
        resolve();
      }
    });
  });

  if (options.botId) {
    const targetBotId = options.botId;
    ws.send(JSON.stringify({ type: 'subscribe', channel: 'bot', botId: targetBotId }));
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('WS subscribe timeout')), 5000);
      const check = () => {
        if (messages.some((m) => m.type === 'subscribed' && m.botId === targetBotId)) {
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
  }

  return { ws, messages };
}

async function expectWsUpgradeRejected(options: {
  wsUrl: string;
  ticket: string;
  origin: string;
}): Promise<{ statusCode: number; body: Record<string, unknown> | null }> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(options.wsUrl, [WS_SUBPROTOCOL, `ticket.${options.ticket}`], {
      headers: { Origin: options.origin }
    });
    const timer = setTimeout(() => reject(new Error('Expected WS rejection timeout')), 5000);
    ws.on('unexpected-response', (_req, res) => {
      const chunks: Buffer[] = [];
      res.on('data', (chunk: Buffer) => chunks.push(chunk));
      res.on('end', () => {
        clearTimeout(timer);
        let parsed: Record<string, unknown> | null = null;
        try {
          parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>;
        } catch {
          parsed = null;
        }
        resolve({ statusCode: res.statusCode ?? 0, body: parsed });
      });
    });
    ws.on('open', () => {
      clearTimeout(timer);
      ws.close();
      reject(new Error('Expected WebSocket upgrade to be rejected, but it opened'));
    });
    ws.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

describe('Stage 0 live infrastructure verification (PostgreSQL 16 + Redis >= 6.2 + Multi-API + Nginx)', () => {
  let databaseUrl = '';
  let redisUrl = '';
  let pool: ReturnType<typeof createDatabasePool>;
  let db: Database;
  let adminRedis: RedisClient;
  const logger = createLogger({ service: 'stage0-live-test', level: 'silent', environment: 'test' });
  const hasher = new Argon2idPasswordHasher({
    memoryCost: 4096,
    timeCost: 2,
    parallelism: 1,
    maxConcurrency: 4
  });

  beforeAll(async () => {
    databaseUrl = requireEnv('DATABASE_URL');
    redisUrl = requireEnv('REDIS_URL');

    await runMigrations({ connectionString: databaseUrl, logger });
    pool = createDatabasePool({ connectionString: databaseUrl, maxConnections: 10 });
    db = createDb(pool);

    adminRedis = createRedisConnection({ redisUrl, lazyConnect: true });
    await adminRedis.connect();

    const pgHealth = await checkDatabaseHealth(pool);
    const redisHealth = await checkRedisHealth(adminRedis);
    if (pgHealth.status !== 'up') {
      throw new Error(`PostgreSQL not healthy: ${pgHealth.message ?? 'unknown'}`);
    }
    if (redisHealth.status !== 'up') {
      throw new Error(`Redis not healthy: ${redisHealth.message ?? 'unknown'}`);
    }

    const pgVersionRes = await pool.query<{ server_version_num: string }>('SHOW server_version_num');
    const serverVersionNum = Number.parseInt(pgVersionRes.rows[0]?.server_version_num ?? '0', 10);
    if (serverVersionNum < 160000) {
      throw new Error(`Expected PostgreSQL 16+, received server_version_num=${serverVersionNum}`);
    }
  });

  beforeEach(async () => {
    await pool.query(
      'TRUNCATE TABLE audit_logs, bots, email_verification_tokens, auth_sessions, user_roles, users RESTART IDENTITY CASCADE'
    );
    await adminRedis.flushdb();
  });

  afterAll(async () => {
    await Promise.allSettled([
      adminRedis ? closeRedisConnection(adminRedis) : Promise.resolve(),
      pool ? closeDatabasePool(pool) : Promise.resolve()
    ]);
  });

  it('verifies PostgreSQL migrations 0000-0004, partial unique indexes, transactions, pg_advisory_xact_lock concurrency, and LISTEN/NOTIFY rollback semantics', async () => {
    // 1. Confirm all 5 Drizzle migrations (0000..0004) and canonical roles are applied
    const migRes = await pool.query<{ count: string }>(
      'SELECT COUNT(*)::text AS count FROM drizzle.__drizzle_migrations'
    );
    expect(Number.parseInt(migRes.rows[0]?.count ?? '0', 10)).toBeGreaterThanOrEqual(5);

    const rolesRows = await db.select().from(schema.roles);
    expect(rolesRows.map((r) => r.code).sort()).toEqual([
      SYSTEM_ROLES.CUSTOMER,
      SYSTEM_ROLES.FULL_OWNER
    ]);

    const listenerSigner = new PgRevocationSigner({
      tokenHashSecret: HASH_SECRET,
      instanceId: 'pg-tx-test'
    });
    const emitter = createPgPostCommitRevocationEmitter(listenerSigner);
    const authRepo = new PostgresAuthRepository(db, emitter);
    const adminRepo = new PostgresAdminRepository(db, emitter);
    const botsRepo = new PostgresBotsRepository(db, emitter);
    const auditRepo = new PostgresAuditLogRepository(db);

    const pwHash = await hasher.hash('LivePgPass!123');
    const owner1Res = await authRepo.createCustomerWithVerificationToken({
      name: 'Owner One',
      username: 'ownerone',
      email: 'owner1@example.com',
      phoneNumber: '+919800000001',
      passwordHash: pwHash
    });
    const owner2Res = await authRepo.createCustomerWithVerificationToken({
      name: 'Owner Two',
      username: 'ownertwo',
      email: 'owner2@example.com',
      phoneNumber: '+919800000002',
      passwordHash: pwHash
    });
    expect(owner1Res.status).toBe('created');
    expect(owner2Res.status).toBe('created');
    if (owner1Res.status !== 'created' || owner2Res.status !== 'created') {
      throw new Error('Expected created users');
    }

    // 2. Partial unique indexes: case-insensitive duplicate identity rejected,
    //    while multiple NULL emails or NULL phone numbers succeed cleanly
    const dupRes = await authRepo.createCustomerWithVerificationToken({
      name: 'Dup',
      username: 'OWNERONE',
      email: 'OWNER1@EXAMPLE.COM',
      phoneNumber: '+919800000001',
      passwordHash: pwHash
    });
    expect(dupRes.status).toBe('duplicate_identity');

    const phoneOnly1 = await authRepo.createCustomerWithVerificationToken({
      name: 'Phone Only One',
      username: 'phoneonly1',
      email: null,
      phoneNumber: '+919800000011',
      passwordHash: pwHash
    });
    const phoneOnly2 = await authRepo.createCustomerWithVerificationToken({
      name: 'Phone Only Two',
      username: 'phoneonly2',
      email: null,
      phoneNumber: '+919800000012',
      passwordHash: pwHash
    });
    const emailOnly1 = await authRepo.createCustomerWithVerificationToken({
      name: 'Email Only One',
      username: 'emailonly1',
      email: 'emailonly1@example.com',
      phoneNumber: null,
      passwordHash: pwHash
    });
    const emailOnly2 = await authRepo.createCustomerWithVerificationToken({
      name: 'Email Only Two',
      username: 'emailonly2',
      email: 'emailonly2@example.com',
      phoneNumber: null,
      passwordHash: pwHash
    });
    expect(phoneOnly1.status).toBe('created');
    expect(phoneOnly2.status).toBe('created');
    expect(emailOnly1.status).toBe('created');
    expect(emailOnly2.status).toBe('created');

    // 3. Advisory lock race protection + partial unique index re-grant (`revoked_at IS NULL`)
    await bootstrapFullOwner(db, {
      targetEmail: 'owner1@example.com',
      confirmBootstrap: true,
      allowUnverifiedEmail: true
    });

    const grantRes = await adminRepo.grantFullOwner({
      actorUserId: owner1Res.user.id,
      targetUserId: owner2Res.user.id,
      reason: 'stage0_concurrency_check'
    });
    expect(grantRes.outcome).toBe('granted');

    const [r1, r2] = await Promise.all([
      adminRepo.revokeFullOwner({
        actorUserId: owner1Res.user.id,
        targetUserId: owner2Res.user.id,
        reason: 'race_1'
      }),
      adminRepo.revokeFullOwner({
        actorUserId: owner2Res.user.id,
        targetUserId: owner1Res.user.id,
        reason: 'race_2'
      })
    ]);

    const outcomes = [r1.outcome, r2.outcome].sort();
    expect(outcomes).toEqual(['last_full_owner_protected', 'revoked']);

    const revokedUserId = r1.outcome === 'revoked' ? owner2Res.user.id : owner1Res.user.id;
    const remainingOwnerId = r1.outcome === 'revoked' ? owner1Res.user.id : owner2Res.user.id;
    const regrantRes = await adminRepo.grantFullOwner({
      actorUserId: remainingOwnerId,
      targetUserId: revokedUserId,
      reason: 'partial_unique_index_regrant'
    });
    expect(regrantRes.outcome).toBe('granted');

    // 4. Transactional pg_notify semantics: rolled-back TX never notifies; committed TX notifies
    const receivedEvents: SignedSecurityRevocationNotification[] = [];
    const listener = new PgRevocationListener({
      connectionString: databaseUrl,
      signer: listenerSigner,
      logger,
      reconnectBaseMs: 100,
      reconnectMaxMs: 300,
      onEvent: (event) => {
        receivedEvents.push(event);
      }
    });
    await listener.start();

    try {
      const txClient = await pool.connect();
      try {
        const txDb = createDb(txClient as unknown as Parameters<typeof createDb>[0]);
        await txClient.query('BEGIN');
        await emitter.emitInTransaction(txDb, {
          type: 'session_revoked',
          userId: owner1Res.user.id,
          sessionId: '00000000-0000-4000-8000-000000000001',
          reason: 'rolled_back_tx'
        });
        await txClient.query('ROLLBACK');
      } finally {
        txClient.release();
      }

      await new Promise((r) => setTimeout(r, 150));
      expect(receivedEvents).toHaveLength(0);

      await db.transaction(async (tx) => {
        await emitter.emitInTransaction(tx, {
          type: 'session_revoked',
          userId: owner1Res.user.id,
          sessionId: '00000000-0000-4000-8000-000000000002',
          reason: 'committed_tx'
        });
      });

      await waitForCondition(
        () => receivedEvents.some((e) => e.type === 'session_revoked' && e.reason === 'committed_tx'),
        3000,
        'committed pg_notify event'
      );
      expect(receivedEvents).toHaveLength(1);
    } finally {
      await listener.stop();
    }

    const ownerBot = await botsRepo.createBot({
      ownerUserId: owner1Res.user.id,
      actorUserId: owner1Res.user.id,
      name: 'Live PG Bot',
      isAdminAction: false
    });
    expect(await botsRepo.findBotById(ownerBot.id)).not.toBeNull();

    const logs = await auditRepo.listAuditLogs({ page: 1, pageSize: 20 });
    expect(logs.items.length).toBeGreaterThan(0);

    // Ensure SQL helper import stays exercised cleanly
    const sanity = await db.execute(sql`SELECT 1 AS ok`);
    expect(sanity.rows.length).toBe(1);
  });

  it('verifies Redis GETDEL and Lua fallback single-use WS tickets, fail-closed rate limiters, and multi-key {ws-leases} Lua scripts', async () => {
    const securityRedis = createFailFastRedisConnection({
      redisUrl,
      lazyConnect: true,
      connectTimeoutMs: 2000,
      commandTimeoutMs: 2000
    });
    await securityRedis.connect();

    try {
      const config = makeLiveConfig(databaseUrl, redisUrl);

      // 1. Native GETDEL + Lua fallback concurrency race
      for (const useLuaConsume of [false, true]) {
        const ticketStore = new RedisWsTicketStore({
          redis: securityRedis,
          tokenHashSecret: HASH_SECRET,
          ttlSeconds: 30,
          useLuaConsume,
          logger
        });
        const userId = crypto.randomUUID();
        const sessionId = crypto.randomUUID();
        const issued = await ticketStore.issue({ userId, sessionId, origin: PANEL_ORIGIN });

        const attempts = await Promise.all(
          Array.from({ length: 10 }, () =>
            ticketStore.consume(issued.ticket, {
              expectedOrigin: PANEL_ORIGIN,
              expectedUserId: userId,
              expectedSessionId: sessionId
            })
          )
        );
        const validCount = attempts.filter((a) => a.outcome === 'valid').length;
        const invalidCount = attempts.filter((a) => a.outcome === 'invalid').length;
        expect(validCount).toBe(1);
        expect(invalidCount).toBe(9);
      }

      // 2. Fail-closed Phase 2B rate limiter (connected vs disconnected Redis)
      const rateLimiter = new FailClosedRedisRateLimitStore({ redis: securityRedis, logger });
      const rl1 = await rateLimiter.increment('stage0:rl:live', 60);
      const rl2 = await rateLimiter.increment('stage0:rl:live', 60);
      expect(rl1.count).toBe(1);
      expect(rl2.count).toBe(2);

      const disconnectedRedis = createFailFastRedisConnection({
        redisUrl: 'redis://127.0.0.1:59999',
        lazyConnect: true,
        connectTimeoutMs: 250,
        commandTimeoutMs: 250
      });
      const failingLimiter = new FailClosedRedisRateLimitStore({
        redis: disconnectedRedis,
        logger,
        commandTimeoutMs: 250
      });
      await expect(failingLimiter.increment('stage0:rl:fail', 60)).rejects.toMatchObject({
        statusCode: 503,
        code: 'RATE_LIMITER_UNAVAILABLE'
      });
      disconnectedRedis.disconnect();

      // 3. Multi-key {ws-leases} Lua scripts (max 2 per user + renew + release slot reuse)
      const leaseStore = new WsConnectionLeaseStore({
        redis: securityRedis,
        config,
        logger,
        instanceId: 'lease-inst-1'
      });
      const userId = crypto.randomUUID();
      const l1 = await leaseStore.acquireLease({
        connectionId: 'conn-1',
        userId,
        ipAddress: '198.51.100.10'
      });
      const l2 = await leaseStore.acquireLease({
        connectionId: 'conn-2',
        userId,
        ipAddress: '198.51.100.10'
      });
      const l3 = await leaseStore.acquireLease({
        connectionId: 'conn-3',
        userId,
        ipAddress: '198.51.100.10'
      });
      expect(l1.outcome).toBe('acquired');
      expect(l2.outcome).toBe('acquired');
      expect(l3.outcome).toBe('rejected');
      if (l3.outcome === 'rejected') {
        expect(l3.statusCode).toBe(429);
        expect(l3.code).toBe('WS_USER_CONNECTION_LIMIT');
      }
      if (l1.outcome === 'acquired') {
        const renewed = await leaseStore.renewLease(l1.lease);
        expect(renewed.outcome).toBe('renewed');
        await leaseStore.releaseLease(l1.lease);
      }

      const l4 = await leaseStore.acquireLease({
        connectionId: 'conn-4',
        userId,
        ipAddress: '198.51.100.10'
      });
      expect(l4.outcome).toBe('acquired');
      if (l4.outcome === 'acquired') {
        await leaseStore.releaseLease(l4.lease);
      }
      if (l2.outcome === 'acquired') {
        await leaseStore.releaseLease(l2.lease);
      }
      await leaseStore.stop();
    } finally {
      await closeRedisConnection(securityRedis);
    }
  });

  it('verifies 2 live API replicas, pg_notify/LISTEN + Redis Pub/Sub cross-instance WS revocation & recovery, fail-closed 503 infra behavior, and Nginx proxy', async () => {
    const nginxBin = resolveNginxBinary();
    const liveProxyUrl = process.env.LIVE_PROXY_URL?.trim();
    if (!nginxBin && !liveProxyUrl) {
      throw new Error(
        'Stage 0 live infrastructure test requires local nginx binary or LIVE_PROXY_URL so reverse-proxy behavior is never skipped.'
      );
    }

    const config = makeLiveConfig(databaseUrl, redisUrl);

    const startLiveReplica = async (name: string) => {
      const replicaPool = createDatabasePool({ connectionString: databaseUrl, maxConnections: 5 });
      const replicaDb = createDb(replicaPool);
      const dedup = new BoundedEventDeduplicator(10_000, 300_000);
      const signer = new PgRevocationSigner({
        tokenHashSecret: HASH_SECRET,
        instanceId: name
      });
      const emitter = createPgPostCommitRevocationEmitter(signer);
      const authRepository = new PostgresAuthRepository(replicaDb, emitter);
      const botsRepository = new PostgresBotsRepository(replicaDb, emitter);
      const adminRepository = new PostgresAdminRepository(replicaDb, emitter);
      const auditLogRepository = new PostgresAuditLogRepository(replicaDb);

      const redis = createRedisConnection({ redisUrl, lazyConnect: true });
      const securityRedis = createFailFastRedisConnection({
        redisUrl,
        lazyConnect: true,
        connectTimeoutMs: 2000,
        commandTimeoutMs: 2000
      });
      const wsSubRedis = createRedisSubscriberConnection({
        redisUrl,
        lazyConnect: true,
        connectTimeoutMs: 2000
      });
      await Promise.all([redis.connect(), securityRedis.connect(), wsSubRedis.connect()]);

      let gatewayRef: AuthenticatedWebSocketGateway | null = null;
      const bus = new WsPubSubBus({
        publisher: securityRedis,
        subscriber: wsSubRedis,
        signer: new WsPubSubSigner({ tokenHashSecret: HASH_SECRET, instanceId: name }),
        logger,
        deduplicator: dedup,
        reconnectBaseMs: 100,
        reconnectMaxMs: 300,
        onControlEvent: (ev) => gatewayRef?.applySecurityRevocationEvent(ev),
        onBotEvent: (ev) => gatewayRef?.applyRemoteBotEvent(ev),
        onDegraded: (reason) => gatewayRef?.setControlPlaneDegraded(true, reason),
        onRecovered: async () => {
          if (gatewayRef) {
            await gatewayRef.handleControlPlaneRecovered();
          }
        }
      });

      const leaseStore = new WsConnectionLeaseStore({
        redis: securityRedis,
        config,
        logger,
        instanceId: name,
        onPeerReplicaExpired: () =>
          gatewayRef?.invalidateAllLocalLeases('peer_replica_heartbeat_expired'),
        onDegraded: (reason) => gatewayRef?.setLeaseStoreDegraded(true, reason),
        onRecovered: async () => {
          if (gatewayRef) await gatewayRef.handleLeaseStoreRecovered();
        }
      });

      const { app, wsGateway } = createApiRuntime({
        config,
        logger,
        checkDatabase: () => checkDatabaseHealth(replicaPool),
        checkRedis: () => checkRedisHealth(redis),
        redis,
        securityRedis,
        authRepository,
        botsRepository,
        adminRepository,
        auditLogRepository,
        wsPubSubBus: bus,
        wsConnectionLeaseStore: leaseStore,
        instanceId: name,
        requirePgListenerHealth: true,
        requireWsControlPlane: true
      });

      if (!wsGateway) throw new Error('Expected WS gateway');
      gatewayRef = wsGateway;

      const pgListenerAppName = `stage0_pg_listener_${name}`;
      const pgListener = new PgRevocationListener({
        connectionString: databaseUrl,
        signer,
        logger,
        deduplicator: dedup,
        reconnectBaseMs: 100,
        reconnectMaxMs: 300,
        clientFactory: (cs) =>
          createDedicatedListenerClient({
            connectionString: cs,
            applicationName: pgListenerAppName
          }) as unknown as PgListenerClientLike,
        onEvent: (ev) => wsGateway.applySecurityRevocationEvent(ev),
        onInvalidateLocalLeases: (reason) => wsGateway.invalidateAllLocalLeases(reason),
        onDegraded: () => wsGateway.setPgListenerDegraded(true),
        onRecovered: async () => wsGateway.revalidateAllConnections({ requireFreshSweep: true }),
        onReady: () => wsGateway.setPgListenerDegraded(false)
      });

      wsGateway.setPgListenerHealthCheck(() => pgListener.isHealthy());

      const server = http.createServer(app);
      wsGateway.attach(server);
      await Promise.all([bus.start(), pgListener.start()]);
      leaseStore.startHeartbeat();
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
      const port = (server.address() as net.AddressInfo).port;

      return {
        port,
        server,
        gateway: wsGateway,
        bus,
        pgListener,
        pgListenerAppName,
        leaseStore,
        wsSubRedis,
        stop: async () => {
          await pgListener.stop();
          await leaseStore.stop();
          await bus.stop();
          await wsGateway.close();
          await new Promise<void>((resolve) => server.close(() => resolve()));
          await Promise.allSettled([
            closeRedisConnection(wsSubRedis),
            closeRedisConnection(securityRedis),
            closeRedisConnection(redis),
            closeDatabasePool(replicaPool)
          ]);
        }
      };
    };

    const replicaA = await startLiveReplica('live-api-a');
    const replicaB = await startLiveReplica('live-api-b');

    let nginxProc: ChildProcess | null = null;
    let nginxTmpDir: string | null = null;
    let proxyPort: number | null = null;

    try {
      if (nginxBin) {
        proxyPort = await allocateFreePort();
        nginxTmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'haxtanx-stage0-live-nginx-'));
        const confPath = path.join(nginxTmpDir, 'nginx.conf');
        const pidPath = path.join(nginxTmpDir, 'nginx.pid');
        fs.writeFileSync(
          confPath,
          `
worker_processes 1;
pid ${pidPath};
error_log ${path.join(nginxTmpDir, 'error.log')} warn;
events { worker_connections 256; }
http {
  access_log ${path.join(nginxTmpDir, 'access.log')};
  client_body_temp_path ${path.join(nginxTmpDir, 'client_body')};
  proxy_temp_path ${path.join(nginxTmpDir, 'proxy_temp')};
  fastcgi_temp_path ${path.join(nginxTmpDir, 'fastcgi_temp')};
  uwsgi_temp_path ${path.join(nginxTmpDir, 'uwsgi_temp')};
  scgi_temp_path ${path.join(nginxTmpDir, 'scgi_temp')};
  map $http_upgrade $connection_upgrade { default upgrade; '' close; }
  upstream live_api {
    server 127.0.0.1:${replicaA.port};
    server 127.0.0.1:${replicaB.port};
  }
  server {
    listen 127.0.0.1:${proxyPort};
    location / {
      proxy_pass http://live_api;
      proxy_http_version 1.1;
      proxy_set_header Host $http_host;
      proxy_set_header Origin $http_origin;
      proxy_set_header X-Real-IP $remote_addr;
      proxy_set_header X-Forwarded-For $remote_addr;
      proxy_set_header Upgrade $http_upgrade;
      proxy_set_header Connection $connection_upgrade;
    }
  }
}
`,
          'utf8'
        );
        execFileSync(nginxBin, ['-t', '-c', confPath, '-p', nginxTmpDir], { stdio: 'pipe' });
        nginxProc = spawn(nginxBin, ['-g', 'daemon off;', '-c', confPath, '-p', nginxTmpDir], {
          stdio: 'pipe'
        });
        await waitForCondition(
          async () => {
            try {
              const res = await fetch(`http://127.0.0.1:${proxyPort}/health/ready`);
              return res.status === 200;
            } catch {
              return false;
            }
          },
          5000,
          'local nginx readiness'
        );
      }

      const apiBaseA = `http://127.0.0.1:${replicaA.port}`;
      const apiBaseEntry = proxyPort ? `http://127.0.0.1:${proxyPort}` : liveProxyUrl!;

      // Seed active user via live Postgres + login through Nginx proxy
      const authRepo = new PostgresAuthRepository(db);
      const pwHash = await hasher.hash('LiveClusterPass!99');
      const created = await authRepo.createCustomerWithVerificationToken({
        name: 'Cluster Tester',
        username: 'clustertester',
        email: 'cluster@example.com',
        phoneNumber: null,
        passwordHash: pwHash
      });
      if (created.status !== 'created') throw new Error('Expected created user');
      await pool.query('UPDATE users SET email_verified = true WHERE id = $1', [created.user.id]);

      // If LIVE_PROXY_URL is provided (e.g. Docker Compose api-1/api-2/nginx stack), also verify it directly
      if (liveProxyUrl) {
        const composeReady = await fetch(`${liveProxyUrl}/health/ready`);
        expect(composeReady.status).toBe(200);
        const composeLogin = await fetch(`${liveProxyUrl}/api/v2/auth/login`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Origin: PANEL_ORIGIN,
            'X-Forwarded-For': '203.0.113.99'
          },
          body: JSON.stringify({
            identifier: 'cluster@example.com',
            password: 'LiveClusterPass!99'
          })
        });
        expect(composeLogin.status).toBe(200);
        const sessionsRes = await pool.query<{ ip_address: string | null }>(
          'SELECT ip_address FROM auth_sessions WHERE user_id = $1',
          [created.user.id]
        );
        expect(sessionsRes.rows.every((row) => row.ip_address !== '203.0.113.99')).toBe(true);
      }

      const loginRes = await fetch(`${apiBaseEntry}/api/v2/auth/login`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: PANEL_ORIGIN,
          'X-Forwarded-For': '198.51.100.200'
        },
        body: JSON.stringify({
          identifier: 'cluster@example.com',
          password: 'LiveClusterPass!99'
        })
      });
      expect(loginRes.status).toBe(200);
      const setCookie = loginRes.headers.get('set-cookie') ?? '';
      expect(setCookie).toContain('haxtanx_refresh=');
      const cookieHeader = setCookie.split(';')[0] ?? '';
      const loginJson = (await loginRes.json()) as { data: { accessToken: string } };
      const accessToken = loginJson.data.accessToken;

      const latestIpRes = await pool.query<{ ip_address: string | null }>(
        'SELECT ip_address FROM auth_sessions WHERE user_id = $1 ORDER BY created_at DESC LIMIT 1',
        [created.user.id]
      );
      expect(latestIpRes.rows[0]?.ip_address).not.toBe('198.51.100.200');

      const botRes = await fetch(`${apiBaseA}/api/v2/bots`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${accessToken}`
        },
        body: JSON.stringify({ name: 'Cross-Instance Bot' })
      });
      expect(botRes.status).toBe(201);
      const botId = ((await botRes.json()) as { data: { bot: { id: string } } }).data.bot.id;

      // 1. Mint WS ticket on Replica A, connect real WebSocket to Replica B
      const ticketRes1 = await fetch(`${apiBaseA}/api/v2/auth/ws-ticket`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${accessToken}`, Origin: PANEL_ORIGIN }
      });
      expect(ticketRes1.status).toBe(201);
      const ticket1 = ((await ticketRes1.json()) as { data: { ticket: string } }).data.ticket;

      const { ws: wsB, messages: wsMessages } = await connectAndSubscribeWs({
        wsUrl: `ws://127.0.0.1:${replicaB.port}${WS_ENDPOINT_PATH}`,
        ticket: ticket1,
        origin: PANEL_ORIGIN,
        botId
      });

      // Publish bot event on Replica A -> delivered to Replica B WS via real Redis Pub/Sub
      replicaA.gateway.publishBotEvent({
        botId,
        eventType: 'bot.log',
        payload: { line: 'live-redis-cross-replica-event' }
      });
      await waitForCondition(
        () =>
          wsMessages.some(
            (m) => m.type === 'event' && m.channel === 'bot' && m.eventType === 'bot.log'
          ),
        5000,
        'cross-replica Redis bot event delivery'
      );

      // Cookie-only logout on Replica A -> closes WS on Replica B with 4401
      const closePromise = new Promise<{ code: number; reason: string }>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('WS B revocation close timeout')), 5000);
        wsB.once('close', (code, reasonBuf) => {
          clearTimeout(timer);
          resolve({ code, reason: reasonBuf.toString('utf8') });
        });
      });

      const logoutRes = await fetch(`${apiBaseA}/api/v2/auth/logout`, {
        method: 'POST',
        headers: {
          Cookie: cookieHeader,
          Origin: PANEL_ORIGIN
        }
      });
      expect(logoutRes.status).toBe(200);
      const closed = await closePromise;
      expect(closed.code).toBe(WS_CLOSE_CODE_UNAUTHORIZED);

      // 2. Real PostgreSQL LISTEN/NOTIFY disconnect -> degraded 503 -> reconnect & recovery sweep
      const loginPgRes = await fetch(`${apiBaseA}/api/v2/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: PANEL_ORIGIN },
        body: JSON.stringify({
          identifier: 'cluster@example.com',
          password: 'LiveClusterPass!99'
        })
      });
      expect(loginPgRes.status).toBe(200);
      const pgAccessToken = ((await loginPgRes.json()) as { data: { accessToken: string } }).data
        .accessToken;

      const pgTicketRes = await fetch(`${apiBaseA}/api/v2/auth/ws-ticket`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${pgAccessToken}`, Origin: PANEL_ORIGIN }
      });
      expect(pgTicketRes.status).toBe(201);
      const pgTicket = ((await pgTicketRes.json()) as { data: { ticket: string } }).data.ticket;

      const { ws: wsB_pg } = await connectAndSubscribeWs({
        wsUrl: `ws://127.0.0.1:${replicaB.port}${WS_ENDPOINT_PATH}`,
        ticket: pgTicket,
        origin: PANEL_ORIGIN,
        botId
      });

      const pgRevokedClosePromise = new Promise<number>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('WS PG recovery sweep close timeout')), 8000);
        wsB_pg.once('close', (code) => {
          clearTimeout(timer);
          resolve(code);
        });
      });

      // Terminate replicaB's real PostgreSQL LISTEN backend
      const terminatedRes = await pool.query(
        'SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = $1 AND pid <> pg_backend_pid()',
        [replicaB.pgListenerAppName]
      );
      expect(terminatedRes.rows.length).toBeGreaterThanOrEqual(1);

      await waitForCondition(
        () => !replicaB.pgListener.isHealthy() && replicaB.gateway.isControlPlaneDegraded(),
        5000,
        'replicaB PG listener degraded state'
      );

      // Revoke the active session in DB while listener is degraded so recovery sweep must catch it
      const pgPayloadJson = JSON.parse(
        Buffer.from(pgAccessToken.split('.')[1]!, 'base64url').toString('utf8')
      ) as { sid: string };
      await pool.query(
        'UPDATE auth_sessions SET revoked_at = NOW(), revoked_reason = $2 WHERE id = $1',
        [pgPayloadJson.sid, 'pg_outage_revoke']
      );

      // Upgrade while degraded must fail closed with 503 WS_CONTROL_PLANE_UNAVAILABLE
      const blockedPgTicketRes = await fetch(`${apiBaseA}/api/v2/auth/ws-ticket`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${pgAccessToken}`, Origin: PANEL_ORIGIN }
      });
      // Session is revoked in DB; mint ticket only on active session or test degraded 503 BEFORE auth check:
      // Gateway checks control-plane degradation BEFORE ticket consumption!
      const blockedRes = await expectWsUpgradeRejected({
        wsUrl: `ws://127.0.0.1:${replicaB.port}${WS_ENDPOINT_PATH}`,
        ticket: blockedPgTicketRes.status === 201
          ? ((await blockedPgTicketRes.json()) as { data: { ticket: string } }).data.ticket
          : 'dummy_ticket_rejected_by_control_plane_503',
        origin: PANEL_ORIGIN
      });
      expect(blockedRes.statusCode).toBe(503);
      expect(blockedRes.body).toMatchObject({
        success: false,
        error: { code: 'WS_CONTROL_PLANE_UNAVAILABLE' }
      });

      // Wait for PgRevocationListener auto-reconnect + recovery sweep to close revoked WS and restore health
      expect(await pgRevokedClosePromise).toBe(WS_CLOSE_CODE_UNAUTHORIZED);
      await waitForCondition(
        () => replicaB.pgListener.isHealthy() && !replicaB.gateway.isControlPlaneDegraded(),
        8000,
        'replicaB PG listener full recovery'
      );

      // 3. Real Redis Pub/Sub disconnect -> fail-closed 4503/503 -> auto-reconnect & full recovery
      const loginRedisRes = await fetch(`${apiBaseA}/api/v2/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: PANEL_ORIGIN },
        body: JSON.stringify({
          identifier: 'cluster@example.com',
          password: 'LiveClusterPass!99'
        })
      });
      expect(loginRedisRes.status).toBe(200);
      const redisAccessToken = ((await loginRedisRes.json()) as { data: { accessToken: string } })
        .data.accessToken;

      const redisTicket1Res = await fetch(`${apiBaseA}/api/v2/auth/ws-ticket`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${redisAccessToken}`, Origin: PANEL_ORIGIN }
      });
      expect(redisTicket1Res.status).toBe(201);
      const redisTicket1 = ((await redisTicket1Res.json()) as { data: { ticket: string } }).data
        .ticket;

      const { ws: wsB_redis } = await connectAndSubscribeWs({
        wsUrl: `ws://127.0.0.1:${replicaB.port}${WS_ENDPOINT_PATH}`,
        ticket: redisTicket1,
        origin: PANEL_ORIGIN,
        botId
      });

      const pubSubClosePromise = new Promise<number>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('WS Pub/Sub drop close timeout')), 5000);
        wsB_redis.once('close', (code) => {
          clearTimeout(timer);
          resolve(code);
        });
      });

      // Drop subscriber socket with reconnect enabled (unlike .quit()) to verify real recovery
      replicaB.wsSubRedis.disconnect(true);
      await waitForCondition(
        () => replicaB.gateway.isControlPlaneDegraded(),
        3000,
        'replicaB Redis Pub/Sub degraded state'
      );
      expect(await pubSubClosePromise).toBe(WS_CLOSE_CODE_CONTROL_PLANE_UNAVAILABLE);

      const degradedUpgrade = await expectWsUpgradeRejected({
        wsUrl: `ws://127.0.0.1:${replicaB.port}${WS_ENDPOINT_PATH}`,
        ticket: 'degraded_control_plane_503_check',
        origin: PANEL_ORIGIN
      });
      expect(degradedUpgrade.statusCode).toBe(503);
      expect(degradedUpgrade.body).toMatchObject({
        success: false,
        error: { code: 'WS_CONTROL_PLANE_UNAVAILABLE' }
      });

      // Wait for ioredis + WsPubSubBus recovery and verify cross-replica messaging works again
      await waitForCondition(
        () => replicaB.bus.isHealthy() && !replicaB.gateway.isControlPlaneDegraded(),
        8000,
        'replicaB Redis Pub/Sub recovery'
      );

      const postRecoveryTicketRes = await fetch(`${apiBaseA}/api/v2/auth/ws-ticket`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${redisAccessToken}`, Origin: PANEL_ORIGIN }
      });
      expect(postRecoveryTicketRes.status).toBe(201);
      const postRecoveryTicket = (
        (await postRecoveryTicketRes.json()) as { data: { ticket: string } }
      ).data.ticket;

      const { ws: wsB_recovered, messages: recoveredMessages } = await connectAndSubscribeWs({
        wsUrl: `ws://127.0.0.1:${replicaB.port}${WS_ENDPOINT_PATH}`,
        ticket: postRecoveryTicket,
        origin: PANEL_ORIGIN,
        botId
      });

      replicaA.gateway.publishBotEvent({
        botId,
        eventType: 'bot.log',
        payload: { line: 'post-recovery-redis-pubsub-ok' }
      });
      await waitForCondition(
        () =>
          recoveredMessages.some(
            (m) =>
              m.type === 'event' &&
              m.channel === 'bot' &&
              m.eventType === 'bot.log' &&
              (m.payload as { line?: string } | undefined)?.line === 'post-recovery-redis-pubsub-ok'
          ),
        5000,
        'post-recovery cross-replica bot event'
      );
      wsB_recovered.close();

      // 4. End-to-end HTTP fail-closed 503 behavior when Redis is unreachable
      const downRedis = createFailFastRedisConnection({
        redisUrl: 'redis://127.0.0.1:59999',
        lazyConnect: true,
        connectTimeoutMs: 200,
        commandTimeoutMs: 200
      });
      const downRuntime = createApiRuntime({
        config,
        logger,
        checkDatabase: () => checkDatabaseHealth(pool),
        checkRedis: () => checkRedisHealth(downRedis),
        redis: downRedis,
        securityRedis: downRedis,
        authRepository: new PostgresAuthRepository(db),
        botsRepository: new PostgresBotsRepository(db),
        adminRepository: new PostgresAdminRepository(db),
        auditLogRepository: new PostgresAuditLogRepository(db),
        requireWsControlPlane: true
      });
      const downServer = http.createServer(downRuntime.app);
      await new Promise<void>((resolve) => downServer.listen(0, '127.0.0.1', resolve));
      const downPort = (downServer.address() as net.AddressInfo).port;
      try {
        const readyDown = await fetch(`http://127.0.0.1:${downPort}/health/ready`);
        expect(readyDown.status).toBe(503);

        const botsDown = await fetch(`http://127.0.0.1:${downPort}/api/v2/bots`, {
          headers: { Authorization: `Bearer ${redisAccessToken}` }
        });
        expect(botsDown.status).toBe(503);
        expect(await botsDown.json()).toMatchObject({
          success: false,
          error: { code: 'RATE_LIMITER_UNAVAILABLE' }
        });

        const ticketDown = await fetch(`http://127.0.0.1:${downPort}/api/v2/auth/ws-ticket`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${redisAccessToken}`, Origin: PANEL_ORIGIN }
        });
        expect(ticketDown.status).toBe(503);
        expect(await ticketDown.json()).toMatchObject({
          success: false,
          error: { code: 'RATE_LIMITER_UNAVAILABLE' }
        });
      } finally {
        await downRuntime.wsGateway?.close();
        await new Promise<void>((resolve) => downServer.close(() => resolve()));
        downRedis.disconnect();
      }
    } finally {
      if (nginxProc && !nginxProc.killed) {
        nginxProc.kill('SIGTERM');
        await new Promise<void>((resolve) => {
          nginxProc!.once('exit', () => resolve());
          setTimeout(() => resolve(), 1500);
        });
      }
      if (nginxTmpDir) {
        fs.rmSync(nginxTmpDir, { recursive: true, force: true });
      }
      await Promise.allSettled([replicaA.stop(), replicaB.stop()]);
    }
  });
});
