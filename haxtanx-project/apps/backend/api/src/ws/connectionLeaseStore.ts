import crypto from 'node:crypto';
import type { ApiConfig } from '@haxtanx/config';
import type { Logger } from '@haxtanx/logger';
import { sanitizeFreeText } from '@haxtanx/shared';

export const WS_LEASE_KEY_PREFIX = 'haxtanx:v2:{ws-leases}';
const WS_LEASE_IP_HKDF_SALT = 'haxtanx-v2-token-salt';
const WS_LEASE_IP_HKDF_INFO = 'ws-lease-ip-key';
const DEFAULT_COMMAND_TIMEOUT_MS = 2000;
const DEFAULT_RETRY_AFTER_SECONDS = 15;
const DEFAULT_RECOVERY_BASE_MS = 500;
const DEFAULT_RECOVERY_MAX_MS = 10_000;
const SAFE_USER_ID_REGEX = /^[a-zA-Z0-9_-]{1,64}$/;

/**
 * Atomic 3-key Lua lease acquisition against hash-tagged `{ws-leases}` ZSETs.
 * Evicts expired leases first, enforces global/IP/user caps, adds the lease,
 * and sets key TTLs cleanly.
 */
export const WS_LEASE_ACQUIRE_LUA = `
local nowMs = tonumber(ARGV[1])
local expiresAtMs = tonumber(ARGV[2])
local member = ARGV[3]
local maxGlobal = tonumber(ARGV[4])
local maxIp = tonumber(ARGV[5])
local maxUser = tonumber(ARGV[6])
local keyTtlMs = tonumber(ARGV[7])

redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', nowMs)
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', nowMs)
redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', nowMs)

if redis.call('ZCARD', KEYS[1]) >= maxGlobal then
  return 'global_cap'
end
if redis.call('ZCARD', KEYS[2]) >= maxIp then
  return 'ip_cap'
end
if redis.call('ZCARD', KEYS[3]) >= maxUser then
  return 'user_cap'
end

redis.call('ZADD', KEYS[1], expiresAtMs, member)
redis.call('ZADD', KEYS[2], expiresAtMs, member)
redis.call('ZADD', KEYS[3], expiresAtMs, member)
redis.call('PEXPIRE', KEYS[1], keyTtlMs)
redis.call('PEXPIRE', KEYS[2], keyTtlMs)
redis.call('PEXPIRE', KEYS[3], keyTtlMs)
return 'ok'
`;

/**
 * Atomic 3-key Lua lease renewal.
 * Strictly requires the lease member to still exist and be unexpired across all
 * three ZSETs; expired or evicted leases are NEVER recreated.
 */
export const WS_LEASE_RENEW_LUA = `
local nowMs = tonumber(ARGV[1])
local newExpiresAtMs = tonumber(ARGV[2])
local member = ARGV[3]
local keyTtlMs = tonumber(ARGV[4])

redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', nowMs)
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', nowMs)
redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', nowMs)

local gScore = tonumber(redis.call('ZSCORE', KEYS[1], member))
local iScore = tonumber(redis.call('ZSCORE', KEYS[2], member))
local uScore = tonumber(redis.call('ZSCORE', KEYS[3], member))

if (not gScore) or (not iScore) or (not uScore) or gScore <= nowMs or iScore <= nowMs or uScore <= nowMs then
  redis.call('ZREM', KEYS[1], member)
  redis.call('ZREM', KEYS[2], member)
  redis.call('ZREM', KEYS[3], member)
  return 'expired'
end

redis.call('ZADD', KEYS[1], newExpiresAtMs, member)
redis.call('ZADD', KEYS[2], newExpiresAtMs, member)
redis.call('ZADD', KEYS[3], newExpiresAtMs, member)
redis.call('PEXPIRE', KEYS[1], keyTtlMs)
redis.call('PEXPIRE', KEYS[2], keyTtlMs)
redis.call('PEXPIRE', KEYS[3], keyTtlMs)
return 'ok'
`;

/**
 * Atomic 3-key Lua lease release (idempotent).
 */
export const WS_LEASE_RELEASE_LUA = `
redis.call('ZREM', KEYS[1], ARGV[1])
redis.call('ZREM', KEYS[2], ARGV[1])
redis.call('ZREM', KEYS[3], ARGV[1])
return 1
`;

/**
 * Atomic replica heartbeat & expired peer detection on hash-tagged `{ws-leases}:replicas`.
 */
export const WS_REPLICA_HEARTBEAT_LUA = `
local nowMs = tonumber(ARGV[1])
local expiresAtMs = tonumber(ARGV[2])
local selfId = ARGV[3]
local keyTtlMs = tonumber(ARGV[4])

local expired = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', nowMs)
if #expired > 0 then
  redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', nowMs)
end
redis.call('ZADD', KEYS[1], expiresAtMs, selfId)
local active = redis.call('ZRANGEBYSCORE', KEYS[1], '(' .. nowMs, '+inf')
redis.call('PEXPIRE', KEYS[1], keyTtlMs)
return { expired, active }
`;

export interface WsLeaseRedisClient {
  status: string;
  options?: {
    enableOfflineQueue?: boolean;
    maxRetriesPerRequest?: number | null;
  };
  connect(): Promise<void>;
  eval(script: string, numkeys: number, ...args: string[]): Promise<unknown>;
  zrem?(key: string, ...members: string[]): Promise<number>;
}

export interface ActiveWsLease {
  leaseMember: string;
  userId: string;
  ipHmac: string;
  expiresAtMs: number;
}

export type AcquireWsLeaseResult =
  | { outcome: 'acquired'; lease: ActiveWsLease }
  | {
      outcome: 'rejected';
      statusCode: 429 | 503;
      code:
        | 'WS_USER_CONNECTION_LIMIT'
        | 'WS_IP_CONNECTION_LIMIT'
        | 'WS_GLOBAL_CONNECTION_LIMIT'
        | 'WS_CONTROL_PLANE_UNAVAILABLE';
      retryAfterSeconds: number;
      message: string;
    };

export type RenewWsLeaseResult =
  | { outcome: 'renewed'; expiresAtMs: number }
  | { outcome: 'expired' }
  | { outcome: 'unavailable'; error: unknown };

export interface WsConnectionLeaseManager {
  acquireLease(input: {
    connectionId: string;
    userId: string;
    ipAddress: string | null;
  }): Promise<AcquireWsLeaseResult>;
  renewLease(lease: ActiveWsLease): Promise<RenewWsLeaseResult>;
  releaseLease(lease: ActiveWsLease): Promise<void>;
  startHeartbeat(): void;
  stop(): Promise<void>;
  isHealthy?(): boolean;
  isRedisReady?(): boolean;
  markDegraded?(reason: string): void;
}

export function normalizeLeaseIpAddress(raw: string | null): string {
  const trimmed = (raw ?? 'unknown').trim().toLowerCase();
  if (trimmed.length === 0) return 'unknown';
  return trimmed.startsWith('::ffff:') ? trimmed.slice('::ffff:'.length) : trimmed;
}

function deriveIpHmacKey(tokenHashSecret: string): Buffer {
  return Buffer.from(
    crypto.hkdfSync('sha256', tokenHashSecret, WS_LEASE_IP_HKDF_SALT, WS_LEASE_IP_HKDF_INFO, 32)
  );
}

async function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
  promise.catch(() => undefined);
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          reject(new Error(`${label} timed out after ${timeoutMs}ms`));
        }, timeoutMs);
        timer.unref?.();
      })
    ]);
  } finally {
    if (timer) {
      clearTimeout(timer);
    }
  }
}

export interface WsConnectionLeaseStoreOptions {
  redis: WsLeaseRedisClient;
  config: Pick<
    ApiConfig,
    | 'TOKEN_HASH_SECRET'
    | 'WS_MAX_CONNECTIONS_PER_USER'
    | 'WS_MAX_CONNECTIONS_PER_IP'
    | 'WS_MAX_TOTAL_CONNECTIONS'
    | 'WS_CONNECTION_LEASE_TTL_SECONDS'
    | 'WS_REPLICA_HEARTBEAT_INTERVAL_SECONDS'
    | 'WS_REPLICA_HEARTBEAT_TTL_SECONDS'
  >;
  logger: Logger;
  instanceId?: string;
  onPeerReplicaExpired?: (expiredReplicaIds: string[]) => void;
  onDegraded?: (reason: string) => void;
  onRecovered?: () => void | Promise<void>;
  commandTimeoutMs?: number;
  recoveryBaseMs?: number;
  recoveryMaxMs?: number;
  random?: () => number;
  now?: () => Date;
}

export class WsConnectionLeaseStore implements WsConnectionLeaseManager {
  private readonly redis: WsLeaseRedisClient;
  private readonly logger: Logger;
  private readonly instanceId: string;
  private readonly ipHmacKey: Buffer;
  private readonly maxPerUser: number;
  private readonly maxPerIp: number;
  private readonly maxTotal: number;
  private readonly leaseTtlMs: number;
  private readonly keyTtlMs: number;
  private readonly heartbeatIntervalMs: number;
  private readonly heartbeatTtlMs: number;
  private readonly onPeerReplicaExpired?: (expiredReplicaIds: string[]) => void;
  private readonly onDegraded?: (reason: string) => void;
  private readonly onRecovered?: () => void | Promise<void>;
  private readonly commandTimeoutMs: number;
  private readonly recoveryBaseMs: number;
  private readonly recoveryMaxMs: number;
  private readonly random: () => number;
  private readonly now: () => Date;

  private readonly knownLivePeers = new Set<string>();
  private heartbeatTimer: NodeJS.Timeout | null = null;
  private recoveryTimer: NodeJS.Timeout | null = null;
  private recoveryAttempts = 0;
  private degraded = false;
  private degradedEpoch = 0;
  private inflightHeartbeatPromise: Promise<{
    expiredPeers: string[];
    activePeers: string[];
  }> | null = null;
  private stopping = false;

  constructor(options: WsConnectionLeaseStoreOptions) {
    this.redis = options.redis;
    this.logger = options.logger;
    this.instanceId = options.instanceId ?? crypto.randomUUID();
    this.ipHmacKey = deriveIpHmacKey(options.config.TOKEN_HASH_SECRET);
    this.maxPerUser = options.config.WS_MAX_CONNECTIONS_PER_USER;
    this.maxPerIp = options.config.WS_MAX_CONNECTIONS_PER_IP;
    this.maxTotal = options.config.WS_MAX_TOTAL_CONNECTIONS;
    this.leaseTtlMs = options.config.WS_CONNECTION_LEASE_TTL_SECONDS * 1000;
    this.keyTtlMs = this.leaseTtlMs + 5000;
    this.heartbeatIntervalMs = options.config.WS_REPLICA_HEARTBEAT_INTERVAL_SECONDS * 1000;
    this.heartbeatTtlMs = options.config.WS_REPLICA_HEARTBEAT_TTL_SECONDS * 1000;
    this.onPeerReplicaExpired = options.onPeerReplicaExpired;
    this.onDegraded = options.onDegraded;
    this.onRecovered = options.onRecovered;
    this.commandTimeoutMs = Math.max(
      200,
      Math.floor(options.commandTimeoutMs ?? DEFAULT_COMMAND_TIMEOUT_MS)
    );
    this.recoveryBaseMs = Math.max(50, Math.floor(options.recoveryBaseMs ?? DEFAULT_RECOVERY_BASE_MS));
    this.recoveryMaxMs = Math.max(
      this.recoveryBaseMs,
      Math.floor(options.recoveryMaxMs ?? DEFAULT_RECOVERY_MAX_MS)
    );
    this.random = options.random ?? Math.random;
    this.now = options.now ?? (() => new Date());

    if (this.redis.options && this.redis.options.enableOfflineQueue !== false) {
      this.logger.warn(
        {
          event: 'ws.lease_redis_offline_queue_enabled',
          enableOfflineQueue: this.redis.options.enableOfflineQueue ?? true
        },
        'WS lease Redis client was constructed with offline queueing enabled; use createFailFastRedisConnection'
      );
    }
  }

  public getInstanceId(): string {
    return this.instanceId;
  }

  public isHealthy(): boolean {
    return !this.degraded && this.redis.status === 'ready';
  }

  public isRedisReady(): boolean {
    return this.redis.status === 'ready';
  }

  public markDegraded(reason = 'lease_store_unavailable'): void {
    if (this.stopping) {
      return;
    }
    const wasDegraded = this.degraded;
    this.degraded = true;
    this.degradedEpoch += 1;

    if (!wasDegraded) {
      this.logger.warn(
        {
          event: 'ws.lease_store_degraded',
          reason
        },
        'WebSocket Redis lease store marked degraded; scheduling bounded recovery probe'
      );
    }

    try {
      this.onDegraded?.(reason);
    } catch {
      // Ignore hook failures
    }

    this.scheduleRecoveryProbe();
  }

  public computeIpHmac(ipAddress: string | null): string {
    const normalized = normalizeLeaseIpAddress(ipAddress);
    return crypto
      .createHmac('sha256', this.ipHmacKey)
      .update(normalized, 'utf8')
      .digest('hex')
      .slice(0, 32);
  }

  private getGlobalKey(): string {
    return `${WS_LEASE_KEY_PREFIX}:global`;
  }

  private getIpKey(ipHmac: string): string {
    return `${WS_LEASE_KEY_PREFIX}:ip:${ipHmac}`;
  }

  private getUserKey(userId: string): string {
    const safeUserKey = SAFE_USER_ID_REGEX.test(userId)
      ? userId
      : crypto.createHmac('sha256', this.ipHmacKey).update(`u:${userId}`, 'utf8').digest('hex').slice(0, 32);
    return `${WS_LEASE_KEY_PREFIX}:user:${safeUserKey}`;
  }

  private getReplicasKey(): string {
    return `${WS_LEASE_KEY_PREFIX}:replicas`;
  }

  private async ensureRedisReady(): Promise<void> {
    if (this.redis.status === 'wait') {
      await withTimeout(this.redis.connect(), this.commandTimeoutMs, 'Redis lease connect');
    }
    if (this.redis.status !== 'ready') {
      throw new Error(`Redis lease client not ready (status=${this.redis.status})`);
    }
  }

  public async acquireLease(input: {
    connectionId: string;
    userId: string;
    ipAddress: string | null;
  }): Promise<AcquireWsLeaseResult> {
    const ipHmac = this.computeIpHmac(input.ipAddress);
    const leaseMember = `${this.instanceId}:${input.connectionId}`;
    const nowMs = this.now().getTime();
    const expiresAtMs = nowMs + this.leaseTtlMs;

    try {
      await this.ensureRedisReady();
      const raw = await withTimeout(
        this.redis.eval(
          WS_LEASE_ACQUIRE_LUA,
          3,
          this.getGlobalKey(),
          this.getIpKey(ipHmac),
          this.getUserKey(input.userId),
          String(nowMs),
          String(expiresAtMs),
          leaseMember,
          String(this.maxTotal),
          String(this.maxPerIp),
          String(this.maxPerUser),
          String(this.keyTtlMs)
        ),
        this.commandTimeoutMs,
        'Redis WS lease ACQUIRE'
      );

      if (raw === 'ok') {
        return {
          outcome: 'acquired',
          lease: {
            leaseMember,
            userId: input.userId,
            ipHmac,
            expiresAtMs
          }
        };
      }

      if (raw === 'global_cap') {
        return {
          outcome: 'rejected',
          statusCode: 503,
          code: 'WS_GLOBAL_CONNECTION_LIMIT',
          retryAfterSeconds: DEFAULT_RETRY_AFTER_SECONDS,
          message: 'WebSocket connection capacity is temporarily full. Please retry shortly.'
        };
      }

      if (raw === 'ip_cap') {
        return {
          outcome: 'rejected',
          statusCode: 429,
          code: 'WS_IP_CONNECTION_LIMIT',
          retryAfterSeconds: DEFAULT_RETRY_AFTER_SECONDS,
          message: 'Too many active WebSocket connections from this IP address.'
        };
      }

      if (raw === 'user_cap') {
        return {
          outcome: 'rejected',
          statusCode: 429,
          code: 'WS_USER_CONNECTION_LIMIT',
          retryAfterSeconds: DEFAULT_RETRY_AFTER_SECONDS,
          message: 'Too many active WebSocket connections for this account.'
        };
      }

      throw new Error(`Unexpected Redis WS lease ACQUIRE response: ${String(raw)}`);
    } catch (error) {
      this.logger.warn(
        {
          event: 'ws.lease_acquire_unavailable',
          err: error instanceof Error ? sanitizeFreeText(error.message, 200) : 'Lease store unavailable'
        },
        'Failed to acquire Redis WebSocket connection lease; failing closed with HTTP 503'
      );
      this.markDegraded('lease_acquire_unavailable');
      return {
        outcome: 'rejected',
        statusCode: 503,
        code: 'WS_CONTROL_PLANE_UNAVAILABLE',
        retryAfterSeconds: DEFAULT_RETRY_AFTER_SECONDS,
        message: 'WebSocket connection lease service is temporarily unavailable.'
      };
    }
  }

  public async renewLease(lease: ActiveWsLease): Promise<RenewWsLeaseResult> {
    const nowMs = this.now().getTime();
    const newExpiresAtMs = nowMs + this.leaseTtlMs;

    try {
      await this.ensureRedisReady();
      const raw = await withTimeout(
        this.redis.eval(
          WS_LEASE_RENEW_LUA,
          3,
          this.getGlobalKey(),
          this.getIpKey(lease.ipHmac),
          this.getUserKey(lease.userId),
          String(nowMs),
          String(newExpiresAtMs),
          lease.leaseMember,
          String(this.keyTtlMs)
        ),
        this.commandTimeoutMs,
        'Redis WS lease RENEW'
      );

      if (raw === 'ok') {
        lease.expiresAtMs = newExpiresAtMs;
        return { outcome: 'renewed', expiresAtMs: newExpiresAtMs };
      }

      if (raw === 'expired') {
        return { outcome: 'expired' };
      }

      throw new Error(`Unexpected Redis WS lease RENEW response: ${String(raw)}`);
    } catch (error) {
      this.logger.warn(
        {
          event: 'ws.lease_renew_unavailable',
          leaseMember: lease.leaseMember,
          err: error instanceof Error ? sanitizeFreeText(error.message, 200) : 'Lease renew failed'
        },
        'Failed to renew Redis WebSocket connection lease'
      );
      this.markDegraded('lease_renew_unavailable');
      return { outcome: 'unavailable', error };
    }
  }

  public async releaseLease(lease: ActiveWsLease): Promise<void> {
    try {
      await this.ensureRedisReady();
      await withTimeout(
        this.redis.eval(
          WS_LEASE_RELEASE_LUA,
          3,
          this.getGlobalKey(),
          this.getIpKey(lease.ipHmac),
          this.getUserKey(lease.userId),
          lease.leaseMember
        ),
        this.commandTimeoutMs,
        'Redis WS lease RELEASE'
      );
    } catch (error) {
      this.logger.warn(
        {
          event: 'ws.lease_release_failed',
          leaseMember: lease.leaseMember,
          err: error instanceof Error ? sanitizeFreeText(error.message, 200) : 'Lease release failed'
        },
        'Failed to release Redis WebSocket connection lease; TTL cleanup will expire it'
      );
    }
  }

  public startHeartbeat(): void {
    if (this.heartbeatTimer) {
      return;
    }
    this.stopping = false;
    void this.checkReplicaHeartbeatsOnce().catch(() => undefined);

    this.heartbeatTimer = setInterval(() => {
      if (this.stopping) return;
      void this.checkReplicaHeartbeatsOnce().catch(() => undefined);
    }, this.heartbeatIntervalMs);
    this.heartbeatTimer.unref();
  }

  private scheduleRecoveryProbe(): void {
    if (this.stopping || !this.degraded || this.recoveryTimer) {
      return;
    }

    const exponent = Math.min(this.recoveryAttempts, 6);
    const baseDelay = Math.min(this.recoveryMaxMs, this.recoveryBaseMs * Math.pow(2, exponent));
    const jitter = 1 + Math.max(0, Math.min(1, this.random())) * 0.25;
    const delayMs = Math.min(this.recoveryMaxMs, Math.round(baseDelay * jitter));
    this.recoveryAttempts += 1;

    this.recoveryTimer = setTimeout(() => {
      this.recoveryTimer = null;
      if (this.stopping || !this.degraded) {
        return;
      }
      void this.checkReplicaHeartbeatsOnce().catch(() => undefined);
    }, delayMs);
    this.recoveryTimer.unref();
  }

  public checkReplicaHeartbeatsOnce(): Promise<{
    expiredPeers: string[];
    activePeers: string[];
  }> {
    if (this.inflightHeartbeatPromise) {
      return this.inflightHeartbeatPromise;
    }

    const runPromise = this.executeReplicaHeartbeatCheck().finally(() => {
      if (this.inflightHeartbeatPromise === runPromise) {
        this.inflightHeartbeatPromise = null;
      }
    });
    this.inflightHeartbeatPromise = runPromise;
    return runPromise;
  }

  private async executeReplicaHeartbeatCheck(): Promise<{
    expiredPeers: string[];
    activePeers: string[];
  }> {
    const nowMs = this.now().getTime();
    const expiresAtMs = nowMs + this.heartbeatTtlMs;
    const keyTtlMs = this.heartbeatTtlMs * 2;
    const attemptEpoch = this.degradedEpoch;
    const wasDegraded = this.degraded;

    try {
      await this.ensureRedisReady();
      const raw = await withTimeout(
        this.redis.eval(
          WS_REPLICA_HEARTBEAT_LUA,
          1,
          this.getReplicasKey(),
          String(nowMs),
          String(expiresAtMs),
          this.instanceId,
          String(keyTtlMs)
        ),
        this.commandTimeoutMs,
        'Redis WS replica heartbeat'
      );

      if (!Array.isArray(raw) || raw.length < 2) {
        throw new Error('Unexpected Redis WS replica heartbeat Lua response');
      }

      const rawExpired = Array.isArray(raw[0]) ? raw[0] : [];
      const rawActive = Array.isArray(raw[1]) ? raw[1] : [];

      const activePeers = rawActive
        .filter((item): item is string => typeof item === 'string' && item !== this.instanceId);

      const expiredSet = new Set<string>();
      for (const item of rawExpired) {
        if (typeof item === 'string' && item !== this.instanceId) {
          expiredSet.add(item);
        }
      }

      const activeSet = new Set(activePeers);
      for (const knownPeer of this.knownLivePeers) {
        if (!activeSet.has(knownPeer)) {
          expiredSet.add(knownPeer);
        }
      }

      this.knownLivePeers.clear();
      for (const peer of activePeers) {
        this.knownLivePeers.add(peer);
      }

      const expiredPeers = Array.from(expiredSet);
      if (expiredPeers.length > 0) {
        this.logger.warn(
          {
            event: 'ws.peer_replica_heartbeat_expired',
            expiredPeerCount: expiredPeers.length,
            expiredPeers
          },
          'Detected expired WebSocket peer replica heartbeat; invalidating local auth caches'
        );
        try {
          this.onPeerReplicaExpired?.(expiredPeers);
        } catch (err) {
          this.logger.warn(
            {
              event: 'ws.peer_expiry_hook_failed',
              err: err instanceof Error ? err.message : 'Unknown error'
            },
            'Peer replica expiry callback threw synchronously'
          );
        }
      }

      if (wasDegraded || this.degraded) {
        if (this.stopping) {
          return { expiredPeers, activePeers };
        }
        if (attemptEpoch !== this.degradedEpoch || this.redis.status !== 'ready') {
          this.scheduleRecoveryProbe();
          return { expiredPeers, activePeers };
        }

        if (this.onRecovered) {
          await this.onRecovered();
        }

        if (this.stopping || attemptEpoch !== this.degradedEpoch || this.redis.status !== 'ready') {
          if (!this.stopping) {
            this.scheduleRecoveryProbe();
          }
          return { expiredPeers, activePeers };
        }

        this.degraded = false;
        this.recoveryAttempts = 0;
        if (this.recoveryTimer) {
          clearTimeout(this.recoveryTimer);
          this.recoveryTimer = null;
        }

        this.logger.info(
          {
            event: 'ws.lease_store_recovered'
          },
          'WebSocket Redis lease store recovered after authorization revalidation sweep'
        );
      }

      return { expiredPeers, activePeers };
    } catch (error) {
      this.logger.warn(
        {
          event: 'ws.replica_heartbeat_failed',
          err: error instanceof Error ? sanitizeFreeText(error.message, 200) : 'Heartbeat failed'
        },
        'WebSocket replica heartbeat failed; marking control plane degraded'
      );
      this.markDegraded('replica_heartbeat_failed');
      throw error;
    }
  }

  public async stop(): Promise<void> {
    this.stopping = true;
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
    if (this.recoveryTimer) {
      clearTimeout(this.recoveryTimer);
      this.recoveryTimer = null;
    }

    if (this.inflightHeartbeatPromise) {
      await this.inflightHeartbeatPromise.catch(() => undefined);
    }

    if (this.recoveryTimer) {
      clearTimeout(this.recoveryTimer);
      this.recoveryTimer = null;
    }

    if (this.redis.zrem && this.redis.status === 'ready') {
      await withTimeout(
        this.redis.zrem(this.getReplicasKey(), this.instanceId),
        this.commandTimeoutMs,
        'Redis WS replica ZREM'
      ).catch(() => undefined);
    }
  }
}

export class UnavailableWsConnectionLeaseStore implements WsConnectionLeaseManager {
  private readonly logger?: Logger;

  constructor(logger?: Logger) {
    this.logger = logger;
  }

  public async acquireLease(): Promise<AcquireWsLeaseResult> {
    this.logger?.warn(
      { event: 'ws.lease_store_unconfigured' },
      'WebSocket connection lease store is unavailable; failing closed with HTTP 503'
    );
    return {
      outcome: 'rejected',
      statusCode: 503,
      code: 'WS_CONTROL_PLANE_UNAVAILABLE',
      retryAfterSeconds: DEFAULT_RETRY_AFTER_SECONDS,
      message: 'WebSocket connection lease service is temporarily unavailable.'
    };
  }

  public async renewLease(): Promise<RenewWsLeaseResult> {
    return { outcome: 'unavailable', error: new Error('Lease store unavailable') };
  }

  public async releaseLease(): Promise<void> {
    // No-op when lease store was unavailable
  }

  public startHeartbeat(): void {
    // No-op
  }

  public async stop(): Promise<void> {
    // No-op
  }

  public isHealthy(): boolean {
    return false;
  }

  public isRedisReady(): boolean {
    return false;
  }

  public markDegraded(_reason: string): void {
    // No-op when unconfigured
  }
}
