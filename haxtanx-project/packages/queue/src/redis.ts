import { Redis, type RedisOptions } from 'ioredis';
import type { DependencyHealth } from '@haxtanx/shared';

export type RedisClient = Redis;

export interface CreateRedisOptions {
  redisUrl: string;
  lazyConnect?: boolean;
  connectTimeoutMs?: number;
}

/**
 * Creates an ioredis connection configured for BullMQ compatibility
 * (`maxRetriesPerRequest: null` is required by BullMQ workers).
 */
export function createRedisConnection(options: CreateRedisOptions): RedisClient {
  const redisOptions: RedisOptions = {
    maxRetriesPerRequest: null,
    enableReadyCheck: true,
    lazyConnect: options.lazyConnect ?? true,
    connectTimeout: options.connectTimeoutMs ?? 5000,
    retryStrategy(times: number): number | null {
      if (times > 10) {
        return Math.min(times * 500, 15_000);
      }
      return Math.min(times * 250, 3_000);
    }
  };

  return new Redis(options.redisUrl, redisOptions);
}

export interface CreateFailFastRedisOptions {
  redisUrl: string;
  lazyConnect?: boolean;
  connectTimeoutMs?: number;
  commandTimeoutMs?: number;
  maxRetriesPerRequest?: 0 | 1;
}

/**
 * Builds ioredis options for security-sensitive operations (fail-closed HTTP rate
 * limiters and atomic single-use WebSocket tickets).
 * Disables offline command queueing (`enableOfflineQueue: false`) and caps per-request
 * retries (`maxRetriesPerRequest: 0` by default) with bounded command and connect
 * timeouts so timed-out or disconnected commands fail immediately rather than
 * queueing in memory and replaying on reconnect.
 */
export function buildFailFastRedisOptions(
  options: Omit<CreateFailFastRedisOptions, 'redisUrl'> = {}
): RedisOptions {
  const maxRetriesPerRequest = options.maxRetriesPerRequest === 1 ? 1 : 0;
  const commandTimeout = Math.max(100, Math.floor(options.commandTimeoutMs ?? 2000));
  const connectTimeout = Math.max(250, Math.floor(options.connectTimeoutMs ?? 2000));

  return {
    enableOfflineQueue: false,
    maxRetriesPerRequest,
    commandTimeout,
    connectTimeout,
    enableReadyCheck: true,
    lazyConnect: options.lazyConnect ?? true,
    retryStrategy(times: number): number | null {
      if (times > 10) {
        return Math.min(times * 500, 15_000);
      }
      return Math.min(times * 250, 3_000);
    }
  };
}

/**
 * Creates a fail-fast ioredis connection dedicated to security-sensitive control-plane
 * operations. Keeps `createRedisConnection` unchanged for BullMQ workers.
 */
export function createFailFastRedisConnection(options: CreateFailFastRedisOptions): RedisClient {
  return new Redis(options.redisUrl, buildFailFastRedisOptions(options));
}

export interface CreateRedisSubscriberOptions {
  redisUrl: string;
  lazyConnect?: boolean;
  connectTimeoutMs?: number;
}

/**
 * Creates a dedicated ioredis connection for WebSocket Pub/Sub subscriptions.
 * Must stay separate from BullMQ (`redis`) and command clients (`securityRedis`),
 * with offline queueing disabled and NO `commandTimeout` that would interrupt
 * long-lived idle SUBSCRIBE connections.
 */
export function createRedisSubscriberConnection(options: CreateRedisSubscriberOptions): RedisClient {
  const connectTimeout = Math.max(250, Math.floor(options.connectTimeoutMs ?? 2000));

  return new Redis(options.redisUrl, {
    enableOfflineQueue: false,
    maxRetriesPerRequest: 0,
    connectTimeout,
    enableReadyCheck: true,
    lazyConnect: options.lazyConnect ?? true,
    retryStrategy(times: number): number | null {
      if (times > 10) {
        return Math.min(times * 500, 10_000);
      }
      return Math.min(times * 250, 3_000);
    }
  });
}

export async function checkRedisHealth(redis: RedisClient): Promise<DependencyHealth> {
  const startedAt = Date.now();
  try {
    if (redis.status === 'wait') {
      await redis.connect();
    }
    const pong = await redis.ping();
    if (pong !== 'PONG') {
      return {
        status: 'down',
        latencyMs: Date.now() - startedAt,
        message: `Unexpected Redis ping response: ${pong}`
      };
    }
    return {
      status: 'up',
      latencyMs: Date.now() - startedAt
    };
  } catch (error) {
    return {
      status: 'down',
      latencyMs: Date.now() - startedAt,
      message: error instanceof Error ? error.message : 'Redis connectivity check failed'
    };
  }
}

export async function closeRedisConnection(redis: RedisClient): Promise<void> {
  if (redis.status === 'end') return;
  try {
    await redis.quit();
  } catch {
    redis.disconnect();
  }
}
