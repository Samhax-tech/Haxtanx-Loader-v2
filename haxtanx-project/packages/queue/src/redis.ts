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
