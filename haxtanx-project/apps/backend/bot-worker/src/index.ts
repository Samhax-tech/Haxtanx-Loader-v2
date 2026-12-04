import { loadEnv, validateWorkerConfig } from '@haxtanx/config';
import {
  checkDatabaseHealth,
  closeDatabasePool,
  createDatabasePool
} from '@haxtanx/database';
import { createLogger, redactUrlCredentials } from '@haxtanx/logger';
import {
  QUEUE_NAMES,
  checkRedisHealth,
  closeRedisConnection,
  createRedisConnection,
  createWorker
} from '@haxtanx/queue';
import type { QueueHealthJobPayload } from '@haxtanx/shared';
import { createBotWorkerRuntime } from './runtime.js';

async function bootstrap(): Promise<void> {
  loadEnv();
  const config = validateWorkerConfig();
  const logger = createLogger({
    service: 'haxtanx-bot-worker',
    level: config.LOG_LEVEL,
    environment: config.NODE_ENV
  });

  logger.info(
    {
      databaseUrl: redactUrlCredentials(config.DATABASE_URL),
      redisUrl: redactUrlCredentials(config.REDIS_URL)
    },
    'Validated bot-worker environment configuration'
  );

  const dbPool = createDatabasePool({ connectionString: config.DATABASE_URL });
  const redis = createRedisConnection({ redisUrl: config.REDIS_URL, lazyConnect: true });

  redis.on('error', (error) => {
    logger.warn({ err: error.message }, 'Redis connection error in bot-worker');
  });

  const runtime = createBotWorkerRuntime({
    config,
    logger,
    checkDatabase: () => checkDatabaseHealth(dbPool),
    checkRedis: () => checkRedisHealth(redis),
    createHealthWorker: () =>
      createWorker<QueueHealthJobPayload, { ok: boolean }>(
        QUEUE_NAMES.SYSTEM_HEALTH,
        async (job) => {
          logger.debug({ jobId: job.id, probeId: job.data.probeId }, 'Processed health probe job');
          return { ok: true };
        },
        redis,
        { concurrency: config.WORKER_CONCURRENCY }
      ),
    closeResources: async () => {
      await Promise.allSettled([closeRedisConnection(redis), closeDatabasePool(dbPool)]);
    }
  });

  const handleSignal = async (signal: NodeJS.Signals): Promise<void> => {
    await runtime.stop(signal);
    process.exit(0);
  };

  process.on('SIGINT', () => {
    void handleSignal('SIGINT');
  });
  process.on('SIGTERM', () => {
    void handleSignal('SIGTERM');
  });

  await runtime.start();
}

bootstrap().catch((error: unknown) => {
  console.error('Fatal bot-worker startup failure:', error instanceof Error ? error.message : error);
  process.exit(1);
});
