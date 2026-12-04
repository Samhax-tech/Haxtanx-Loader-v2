import { describe, expect, it, vi } from 'vitest';
import { validateWorkerConfig } from '@haxtanx/config';
import { createLogger } from '@haxtanx/logger';
import { createBotWorkerRuntime } from '../runtime.js';

const workerConfig = validateWorkerConfig({
  NODE_ENV: 'test',
  LOG_LEVEL: 'silent',
  DATABASE_URL: 'postgresql://user:pass@localhost:5432/haxtanx',
  REDIS_URL: 'redis://localhost:6379',
  WORKER_CONCURRENCY: '2',
  WORKER_HEARTBEAT_INTERVAL_MS: '60000'
});

const silentLogger = createLogger({
  service: 'haxtanx-bot-worker-test',
  level: 'silent',
  environment: 'test'
});

describe('@haxtanx/bot-worker lifecycle', () => {
  it('starts cleanly and closes queue worker and resources on stop', async () => {
    const closeQueueWorker = vi.fn(async () => undefined);
    const closeResources = vi.fn(async () => undefined);

    const runtime = createBotWorkerRuntime({
      config: workerConfig,
      logger: silentLogger,
      checkDatabase: async () => ({ status: 'up', latencyMs: 1 }),
      checkRedis: async () => ({ status: 'up', latencyMs: 1 }),
      createHealthWorker: () =>
        ({
          on: vi.fn(),
          close: closeQueueWorker
        }) as unknown as ReturnType<Parameters<typeof createBotWorkerRuntime>[0]['createHealthWorker']>,
      closeResources
    });

    await runtime.start();
    expect(runtime.isRunning()).toBe(true);

    await runtime.stop('SIGTERM');
    expect(runtime.isRunning()).toBe(false);
    expect(closeQueueWorker).toHaveBeenCalledTimes(1);
    expect(closeResources).toHaveBeenCalledTimes(1);
  });

  it('starts in standby mode when Redis is unavailable and shuts down cleanly', async () => {
    const closeResources = vi.fn(async () => undefined);
    const createHealthWorker = vi.fn();

    const runtime = createBotWorkerRuntime({
      config: workerConfig,
      logger: silentLogger,
      checkDatabase: async () => ({ status: 'down', message: 'offline' }),
      checkRedis: async () => ({ status: 'down', message: 'offline' }),
      createHealthWorker:
        createHealthWorker as unknown as Parameters<typeof createBotWorkerRuntime>[0]['createHealthWorker'],
      closeResources
    });

    await runtime.start();
    expect(runtime.isRunning()).toBe(true);
    expect(createHealthWorker).not.toHaveBeenCalled();

    await runtime.stop('SIGINT');
    expect(runtime.isRunning()).toBe(false);
    expect(closeResources).toHaveBeenCalledTimes(1);
  });
});
