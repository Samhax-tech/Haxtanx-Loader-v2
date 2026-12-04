import type { Worker } from '@haxtanx/queue';
import type { WorkerConfig } from '@haxtanx/config';
import type { Logger } from '@haxtanx/logger';
import type { DependencyHealth, QueueHealthJobPayload } from '@haxtanx/shared';

export interface WorkerRuntimeDeps {
  config: WorkerConfig;
  logger: Logger;
  checkDatabase: () => Promise<DependencyHealth>;
  checkRedis: () => Promise<DependencyHealth>;
  createHealthWorker: () => Worker<QueueHealthJobPayload, { ok: boolean }>;
  closeResources: () => Promise<void>;
}

export interface BotWorkerRuntime {
  start(): Promise<void>;
  stop(reason: string): Promise<void>;
  isRunning(): boolean;
}

/**
 * Phase 1 bot-worker lifecycle manager.
 * Establishes startup diagnostics, BullMQ health worker attachment, heartbeat,
 * and deterministic graceful shutdown. WhatsApp/Baileys runtime belongs to Phase 2+.
 */
export function createBotWorkerRuntime(deps: WorkerRuntimeDeps): BotWorkerRuntime {
  let running = false;
  let stopping = false;
  let heartbeatTimer: NodeJS.Timeout | null = null;
  let queueWorker: Worker<QueueHealthJobPayload, { ok: boolean }> | null = null;

  return {
    async start(): Promise<void> {
      if (running) return;
      running = true;

      deps.logger.info(
        {
          concurrency: deps.config.WORKER_CONCURRENCY,
          heartbeatIntervalMs: deps.config.WORKER_HEARTBEAT_INTERVAL_MS
        },
        'Starting Haxtanx V2 bot-worker process'
      );

      const [dbHealth, redisHealth] = await Promise.all([
        deps.checkDatabase(),
        deps.checkRedis()
      ]);

      deps.logger.info(
        { database: dbHealth.status, redis: redisHealth.status },
        'Initial infrastructure readiness probe completed'
      );

      if (redisHealth.status === 'up') {
        queueWorker = deps.createHealthWorker();
        queueWorker.on('failed', (job, err) => {
          deps.logger.error({ jobId: job?.id, err: err.message }, 'Queue job failed');
        });
        deps.logger.info('BullMQ system-health queue worker initialized');
      } else {
        deps.logger.warn(
          { reason: redisHealth.message },
          'Redis unavailable at boot; BullMQ consumer standby until Redis is reachable'
        );
      }

      heartbeatTimer = setInterval(() => {
        deps.logger.info(
          { uptimeSeconds: Math.floor(process.uptime()), queueActive: Boolean(queueWorker) },
          'Bot worker heartbeat'
        );
      }, deps.config.WORKER_HEARTBEAT_INTERVAL_MS);
    },

    async stop(reason: string): Promise<void> {
      if (!running || stopping) return;
      stopping = true;
      deps.logger.info({ reason }, 'Stopping Haxtanx V2 bot-worker process');

      if (heartbeatTimer) {
        clearInterval(heartbeatTimer);
        heartbeatTimer = null;
      }

      if (queueWorker) {
        await queueWorker.close();
        queueWorker = null;
      }

      await deps.closeResources();
      running = false;
      stopping = false;
      deps.logger.info('Bot worker stopped cleanly');
    },

    isRunning(): boolean {
      return running;
    }
  };
}
