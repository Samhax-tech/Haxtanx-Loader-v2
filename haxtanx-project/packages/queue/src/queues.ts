import {
  Queue,
  Worker,
  type ConnectionOptions,
  type Job,
  type Processor,
  type WorkerOptions
} from 'bullmq';
import type { QueueHealthJobPayload } from '@haxtanx/shared';
import type { RedisClient } from './redis.js';

export type { Queue, Worker, Job, Processor, WorkerOptions };

export const QUEUE_NAMES = {
  SYSTEM_HEALTH: 'haxtanx-system-health'
} as const;

export type QueueName = (typeof QUEUE_NAMES)[keyof typeof QUEUE_NAMES];

export function createQueue<TData = unknown>(
  name: QueueName,
  connection: RedisClient
): Queue<TData> {
  return new Queue<TData>(name, {
    connection: connection as unknown as ConnectionOptions,
    defaultJobOptions: {
      attempts: 3,
      backoff: {
        type: 'exponential',
        delay: 1000
      },
      removeOnComplete: 100,
      removeOnFail: 200
    }
  });
}

export function createWorker<TData = unknown, TResult = unknown>(
  name: QueueName,
  processor: Processor<TData, TResult>,
  connection: RedisClient,
  options?: Omit<WorkerOptions, 'connection'>
): Worker<TData, TResult> {
  return new Worker<TData, TResult>(name, processor, {
    connection: connection as unknown as ConnectionOptions,
    concurrency: options?.concurrency ?? 5,
    ...options
  });
}

export type SystemHealthJob = Job<QueueHealthJobPayload>;
