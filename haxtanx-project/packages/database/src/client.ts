import { Client, Pool, type ClientConfig, type PoolConfig } from 'pg';
import { drizzle, type NodePgDatabase } from 'drizzle-orm/node-postgres';
import type { DependencyHealth } from '@haxtanx/shared';
import * as schema from './schema/index.js';

export type Database = NodePgDatabase<typeof schema>;

export interface DatabaseClientOptions {
  connectionString: string;
  maxConnections?: number;
  idleTimeoutMillis?: number;
  connectionTimeoutMillis?: number;
}

export interface DedicatedListenerClientOptions {
  connectionString: string;
  connectionTimeoutMillis?: number;
  keepAliveInitialDelayMillis?: number;
  applicationName?: string;
}

export function createDatabasePool(options: DatabaseClientOptions): Pool {
  const poolConfig: PoolConfig = {
    connectionString: options.connectionString,
    max: options.maxConnections ?? 10,
    idleTimeoutMillis: options.idleTimeoutMillis ?? 30_000,
    connectionTimeoutMillis: options.connectionTimeoutMillis ?? 10_000
  };
  return new Pool(poolConfig);
}

/**
 * Creates a dedicated PostgreSQL pg.Client outside the query pg.Pool for
 * long-lived LISTEN/NOTIFY subscriptions with TCP keepalives enabled.
 */
export function createDedicatedListenerClient(options: DedicatedListenerClientOptions): Client {
  const clientConfig: ClientConfig = {
    connectionString: options.connectionString,
    connectionTimeoutMillis: options.connectionTimeoutMillis ?? 10_000,
    keepAlive: true,
    keepAliveInitialDelayMillis: options.keepAliveInitialDelayMillis ?? 10_000,
    application_name: options.applicationName ?? 'haxtanx-ws-revocation-listener'
  };
  return new Client(clientConfig);
}

export function createDb(pool: Pool): Database {
  return drizzle(pool, { schema });
}

export async function checkDatabaseHealth(pool: Pool): Promise<DependencyHealth> {
  const startedAt = Date.now();
  try {
    await pool.query('SELECT 1');
    return {
      status: 'up',
      latencyMs: Date.now() - startedAt
    };
  } catch (error) {
    return {
      status: 'down',
      latencyMs: Date.now() - startedAt,
      message: error instanceof Error ? error.message : 'Database connectivity check failed'
    };
  }
}

export async function closeDatabasePool(pool: Pool): Promise<void> {
  await pool.end();
}
