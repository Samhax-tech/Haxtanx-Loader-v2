import { Pool, type PoolConfig } from 'pg';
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

export function createDatabasePool(options: DatabaseClientOptions): Pool {
  const poolConfig: PoolConfig = {
    connectionString: options.connectionString,
    max: options.maxConnections ?? 10,
    idleTimeoutMillis: options.idleTimeoutMillis ?? 30_000,
    connectionTimeoutMillis: options.connectionTimeoutMillis ?? 10_000
  };
  return new Pool(poolConfig);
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
