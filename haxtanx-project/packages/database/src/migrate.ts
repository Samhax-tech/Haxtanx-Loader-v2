import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { migrate } from 'drizzle-orm/node-postgres/migrator';
import type { Logger } from '@haxtanx/logger';
import { closeDatabasePool, createDatabasePool, createDb } from './client.js';
import { ensureSystemRoles } from './seedRoles.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const defaultMigrationsFolder = path.resolve(currentDir, '../drizzle');

export interface RunMigrationsOptions {
  connectionString: string;
  migrationsFolder?: string;
  logger?: Logger;
}

export async function runMigrations(options: RunMigrationsOptions): Promise<void> {
  const folder = options.migrationsFolder ?? defaultMigrationsFolder;
  const pool = createDatabasePool({
    connectionString: options.connectionString,
    maxConnections: 2
  });

  try {
    options.logger?.info({ migrationsFolder: folder }, 'Applying PostgreSQL Drizzle migrations');
    const db = createDb(pool);
    await migrate(db, { migrationsFolder: folder });
    await ensureSystemRoles(db);
    options.logger?.info('PostgreSQL migrations and canonical system roles applied successfully');
  } finally {
    await closeDatabasePool(pool);
  }
}
