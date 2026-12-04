import { loadEnv, validateDatabaseConfig } from '@haxtanx/config';
import { createLogger, redactUrlCredentials } from '@haxtanx/logger';
import { runMigrations } from './migrate.js';

async function main(): Promise<void> {
  loadEnv();
  const config = validateDatabaseConfig();
  const logger = createLogger({
    service: 'database-migrator',
    level: config.LOG_LEVEL,
    environment: config.NODE_ENV
  });

  logger.info(
    { databaseUrl: redactUrlCredentials(config.DATABASE_URL) },
    'Starting database migration run'
  );

  await runMigrations({
    connectionString: config.DATABASE_URL,
    logger
  });
}

main().catch((error: unknown) => {
  console.error('Database migration failed:', error instanceof Error ? error.message : error);
  process.exit(1);
});
