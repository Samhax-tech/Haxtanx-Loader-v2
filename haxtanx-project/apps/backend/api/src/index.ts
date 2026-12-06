import http from 'node:http';
import { loadEnv, validateApiConfig } from '@haxtanx/config';
import {
  checkDatabaseHealth,
  closeDatabasePool,
  createDatabasePool,
  createDb
} from '@haxtanx/database';
import { createLogger, redactUrlCredentials } from '@haxtanx/logger';
import {
  checkRedisHealth,
  closeRedisConnection,
  createRedisConnection
} from '@haxtanx/queue';
import { PostgresAdminRepository } from './admin/repository.js';
import { createApiRuntime } from './app.js';
import { PostgresAuthRepository } from './auth/repository.js';
import { PostgresBotsRepository } from './bots/repository.js';
import { PostgresAuditLogRepository } from './rbac/audit.js';
import { WS_ENDPOINT_PATH } from './ws/gateway.js';

async function bootstrap(): Promise<void> {
  loadEnv();
  const config = validateApiConfig();
  const logger = createLogger({
    service: 'haxtanx-api',
    level: config.LOG_LEVEL,
    environment: config.NODE_ENV
  });

  const dbPool = createDatabasePool({ connectionString: config.DATABASE_URL });
  const db = createDb(dbPool);
  const authRepository = new PostgresAuthRepository(db);
  const botsRepository = new PostgresBotsRepository(db);
  const adminRepository = new PostgresAdminRepository(db);
  const auditLogRepository = new PostgresAuditLogRepository(db);
  const redis = createRedisConnection({ redisUrl: config.REDIS_URL, lazyConnect: true });

  redis.on('error', (error) => {
    logger.warn({ err: error.message }, 'Redis client reported connection error');
  });

  const { app, wsGateway } = createApiRuntime({
    config,
    logger,
    checkDatabase: () => checkDatabaseHealth(dbPool),
    checkRedis: () => checkRedisHealth(redis),
    redis,
    authRepository,
    botsRepository,
    adminRepository,
    auditLogRepository
  });

  const server = http.createServer(app);
  wsGateway?.attach(server);

  let shuttingDown = false;

  const shutdown = async (signal: NodeJS.Signals): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info({ signal }, 'Received shutdown signal; draining API server');

    if (wsGateway) {
      await wsGateway.close();
    }

    await new Promise<void>((resolve) => {
      server.close((err) => {
        if (err) {
          logger.error({ err }, 'Error while closing HTTP server');
        }
        resolve();
      });
    });

    await Promise.allSettled([closeRedisConnection(redis), closeDatabasePool(dbPool)]);
    logger.info('API service shut down cleanly');
    process.exit(0);
  };

  process.on('SIGINT', () => {
    void shutdown('SIGINT');
  });
  process.on('SIGTERM', () => {
    void shutdown('SIGTERM');
  });

  server.listen(config.API_PORT, config.API_HOST, () => {
    logger.info(
      {
        host: config.API_HOST,
        port: config.API_PORT,
        wsEndpoint: WS_ENDPOINT_PATH,
        databaseUrl: redactUrlCredentials(config.DATABASE_URL),
        redisUrl: redactUrlCredentials(config.REDIS_URL),
        corsOrigins: config.CORS_ORIGINS,
        authAllowedOrigins: config.AUTH_ALLOWED_ORIGINS,
        emailProvider: config.EMAIL_PROVIDER
      },
      'Haxtanx V2 API service listening'
    );
  });
}

bootstrap().catch((error: unknown) => {
  console.error('Fatal API startup failure:', error instanceof Error ? error.message : error);
  process.exit(1);
});
