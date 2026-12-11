import crypto from 'node:crypto';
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
  createFailFastRedisConnection,
  createRedisConnection,
  createRedisSubscriberConnection
} from '@haxtanx/queue';
import { PostgresAdminRepository } from './admin/repository.js';
import { createApiRuntime } from './app.js';
import { PostgresAuthRepository } from './auth/repository.js';
import { PostgresBotsRepository } from './bots/repository.js';
import { PostgresAuditLogRepository } from './rbac/audit.js';
import { WsConnectionLeaseStore } from './ws/connectionLeaseStore.js';
import { WS_ENDPOINT_PATH, type AuthenticatedWebSocketGateway } from './ws/gateway.js';
import {
  BoundedEventDeduplicator,
  createPgPostCommitRevocationEmitter,
  PgRevocationListener,
  PgRevocationSigner
} from './ws/pgRevocationListener.js';
import { WsPubSubBus, WsPubSubSigner } from './ws/pubsub.js';

async function bootstrap(): Promise<void> {
  loadEnv();
  const config = validateApiConfig();
  const logger = createLogger({
    service: 'haxtanx-api',
    level: config.LOG_LEVEL,
    environment: config.NODE_ENV
  });

  const instanceId = crypto.randomUUID();
  const sharedEventDeduplicator = new BoundedEventDeduplicator(10_000, 5 * 60_000);
  const revocationSigner = new PgRevocationSigner({
    tokenHashSecret: config.TOKEN_HASH_SECRET,
    tokenHashSecretPrevious: config.TOKEN_HASH_SECRET_PREVIOUS,
    instanceId
  });
  const revocationEmitter = createPgPostCommitRevocationEmitter(revocationSigner);

  const dbPool = createDatabasePool({ connectionString: config.DATABASE_URL });
  const db = createDb(dbPool);
  const authRepository = new PostgresAuthRepository(db, revocationEmitter);
  const botsRepository = new PostgresBotsRepository(db, revocationEmitter);
  const adminRepository = new PostgresAdminRepository(db, revocationEmitter);
  const auditLogRepository = new PostgresAuditLogRepository(db);

  const redis = createRedisConnection({ redisUrl: config.REDIS_URL, lazyConnect: true });
  const securityRedis = createFailFastRedisConnection({
    redisUrl: config.REDIS_URL,
    lazyConnect: true,
    connectTimeoutMs: 2000,
    commandTimeoutMs: 2000
  });
  const wsSubRedis = createRedisSubscriberConnection({
    redisUrl: config.REDIS_URL,
    lazyConnect: true,
    connectTimeoutMs: 2000
  });

  redis.on('error', (error) => {
    logger.warn({ err: error.message }, 'Redis client reported connection error');
  });

  securityRedis.on('error', (error) => {
    logger.warn({ err: error.message }, 'Fail-fast security Redis client reported connection error');
  });

  wsSubRedis.on('error', (error) => {
    logger.warn({ err: error.message }, 'Dedicated WS Pub/Sub subscriber client reported connection error');
  });

  let gatewayRef: AuthenticatedWebSocketGateway | null = null;

  const pubSubSigner = new WsPubSubSigner({
    tokenHashSecret: config.TOKEN_HASH_SECRET,
    tokenHashSecretPrevious: config.TOKEN_HASH_SECRET_PREVIOUS,
    instanceId
  });

  const wsPubSubBus = new WsPubSubBus({
    publisher: securityRedis,
    subscriber: wsSubRedis,
    signer: pubSubSigner,
    logger,
    deduplicator: sharedEventDeduplicator,
    onControlEvent: (event) => {
      gatewayRef?.applySecurityRevocationEvent(event);
    },
    onBotEvent: (event) => {
      gatewayRef?.applyRemoteBotEvent(event);
    },
    onDegraded: (reason) => {
      gatewayRef?.setControlPlaneDegraded(true, reason);
    },
    onRecovered: async () => {
      if (gatewayRef) {
        await gatewayRef.handleControlPlaneRecovered();
      }
    }
  });

  const wsConnectionLeaseStore = new WsConnectionLeaseStore({
    redis: securityRedis,
    config,
    logger,
    instanceId,
    onPeerReplicaExpired: () => {
      gatewayRef?.invalidateAllLocalLeases('peer_replica_heartbeat_expired');
    },
    onDegraded: (reason) => {
      gatewayRef?.setLeaseStoreDegraded(true, reason);
    },
    onRecovered: async () => {
      if (gatewayRef) {
        await gatewayRef.handleLeaseStoreRecovered();
      }
    }
  });

  const { app, wsGateway } = createApiRuntime({
    config,
    logger,
    checkDatabase: () => checkDatabaseHealth(dbPool),
    checkRedis: () => checkRedisHealth(redis),
    redis,
    securityRedis,
    authRepository,
    botsRepository,
    adminRepository,
    auditLogRepository,
    wsPubSubBus,
    wsConnectionLeaseStore,
    instanceId,
    requirePgListenerHealth: true,
    requireWsControlPlane: true
  });

  gatewayRef = wsGateway;

  const server = http.createServer(app);
  wsGateway?.attach(server);

  const pgRevocationListener = wsGateway
    ? new PgRevocationListener({
        connectionString: config.DATABASE_URL,
        signer: revocationSigner,
        logger,
        deduplicator: sharedEventDeduplicator,
        onEvent: (event) => {
          wsGateway.applySecurityRevocationEvent(event);
        },
        onInvalidateLocalLeases: (reason) => {
          wsGateway.invalidateAllLocalLeases(reason);
        },
        onDegraded: () => {
          wsGateway.setPgListenerDegraded(true);
        },
        onRecovered: async () => {
          await wsGateway.revalidateAllConnections({ requireFreshSweep: true });
        },
        onReady: () => {
          wsGateway.setPgListenerDegraded(false);
        }
      })
    : null;

  if (wsGateway) {
    if (pgRevocationListener) {
      wsGateway.setPgListenerHealthCheck(() => pgRevocationListener.isHealthy());
    }
    wsConnectionLeaseStore.startHeartbeat();
    void wsPubSubBus.start();
  }

  if (pgRevocationListener) {
    void pgRevocationListener.start();
  }

  let shuttingDown = false;

  const shutdown = async (signal: NodeJS.Signals): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info({ signal }, 'Received shutdown signal; draining API server');

    if (pgRevocationListener) {
      await pgRevocationListener.stop();
    }

    await wsConnectionLeaseStore.stop();
    await wsPubSubBus.stop();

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

    await Promise.allSettled([
      closeRedisConnection(wsSubRedis),
      closeRedisConnection(securityRedis),
      closeRedisConnection(redis),
      closeDatabasePool(dbPool)
    ]);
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
        instanceId,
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
