import crypto from 'node:crypto';
import express, { type Express, type NextFunction, type Request, type Response } from 'express';
import cookieParser from 'cookie-parser';
import cors from 'cors';
import helmet from 'helmet';
import type { ApiConfig } from '@haxtanx/config';
import type { Logger } from '@haxtanx/logger';
import type { RedisClient } from '@haxtanx/queue';
import {
  SYSTEM_ROLES,
  type ApiResponse,
  type DependencyHealth,
  type HealthCheckResponse
} from '@haxtanx/shared';
import { createAdminRouter } from '@haxtanx/admin';
import type { AdminRepository } from './admin/repository.js';
import { createProtectedAdminRouter } from './admin/router.js';
import { AdminService } from './admin/service.js';
import { createEmailDeliveryService, type EmailDeliveryService } from './auth/emailService.js';
import { isAuthError } from './auth/errors.js';
import { requireAuth as createRequireAuthMiddleware } from './auth/middleware.js';
import { Argon2idPasswordHasher, type PasswordHasher } from './auth/password.js';
import {
  BoundedMemoryRateLimitStore,
  createAuthRateLimiters,
  RedisRateLimitStore,
  ResilientRateLimitStore,
  type RateLimitStore
} from './auth/rateLimiter.js';
import {
  InMemoryRefreshGraceStore,
  RedisRefreshGraceStore,
  type RefreshGraceStore
} from './auth/refreshGraceStore.js';
import type { AuthRepository } from './auth/repository.js';
import { createAuthRouter } from './auth/router.js';
import { AuthService } from './auth/service.js';
import { TokenService } from './auth/tokens.js';
import type { BotsRepository } from './bots/repository.js';
import { createBotsRouter } from './bots/router.js';
import { BotsService } from './bots/service.js';
import type { AuditLogRepository } from './rbac/audit.js';
import { requireRole } from './rbac/middleware.js';
import {
  createPhase2BRateLimiters,
  FailClosedRedisRateLimitStore,
  UnavailableRateLimitStore,
  type WsUpgradeRateLimiter
} from './rbac/rateLimiter.js';
import {
  WsConnectionLeaseStore,
  UnavailableWsConnectionLeaseStore,
  type WsConnectionLeaseManager
} from './ws/connectionLeaseStore.js';
import { AuthenticatedWebSocketGateway } from './ws/gateway.js';
import type { WsPubSubBus } from './ws/pubsub.js';
import {
  RedisWsTicketStore,
  UnavailableWsTicketStore,
  type WsTicketStore
} from './ws/ticketStore.js';

export interface ApiDependencies {
  config: ApiConfig;
  logger: Logger;
  checkDatabase: () => Promise<DependencyHealth>;
  checkRedis: () => Promise<DependencyHealth>;
  redis?: RedisClient;
  /**
   * Dedicated fail-fast Redis client (`enableOfflineQueue: false`, `maxRetriesPerRequest: 0`)
   * for security-sensitive Phase 2B operations (fail-closed HTTP rate limiters and atomic
   * single-use WebSocket tickets). Lifecycle is owned by the caller (see `index.ts`).
   */
  securityRedis?: RedisClient;
  authRepository?: AuthRepository;
  botsRepository?: BotsRepository;
  adminRepository?: AdminRepository;
  auditLogRepository?: AuditLogRepository;
  passwordHasher?: PasswordHasher;
  emailService?: EmailDeliveryService;
  rateLimitStore?: RateLimitStore;
  phase2bRateLimitStore?: RateLimitStore;
  wsTicketStore?: WsTicketStore;
  wsPubSubBus?: WsPubSubBus;
  wsConnectionLeaseStore?: WsConnectionLeaseManager;
  wsUpgradeRateLimiter?: WsUpgradeRateLimiter;
  refreshGraceStore?: RefreshGraceStore;
  requirePgListenerHealth?: boolean;
  requireWsControlPlane?: boolean;
  instanceId?: string;
  /**
   * Test-only opt-in for mounting the Phase 1 unauthenticated `/api/v2/admin` skeleton
   * when `authRepository` is omitted. Strictly ignored outside `NODE_ENV === 'test'`.
   */
  allowUnauthenticatedAdminSkeletonForTests?: boolean;
  now?: () => Date;
}

export interface ApiRuntime {
  app: Express;
  wsGateway: AuthenticatedWebSocketGateway | null;
}

const SERVICE_NAME = 'haxtanx-api';
const SERVICE_VERSION = '2.0.0-alpha.0';
const SAFE_REQUEST_ID_REGEX = /^[a-zA-Z0-9._-]{1,64}$/;

function isAuthRoutePath(reqPath: string): boolean {
  return reqPath === '/api/v2/auth' || reqPath.startsWith('/api/v2/auth/');
}

function resolveRequestId(headerValue: unknown): string {
  if (typeof headerValue === 'string') {
    const trimmed = headerValue.trim();
    if (SAFE_REQUEST_ID_REGEX.test(trimmed)) {
      return trimmed;
    }
  }
  return crypto.randomUUID();
}

export function createApiRuntime(deps: ApiDependencies): ApiRuntime {
  const app = express();
  const authAllowedOrigins = new Set(deps.config.AUTH_ALLOWED_ORIGINS);
  const generalCorsOrigins = new Set(deps.config.CORS_ORIGINS);

  // Strictly validated proxy hop count ('false' or integer 0..5) from @haxtanx/config.
  app.set('trust proxy', deps.config.TRUST_PROXY_VALUE);
  app.disable('x-powered-by');
  app.use(helmet());

  // Assign a validated correlation ID to every request for audit traceability.
  app.use((req: Request, res: Response, next: NextFunction) => {
    const requestId = resolveRequestId(req.headers['x-request-id']);
    res.locals.requestId = requestId;
    res.setHeader('X-Request-Id', requestId);
    next();
  });

  // Route-scoped CORS isolation:
  // - /api/v2/auth accepts ONLY AUTH_ALLOWED_ORIGINS with credentials: true.
  // - Non-auth routes accept CORS_ORIGINS with credentials: false so broad CORS_ORIGINS
  //   can never silently widen credentialed authentication origins.
  const authCors = cors({
    origin(origin, callback) {
      if (!origin || authAllowedOrigins.has(origin)) {
        callback(null, true);
        return;
      }
      callback(new Error('CORS origin not allowed'));
    },
    credentials: true,
    methods: ['GET', 'POST', 'OPTIONS'],
    allowedHeaders: ['Authorization', 'Content-Type', 'X-Requested-With', 'X-Request-Id'],
    exposedHeaders: ['X-Request-Id']
  });

  const generalCors = cors({
    origin(origin, callback) {
      if (!origin || generalCorsOrigins.has(origin)) {
        callback(null, true);
        return;
      }
      callback(new Error('CORS origin not allowed'));
    },
    credentials: false,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Authorization', 'Content-Type', 'X-Requested-With', 'X-Request-Id'],
    exposedHeaders: ['X-Request-Id']
  });

  app.use((req: Request, res: Response, next: NextFunction) => {
    if (isAuthRoutePath(req.path)) {
      authCors(req, res, next);
      return;
    }
    generalCors(req, res, next);
  });

  app.use(cookieParser());
  app.use(express.json({ limit: '1mb' }));

  app.use((req: Request, res: Response, next: NextFunction) => {
    const startedAt = Date.now();
    res.on('finish', () => {
      deps.logger.info(
        {
          requestId: res.locals.requestId,
          method: req.method,
          // Log req.path only (never req.originalUrl) so query parameters are never logged.
          path: req.path,
          statusCode: res.statusCode,
          durationMs: Date.now() - startedAt
        },
        'HTTP request completed'
      );
    });
    next();
  });

  app.get('/health', (_req: Request, res: Response<HealthCheckResponse>) => {
    res.status(200).json({
      status: 'ok',
      service: SERVICE_NAME,
      version: SERVICE_VERSION,
      environment: deps.config.NODE_ENV,
      uptimeSeconds: Math.floor(process.uptime()),
      timestamp: new Date().toISOString()
    });
  });

  app.get('/health/ready', async (_req: Request, res: Response<HealthCheckResponse>) => {
    const [database, redis] = await Promise.all([deps.checkDatabase(), deps.checkRedis()]);
    const allUp = database.status === 'up' && redis.status === 'up';

    res.status(allUp ? 200 : 503).json({
      status: allUp ? 'ok' : 'degraded',
      service: SERVICE_NAME,
      version: SERVICE_VERSION,
      environment: deps.config.NODE_ENV,
      uptimeSeconds: Math.floor(process.uptime()),
      timestamp: new Date().toISOString(),
      dependencies: {
        database,
        redis
      }
    });
  });

  let wsGateway: AuthenticatedWebSocketGateway | null = null;

  if (deps.authRepository) {
    const passwordHasher =
      deps.passwordHasher ??
      new Argon2idPasswordHasher({
        memoryCost: deps.config.ARGON2_MEMORY_COST,
        timeCost: deps.config.ARGON2_TIME_COST,
        parallelism: deps.config.ARGON2_PARALLELISM,
        maxConcurrency: deps.config.ARGON2_MAX_CONCURRENCY
      });

    const tokenService = new TokenService({
      accessTokenSecret: deps.config.ACCESS_TOKEN_SECRET,
      accessTokenSecretPrevious: deps.config.ACCESS_TOKEN_SECRET_PREVIOUS,
      accessTokenKid: deps.config.ACCESS_TOKEN_KID,
      tokenHashSecret: deps.config.TOKEN_HASH_SECRET,
      tokenHashSecretPrevious: deps.config.TOKEN_HASH_SECRET_PREVIOUS,
      accessTokenTtlSeconds: deps.config.ACCESS_TOKEN_TTL_SECONDS
    });

    const emailService =
      deps.emailService ??
      createEmailDeliveryService({
        provider: deps.config.EMAIL_PROVIDER,
        logger: deps.logger
      });

    const rateLimitStore: RateLimitStore =
      deps.rateLimitStore ??
      (deps.redis
        ? new ResilientRateLimitStore({
            primary: new RedisRateLimitStore(deps.redis),
            fallback: new BoundedMemoryRateLimitStore({ now: deps.now }),
            failureMode: deps.config.AUTH_RATE_LIMIT_FAILURE_MODE,
            logger: deps.logger
          })
        : new BoundedMemoryRateLimitStore({ now: deps.now }));

    const refreshGraceStore: RefreshGraceStore =
      deps.refreshGraceStore ??
      (deps.redis
        ? new RedisRefreshGraceStore({
            redis: deps.redis,
            cipher: tokenService.createRefreshGraceCipher(),
            logger: deps.logger
          })
        : new InMemoryRefreshGraceStore({
            cipher: tokenService.createRefreshGraceCipher(),
            now: deps.now
          }));

    const authService = new AuthService({
      config: deps.config,
      logger: deps.logger,
      repository: deps.authRepository,
      passwordHasher,
      tokenService,
      emailService,
      refreshGraceStore,
      onSessionRevoked: async (event) => {
        if (!wsGateway) return;
        await wsGateway.publishSessionRevocation(event);
      },
      now: deps.now
    });

    const rateLimiters = createAuthRateLimiters({
      config: deps.config,
      store: rateLimitStore
    });

    const phase2bSecurityRedis = deps.securityRedis ?? deps.redis;

    const phase2bRateLimitStore: RateLimitStore =
      deps.phase2bRateLimitStore ??
      (phase2bSecurityRedis
        ? new FailClosedRedisRateLimitStore({
            redis: phase2bSecurityRedis,
            logger: deps.logger
          })
        : new UnavailableRateLimitStore(deps.logger));

    const phase2bRateLimiters = createPhase2BRateLimiters({
      config: deps.config,
      store: phase2bRateLimitStore,
      logger: deps.logger
    });

    const wsTicketStore: WsTicketStore =
      deps.wsTicketStore ??
      (phase2bSecurityRedis
        ? new RedisWsTicketStore({
            redis: phase2bSecurityRedis,
            tokenHashSecret: deps.config.TOKEN_HASH_SECRET,
            tokenHashSecretPrevious: deps.config.TOKEN_HASH_SECRET_PREVIOUS,
            ttlSeconds: deps.config.WS_TICKET_TTL_SECONDS,
            useLuaConsume: deps.config.WS_TICKET_USE_LUA_CONSUME,
            logger: deps.logger,
            now: deps.now
          })
        : new UnavailableWsTicketStore(deps.logger));

    const requireAuth = createRequireAuthMiddleware({ tokenService, authService });
    const auditRecorder = deps.auditLogRepository ?? deps.authRepository;

    app.use(
      '/api/v2/auth',
      createAuthRouter({
        config: deps.config,
        authService,
        tokenService,
        rateLimiters,
        wsTicketStore,
        wsTicketRateLimiters: phase2bRateLimiters.wsTicket,
        auditRecorder
      })
    );

    if (deps.botsRepository) {
      const hasStep4ControlPlane =
        deps.config.NODE_ENV !== 'test' ||
        Boolean(
          deps.requireWsControlPlane ||
            deps.wsPubSubBus ||
            deps.wsConnectionLeaseStore ||
            deps.wsUpgradeRateLimiter ||
            deps.securityRedis
        );

      const wsConnectionLeaseStore: WsConnectionLeaseManager | undefined = hasStep4ControlPlane
        ? (deps.wsConnectionLeaseStore ??
          (phase2bSecurityRedis
            ? new WsConnectionLeaseStore({
                redis: phase2bSecurityRedis,
                config: deps.config,
                logger: deps.logger,
                instanceId: deps.instanceId,
                onPeerReplicaExpired: () => {
                  wsGateway?.invalidateAllLocalLeases('peer_replica_heartbeat_expired');
                },
                onDegraded: (reason) => {
                  wsGateway?.setLeaseStoreDegraded(true, reason);
                },
                onRecovered: async () => {
                  if (wsGateway) {
                    await wsGateway.handleLeaseStoreRecovered();
                  }
                },
                now: deps.now
              })
            : new UnavailableWsConnectionLeaseStore(deps.logger)))
        : undefined;

      if (hasStep4ControlPlane && !deps.wsPubSubBus) {
        deps.logger.warn(
          { event: 'ws.control_plane_pubsub_missing' },
          'Step 4 WebSocket control plane enabled without wsPubSubBus; /ws/v2 upgrades will fail closed'
        );
      }

      const wsUpgradeRateLimiter = hasStep4ControlPlane
        ? (deps.wsUpgradeRateLimiter ?? phase2bRateLimiters.wsUpgrade)
        : deps.wsUpgradeRateLimiter;

      wsGateway = new AuthenticatedWebSocketGateway({
        config: deps.config,
        logger: deps.logger,
        tokenService,
        authService,
        botsRepository: deps.botsRepository,
        auditRecorder,
        wsTicketStore,
        wsPubSubBus: deps.wsPubSubBus,
        wsConnectionLeaseStore,
        wsUpgradeRateLimiter,
        requirePgListenerHealth: deps.requirePgListenerHealth,
        requireWsControlPlane: hasStep4ControlPlane,
        coalesceSessionChecks: hasStep4ControlPlane,
        now: deps.now
      });

      const botsService = new BotsService({
        botsRepository: deps.botsRepository,
        auditRecorder,
        ownerLookup: deps.adminRepository,
        wsNotifier: wsGateway
      });

      app.use(
        '/api/v2/bots',
        createBotsRouter({
          requireAuth,
          botsRepository: deps.botsRepository,
          botsService,
          auditRecorder,
          rateLimiters: phase2bRateLimiters.bots
        })
      );
    }

    if (deps.adminRepository && deps.botsRepository && deps.auditLogRepository) {
      const adminService = new AdminService({
        adminRepository: deps.adminRepository,
        botsRepository: deps.botsRepository,
        auditLogRepository: deps.auditLogRepository,
        wsNotifier: wsGateway ?? undefined
      });

      app.use(
        '/api/v2/admin',
        createProtectedAdminRouter({
          config: deps.config,
          requireAuth,
          adminService,
          auditRecorder,
          rateLimiters: phase2bRateLimiters.admin
        })
      );
    } else {
      // Even when full admin repository is not wired in isolated auth tests,
      // never expose /api/v2/admin without fail-closed rate limits, authentication, and Full Owner RBAC.
      app.use(
        '/api/v2/admin',
        phase2bRateLimiters.admin.ip,
        requireAuth,
        phase2bRateLimiters.admin.userByMethod,
        requireRole([SYSTEM_ROLES.FULL_OWNER], {
          auditRecorder,
          auditAction: 'rbac.privileged_action_denied',
          targetType: 'admin_route'
        }),
        createAdminRouter()
      );
    }
  } else if (
    deps.config.NODE_ENV === 'test' &&
    deps.allowUnauthenticatedAdminSkeletonForTests === true
  ) {
    // Explicit test-only opt-in for Phase 1 health-only skeleton verification.
    app.use('/api/v2/admin', createAdminRouter());
  } else {
    // Fail closed by default whenever authentication wiring is omitted.
    app.use('/api/v2/admin', (_req: Request, res: Response<ApiResponse<never>>) => {
      res.status(503).json({
        success: false,
        error: {
          code: 'ADMIN_SERVICE_UNAVAILABLE',
          message: 'Admin service is unavailable because authentication is not configured'
        }
      });
    });
  }

  app.use((_req: Request, res: Response<ApiResponse<never>>) => {
    res.status(404).json({
      success: false,
      error: {
        code: 'NOT_FOUND',
        message: 'Route not found'
      }
    });
  });

  app.use((err: Error, _req: Request, res: Response<ApiResponse<never>>, _next: NextFunction) => {
    if (isAuthError(err)) {
      if (err.retryAfterSeconds !== undefined) {
        res.setHeader('Retry-After', String(err.retryAfterSeconds));
      }
      res.status(err.statusCode).json({
        success: false,
        error: {
          code: err.code,
          message: err.message
        }
      });
      return;
    }

    if (
      err instanceof SyntaxError &&
      'status' in err &&
      (err as { status?: number }).status === 400
    ) {
      res.status(400).json({
        success: false,
        error: {
          code: 'INVALID_JSON',
          message: 'Malformed JSON request body'
        }
      });
      return;
    }

    deps.logger.error(
      { requestId: res.locals.requestId, err: { name: err.name, message: err.message } },
      'Unhandled HTTP error'
    );
    const isCorsError = err.message === 'CORS origin not allowed';
    res.status(isCorsError ? 403 : 500).json({
      success: false,
      error: {
        code: isCorsError ? 'CORS_FORBIDDEN' : 'INTERNAL_ERROR',
        message: isCorsError ? 'Origin not allowed by CORS policy' : 'Internal server error'
      }
    });
  });

  return { app, wsGateway };
}

export function createApp(deps: ApiDependencies): Express {
  return createApiRuntime(deps).app;
}
