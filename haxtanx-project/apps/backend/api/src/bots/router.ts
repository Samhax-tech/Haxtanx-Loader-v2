import { Router, type NextFunction, type Request, type Response } from 'express';
import { PERMISSIONS, type ApiResponse, type BotResource, type PaginatedResponse } from '@haxtanx/shared';
import type { RequestHandler } from 'express';
import { getCorrelationId } from '../rbac/audit.js';
import {
  getClientIp,
  getRequestAuth,
  getRequestBot,
  requireBotAccess,
  requirePermission,
  type AuditRecorder
} from '../rbac/middleware.js';
import type { BotsRateLimiters } from '../rbac/rateLimiter.js';
import type { BotsRepository } from './repository.js';
import type { BotsService } from './service.js';

export interface BotsRouterDependencies {
  requireAuth: RequestHandler;
  botsRepository: BotsRepository;
  botsService: BotsService;
  auditRecorder: AuditRecorder;
  rateLimiters: BotsRateLimiters;
}

function parseOptionalInt(value: unknown): number | undefined {
  if (typeof value !== 'string' || value.trim().length === 0) return undefined;
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) ? parsed : undefined;
}

export function createBotsRouter(deps: BotsRouterDependencies): Router {
  const router = Router();

  // Fail-closed IP rate limit runs BEFORE authentication and database/audit work.
  router.use(deps.rateLimiters.ip);

  // Every bot endpoint is deny-by-default and requires an active authenticated session.
  router.use(deps.requireAuth);

  // List bots: strictly scoped to actor's own bots for customers; Full Owners can list all or filter.
  router.get(
    '/',
    deps.rateLimiters.userRead,
    requirePermission(PERMISSIONS.BOTS_READ_OWN, {
      auditRecorder: deps.auditRecorder,
      auditAction: 'rbac.permission_denied',
      targetType: 'bot_collection'
    }),
    async (
      req: Request,
      res: Response<ApiResponse<PaginatedResponse<BotResource>>>,
      next: NextFunction
    ) => {
      try {
        const auth = getRequestAuth(res);
        const result = await deps.botsService.listBots(
          auth.user,
          {
            page: parseOptionalInt(req.query.page),
            pageSize: parseOptionalInt(req.query.pageSize),
            ownerUserId:
              typeof req.query.ownerUserId === 'string' ? req.query.ownerUserId : undefined,
            ownerId: typeof req.query.ownerId === 'string' ? req.query.ownerId : undefined,
            status: typeof req.query.status === 'string' ? req.query.status : undefined
          },
          {
            ipAddress: getClientIp(req),
            correlationId: getCorrelationId(res)
          }
        );

        res.status(200).json({
          success: true,
          data: result
        });
      } catch (error) {
        next(error);
      }
    }
  );

  // Create bot: customers always own the created bot and cannot pass/override ownerId.
  router.post(
    '/',
    deps.rateLimiters.userWrite,
    requirePermission(PERMISSIONS.BOTS_CREATE_OWN, {
      auditRecorder: deps.auditRecorder,
      auditAction: 'rbac.permission_denied',
      targetType: 'bot'
    }),
    async (req: Request, res: Response<ApiResponse<{ bot: BotResource }>>, next: NextFunction) => {
      try {
        const auth = getRequestAuth(res);
        const body = (req.body ?? {}) as Record<string, unknown>;
        const bot = await deps.botsService.createBot(auth.user, body, {
          ipAddress: getClientIp(req),
          correlationId: getCorrelationId(res)
        });

        res.status(201).json({
          success: true,
          data: { bot }
        });
      } catch (error) {
        next(error);
      }
    }
  );

  // Bot details
  router.get(
    '/:botId',
    deps.rateLimiters.userRead,
    requireBotAccess(
      { botsRepository: deps.botsRepository, auditRecorder: deps.auditRecorder },
      {
        operation: 'read_bot',
        permissionOwn: PERMISSIONS.BOTS_READ_OWN,
        permissionAny: PERMISSIONS.BOTS_READ_ANY
      }
    ),
    (_req: Request, res: Response<ApiResponse<{ bot: BotResource }>>) => {
      const bot = getRequestBot(res);
      res.status(200).json({
        success: true,
        data: { bot }
      });
    }
  );

  // Bot update
  router.patch(
    '/:botId',
    deps.rateLimiters.userWrite,
    requireBotAccess(
      { botsRepository: deps.botsRepository, auditRecorder: deps.auditRecorder },
      {
        operation: 'update_bot',
        permissionOwn: PERMISSIONS.BOTS_UPDATE_OWN,
        permissionAny: PERMISSIONS.BOTS_UPDATE_ANY
      }
    ),
    async (req: Request, res: Response<ApiResponse<{ bot: BotResource }>>, next: NextFunction) => {
      try {
        const auth = getRequestAuth(res);
        const bot = getRequestBot(res);
        const body = (req.body ?? {}) as Record<string, unknown>;
        const updated = await deps.botsService.updateBot(auth.user, bot, body, {
          ipAddress: getClientIp(req),
          correlationId: getCorrelationId(res)
        });

        res.status(200).json({
          success: true,
          data: { bot: updated }
        });
      } catch (error) {
        next(error);
      }
    }
  );

  // Bot delete
  router.delete(
    '/:botId',
    deps.rateLimiters.userMutate,
    requireBotAccess(
      { botsRepository: deps.botsRepository, auditRecorder: deps.auditRecorder },
      {
        operation: 'delete_bot',
        permissionOwn: PERMISSIONS.BOTS_DELETE_OWN,
        permissionAny: PERMISSIONS.BOTS_DELETE_ANY
      }
    ),
    async (
      req: Request,
      res: Response<ApiResponse<{ deleted: true; botId: string }>>,
      next: NextFunction
    ) => {
      try {
        const auth = getRequestAuth(res);
        const bot = getRequestBot(res);
        const result = await deps.botsService.deleteBot(auth.user, bot, {
          ipAddress: getClientIp(req),
          correlationId: getCorrelationId(res)
        });

        res.status(200).json({
          success: true,
          data: result
        });
      } catch (error) {
        next(error);
      }
    }
  );

  // Bot lifecycle foundation (deactivate/archive in Phase 2B; WhatsApp runtime start/connect deferred)
  router.post(
    '/:botId/lifecycle',
    deps.rateLimiters.userMutate,
    requireBotAccess(
      { botsRepository: deps.botsRepository, auditRecorder: deps.auditRecorder },
      {
        operation: 'bot_lifecycle',
        permissionOwn: PERMISSIONS.BOTS_LIFECYCLE_OWN,
        permissionAny: PERMISSIONS.BOTS_LIFECYCLE_ANY
      }
    ),
    async (req: Request, res: Response<ApiResponse<{ bot: BotResource }>>, next: NextFunction) => {
      try {
        const auth = getRequestAuth(res);
        const bot = getRequestBot(res);
        const body = (req.body ?? {}) as Record<string, unknown>;
        const updated = await deps.botsService.executeLifecycleAction(auth.user, bot, body, {
          ipAddress: getClientIp(req),
          correlationId: getCorrelationId(res)
        });

        res.status(200).json({
          success: true,
          data: { bot: updated }
        });
      } catch (error) {
        next(error);
      }
    }
  );

  // Protected bot configuration foundation (authorization enforced now; runtime config schema deferred)
  router.get(
    '/:botId/config',
    deps.rateLimiters.userRead,
    requireBotAccess(
      { botsRepository: deps.botsRepository, auditRecorder: deps.auditRecorder },
      {
        operation: 'read_bot_config',
        permissionOwn: PERMISSIONS.BOTS_CONFIG_OWN,
        permissionAny: PERMISSIONS.BOTS_CONFIG_ANY
      }
    ),
    (_req: Request, res: Response<ApiResponse<never>>) => {
      res.status(501).json({
        success: false,
        error: {
          code: 'BOT_CONFIG_DEFERRED',
          message: 'Bot runtime configuration storage is deferred beyond Phase 2B'
        }
      });
    }
  );

  // Protected WhatsApp session foundation (authorization enforced now; Baileys runtime deferred)
  router.get(
    '/:botId/session',
    deps.rateLimiters.userRead,
    requireBotAccess(
      { botsRepository: deps.botsRepository, auditRecorder: deps.auditRecorder },
      {
        operation: 'read_bot_session',
        permissionOwn: PERMISSIONS.BOTS_SESSION_OWN,
        permissionAny: PERMISSIONS.BOTS_SESSION_ANY
      }
    ),
    (_req: Request, res: Response<ApiResponse<never>>) => {
      res.status(501).json({
        success: false,
        error: {
          code: 'WHATSAPP_SESSION_DEFERRED',
          message: 'WhatsApp Baileys session management is deferred beyond Phase 2B'
        }
      });
    }
  );

  // Protected bot logs telemetry foundation
  router.get(
    '/:botId/logs',
    deps.rateLimiters.userRead,
    requireBotAccess(
      { botsRepository: deps.botsRepository, auditRecorder: deps.auditRecorder },
      {
        operation: 'read_bot_logs',
        permissionOwn: PERMISSIONS.BOTS_TELEMETRY_OWN,
        permissionAny: PERMISSIONS.BOTS_TELEMETRY_ANY
      }
    ),
    (
      _req: Request,
      res: Response<
        ApiResponse<{
          botId: string;
          status: string;
          items: [];
          runtimeTelemetryDeferred: true;
        }>
      >
    ) => {
      const bot = getRequestBot(res);
      res.status(200).json({
        success: true,
        data: {
          botId: bot.id,
          status: bot.status,
          items: [],
          runtimeTelemetryDeferred: true
        }
      });
    }
  );

  // Protected bot analytics telemetry foundation
  router.get(
    '/:botId/analytics',
    deps.rateLimiters.userRead,
    requireBotAccess(
      { botsRepository: deps.botsRepository, auditRecorder: deps.auditRecorder },
      {
        operation: 'read_bot_analytics',
        permissionOwn: PERMISSIONS.BOTS_TELEMETRY_OWN,
        permissionAny: PERMISSIONS.BOTS_TELEMETRY_ANY
      }
    ),
    (
      _req: Request,
      res: Response<
        ApiResponse<{
          botId: string;
          status: string;
          metrics: {
            messagesProcessed: 0;
            commandsExecuted: 0;
            uptimeSeconds: 0;
          };
          runtimeTelemetryDeferred: true;
        }>
      >
    ) => {
      const bot = getRequestBot(res);
      res.status(200).json({
        success: true,
        data: {
          botId: bot.id,
          status: bot.status,
          metrics: {
            messagesProcessed: 0,
            commandsExecuted: 0,
            uptimeSeconds: 0
          },
          runtimeTelemetryDeferred: true
        }
      });
    }
  );

  return router;
}
