import {
  Router,
  type NextFunction,
  type Request,
  type RequestHandler,
  type Response
} from 'express';
import type { ApiConfig } from '@haxtanx/config';
import {
  SYSTEM_ROLES,
  type ApiResponse,
  type AuditLogRecord,
  type AuthenticatedUser,
  type BotResource,
  type PaginatedResponse
} from '@haxtanx/shared';
import { getCorrelationId } from '../rbac/audit.js';
import {
  getClientIp,
  getRequestAuth,
  requireRole,
  type AuditRecorder
} from '../rbac/middleware.js';
import type { AdminRateLimiters } from '../rbac/rateLimiter.js';
import type { AdminService } from './service.js';

export interface ProtectedAdminRouterDependencies {
  config: ApiConfig;
  requireAuth: RequestHandler;
  adminService: AdminService;
  auditRecorder: AuditRecorder;
  rateLimiters: AdminRateLimiters;
}

function parseOptionalInt(value: unknown): number | undefined {
  if (typeof value !== 'string' || value.trim().length === 0) return undefined;
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) ? parsed : undefined;
}

export function createProtectedAdminRouter(deps: ProtectedAdminRouterDependencies): Router {
  const router = Router();

  // Fail-closed IP rate limit runs BEFORE authentication and database/audit work.
  router.use(deps.rateLimiters.ip);

  // Deny-by-default: EVERY /api/v2/admin/* route requires active authentication AND Full Owner role.
  router.use(deps.requireAuth);

  // Fail-closed per-user rate limit runs BEFORE requireRole so unauthorized admin probes
  // cannot amplify audit_logs writes or bypass distributed throttling.
  router.use(deps.rateLimiters.userByMethod);

  router.use(
    requireRole([SYSTEM_ROLES.FULL_OWNER], {
      auditRecorder: deps.auditRecorder,
      auditAction: 'rbac.privileged_action_denied',
      targetType: 'admin_route'
    })
  );

  router.get(
    '/status',
    (
      _req: Request,
      res: Response<
        ApiResponse<{
          module: string;
          phase: string;
          rbacEnforced: true;
          mainOwnerWhatsAppIdentity: {
            configured: boolean;
            verificationStatus: 'unverified_metadata_only';
          };
        }>
      >
    ) => {
      res.status(200).json({
        success: true,
        data: {
          module: '@haxtanx/admin',
          phase: '2B',
          rbacEnforced: true,
          mainOwnerWhatsAppIdentity: {
            configured: Boolean(deps.config.MAIN_OWNER_WHATSAPP_IDENTITY),
            verificationStatus: 'unverified_metadata_only'
          }
        }
      });
    }
  );

  // List all customer and owner accounts
  router.get(
    '/users',
    async (
      req: Request,
      res: Response<ApiResponse<PaginatedResponse<AuthenticatedUser>>>,
      next: NextFunction
    ) => {
      try {
        const result = await deps.adminService.listUsers({
          page: parseOptionalInt(req.query.page),
          pageSize: parseOptionalInt(req.query.pageSize),
          status: typeof req.query.status === 'string' ? req.query.status : undefined,
          role: typeof req.query.role === 'string' ? req.query.role : undefined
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

  // Inspect single user account
  router.get(
    '/users/:userId',
    async (
      req: Request,
      res: Response<ApiResponse<{ user: AuthenticatedUser }>>,
      next: NextFunction
    ) => {
      try {
        const userId = typeof req.params.userId === 'string' ? req.params.userId.trim() : '';
        const user = await deps.adminService.getUserById(userId);
        res.status(200).json({
          success: true,
          data: { user }
        });
      } catch (error) {
        next(error);
      }
    }
  );

  // Update user account status (active / suspended / disabled) with last-active-Full-Owner protection
  router.patch(
    '/users/:userId/status',
    async (
      req: Request,
      res: Response<ApiResponse<{ user: AuthenticatedUser }>>,
      next: NextFunction
    ) => {
      try {
        const auth = getRequestAuth(res);
        const userId = typeof req.params.userId === 'string' ? req.params.userId.trim() : '';
        const body = (req.body ?? {}) as Record<string, unknown>;
        const user = await deps.adminService.updateUserAccountStatus(auth.user, userId, body, {
          ipAddress: getClientIp(req),
          correlationId: getCorrelationId(res)
        });
        res.status(200).json({
          success: true,
          data: { user }
        });
      } catch (error) {
        next(error);
      }
    }
  );

  // Grant Full Owner role to an existing active user
  router.post(
    '/roles/full-owner/grant',
    async (
      req: Request,
      res: Response<ApiResponse<{ user: AuthenticatedUser; alreadyAssigned: boolean }>>,
      next: NextFunction
    ) => {
      try {
        const auth = getRequestAuth(res);
        const body = (req.body ?? {}) as Record<string, unknown>;
        const result = await deps.adminService.grantFullOwner(auth.user, body, {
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

  // Revoke Full Owner role from an existing user (never permits removing the last active Full Owner)
  router.post(
    '/roles/full-owner/revoke',
    async (
      req: Request,
      res: Response<ApiResponse<{ user: AuthenticatedUser }>>,
      next: NextFunction
    ) => {
      try {
        const auth = getRequestAuth(res);
        const body = (req.body ?? {}) as Record<string, unknown>;
        const result = await deps.adminService.revokeFullOwner(auth.user, body, {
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

  // List all bots across all customers
  router.get(
    '/bots',
    async (
      req: Request,
      res: Response<ApiResponse<PaginatedResponse<BotResource>>>,
      next: NextFunction
    ) => {
      try {
        const result = await deps.adminService.listAllBots({
          page: parseOptionalInt(req.query.page),
          pageSize: parseOptionalInt(req.query.pageSize),
          ownerUserId:
            typeof req.query.ownerUserId === 'string' ? req.query.ownerUserId : undefined,
          status: typeof req.query.status === 'string' ? req.query.status : undefined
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

  // Override bot status across any customer
  router.patch(
    '/bots/:botId/status',
    async (
      req: Request,
      res: Response<ApiResponse<{ bot: BotResource }>>,
      next: NextFunction
    ) => {
      try {
        const auth = getRequestAuth(res);
        const botId = typeof req.params.botId === 'string' ? req.params.botId.trim() : '';
        const body = (req.body ?? {}) as Record<string, unknown>;
        const bot = await deps.adminService.updateBotStatus(auth.user, botId, body, {
          ipAddress: getClientIp(req),
          correlationId: getCorrelationId(res)
        });

        res.status(200).json({
          success: true,
          data: { bot }
        });
      } catch (error) {
        next(error);
      }
    }
  );

  // Transfer bot ownership to another active user
  router.post(
    '/bots/:botId/transfer-ownership',
    async (
      req: Request,
      res: Response<ApiResponse<{ bot: BotResource }>>,
      next: NextFunction
    ) => {
      try {
        const auth = getRequestAuth(res);
        const botId = typeof req.params.botId === 'string' ? req.params.botId.trim() : '';
        const body = (req.body ?? {}) as Record<string, unknown>;
        const bot = await deps.adminService.transferBotOwnership(auth.user, botId, body, {
          ipAddress: getClientIp(req),
          correlationId: getCorrelationId(res)
        });

        res.status(200).json({
          success: true,
          data: { bot }
        });
      } catch (error) {
        next(error);
      }
    }
  );

  // Read-only paginated audit logs
  router.get(
    '/audit-logs',
    async (
      req: Request,
      res: Response<ApiResponse<PaginatedResponse<AuditLogRecord>>>,
      next: NextFunction
    ) => {
      try {
        const result = await deps.adminService.listAuditLogs({
          page: parseOptionalInt(req.query.page),
          pageSize: parseOptionalInt(req.query.pageSize),
          action: typeof req.query.action === 'string' ? req.query.action : undefined,
          actorUserId:
            typeof req.query.actorUserId === 'string' ? req.query.actorUserId : undefined,
          targetType: typeof req.query.targetType === 'string' ? req.query.targetType : undefined,
          targetId: typeof req.query.targetId === 'string' ? req.query.targetId : undefined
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

  // Explicitly block any attempt to mutate or delete audit logs through the API.
  const rejectAuditMutation: RequestHandler = async (
    req: Request,
    res: Response<ApiResponse<never>>,
    next: NextFunction
  ) => {
    try {
      const auth = getRequestAuth(res);
      await deps.auditRecorder.recordAuditEvent({
        actorUserId: auth.user.id,
        action: 'security.audit_log_tamper_attempt',
        targetType: 'audit_log',
        targetId: typeof req.params.auditId === 'string' ? req.params.auditId : null,
        metadata: {
          method: req.method,
          path: req.path,
          correlationId: getCorrelationId(res)
        },
        ipAddress: getClientIp(req) ?? null
      });
      res.setHeader('Allow', 'GET');
      res.status(405).json({
        success: false,
        error: {
          code: 'AUDIT_LOGS_IMMUTABLE',
          message: 'Audit logs are strictly read-only and cannot be modified or deleted'
        }
      });
    } catch (error) {
      next(error);
    }
  };

  router.all('/audit-logs', rejectAuditMutation);
  router.all('/audit-logs/:auditId', rejectAuditMutation);

  return router;
}
