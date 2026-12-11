import type { NextFunction, Request, RequestHandler, Response } from 'express';
import {
  hasPermission,
  hasRole,
  type BotResource,
  type Permission,
  type RoleCode
} from '@haxtanx/shared';
import { AuthError } from '../auth/errors.js';
import type { RequestAuthContext } from '../auth/middleware.js';
import type { AuditEventInput } from '../auth/repository.js';
import { getCorrelationId } from './audit.js';

export interface AuditRecorder {
  recordAuditEvent(event: AuditEventInput): Promise<void>;
}

export interface BotLookupRepository {
  findBotById(botId: string): Promise<BotResource | null>;
}

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isValidUuid(value: string): boolean {
  return UUID_REGEX.test(value);
}

export function getClientIp(req: Request): string | undefined {
  return req.ip || req.socket.remoteAddress || undefined;
}

export function getRequestAuth(res: Response): RequestAuthContext {
  const auth = res.locals.auth as RequestAuthContext | undefined;
  if (!auth?.user) {
    throw new AuthError(401, 'AUTHENTICATION_REQUIRED', 'Authentication is required');
  }
  return auth;
}

export function getRequestBot(res: Response): BotResource {
  const bot = res.locals.bot as BotResource | undefined;
  if (!bot) {
    throw new AuthError(404, 'BOT_NOT_FOUND', 'Bot not found');
  }
  return bot;
}

/**
 * Deny-by-default role guard.
 * Authorizes exclusively against database-verified active roles on `res.locals.auth.user`,
 * ignoring any client-supplied role headers, query params, or request body claims.
 */
export function requireRole(
  allowedRoles: readonly RoleCode[],
  options: {
    auditRecorder?: AuditRecorder;
    auditAction?: string;
    targetType?: string;
  } = {}
): RequestHandler {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    try {
      const auth = getRequestAuth(res);
      const allowed = allowedRoles.some((role) => hasRole(auth.user.roles, role));

      if (!allowed) {
        if (options.auditRecorder) {
          await options.auditRecorder.recordAuditEvent({
            actorUserId: auth.user.id,
            action: options.auditAction ?? 'rbac.privileged_action_denied',
            targetType: options.targetType ?? 'route',
            targetId: req.path,
            metadata: {
              method: req.method,
              path: req.path,
              requiredRoles: [...allowedRoles],
              correlationId: getCorrelationId(res)
            },
            ipAddress: getClientIp(req) ?? null
          });
        }
        throw new AuthError(403, 'FORBIDDEN', 'You do not have permission to perform this action');
      }

      next();
    } catch (error) {
      next(error);
    }
  };
}

/**
 * Deny-by-default permission guard backed by server-resolved active roles.
 */
export function requirePermission(
  permission: Permission,
  options: {
    auditRecorder?: AuditRecorder;
    auditAction?: string;
    targetType?: string;
  } = {}
): RequestHandler {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    try {
      const auth = getRequestAuth(res);

      if (!hasPermission(auth.user.roles, permission)) {
        if (options.auditRecorder) {
          await options.auditRecorder.recordAuditEvent({
            actorUserId: auth.user.id,
            action: options.auditAction ?? 'rbac.permission_denied',
            targetType: options.targetType ?? 'route',
            targetId: req.path,
            metadata: {
              method: req.method,
              path: req.path,
              requiredPermission: permission,
              correlationId: getCorrelationId(res)
            },
            ipAddress: getClientIp(req) ?? null
          });
        }
        throw new AuthError(403, 'FORBIDDEN', 'You do not have permission to perform this action');
      }

      next();
    } catch (error) {
      next(error);
    }
  };
}

/**
 * Reusable multi-tenant bot authorization guard for every bot-scoped route
 * (details, update, delete, lifecycle, config, session, logs, analytics).
 *
 * - Validates `:botId` UUID syntax.
 * - Loads bot record from PostgreSQL.
 * - Authorizes either Full Owner (`permissionAny`) or verified bot owner (`permissionOwn` + `bot.ownerUserId === user.id`).
 * - Audits cross-customer unauthorized access attempts (`security.unauthorized_bot_access`).
 * - Returns uniform `404 BOT_NOT_FOUND` for unauthorized non-owners so callers cannot
 *   probe whether another tenant's bot UUID exists.
 */
export function requireBotAccess(
  deps: {
    botsRepository: BotLookupRepository;
    auditRecorder?: AuditRecorder;
  },
  options: {
    paramName?: string;
    operation: string;
    permissionOwn: Permission;
    permissionAny: Permission;
  }
): RequestHandler {
  const paramName = options.paramName ?? 'botId';

  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    try {
      const auth = getRequestAuth(res);
      const rawBotId = req.params[paramName];
      const botId = typeof rawBotId === 'string' ? rawBotId.trim() : '';

      if (!isValidUuid(botId)) {
        throw new AuthError(400, 'INVALID_BOT_ID', 'A valid bot ID is required');
      }

      const bot = await deps.botsRepository.findBotById(botId);
      if (!bot) {
        throw new AuthError(404, 'BOT_NOT_FOUND', 'Bot not found');
      }

      const isOwner = bot.ownerUserId === auth.user.id;
      const canAccessAny = hasPermission(auth.user.roles, options.permissionAny);
      const canAccessOwn = hasPermission(auth.user.roles, options.permissionOwn) && isOwner;

      if (!canAccessAny && !canAccessOwn) {
        if (deps.auditRecorder) {
          await deps.auditRecorder.recordAuditEvent({
            actorUserId: auth.user.id,
            action: 'security.unauthorized_bot_access',
            targetType: 'bot',
            targetId: bot.id,
            metadata: {
              operation: options.operation,
              method: req.method,
              path: req.path,
              correlationId: getCorrelationId(res)
            },
            ipAddress: getClientIp(req) ?? null
          });
        }
        if (!isOwner) {
          throw new AuthError(404, 'BOT_NOT_FOUND', 'Bot not found');
        }
        throw new AuthError(403, 'FORBIDDEN', 'You do not have permission to access this resource');
      }

      res.locals.bot = bot;
      res.locals.isAdminBotAccess = canAccessAny && !isOwner;
      next();
    } catch (error) {
      next(error);
    }
  };
}
