import { z } from 'zod';
import type {
  AuditLogRecord,
  AuthenticatedUser,
  BotResource,
  BotStatus,
  PaginatedResponse,
  UserAccountStatus
} from '@haxtanx/shared';
import { AuthError } from '../auth/errors.js';
import type { BotsRepository } from '../bots/repository.js';
import type { AuditLogRepository } from '../rbac/audit.js';
import { isValidUuid } from '../rbac/middleware.js';
import type { WebSocketSecurityNotifier } from '../ws/gateway.js';
import type { AdminRepository } from './repository.js';

const userStatusSchema = z.enum(['active', 'suspended', 'disabled']);
const botStatusSchema = z.enum(['inactive', 'provisioning', 'active', 'suspended', 'archived']);
const roleFilterSchema = z.enum(['customer', 'full_owner']);

export interface AdminActionContext {
  ipAddress?: string | null;
  correlationId?: string;
}

export interface AdminServiceDependencies {
  adminRepository: AdminRepository;
  botsRepository: BotsRepository;
  auditLogRepository: AuditLogRepository;
  wsNotifier?: WebSocketSecurityNotifier;
}

function sanitizeReason(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed.slice(0, 240) : undefined;
}

export class AdminService {
  private readonly adminRepository: AdminRepository;
  private readonly botsRepository: BotsRepository;
  private readonly auditLogRepository: AuditLogRepository;
  private readonly wsNotifier?: WebSocketSecurityNotifier;

  constructor(deps: AdminServiceDependencies) {
    this.adminRepository = deps.adminRepository;
    this.botsRepository = deps.botsRepository;
    this.auditLogRepository = deps.auditLogRepository;
    this.wsNotifier = deps.wsNotifier;
  }

  public async listUsers(query: {
    page?: number;
    pageSize?: number;
    status?: string;
    role?: string;
  }): Promise<PaginatedResponse<AuthenticatedUser>> {
    let status: UserAccountStatus | undefined;
    if (query.status && query.status.trim().length > 0) {
      const parsed = userStatusSchema.safeParse(query.status.trim());
      if (!parsed.success) {
        throw new AuthError(400, 'INVALID_ACCOUNT_STATUS', 'Invalid account status filter');
      }
      status = parsed.data;
    }

    let role: string | undefined;
    if (query.role && query.role.trim().length > 0) {
      const parsed = roleFilterSchema.safeParse(query.role.trim());
      if (!parsed.success) {
        throw new AuthError(400, 'INVALID_ROLE_FILTER', 'Invalid role filter');
      }
      role = parsed.data;
    }

    const page = Number.isFinite(query.page) ? Math.max(1, Math.floor(query.page!)) : 1;
    const pageSize = Number.isFinite(query.pageSize)
      ? Math.min(100, Math.max(1, Math.floor(query.pageSize!)))
      : 20;

    return this.adminRepository.listUsers({ page, pageSize, status, role });
  }

  public async getUserById(userId: string): Promise<AuthenticatedUser> {
    if (!isValidUuid(userId)) {
      throw new AuthError(400, 'INVALID_USER_ID', 'A valid user ID UUID is required');
    }
    const user = await this.adminRepository.getUserById(userId);
    if (!user) {
      throw new AuthError(404, 'USER_NOT_FOUND', 'User account not found');
    }
    return user;
  }

  public async updateUserAccountStatus(
    actor: AuthenticatedUser,
    targetUserId: string,
    body: Record<string, unknown>,
    ctx: AdminActionContext
  ): Promise<AuthenticatedUser> {
    if (!isValidUuid(targetUserId)) {
      throw new AuthError(400, 'INVALID_USER_ID', 'A valid user ID UUID is required');
    }

    const statusParsed = userStatusSchema.safeParse(body.accountStatus);
    if (!statusParsed.success) {
      throw new AuthError(
        400,
        'INVALID_ACCOUNT_STATUS',
        'accountStatus must be one of: active, suspended, disabled'
      );
    }

    const result = await this.adminRepository.updateUserAccountStatus({
      actorUserId: actor.id,
      targetUserId,
      nextStatus: statusParsed.data,
      reason: sanitizeReason(body.reason),
      ipAddress: ctx.ipAddress ?? null,
      correlationId: ctx.correlationId
    });

    if (result.outcome === 'not_found') {
      throw new AuthError(404, 'USER_NOT_FOUND', 'User account not found');
    }
    if (result.outcome === 'last_full_owner_protected') {
      throw new AuthError(
        409,
        'LAST_FULL_OWNER_PROTECTED',
        'Cannot suspend or disable the last active Full Owner account'
      );
    }

    if (result.outcome === 'updated' && statusParsed.data !== 'active') {
      this.wsNotifier?.disconnectUser(targetUserId, 'ACCOUNT_UNAVAILABLE', 4403);
    }

    return result.user;
  }

  public async grantFullOwner(
    actor: AuthenticatedUser,
    body: Record<string, unknown>,
    ctx: AdminActionContext
  ): Promise<{ user: AuthenticatedUser; alreadyAssigned: boolean }> {
    const targetUserId = typeof body.userId === 'string' ? body.userId.trim() : '';
    if (!isValidUuid(targetUserId)) {
      throw new AuthError(400, 'INVALID_USER_ID', 'A valid userId UUID is required');
    }

    const result = await this.adminRepository.grantFullOwner({
      actorUserId: actor.id,
      targetUserId,
      reason: sanitizeReason(body.reason),
      ipAddress: ctx.ipAddress ?? null,
      correlationId: ctx.correlationId
    });

    if (result.outcome === 'not_found') {
      throw new AuthError(404, 'USER_NOT_FOUND', 'Target user account not found');
    }
    if (result.outcome === 'user_inactive') {
      throw new AuthError(
        409,
        'TARGET_USER_INACTIVE',
        'Full Owner role can only be granted to active user accounts'
      );
    }

    return {
      user: result.user,
      alreadyAssigned: result.outcome === 'already_assigned'
    };
  }

  public async revokeFullOwner(
    actor: AuthenticatedUser,
    body: Record<string, unknown>,
    ctx: AdminActionContext
  ): Promise<{ user: AuthenticatedUser }> {
    const targetUserId = typeof body.userId === 'string' ? body.userId.trim() : '';
    if (!isValidUuid(targetUserId)) {
      throw new AuthError(400, 'INVALID_USER_ID', 'A valid userId UUID is required');
    }

    const result = await this.adminRepository.revokeFullOwner({
      actorUserId: actor.id,
      targetUserId,
      reason: sanitizeReason(body.reason),
      ipAddress: ctx.ipAddress ?? null,
      correlationId: ctx.correlationId
    });

    if (result.outcome === 'not_found') {
      throw new AuthError(404, 'USER_NOT_FOUND', 'Target user account not found');
    }
    if (result.outcome === 'not_assigned') {
      throw new AuthError(
        409,
        'ROLE_NOT_ASSIGNED',
        'Target user does not currently hold the Full Owner role'
      );
    }
    if (result.outcome === 'last_full_owner_protected') {
      throw new AuthError(
        409,
        'LAST_FULL_OWNER_PROTECTED',
        'Cannot revoke the last active Full Owner role'
      );
    }

    await this.wsNotifier?.revokeAdminSubscriptionsForUser(targetUserId);

    return { user: result.user };
  }

  public async listAllBots(query: {
    page?: number;
    pageSize?: number;
    ownerUserId?: string;
    status?: string;
  }): Promise<PaginatedResponse<BotResource>> {
    let ownerUserId: string | undefined;
    if (query.ownerUserId && query.ownerUserId.trim().length > 0) {
      if (!isValidUuid(query.ownerUserId.trim())) {
        throw new AuthError(400, 'INVALID_OWNER_ID', 'ownerUserId must be a valid UUID');
      }
      ownerUserId = query.ownerUserId.trim();
    }

    let status: BotStatus | undefined;
    if (query.status && query.status.trim().length > 0) {
      const parsed = botStatusSchema.safeParse(query.status.trim());
      if (!parsed.success) {
        throw new AuthError(400, 'INVALID_BOT_STATUS', 'Invalid bot status filter');
      }
      status = parsed.data;
    }

    const page = Number.isFinite(query.page) ? Math.max(1, Math.floor(query.page!)) : 1;
    const pageSize = Number.isFinite(query.pageSize)
      ? Math.min(100, Math.max(1, Math.floor(query.pageSize!)))
      : 20;

    return this.botsRepository.listBots({ ownerUserId, status, page, pageSize });
  }

  public async updateBotStatus(
    actor: AuthenticatedUser,
    botId: string,
    body: Record<string, unknown>,
    ctx: AdminActionContext
  ): Promise<BotResource> {
    if (!isValidUuid(botId)) {
      throw new AuthError(400, 'INVALID_BOT_ID', 'A valid bot ID UUID is required');
    }

    const statusParsed = botStatusSchema.safeParse(body.status);
    if (!statusParsed.success) {
      throw new AuthError(
        400,
        'INVALID_BOT_STATUS',
        'status must be one of: inactive, provisioning, active, suspended, archived'
      );
    }

    const updated = await this.botsRepository.updateBot({
      botId,
      actorUserId: actor.id,
      status: statusParsed.data,
      auditAction: 'admin.bot_status_changed',
      reason: sanitizeReason(body.reason),
      ipAddress: ctx.ipAddress ?? null,
      correlationId: ctx.correlationId
    });

    if (!updated) {
      throw new AuthError(404, 'BOT_NOT_FOUND', 'Bot not found');
    }

    this.wsNotifier?.publishBotEvent({
      botId: updated.id,
      eventType: 'bot.status_changed',
      payload: {
        botId: updated.id,
        status: updated.status
      }
    });

    return updated;
  }

  public async transferBotOwnership(
    actor: AuthenticatedUser,
    botId: string,
    body: Record<string, unknown>,
    ctx: AdminActionContext
  ): Promise<BotResource> {
    if (!isValidUuid(botId)) {
      throw new AuthError(400, 'INVALID_BOT_ID', 'A valid bot ID UUID is required');
    }

    const nextOwnerUserId =
      typeof body.newOwnerUserId === 'string'
        ? body.newOwnerUserId.trim()
        : typeof body.ownerUserId === 'string'
          ? body.ownerUserId.trim()
          : '';
    if (!isValidUuid(nextOwnerUserId)) {
      throw new AuthError(400, 'INVALID_OWNER_ID', 'A valid newOwnerUserId UUID is required');
    }

    const result = await this.botsRepository.transferBotOwnership({
      botId,
      actorUserId: actor.id,
      nextOwnerUserId,
      reason: sanitizeReason(body.reason),
      ipAddress: ctx.ipAddress ?? null,
      correlationId: ctx.correlationId
    });

    if (result.outcome === 'not_found') {
      throw new AuthError(404, 'BOT_NOT_FOUND', 'Bot not found');
    }
    if (result.outcome === 'target_user_not_found') {
      throw new AuthError(404, 'USER_NOT_FOUND', 'Target owner account not found');
    }
    if (result.outcome === 'target_user_inactive') {
      throw new AuthError(
        409,
        'TARGET_USER_INACTIVE',
        'Cannot transfer bot ownership to an inactive user account'
      );
    }

    if (result.outcome === 'transferred') {
      this.wsNotifier?.revokeBotSubscriptionsForNonOwner(
        result.bot.id,
        result.bot.ownerUserId,
        'bot_ownership_transferred'
      );
      this.wsNotifier?.publishBotEvent({
        botId: result.bot.id,
        eventType: 'bot.ownership_transferred',
        payload: {
          botId: result.bot.id,
          ownerUserId: result.bot.ownerUserId
        }
      });
    }

    return result.bot;
  }

  public async listAuditLogs(query: {
    page?: number;
    pageSize?: number;
    action?: string;
    actorUserId?: string;
    targetType?: string;
    targetId?: string;
  }): Promise<PaginatedResponse<AuditLogRecord>> {
    if (query.actorUserId && !isValidUuid(query.actorUserId.trim())) {
      throw new AuthError(400, 'INVALID_USER_ID', 'actorUserId must be a valid UUID');
    }

    const page = Number.isFinite(query.page) ? Math.max(1, Math.floor(query.page!)) : 1;
    const pageSize = Number.isFinite(query.pageSize)
      ? Math.min(100, Math.max(1, Math.floor(query.pageSize!)))
      : 50;

    return this.auditLogRepository.listAuditLogs({
      page,
      pageSize,
      action: query.action?.trim() || undefined,
      actorUserId: query.actorUserId?.trim() || undefined,
      targetType: query.targetType?.trim() || undefined,
      targetId: query.targetId?.trim() || undefined
    });
  }
}
