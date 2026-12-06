import { z } from 'zod';
import {
  hasPermission,
  PERMISSIONS,
  type AuthenticatedUser,
  type BotResource,
  type BotStatus,
  type PaginatedResponse
} from '@haxtanx/shared';
import { AuthError } from '../auth/errors.js';
import type { AuditRecorder } from '../rbac/middleware.js';
import { isValidUuid } from '../rbac/middleware.js';
import type { BotsRepository } from './repository.js';

export interface BotEventNotifier {
  publishBotEvent(event: {
    botId: string;
    eventType: string;
    payload: Record<string, unknown>;
  }): void;
  revokeBotSubscriptionsForBot(botId: string, reason: string): void;
}

export interface BotOwnerLookup {
  findUserSummaryById(userId: string): Promise<{ id: string; accountStatus: string } | null>;
}

export interface BotActionContext {
  ipAddress?: string | null;
  correlationId?: string;
}

const botNameSchema = z
  .string()
  .trim()
  .min(2, 'Bot name must be at least 2 characters')
  .max(100, 'Bot name must be at most 100 characters');

const botStatusSchema = z.enum(['inactive', 'provisioning', 'active', 'suspended', 'archived']);

const lifecycleActionSchema = z.enum([
  'deactivate',
  'archive',
  'suspend',
  'start',
  'restart',
  'connect'
]);

export interface BotsServiceDependencies {
  botsRepository: BotsRepository;
  auditRecorder: AuditRecorder;
  ownerLookup?: BotOwnerLookup;
  wsNotifier?: BotEventNotifier;
}

export class BotsService {
  private readonly botsRepository: BotsRepository;
  private readonly auditRecorder: AuditRecorder;
  private readonly ownerLookup?: BotOwnerLookup;
  private readonly wsNotifier?: BotEventNotifier;

  constructor(deps: BotsServiceDependencies) {
    this.botsRepository = deps.botsRepository;
    this.auditRecorder = deps.auditRecorder;
    this.ownerLookup = deps.ownerLookup;
    this.wsNotifier = deps.wsNotifier;
  }

  public async listBots(
    actor: AuthenticatedUser,
    query: {
      page?: number;
      pageSize?: number;
      ownerUserId?: string;
      ownerId?: string;
      status?: string;
    },
    ctx: BotActionContext
  ): Promise<PaginatedResponse<BotResource>> {
    const canReadAny = hasPermission(actor.roles, PERMISSIONS.BOTS_READ_ANY);
    const requestedOwner =
      typeof query.ownerUserId === 'string' && query.ownerUserId.trim().length > 0
        ? query.ownerUserId.trim()
        : typeof query.ownerId === 'string' && query.ownerId.trim().length > 0
          ? query.ownerId.trim()
          : undefined;

    if (!canReadAny && requestedOwner && requestedOwner !== actor.id) {
      await this.auditRecorder.recordAuditEvent({
        actorUserId: actor.id,
        action: 'security.ownership_override_attempt',
        targetType: 'bot_collection',
        targetId: null,
        metadata: {
          operation: 'list_bots',
          attemptedOwnerUserId: requestedOwner,
          correlationId: ctx.correlationId
        },
        ipAddress: ctx.ipAddress ?? null
      });
      throw new AuthError(403, 'FORBIDDEN', 'Customers may only list their own bots');
    }

    if (canReadAny && requestedOwner && !isValidUuid(requestedOwner)) {
      throw new AuthError(400, 'INVALID_OWNER_ID', 'ownerUserId must be a valid UUID');
    }

    let statusFilter: BotStatus | undefined;
    if (typeof query.status === 'string' && query.status.trim().length > 0) {
      const parsedStatus = botStatusSchema.safeParse(query.status.trim());
      if (!parsedStatus.success) {
        throw new AuthError(400, 'INVALID_BOT_STATUS', 'Invalid bot status filter');
      }
      statusFilter = parsedStatus.data;
    }

    const page = Number.isFinite(query.page) ? Math.max(1, Math.floor(query.page!)) : 1;
    const pageSize = Number.isFinite(query.pageSize)
      ? Math.min(100, Math.max(1, Math.floor(query.pageSize!)))
      : 20;

    return this.botsRepository.listBots({
      ownerUserId: canReadAny ? requestedOwner : actor.id,
      status: statusFilter,
      page,
      pageSize
    });
  }

  public async createBot(
    actor: AuthenticatedUser,
    body: Record<string, unknown>,
    ctx: BotActionContext
  ): Promise<BotResource> {
    const canManageAny = hasPermission(actor.roles, PERMISSIONS.BOTS_CREATE_ANY);
    const suppliedOwner = body.ownerUserId ?? body.ownerId;

    if (!canManageAny && suppliedOwner !== undefined) {
      await this.auditRecorder.recordAuditEvent({
        actorUserId: actor.id,
        action: 'security.ownership_override_attempt',
        targetType: 'bot',
        targetId: null,
        metadata: {
          operation: 'create_bot',
          correlationId: ctx.correlationId
        },
        ipAddress: ctx.ipAddress ?? null
      });
      throw new AuthError(
        403,
        'FORBIDDEN',
        'Ownership cannot be specified or overridden by customer accounts'
      );
    }

    const nameParsed = botNameSchema.safeParse(body.name);
    if (!nameParsed.success) {
      throw new AuthError(
        400,
        'INVALID_BOT_NAME',
        nameParsed.error.issues[0]?.message ?? 'Invalid bot name'
      );
    }

    let ownerUserId = actor.id;
    let isAdminAction = false;

    if (canManageAny && suppliedOwner !== undefined) {
      if (typeof suppliedOwner !== 'string' || !isValidUuid(suppliedOwner.trim())) {
        throw new AuthError(400, 'INVALID_OWNER_ID', 'ownerUserId must be a valid UUID');
      }
      ownerUserId = suppliedOwner.trim();
      isAdminAction = ownerUserId !== actor.id;

      if (this.ownerLookup) {
        const targetOwner = await this.ownerLookup.findUserSummaryById(ownerUserId);
        if (!targetOwner) {
          throw new AuthError(404, 'USER_NOT_FOUND', 'Target owner account was not found');
        }
        if (targetOwner.accountStatus !== 'active') {
          throw new AuthError(
            409,
            'TARGET_USER_INACTIVE',
            'Cannot assign a bot to an inactive user account'
          );
        }
      }
    }

    const created = await this.botsRepository.createBot({
      ownerUserId,
      actorUserId: actor.id,
      name: nameParsed.data,
      status: 'inactive',
      isAdminAction,
      ipAddress: ctx.ipAddress ?? null,
      correlationId: ctx.correlationId
    });

    this.wsNotifier?.publishBotEvent({
      botId: created.id,
      eventType: 'bot.created',
      payload: {
        botId: created.id,
        ownerUserId: created.ownerUserId,
        name: created.name,
        status: created.status
      }
    });

    return created;
  }

  public async updateBot(
    actor: AuthenticatedUser,
    bot: BotResource,
    body: Record<string, unknown>,
    ctx: BotActionContext
  ): Promise<BotResource> {
    const canManageAny = hasPermission(actor.roles, PERMISSIONS.BOTS_UPDATE_ANY);

    if (body.ownerUserId !== undefined || body.ownerId !== undefined) {
      await this.auditRecorder.recordAuditEvent({
        actorUserId: actor.id,
        action: 'security.ownership_override_attempt',
        targetType: 'bot',
        targetId: bot.id,
        metadata: {
          operation: 'update_bot',
          correlationId: ctx.correlationId
        },
        ipAddress: ctx.ipAddress ?? null
      });
      throw new AuthError(
        403,
        'FORBIDDEN',
        'Bot ownership cannot be modified through standard bot update endpoints'
      );
    }

    if (body.status !== undefined && !canManageAny) {
      await this.auditRecorder.recordAuditEvent({
        actorUserId: actor.id,
        action: 'rbac.privileged_action_denied',
        targetType: 'bot',
        targetId: bot.id,
        metadata: {
          operation: 'update_bot_status',
          correlationId: ctx.correlationId
        },
        ipAddress: ctx.ipAddress ?? null
      });
      throw new AuthError(
        403,
        'FORBIDDEN',
        'Direct bot status overrides require Full Owner privileges'
      );
    }

    let nextName: string | undefined;
    if (body.name !== undefined) {
      const nameParsed = botNameSchema.safeParse(body.name);
      if (!nameParsed.success) {
        throw new AuthError(
          400,
          'INVALID_BOT_NAME',
          nameParsed.error.issues[0]?.message ?? 'Invalid bot name'
        );
      }
      nextName = nameParsed.data;
    }

    let nextStatus: BotStatus | undefined;
    if (body.status !== undefined) {
      const statusParsed = botStatusSchema.safeParse(body.status);
      if (!statusParsed.success) {
        throw new AuthError(400, 'INVALID_BOT_STATUS', 'Invalid bot status');
      }
      nextStatus = statusParsed.data;
    }

    if (nextName === undefined && nextStatus === undefined) {
      throw new AuthError(400, 'NO_CHANGES_PROVIDED', 'At least one updatable field is required');
    }

    const isAdminAction = canManageAny && (bot.ownerUserId !== actor.id || nextStatus !== undefined);
    const updated = await this.botsRepository.updateBot({
      botId: bot.id,
      actorUserId: actor.id,
      name: nextName,
      status: nextStatus,
      auditAction: isAdminAction ? 'admin.bot_updated' : 'bot.updated',
      ipAddress: ctx.ipAddress ?? null,
      correlationId: ctx.correlationId
    });

    if (!updated) {
      throw new AuthError(404, 'BOT_NOT_FOUND', 'Bot not found');
    }

    this.wsNotifier?.publishBotEvent({
      botId: updated.id,
      eventType: 'bot.updated',
      payload: {
        botId: updated.id,
        name: updated.name,
        status: updated.status
      }
    });

    return updated;
  }

  public async executeLifecycleAction(
    actor: AuthenticatedUser,
    bot: BotResource,
    body: Record<string, unknown>,
    ctx: BotActionContext
  ): Promise<BotResource> {
    const actionParsed = lifecycleActionSchema.safeParse(body.action);
    if (!actionParsed.success) {
      throw new AuthError(
        400,
        'INVALID_LIFECYCLE_ACTION',
        'Supported lifecycle actions: deactivate, archive, suspend, start, restart, connect'
      );
    }

    const action = actionParsed.data;
    const canManageAny = hasPermission(actor.roles, PERMISSIONS.BOTS_LIFECYCLE_ANY);

    if (action === 'suspend' && !canManageAny) {
      await this.auditRecorder.recordAuditEvent({
        actorUserId: actor.id,
        action: 'rbac.privileged_action_denied',
        targetType: 'bot',
        targetId: bot.id,
        metadata: {
          operation: 'bot_lifecycle_suspend',
          correlationId: ctx.correlationId
        },
        ipAddress: ctx.ipAddress ?? null
      });
      throw new AuthError(403, 'FORBIDDEN', 'Suspending a bot requires Full Owner privileges');
    }

    if (action === 'start' || action === 'restart' || action === 'connect') {
      throw new AuthError(
        501,
        'RUNTIME_DEFERRED',
        'WhatsApp bot runtime lifecycle execution is deferred beyond Phase 2B'
      );
    }

    const targetStatus: BotStatus =
      action === 'deactivate' ? 'inactive' : action === 'archive' ? 'archived' : 'suspended';

    const updated = await this.botsRepository.updateBot({
      botId: bot.id,
      actorUserId: actor.id,
      status: targetStatus,
      auditAction:
        canManageAny && (bot.ownerUserId !== actor.id || action === 'suspend')
          ? 'admin.bot_status_changed'
          : 'bot.lifecycle_updated',
      reason: typeof body.reason === 'string' ? body.reason.trim().slice(0, 240) : undefined,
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
        previousStatus: bot.status,
        status: updated.status
      }
    });

    return updated;
  }

  public async deleteBot(
    actor: AuthenticatedUser,
    bot: BotResource,
    ctx: BotActionContext
  ): Promise<{ deleted: true; botId: string }> {
    const isAdminAction =
      hasPermission(actor.roles, PERMISSIONS.BOTS_DELETE_ANY) && bot.ownerUserId !== actor.id;

    const deleted = await this.botsRepository.deleteBot({
      botId: bot.id,
      actorUserId: actor.id,
      isAdminAction,
      ipAddress: ctx.ipAddress ?? null,
      correlationId: ctx.correlationId
    });

    if (!deleted) {
      throw new AuthError(404, 'BOT_NOT_FOUND', 'Bot not found');
    }

    this.wsNotifier?.publishBotEvent({
      botId: deleted.id,
      eventType: 'bot.deleted',
      payload: {
        botId: deleted.id,
        ownerUserId: deleted.ownerUserId
      }
    });
    this.wsNotifier?.revokeBotSubscriptionsForBot(deleted.id, 'bot_deleted');

    return { deleted: true, botId: deleted.id };
  }
}
