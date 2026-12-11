import { and, count, desc, eq, schema, type Database } from '@haxtanx/database';
import type { BotResource, BotStatus, PaginatedResponse } from '@haxtanx/shared';
import { sanitizeSecurityMetadata } from '../rbac/audit.js';
import type { BotLookupRepository } from '../rbac/middleware.js';
import type { PostCommitRevocationEmitter } from '../ws/pgRevocationListener.js';

export interface ListBotsFilter {
  ownerUserId?: string;
  status?: BotStatus;
  page: number;
  pageSize: number;
}

export interface CreateBotInput {
  ownerUserId: string;
  actorUserId: string;
  name: string;
  status?: BotStatus;
  isAdminAction: boolean;
  ipAddress?: string | null;
  correlationId?: string;
}

export interface UpdateBotInput {
  botId: string;
  actorUserId: string;
  name?: string;
  status?: BotStatus;
  auditAction: string;
  reason?: string;
  ipAddress?: string | null;
  correlationId?: string;
}

export interface TransferBotOwnershipInput {
  botId: string;
  actorUserId: string;
  nextOwnerUserId: string;
  reason?: string;
  ipAddress?: string | null;
  correlationId?: string;
}

export type TransferBotOwnershipResult =
  | { outcome: 'transferred'; bot: BotResource; previousOwnerUserId: string }
  | { outcome: 'not_found' }
  | { outcome: 'target_user_not_found' }
  | { outcome: 'target_user_inactive' }
  | { outcome: 'same_owner'; bot: BotResource };

export interface DeleteBotInput {
  botId: string;
  actorUserId: string;
  isAdminAction: boolean;
  ipAddress?: string | null;
  correlationId?: string;
}

export interface BotsRepository extends BotLookupRepository {
  listBots(filter: ListBotsFilter): Promise<PaginatedResponse<BotResource>>;
  findBotById(botId: string): Promise<BotResource | null>;
  createBot(input: CreateBotInput): Promise<BotResource>;
  updateBot(input: UpdateBotInput): Promise<BotResource | null>;
  transferBotOwnership(input: TransferBotOwnershipInput): Promise<TransferBotOwnershipResult>;
  deleteBot(input: DeleteBotInput): Promise<BotResource | null>;
}

function toBotResource(row: schema.BotRow): BotResource {
  return {
    id: row.id,
    ownerUserId: row.ownerUserId,
    name: row.name,
    status: row.status,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString()
  };
}

export class PostgresBotsRepository implements BotsRepository {
  private readonly db: Database;
  private readonly revocationEmitter?: PostCommitRevocationEmitter;

  constructor(db: Database, revocationEmitter?: PostCommitRevocationEmitter) {
    this.db = db;
    this.revocationEmitter = revocationEmitter;
  }

  public async listBots(filter: ListBotsFilter): Promise<PaginatedResponse<BotResource>> {
    const page = Math.max(1, filter.page);
    const pageSize = Math.min(100, Math.max(1, filter.pageSize));
    const offset = (page - 1) * pageSize;

    const conditions = [];
    if (filter.ownerUserId) {
      conditions.push(eq(schema.bots.ownerUserId, filter.ownerUserId));
    }
    if (filter.status) {
      conditions.push(eq(schema.bots.status, filter.status));
    }
    const whereClause = conditions.length > 0 ? and(...conditions) : undefined;

    const [totalRow] = await this.db
      .select({ total: count() })
      .from(schema.bots)
      .where(whereClause);
    const total = Number(totalRow?.total ?? 0);

    const rows = await this.db
      .select()
      .from(schema.bots)
      .where(whereClause)
      .orderBy(desc(schema.bots.createdAt))
      .limit(pageSize)
      .offset(offset);

    return {
      items: rows.map(toBotResource),
      meta: {
        page,
        pageSize,
        total,
        totalPages: total === 0 ? 0 : Math.ceil(total / pageSize)
      }
    };
  }

  public async findBotById(botId: string): Promise<BotResource | null> {
    const [row] = await this.db
      .select()
      .from(schema.bots)
      .where(eq(schema.bots.id, botId))
      .limit(1);

    return row ? toBotResource(row) : null;
  }

  public async createBot(input: CreateBotInput): Promise<BotResource> {
    return this.db.transaction(async (tx) => {
      const [created] = await tx
        .insert(schema.bots)
        .values({
          ownerUserId: input.ownerUserId,
          name: input.name,
          status: input.status ?? 'inactive'
        })
        .returning();

      if (!created) {
        throw new Error('Failed to insert bot record');
      }

      await tx.insert(schema.auditLogs).values({
        actorUserId: input.actorUserId,
        action: input.isAdminAction ? 'admin.bot_created' : 'bot.created',
        targetType: 'bot',
        targetId: created.id,
        metadata: sanitizeSecurityMetadata({
          ownerUserId: created.ownerUserId,
          name: created.name,
          status: created.status,
          correlationId: input.correlationId
        }),
        ipAddress: input.ipAddress ?? null
      });

      return toBotResource(created);
    });
  }

  public async updateBot(input: UpdateBotInput): Promise<BotResource | null> {
    return this.db.transaction(async (tx) => {
      const [existing] = await tx
        .select()
        .from(schema.bots)
        .where(eq(schema.bots.id, input.botId))
        .for('update')
        .limit(1);

      if (!existing) {
        return null;
      }

      const nextName = input.name ?? existing.name;
      const nextStatus = input.status ?? existing.status;

      const [updated] = await tx
        .update(schema.bots)
        .set({
          name: nextName,
          status: nextStatus,
          updatedAt: new Date()
        })
        .where(eq(schema.bots.id, existing.id))
        .returning();

      if (!updated) {
        return null;
      }

      await tx.insert(schema.auditLogs).values({
        actorUserId: input.actorUserId,
        action: input.auditAction,
        targetType: 'bot',
        targetId: updated.id,
        metadata: sanitizeSecurityMetadata({
          ownerUserId: updated.ownerUserId,
          previousName: existing.name,
          nextName: updated.name,
          previousStatus: existing.status,
          nextStatus: updated.status,
          reason: input.reason,
          correlationId: input.correlationId
        }),
        ipAddress: input.ipAddress ?? null
      });

      return toBotResource(updated);
    });
  }

  public async transferBotOwnership(
    input: TransferBotOwnershipInput
  ): Promise<TransferBotOwnershipResult> {
    return this.db.transaction(async (tx) => {
      const [existing] = await tx
        .select()
        .from(schema.bots)
        .where(eq(schema.bots.id, input.botId))
        .for('update')
        .limit(1);

      if (!existing) {
        return { outcome: 'not_found' };
      }

      const [targetUser] = await tx
        .select()
        .from(schema.users)
        .where(eq(schema.users.id, input.nextOwnerUserId))
        .for('update')
        .limit(1);

      if (!targetUser) {
        return { outcome: 'target_user_not_found' };
      }

      if (targetUser.accountStatus !== 'active') {
        return { outcome: 'target_user_inactive' };
      }

      if (existing.ownerUserId === targetUser.id) {
        return { outcome: 'same_owner', bot: toBotResource(existing) };
      }

      const previousOwnerUserId = existing.ownerUserId;
      const [updated] = await tx
        .update(schema.bots)
        .set({
          ownerUserId: targetUser.id,
          updatedAt: new Date()
        })
        .where(eq(schema.bots.id, existing.id))
        .returning();

      if (!updated) {
        return { outcome: 'not_found' };
      }

      await tx.insert(schema.auditLogs).values({
        actorUserId: input.actorUserId,
        action: 'admin.bot_ownership_transferred',
        targetType: 'bot',
        targetId: updated.id,
        metadata: sanitizeSecurityMetadata({
          previousOwnerUserId,
          nextOwnerUserId: updated.ownerUserId,
          reason: input.reason,
          correlationId: input.correlationId
        }),
        ipAddress: input.ipAddress ?? null
      });

      if (this.revocationEmitter) {
        await this.revocationEmitter.emitInTransaction(tx, {
          type: 'bot_transferred',
          botId: updated.id,
          newOwnerUserId: updated.ownerUserId
        });
      }

      return {
        outcome: 'transferred',
        bot: toBotResource(updated),
        previousOwnerUserId
      };
    });
  }

  public async deleteBot(input: DeleteBotInput): Promise<BotResource | null> {
    return this.db.transaction(async (tx) => {
      const [existing] = await tx
        .select()
        .from(schema.bots)
        .where(eq(schema.bots.id, input.botId))
        .for('update')
        .limit(1);

      if (!existing) {
        return null;
      }

      await tx.delete(schema.bots).where(eq(schema.bots.id, existing.id));

      await tx.insert(schema.auditLogs).values({
        actorUserId: input.actorUserId,
        action: input.isAdminAction ? 'admin.bot_deleted' : 'bot.deleted',
        targetType: 'bot',
        targetId: existing.id,
        metadata: sanitizeSecurityMetadata({
          ownerUserId: existing.ownerUserId,
          name: existing.name,
          previousStatus: existing.status,
          correlationId: input.correlationId
        }),
        ipAddress: input.ipAddress ?? null
      });

      if (this.revocationEmitter) {
        await this.revocationEmitter.emitInTransaction(tx, {
          type: 'bot_deleted',
          botId: existing.id
        });
      }

      return toBotResource(existing);
    });
  }
}
