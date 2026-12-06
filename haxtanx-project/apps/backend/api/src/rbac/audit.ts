import type { Response } from 'express';
import { and, count, desc, eq, schema, type Database } from '@haxtanx/database';
import {
  sanitizeSecurityMetadata,
  type AuditLogRecord,
  type PaginatedResponse
} from '@haxtanx/shared';
import type { AuditEventInput } from '../auth/repository.js';

export { sanitizeSecurityMetadata };

export function getCorrelationId(res: Response): string | undefined {
  const value = res.locals.requestId;
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

export interface ListAuditLogsFilter {
  page: number;
  pageSize: number;
  action?: string;
  actorUserId?: string;
  targetType?: string;
  targetId?: string;
}

/**
 * Append-only & read-only audit repository interface.
 * Intentionally exposes NO update or delete methods so API endpoints can never
 * mutate or purge audit history.
 */
export interface AuditLogRepository {
  recordAuditEvent(event: AuditEventInput): Promise<void>;
  listAuditLogs(filter: ListAuditLogsFilter): Promise<PaginatedResponse<AuditLogRecord>>;
}

export class PostgresAuditLogRepository implements AuditLogRepository {
  private readonly db: Database;

  constructor(db: Database) {
    this.db = db;
  }

  public async recordAuditEvent(event: AuditEventInput): Promise<void> {
    await this.db.insert(schema.auditLogs).values({
      actorUserId: event.actorUserId ?? null,
      action: event.action,
      targetType: event.targetType,
      targetId: event.targetId ?? null,
      metadata: sanitizeSecurityMetadata(event.metadata),
      ipAddress: event.ipAddress ?? null
    });
  }

  public async listAuditLogs(
    filter: ListAuditLogsFilter
  ): Promise<PaginatedResponse<AuditLogRecord>> {
    const page = Math.max(1, filter.page);
    const pageSize = Math.min(100, Math.max(1, filter.pageSize));
    const offset = (page - 1) * pageSize;

    const conditions = [];
    if (filter.action) {
      conditions.push(eq(schema.auditLogs.action, filter.action));
    }
    if (filter.actorUserId) {
      conditions.push(eq(schema.auditLogs.actorUserId, filter.actorUserId));
    }
    if (filter.targetType) {
      conditions.push(eq(schema.auditLogs.targetType, filter.targetType));
    }
    if (filter.targetId) {
      conditions.push(eq(schema.auditLogs.targetId, filter.targetId));
    }

    const whereClause = conditions.length > 0 ? and(...conditions) : undefined;

    const [totalRow] = await this.db
      .select({ total: count() })
      .from(schema.auditLogs)
      .where(whereClause);
    const total = Number(totalRow?.total ?? 0);

    const rows = await this.db
      .select()
      .from(schema.auditLogs)
      .where(whereClause)
      .orderBy(desc(schema.auditLogs.createdAt))
      .limit(pageSize)
      .offset(offset);

    return {
      items: rows.map((row) => ({
        id: row.id,
        actorUserId: row.actorUserId,
        action: row.action,
        targetType: row.targetType,
        targetId: row.targetId,
        metadata: sanitizeSecurityMetadata(row.metadata),
        ipAddress: row.ipAddress,
        createdAt: row.createdAt.toISOString()
      })),
      meta: {
        page,
        pageSize,
        total,
        totalPages: total === 0 ? 0 : Math.ceil(total / pageSize)
      }
    };
  }
}
