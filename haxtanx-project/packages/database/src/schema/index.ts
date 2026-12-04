import { pgTable, text, timestamp } from 'drizzle-orm/pg-core';

/**
 * Phase 1 foundation metadata table preserved from initial migration (0000_curved_sage.sql).
 */
export const systemMetadata = pgTable('_haxtanx_system_meta', {
  key: text('key').primaryKey(),
  value: text('value').notNull(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull()
});

export type SystemMetadataRow = typeof systemMetadata.$inferSelect;
export type NewSystemMetadataRow = typeof systemMetadata.$inferInsert;

export * from './enums.js';
export * from './users.js';
export * from './roles.js';
export * from './authSessions.js';
export * from './emailVerificationTokens.js';
export * from './bots.js';
export * from './auditLogs.js';
export * from './relations.js';
