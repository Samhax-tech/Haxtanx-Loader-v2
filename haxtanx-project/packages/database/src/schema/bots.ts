import { index, pgTable, text, timestamp, uuid } from 'drizzle-orm/pg-core';
import { botStatusEnum } from './enums.js';
import { users } from './users.js';

export const bots = pgTable(
  'bots',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    ownerUserId: uuid('owner_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    name: text('name').notNull(),
    status: botStatusEnum('status').notNull().default('inactive'),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull()
  },
  (table) => [
    index('bots_owner_user_id_idx').on(table.ownerUserId),
    index('bots_status_idx').on(table.status),
    index('bots_owner_created_at_idx').on(table.ownerUserId, table.createdAt)
  ]
);

export type BotRow = typeof bots.$inferSelect;
export type NewBotRow = typeof bots.$inferInsert;
