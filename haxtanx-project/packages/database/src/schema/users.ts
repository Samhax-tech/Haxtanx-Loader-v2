import { sql } from 'drizzle-orm';
import {
  boolean,
  check,
  index,
  pgTable,
  text,
  timestamp,
  uniqueIndex,
  uuid
} from 'drizzle-orm/pg-core';
import { userAccountStatusEnum } from './enums.js';

export const users = pgTable(
  'users',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    /**
     * Phase 2A.1 identity columns:
     * - name & username are nullable at SQL level for pre-2A.1 compatibility and required on all new registrations.
     * - email & phoneNumber are individually optional, with at least one required (enforced by both
     *   application validation and the users_contact_required_check constraint).
     * - Existing email unique indexes treat NULL as distinct in PostgreSQL, preserving case-insensitive
     *   email uniqueness for all non-null emails while supporting phone-only accounts.
     */
    name: text('name'),
    username: text('username'),
    email: text('email'),
    phoneNumber: text('phone_number'),
    passwordHash: text('password_hash').notNull(),
    emailVerified: boolean('email_verified').notNull().default(false),
    emailVerifiedAt: timestamp('email_verified_at', { withTimezone: true }),
    phoneVerified: boolean('phone_verified').notNull().default(false),
    phoneVerifiedAt: timestamp('phone_verified_at', { withTimezone: true }),
    accountStatus: userAccountStatusEnum('account_status').notNull().default('active'),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
    lastLoginAt: timestamp('last_login_at', { withTimezone: true })
  },
  (table) => [
    uniqueIndex('users_email_unique_idx').on(table.email),
    uniqueIndex('users_email_lower_unique_idx').on(sql`lower(${table.email})`),
    uniqueIndex('users_username_lower_unique_idx')
      .on(sql`lower(${table.username})`)
      .where(sql`${table.username} is not null`),
    uniqueIndex('users_phone_number_unique_idx')
      .on(table.phoneNumber)
      .where(sql`${table.phoneNumber} is not null`),
    check(
      'users_contact_required_check',
      sql`${table.email} is not null or ${table.phoneNumber} is not null`
    ),
    index('users_account_status_idx').on(table.accountStatus),
    index('users_created_at_idx').on(table.createdAt)
  ]
);

export type UserRow = typeof users.$inferSelect;
export type NewUserRow = typeof users.$inferInsert;
