import { pgEnum } from 'drizzle-orm/pg-core';

export const userAccountStatusEnum = pgEnum('user_account_status', [
  'active',
  'suspended',
  'disabled'
]);

export const botStatusEnum = pgEnum('bot_status', [
  'inactive',
  'provisioning',
  'active',
  'suspended',
  'archived'
]);
