import { relations } from 'drizzle-orm';
import { auditLogs } from './auditLogs.js';
import { authSessions } from './authSessions.js';
import { bots } from './bots.js';
import { emailVerificationTokens } from './emailVerificationTokens.js';
import { roles, userRoles } from './roles.js';
import { users } from './users.js';

export const usersRelations = relations(users, ({ many }) => ({
  userRoles: many(userRoles, { relationName: 'user_role_assignments' }),
  assignedRoles: many(userRoles, { relationName: 'user_role_assigner' }),
  authSessions: many(authSessions),
  emailVerificationTokens: many(emailVerificationTokens),
  bots: many(bots),
  auditLogs: many(auditLogs)
}));

export const rolesRelations = relations(roles, ({ many }) => ({
  userRoles: many(userRoles)
}));

export const userRolesRelations = relations(userRoles, ({ one }) => ({
  user: one(users, {
    fields: [userRoles.userId],
    references: [users.id],
    relationName: 'user_role_assignments'
  }),
  role: one(roles, {
    fields: [userRoles.roleId],
    references: [roles.id]
  }),
  assignedBy: one(users, {
    fields: [userRoles.assignedByUserId],
    references: [users.id],
    relationName: 'user_role_assigner'
  })
}));

export const authSessionsRelations = relations(authSessions, ({ one }) => ({
  user: one(users, {
    fields: [authSessions.userId],
    references: [users.id]
  }),
  replacedBy: one(authSessions, {
    fields: [authSessions.replacedBySessionId],
    references: [authSessions.id],
    relationName: 'session_rotation_chain'
  })
}));

export const emailVerificationTokensRelations = relations(emailVerificationTokens, ({ one }) => ({
  user: one(users, {
    fields: [emailVerificationTokens.userId],
    references: [users.id]
  })
}));

export const botsRelations = relations(bots, ({ one }) => ({
  owner: one(users, {
    fields: [bots.ownerUserId],
    references: [users.id]
  })
}));

export const auditLogsRelations = relations(auditLogs, ({ one }) => ({
  actor: one(users, {
    fields: [auditLogs.actorUserId],
    references: [users.id]
  })
}));
