import { SYSTEM_ROLES } from './types.js';

/**
 * Canonical application permissions enforced strictly on the server.
 * Access is denied by default unless a user's database-verified active roles
 * grant the required permission.
 */
export const PERMISSIONS = {
  // Own-resource customer bot permissions
  BOTS_READ_OWN: 'bots:read:own',
  BOTS_CREATE_OWN: 'bots:create:own',
  BOTS_UPDATE_OWN: 'bots:update:own',
  BOTS_DELETE_OWN: 'bots:delete:own',
  BOTS_LIFECYCLE_OWN: 'bots:lifecycle:own',
  BOTS_CONFIG_OWN: 'bots:config:own',
  BOTS_SESSION_OWN: 'bots:session:own',
  BOTS_TELEMETRY_OWN: 'bots:telemetry:own',
  WS_SUBSCRIBE_OWN_BOT: 'ws:subscribe:own_bot',

  // Full Owner administrative & cross-tenant permissions
  USERS_READ_ANY: 'users:read:any',
  USERS_STATUS_MANAGE: 'users:status:manage',
  ROLES_FULL_OWNER_GRANT: 'roles:full_owner:grant',
  ROLES_FULL_OWNER_REVOKE: 'roles:full_owner:revoke',
  BOTS_READ_ANY: 'bots:read:any',
  BOTS_CREATE_ANY: 'bots:create:any',
  BOTS_UPDATE_ANY: 'bots:update:any',
  BOTS_DELETE_ANY: 'bots:delete:any',
  BOTS_LIFECYCLE_ANY: 'bots:lifecycle:any',
  BOTS_CONFIG_ANY: 'bots:config:any',
  BOTS_SESSION_ANY: 'bots:session:any',
  BOTS_TELEMETRY_ANY: 'bots:telemetry:any',
  BOTS_TRANSFER_OWNERSHIP: 'bots:transfer_ownership',
  AUDIT_LOGS_READ_ANY: 'audit_logs:read:any',
  WS_SUBSCRIBE_ANY_BOT: 'ws:subscribe:any_bot',
  WS_SUBSCRIBE_ADMIN: 'ws:subscribe:admin'
} as const;

export type Permission = (typeof PERMISSIONS)[keyof typeof PERMISSIONS];

const CUSTOMER_PERMISSIONS: readonly Permission[] = [
  PERMISSIONS.BOTS_READ_OWN,
  PERMISSIONS.BOTS_CREATE_OWN,
  PERMISSIONS.BOTS_UPDATE_OWN,
  PERMISSIONS.BOTS_DELETE_OWN,
  PERMISSIONS.BOTS_LIFECYCLE_OWN,
  PERMISSIONS.BOTS_CONFIG_OWN,
  PERMISSIONS.BOTS_SESSION_OWN,
  PERMISSIONS.BOTS_TELEMETRY_OWN,
  PERMISSIONS.WS_SUBSCRIBE_OWN_BOT
];

const FULL_OWNER_PERMISSIONS: readonly Permission[] = [
  ...CUSTOMER_PERMISSIONS,
  PERMISSIONS.USERS_READ_ANY,
  PERMISSIONS.USERS_STATUS_MANAGE,
  PERMISSIONS.ROLES_FULL_OWNER_GRANT,
  PERMISSIONS.ROLES_FULL_OWNER_REVOKE,
  PERMISSIONS.BOTS_READ_ANY,
  PERMISSIONS.BOTS_CREATE_ANY,
  PERMISSIONS.BOTS_UPDATE_ANY,
  PERMISSIONS.BOTS_DELETE_ANY,
  PERMISSIONS.BOTS_LIFECYCLE_ANY,
  PERMISSIONS.BOTS_CONFIG_ANY,
  PERMISSIONS.BOTS_SESSION_ANY,
  PERMISSIONS.BOTS_TELEMETRY_ANY,
  PERMISSIONS.BOTS_TRANSFER_OWNERSHIP,
  PERMISSIONS.AUDIT_LOGS_READ_ANY,
  PERMISSIONS.WS_SUBSCRIBE_ANY_BOT,
  PERMISSIONS.WS_SUBSCRIBE_ADMIN
];

/**
 * Authoritative role -> permission matrix.
 * Any unrecognized role grants zero permissions (deny-by-default).
 */
export const ROLE_PERMISSIONS: Readonly<Record<string, readonly Permission[]>> = Object.freeze({
  [SYSTEM_ROLES.CUSTOMER]: CUSTOMER_PERMISSIONS,
  [SYSTEM_ROLES.FULL_OWNER]: FULL_OWNER_PERMISSIONS
});

export function resolvePermissionsForRoles(roles: readonly string[]): ReadonlySet<Permission> {
  const granted = new Set<Permission>();
  for (const role of roles) {
    const perms = ROLE_PERMISSIONS[role];
    if (!perms) continue;
    for (const perm of perms) {
      granted.add(perm);
    }
  }
  return granted;
}

export function hasRole(roles: readonly string[], role: string): boolean {
  return roles.includes(role);
}

export function isFullOwner(roles: readonly string[]): boolean {
  return hasRole(roles, SYSTEM_ROLES.FULL_OWNER);
}

export function hasPermission(roles: readonly string[], permission: Permission): boolean {
  return resolvePermissionsForRoles(roles).has(permission);
}

export function hasAnyPermission(
  roles: readonly string[],
  permissions: readonly Permission[]
): boolean {
  const granted = resolvePermissionsForRoles(roles);
  return permissions.some((permission) => granted.has(permission));
}
