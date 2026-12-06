import { and, eq, isNull, sql } from 'drizzle-orm';
import { emailSchema, SYSTEM_ROLES } from '@haxtanx/shared';
import type { Database } from './client.js';
import { ensureSystemRoles, FULL_OWNER_ADVISORY_LOCK_KEY } from './seedRoles.js';
import { auditLogs } from './schema/auditLogs.js';
import { roles, userRoles } from './schema/roles.js';
import { users } from './schema/users.js';

export interface BootstrapFullOwnerInput {
  targetEmail: string;
  confirmBootstrap: boolean;
  /**
   * Optional planned WhatsApp identity recorded strictly as unverified metadata
   * for future verification once WhatsApp/Baileys integration exists.
   * Never grants authorization by itself.
   */
  pendingWhatsAppIdentity?: string;
  /**
   * Must remain false in normal verified environments; may be explicitly passed
   * by a server operator only when no email delivery provider is configured yet.
   */
  allowUnverifiedEmail?: boolean;
}

export interface BootstrapFullOwnerResult {
  userId: string;
  email: string;
  roleCode: typeof SYSTEM_ROLES.FULL_OWNER;
  whatsappIdentityVerified: false;
  pendingWhatsAppIdentity: string | null;
}

const WHATSAPP_JID_FORMAT_REGEX = /^[1-9]\d{6,15}@s\.whatsapp(\.net)?$/;

/**
 * One-time, auditable server-side administrative bootstrap for assigning the
 * initial Full Owner role to an already-registered active account.
 *
 * Security invariants:
 * - Never grants Full Owner during public registration.
 * - Never accepts or hardcodes passwords or backdoor WhatsApp JIDs.
 * - Refuses to run once an active Full Owner assignment already exists.
 * - Records an immutable audit_logs entry documenting the bootstrap event.
 */
export async function bootstrapFullOwner(
  db: Database,
  input: BootstrapFullOwnerInput
): Promise<BootstrapFullOwnerResult> {
  if (!input.confirmBootstrap) {
    throw new Error('Explicit bootstrap confirmation (--confirm-bootstrap) is required');
  }

  const parsedEmail = emailSchema.safeParse(input.targetEmail);
  if (!parsedEmail.success) {
    throw new Error(`Invalid target email: ${parsedEmail.error.issues[0]?.message ?? 'invalid'}`);
  }
  const normalizedEmail = parsedEmail.data;

  let pendingWhatsAppIdentity: string | null = null;
  if (input.pendingWhatsAppIdentity !== undefined && input.pendingWhatsAppIdentity.trim() !== '') {
    const trimmedJid = input.pendingWhatsAppIdentity.trim();
    if (!WHATSAPP_JID_FORMAT_REGEX.test(trimmedJid)) {
      throw new Error(
        'Invalid pending WhatsApp identity format (expected e.g. <digits>@s.whatsapp or <digits>@s.whatsapp.net)'
      );
    }
    pendingWhatsAppIdentity = trimmedJid;
  }

  return db.transaction(async (tx) => {
    // Serialize concurrent bootstrap and runtime full_owner mutations across connections
    // on the single canonical advisory lock key so two simultaneous executions can never
    // both pass the "no active full_owner exists" check.
    await tx.execute(
      sql`SELECT pg_advisory_xact_lock(hashtext(${FULL_OWNER_ADVISORY_LOCK_KEY}))`
    );

    await ensureSystemRoles(tx);

    const [fullOwnerRole] = await tx
      .select()
      .from(roles)
      .where(eq(roles.code, SYSTEM_ROLES.FULL_OWNER))
      .for('update')
      .limit(1);

    if (!fullOwnerRole) {
      throw new Error('Canonical full_owner role is missing');
    }

    const [existingOwner] = await tx
      .select({ id: userRoles.id })
      .from(userRoles)
      .where(and(eq(userRoles.roleId, fullOwnerRole.id), isNull(userRoles.revokedAt)))
      .limit(1);

    if (existingOwner) {
      throw new Error(
        'Full Owner bootstrap is locked because an active full_owner already exists. Use authorized role management instead.'
      );
    }

    const [targetUser] = await tx
      .select()
      .from(users)
      .where(sql`lower(${users.email}) = ${normalizedEmail}`)
      .for('update')
      .limit(1);

    if (!targetUser || !targetUser.email) {
      throw new Error('Target user account was not found. Register the account first before bootstrapping.');
    }

    if (targetUser.accountStatus !== 'active') {
      throw new Error(`Target user account is "${targetUser.accountStatus}" and cannot be bootstrapped.`);
    }

    if (!targetUser.emailVerified && !input.allowUnverifiedEmail) {
      throw new Error(
        'Target user email is not verified. Verify email first, or pass --allow-unverified-email explicitly if email delivery is not configured yet.'
      );
    }

    // Insert a fresh active assignment row so any prior revoked role history remains intact.
    // The partial unique index user_roles_active_user_role_unique_idx guarantees at most one
    // active assignment per (user_id, role_id).
    await tx.insert(userRoles).values({
      userId: targetUser.id,
      roleId: fullOwnerRole.id,
      assignedByUserId: null,
      assignedReason: 'initial_owner_bootstrap'
    });

    await tx.insert(auditLogs).values({
      actorUserId: null,
      action: 'rbac.full_owner_bootstrapped',
      targetType: 'user',
      targetId: targetUser.id,
      metadata: {
        role: SYSTEM_ROLES.FULL_OWNER,
        emailVerified: targetUser.emailVerified,
        allowUnverifiedEmailOverride: Boolean(!targetUser.emailVerified && input.allowUnverifiedEmail),
        pendingWhatsAppIdentity,
        whatsappIdentityVerified: false,
        whatsappVerificationDeferred: true
      },
      ipAddress: null
    });

    return {
      userId: targetUser.id,
      email: targetUser.email,
      roleCode: SYSTEM_ROLES.FULL_OWNER,
      whatsappIdentityVerified: false,
      pendingWhatsAppIdentity
    };
  });
}
