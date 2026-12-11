import type { ApiConfig } from '@haxtanx/config';
import type { Logger } from '@haxtanx/logger';
import {
  EMAIL_MAX_LENGTH,
  emailSchema,
  fullNameSchema,
  parseLoginIdentifier,
  PASSWORD_MAX_LENGTH,
  passwordSchema,
  phoneNumberSchema,
  usernameSchema,
  type AuthenticatedUser,
  type EmailDeliveryResult
} from '@haxtanx/shared';
import type { EmailDeliveryService } from './emailService.js';
import { AuthError } from './errors.js';
import type { PasswordHasher } from './password.js';
import type { RefreshGraceStore } from './refreshGraceStore.js';
import {
  toAuthenticatedUser,
  type AuthRepository,
  type SocketAuthorizationVerification,
  type UserWithRolesRecord
} from './repository.js';
import type { AccessTokenClaims, TokenService } from './tokens.js';

export interface AuthServiceDependencies {
  config: ApiConfig;
  logger: Logger;
  repository: AuthRepository;
  passwordHasher: PasswordHasher;
  tokenService: TokenService;
  emailService: EmailDeliveryService;
  refreshGraceStore?: RefreshGraceStore;
  onSessionRevoked?: (event: {
    sessionId?: string;
    userId?: string;
    reason: string;
  }) => void | Promise<void>;
  now?: () => Date;
}

export interface LogoutResult {
  loggedOut: true;
  realtimeRevocation?: 'propagated' | 'degraded_control_plane';
}

export interface RegisterResult {
  message: string;
  emailDelivery: EmailDeliveryResult;
}

export interface AuthSessionTokensResult {
  accessToken: string;
  tokenType: 'Bearer';
  expiresInSeconds: number;
  user: AuthenticatedUser;
  rawRefreshToken: string;
}

export interface VerifyEmailResult {
  verified: true;
  user: AuthenticatedUser;
}

export interface ResendVerificationResult {
  message: string;
  emailDelivery: EmailDeliveryResult;
}

const GENERIC_REGISTER_MESSAGE =
  'If the provided account details are eligible for registration, your registration request has been accepted.';
const GENERIC_RESEND_MESSAGE =
  'If an unverified active account exists for this email address, verification instructions have been prepared.';
const NO_EMAIL_SUPPLIED_DELIVERY: EmailDeliveryResult = {
  status: 'not_applicable',
  provider: 'none',
  message: 'No email address was provided. No verification email was sent.'
};
const GENERIC_INVALID_CREDENTIALS_MESSAGE = 'Invalid credentials';
const ACCOUNT_UNAVAILABLE_MESSAGE = 'Account is not active. Please contact support.';
const MAX_STORED_USER_AGENT_LENGTH = 512;

export function sanitizeUserAgent(userAgent?: string): string | undefined {
  if (typeof userAgent !== 'string') return undefined;
  const trimmed = userAgent.trim();
  if (trimmed.length === 0) return undefined;
  return trimmed.slice(0, MAX_STORED_USER_AGENT_LENGTH);
}

export class AuthService {
  private readonly config: ApiConfig;
  private readonly logger: Logger;
  private readonly repository: AuthRepository;
  private readonly passwordHasher: PasswordHasher;
  private readonly tokenService: TokenService;
  private readonly emailService: EmailDeliveryService;
  private readonly refreshGraceStore?: RefreshGraceStore;
  private readonly onSessionRevoked?: (event: {
    sessionId?: string;
    userId?: string;
    reason: string;
  }) => void | Promise<void>;
  private readonly now: () => Date;

  constructor(deps: AuthServiceDependencies) {
    this.config = deps.config;
    this.logger = deps.logger;
    this.repository = deps.repository;
    this.passwordHasher = deps.passwordHasher;
    this.tokenService = deps.tokenService;
    this.emailService = deps.emailService;
    this.refreshGraceStore = deps.refreshGraceStore;
    this.onSessionRevoked = deps.onSessionRevoked;
    this.now = deps.now ?? (() => new Date());
  }

  public async register(input: {
    name: string;
    email?: string | null;
    phoneNumber?: string | null;
    username: string;
    password: string;
    confirmPassword: string;
    ipAddress?: string;
  }): Promise<RegisterResult> {
    const nameParsed = fullNameSchema.safeParse(input.name);
    if (!nameParsed.success) {
      throw new AuthError(400, 'INVALID_NAME', nameParsed.error.issues[0]?.message ?? 'Invalid full name');
    }

    const usernameParsed = usernameSchema.safeParse(input.username);
    if (!usernameParsed.success) {
      throw new AuthError(
        400,
        'INVALID_USERNAME',
        usernameParsed.error.issues[0]?.message ?? 'Invalid username'
      );
    }

    const hasEmail = typeof input.email === 'string' && input.email.trim().length > 0;
    const hasPhone = typeof input.phoneNumber === 'string' && input.phoneNumber.trim().length > 0;

    if (!hasEmail && !hasPhone) {
      throw new AuthError(
        400,
        'MISSING_CONTACT_METHOD',
        'At least one of email address or phone number is required'
      );
    }

    let normalizedEmail: string | null = null;
    if (hasEmail) {
      const emailParsed = emailSchema.safeParse(input.email);
      if (!emailParsed.success) {
        throw new AuthError(400, 'INVALID_EMAIL', emailParsed.error.issues[0]?.message ?? 'Invalid email');
      }
      normalizedEmail = emailParsed.data;
    }

    let normalizedPhone: string | null = null;
    if (hasPhone) {
      const phoneParsed = phoneNumberSchema.safeParse(input.phoneNumber);
      if (!phoneParsed.success) {
        throw new AuthError(
          400,
          'INVALID_PHONE_NUMBER',
          phoneParsed.error.issues[0]?.message ?? 'Invalid phone number'
        );
      }
      normalizedPhone = phoneParsed.data;
    }

    const passwordParsed = passwordSchema.safeParse(input.password);
    if (!passwordParsed.success) {
      throw new AuthError(
        400,
        'INVALID_PASSWORD',
        passwordParsed.error.issues[0]?.message ?? 'Invalid password'
      );
    }

    if (typeof input.confirmPassword !== 'string' || input.password !== input.confirmPassword) {
      throw new AuthError(400, 'PASSWORD_MISMATCH', 'Password and confirm password must match');
    }

    const normalizedName = nameParsed.data;
    const normalizedUsername = usernameParsed.data;
    const publicEmailDelivery: EmailDeliveryResult = normalizedEmail
      ? this.emailService.getPublicDeliveryResult()
      : { ...NO_EMAIL_SUPPLIED_DELIVERY };

    const existing = await this.repository.findUserByAnyIdentity({
      email: normalizedEmail,
      username: normalizedUsername,
      phoneNumber: normalizedPhone
    });

    if (existing) {
      // Equalize Argon2id computation time and return the exact same public response
      // regardless of whether email, username, or phone number collided so account
      // existence is never disclosed.
      await this.passwordHasher.verifyDummy(passwordParsed.data);
      await this.repository.recordAuditEvent({
        actorUserId: null,
        action: 'auth.register_duplicate_suppressed',
        targetType: 'user',
        targetId: null,
        metadata: { outcome: 'suppressed' },
        ipAddress: input.ipAddress ?? null
      });
      return {
        message: GENERIC_REGISTER_MESSAGE,
        emailDelivery: publicEmailDelivery
      };
    }

    const passwordHash = await this.passwordHasher.hash(passwordParsed.data);

    let rawVerificationToken: string | null = null;
    let verificationTokenHash: string | null = null;
    let verificationExpiresAt: Date | null = null;

    if (normalizedEmail) {
      rawVerificationToken = this.tokenService.generateOpaqueToken();
      verificationTokenHash = this.tokenService.hashOpaqueToken(
        rawVerificationToken,
        'email_verification'
      );
      verificationExpiresAt = new Date(
        this.now().getTime() + this.config.EMAIL_VERIFICATION_TOKEN_TTL_SECONDS * 1000
      );
    }

    const creation = await this.repository.createCustomerWithVerificationToken({
      name: normalizedName,
      username: normalizedUsername,
      email: normalizedEmail,
      phoneNumber: normalizedPhone,
      passwordHash,
      verificationTokenHash,
      verificationExpiresAt,
      ipAddress: input.ipAddress
    });

    if (creation.status === 'duplicate_identity') {
      await this.repository.recordAuditEvent({
        actorUserId: null,
        action: 'auth.register_duplicate_suppressed',
        targetType: 'user',
        targetId: null,
        metadata: { outcome: 'suppressed_on_constraint' },
        ipAddress: input.ipAddress ?? null
      });
      return {
        message: GENERIC_REGISTER_MESSAGE,
        emailDelivery: publicEmailDelivery
      };
    }

    if (
      normalizedEmail &&
      creation.user.email &&
      rawVerificationToken &&
      verificationExpiresAt
    ) {
      const emailDelivery = await this.emailService.sendVerificationEmail({
        userId: creation.user.id,
        recipientEmail: creation.user.email,
        verificationToken: rawVerificationToken,
        expiresAt: verificationExpiresAt
      });

      return {
        message: GENERIC_REGISTER_MESSAGE,
        emailDelivery
      };
    }

    return {
      message: GENERIC_REGISTER_MESSAGE,
      emailDelivery: { ...NO_EMAIL_SUPPLIED_DELIVERY }
    };
  }

  public async login(input: {
    identifier: string;
    password: string;
    userAgent?: string;
    ipAddress?: string;
  }): Promise<AuthSessionTokensResult> {
    if (
      typeof input.identifier !== 'string' ||
      input.identifier.trim().length === 0 ||
      input.identifier.trim().length > EMAIL_MAX_LENGTH ||
      typeof input.password !== 'string' ||
      input.password.length === 0 ||
      input.password.length > PASSWORD_MAX_LENGTH
    ) {
      throw new AuthError(400, 'INVALID_LOGIN_INPUT', 'Valid identifier and password are required');
    }

    const parsedIdentifier = parseLoginIdentifier(input.identifier);
    let user: UserWithRolesRecord | null = null;

    if (parsedIdentifier) {
      switch (parsedIdentifier.type) {
        case 'email':
          user = await this.repository.findUserByEmail(parsedIdentifier.value);
          break;
        case 'phone':
          user = await this.repository.findUserByPhoneNumber(parsedIdentifier.value);
          break;
        case 'username':
          user = await this.repository.findUserByUsername(parsedIdentifier.value);
          break;
      }
    }

    if (!user) {
      await this.passwordHasher.verifyDummy(input.password);
      await this.repository.recordAuditEvent({
        actorUserId: null,
        action: 'auth.login_failed',
        targetType: 'auth',
        metadata: {
          reason: 'invalid_credentials',
          identifierType: parsedIdentifier?.type ?? 'unknown'
        },
        ipAddress: input.ipAddress ?? null
      });
      throw new AuthError(401, 'INVALID_CREDENTIALS', GENERIC_INVALID_CREDENTIALS_MESSAGE);
    }

    const validPassword = await this.passwordHasher.verify(user.passwordHash, input.password);
    if (!validPassword) {
      await this.repository.recordAuditEvent({
        actorUserId: user.id,
        action: 'auth.login_failed',
        targetType: 'user',
        targetId: user.id,
        metadata: {
          reason: 'invalid_credentials',
          identifierType: parsedIdentifier?.type ?? 'unknown'
        },
        ipAddress: input.ipAddress ?? null
      });
      throw new AuthError(401, 'INVALID_CREDENTIALS', GENERIC_INVALID_CREDENTIALS_MESSAGE);
    }

    if (user.accountStatus !== 'active') {
      await this.repository.recordAuditEvent({
        actorUserId: user.id,
        action: 'auth.login_blocked',
        targetType: 'user',
        targetId: user.id,
        metadata: { accountStatus: user.accountStatus },
        ipAddress: input.ipAddress ?? null
      });
      throw new AuthError(403, 'ACCOUNT_UNAVAILABLE', ACCOUNT_UNAVAILABLE_MESSAGE);
    }

    const rawRefreshToken = this.tokenService.generateOpaqueToken();
    const refreshTokenHash = this.tokenService.hashOpaqueToken(rawRefreshToken, 'refresh');
    const now = this.now();
    const refreshExpiresAt = new Date(
      now.getTime() + this.config.REFRESH_TOKEN_TTL_SECONDS * 1000
    );

    const session = await this.repository.createSessionAndUpdateLastLogin({
      userId: user.id,
      refreshTokenHash,
      expiresAt: refreshExpiresAt,
      userAgent: sanitizeUserAgent(input.userAgent),
      ipAddress: input.ipAddress
    });

    const refreshedUser = (await this.repository.findUserById(user.id)) ?? {
      ...user,
      lastLoginAt: now
    };

    const accessToken = await this.tokenService.issueAccessToken({
      userId: refreshedUser.id,
      sessionId: session.id,
      roles: refreshedUser.roles,
      emailVerified: refreshedUser.emailVerified
    });

    return {
      accessToken,
      tokenType: 'Bearer',
      expiresInSeconds: this.tokenService.getAccessTokenTtlSeconds(),
      user: toAuthenticatedUser(refreshedUser),
      rawRefreshToken
    };
  }

  public async refresh(input: {
    rawRefreshToken?: string;
    userAgent?: string;
    ipAddress?: string;
  }): Promise<AuthSessionTokensResult> {
    if (!input.rawRefreshToken || input.rawRefreshToken.trim().length === 0) {
      throw new AuthError(401, 'REFRESH_TOKEN_MISSING', 'Refresh token is required');
    }

    const currentTokenHashes = this.tokenService.hashOpaqueTokenCandidates(
      input.rawRefreshToken,
      'refresh'
    );
    const nextRawRefreshToken = this.tokenService.generateOpaqueToken();
    const nextTokenHash = this.tokenService.hashOpaqueToken(nextRawRefreshToken, 'refresh');
    const now = this.now();
    const nextExpiresAt = new Date(now.getTime() + this.config.REFRESH_TOKEN_TTL_SECONDS * 1000);
    const graceSeconds = this.refreshGraceStore
      ? this.config.REFRESH_CONCURRENCY_GRACE_SECONDS
      : 0;

    let cachedGraceKey: string | null = null;

    let rotation;
    try {
      rotation = await this.repository.rotateRefreshSession({
        currentTokenHashes,
        nextTokenHash,
        nextExpiresAt,
        now,
        graceWindowMs: graceSeconds * 1000,
        userAgent: sanitizeUserAgent(input.userAgent),
        ipAddress: input.ipAddress,
        onRotated:
          this.refreshGraceStore && graceSeconds > 0
            ? async ({ previousTokenHash, successorSession }) => {
                cachedGraceKey = previousTokenHash;
                await this.refreshGraceStore!.set(
                  previousTokenHash,
                  {
                    rawRefreshToken: nextRawRefreshToken,
                    successorSessionId: successorSession.id,
                    userId: successorSession.userId,
                    familyId: successorSession.familyId,
                    expiresAtIso: successorSession.expiresAt.toISOString()
                  },
                  graceSeconds
                );
              }
            : undefined
      });
    } catch (error) {
      if (cachedGraceKey && this.refreshGraceStore) {
        await this.refreshGraceStore.delete(cachedGraceKey);
      }
      throw error;
    }

    if (rotation.outcome === 'not_found' || rotation.outcome === 'expired') {
      throw new AuthError(401, 'INVALID_REFRESH_TOKEN', 'Invalid or expired refresh token');
    }

    if (rotation.outcome === 'grace_candidate') {
      const graceEntry = this.refreshGraceStore
        ? await this.refreshGraceStore.get(
            rotation.matchedTokenHash,
            rotation.successorSession.familyId
          )
        : null;

      if (
        graceEntry &&
        graceEntry.successorSessionId === rotation.successorSession.id &&
        graceEntry.userId === rotation.user.id &&
        graceEntry.familyId === rotation.successorSession.familyId
      ) {
        const accessToken = await this.tokenService.issueAccessToken({
          userId: rotation.user.id,
          sessionId: rotation.successorSession.id,
          roles: rotation.user.roles,
          emailVerified: rotation.user.emailVerified
        });

        return {
          accessToken,
          tokenType: 'Bearer',
          expiresInSeconds: this.tokenService.getAccessTokenTtlSeconds(),
          user: toAuthenticatedUser(rotation.user),
          rawRefreshToken: graceEntry.rawRefreshToken
        };
      }

      await this.repository.revokeSessionFamilyOnReuse({
        familyId: rotation.successorSession.familyId,
        userId: rotation.user.id,
        compromisedSessionId: rotation.previousSessionId,
        now,
        ipAddress: input.ipAddress
      });

      await this.dispatchSessionRevocation({
        userId: rotation.user.id,
        reason: 'REFRESH_TOKEN_REUSED',
        degradedAuditAction: 'auth.refresh_reuse_realtime_revocation_degraded',
        ipAddress: input.ipAddress
      });

      this.logger.warn(
        {
          userId: rotation.user.id,
          familyId: rotation.successorSession.familyId
        },
        'Refresh token reuse detected (grace entry unavailable); session family revoked'
      );

      throw new AuthError(
        401,
        'REFRESH_TOKEN_REUSED',
        'Session revoked due to refresh token reuse'
      );
    }

    if (rotation.outcome === 'reused') {
      await this.dispatchSessionRevocation({
        userId: rotation.userId,
        reason: 'REFRESH_TOKEN_REUSED',
        degradedAuditAction: 'auth.refresh_reuse_realtime_revocation_degraded',
        ipAddress: input.ipAddress
      });
      this.logger.warn(
        { userId: rotation.userId, familyId: rotation.familyId },
        'Refresh token reuse detected; session family revoked'
      );
      throw new AuthError(
        401,
        'REFRESH_TOKEN_REUSED',
        'Session revoked due to refresh token reuse'
      );
    }

    if (rotation.outcome === 'account_inactive') {
      throw new AuthError(403, 'ACCOUNT_UNAVAILABLE', ACCOUNT_UNAVAILABLE_MESSAGE);
    }

    const accessToken = await this.tokenService.issueAccessToken({
      userId: rotation.user.id,
      sessionId: rotation.session.id,
      roles: rotation.user.roles,
      emailVerified: rotation.user.emailVerified
    });

    return {
      accessToken,
      tokenType: 'Bearer',
      expiresInSeconds: this.tokenService.getAccessTokenTtlSeconds(),
      user: toAuthenticatedUser(rotation.user),
      rawRefreshToken: nextRawRefreshToken
    };
  }

  private async dispatchSessionRevocation(event: {
    sessionId?: string;
    userId?: string;
    reason: string;
    degradedAuditAction:
      | 'auth.logout_realtime_revocation_degraded'
      | 'auth.refresh_reuse_realtime_revocation_degraded';
    ipAddress?: string;
  }): Promise<boolean> {
    if (!this.onSessionRevoked) {
      return true;
    }

    try {
      await this.onSessionRevoked({
        sessionId: event.sessionId,
        userId: event.userId,
        reason: event.reason
      });
      return true;
    } catch (error) {
      this.logger.warn(
        {
          event: 'ws.revocation_publish_failed',
          sessionId: event.sessionId,
          userId: event.userId,
          reason: event.reason,
          err: error instanceof Error ? error.message : 'Realtime revocation propagation failed'
        },
        'Authoritative session revoked in PostgreSQL, but realtime revocation propagation failed'
      );

      try {
        await this.repository.recordAuditEvent({
          actorUserId: event.userId ?? null,
          action: event.degradedAuditAction,
          targetType: 'auth_session',
          targetId: event.sessionId ?? null,
          metadata: {
            reason: event.reason,
            realtimeRevocationPropagated: false
          },
          ipAddress: event.ipAddress ?? null
        });
      } catch {
        // Never allow degraded-telemetry audit failures to block logout completion.
      }

      return false;
    }
  }

  public async logout(input: {
    rawRefreshToken?: string;
    accessClaims?: AccessTokenClaims;
    ipAddress?: string;
  }): Promise<LogoutResult> {
    const revocationTargets = new Map<string, { sessionId: string; userId: string }>();
    let revokedByCookie = null;

    if (input.rawRefreshToken && input.rawRefreshToken.trim().length > 0) {
      const tokenHashes = this.tokenService.hashOpaqueTokenCandidates(
        input.rawRefreshToken,
        'refresh'
      );
      revokedByCookie = await this.repository.revokeSessionByRefreshTokenHash(
        tokenHashes,
        'user_logout',
        input.ipAddress
      );
      if (revokedByCookie) {
        // Include both freshly revoked and already-revoked sessions so cookie-only logout
        // can safely retry local WebSocket disconnection after a degraded control-plane failure.
        revocationTargets.set(revokedByCookie.sessionId, {
          sessionId: revokedByCookie.sessionId,
          userId: revokedByCookie.userId
        });
      }
      if (this.refreshGraceStore) {
        await Promise.all(tokenHashes.map((hash) => this.refreshGraceStore!.delete(hash)));
      }
    }

    if (input.accessClaims) {
      const cookieBelongsToDifferentUser =
        Boolean(revokedByCookie) && revokedByCookie!.userId !== input.accessClaims.sub;

      // Never disconnect or revoke a different user's Bearer session when a cookie from User A
      // and a Bearer token from User B are presented in the same logout request.
      if (!cookieBelongsToDifferentUser) {
        const shouldRevokeBearerSession =
          !revokedByCookie || revokedByCookie.sessionId !== input.accessClaims.sid;

        if (shouldRevokeBearerSession) {
          const revokedByBearer = await this.repository.revokeSessionById(
            input.accessClaims.sid,
            input.accessClaims.sub,
            'user_logout',
            input.ipAddress
          );
          if (revokedByBearer) {
            revocationTargets.set(revokedByBearer.sessionId, {
              sessionId: revokedByBearer.sessionId,
              userId: revokedByBearer.userId
            });
          }
        }

        // Only retry local WS disconnection for the verified Bearer session if PostgreSQL
        // confirms that session is authoritatively inactive/revoked.
        if (!revocationTargets.has(input.accessClaims.sid)) {
          const stillActive = await this.repository.isSessionActive(
            input.accessClaims.sid,
            input.accessClaims.sub,
            this.now()
          );
          if (!stillActive) {
            revocationTargets.set(input.accessClaims.sid, {
              sessionId: input.accessClaims.sid,
              userId: input.accessClaims.sub
            });
          }
        }
      }
    }

    let allPropagated = true;
    for (const target of revocationTargets.values()) {
      const ok = await this.dispatchSessionRevocation({
        sessionId: target.sessionId,
        userId: target.userId,
        reason: 'user_logout',
        degradedAuditAction: 'auth.logout_realtime_revocation_degraded',
        ipAddress: input.ipAddress
      });
      if (!ok) {
        allPropagated = false;
      }
    }

    if (!allPropagated) {
      return {
        loggedOut: true,
        realtimeRevocation: 'degraded_control_plane'
      };
    }

    return { loggedOut: true };
  }

  public async verifyEmail(input: {
    token: string;
    ipAddress?: string;
  }): Promise<VerifyEmailResult> {
    if (typeof input.token !== 'string' || input.token.trim().length < 16 || input.token.length > 256) {
      throw new AuthError(400, 'INVALID_VERIFICATION_TOKEN', 'Invalid or expired verification token');
    }

    const tokenHashes = this.tokenService.hashOpaqueTokenCandidates(
      input.token.trim(),
      'email_verification'
    );
    const result = await this.repository.consumeEmailVerificationToken(
      tokenHashes,
      this.now(),
      input.ipAddress
    );

    if (result.outcome === 'invalid' || result.outcome === 'already_used') {
      throw new AuthError(400, 'INVALID_VERIFICATION_TOKEN', 'Invalid or already used verification token');
    }

    if (result.outcome === 'expired') {
      throw new AuthError(400, 'VERIFICATION_TOKEN_EXPIRED', 'Verification token has expired');
    }

    if (result.outcome === 'account_inactive') {
      throw new AuthError(403, 'ACCOUNT_UNAVAILABLE', ACCOUNT_UNAVAILABLE_MESSAGE);
    }

    return {
      verified: true,
      user: toAuthenticatedUser(result.user)
    };
  }

  public async resendVerification(input: {
    email: string;
    ipAddress?: string;
  }): Promise<ResendVerificationResult> {
    const emailParsed = emailSchema.safeParse(input.email);
    if (!emailParsed.success) {
      throw new AuthError(400, 'INVALID_EMAIL', emailParsed.error.issues[0]?.message ?? 'Invalid email');
    }

    const user = await this.repository.findUserByEmail(emailParsed.data);
    if (!user || !user.email || user.accountStatus !== 'active' || user.emailVerified) {
      return {
        message: GENERIC_RESEND_MESSAGE,
        emailDelivery: this.emailService.getPublicDeliveryResult()
      };
    }

    const now = this.now();
    const rawToken = this.tokenService.generateOpaqueToken();
    const tokenHash = this.tokenService.hashOpaqueToken(rawToken, 'email_verification');
    const expiresAt = new Date(
      now.getTime() + this.config.EMAIL_VERIFICATION_TOKEN_TTL_SECONDS * 1000
    );

    await this.repository.replaceVerificationToken({
      userId: user.id,
      tokenHash,
      expiresAt,
      now,
      ipAddress: input.ipAddress
    });

    const emailDelivery = await this.emailService.sendVerificationEmail({
      userId: user.id,
      recipientEmail: user.email,
      verificationToken: rawToken,
      expiresAt
    });

    return {
      message: GENERIC_RESEND_MESSAGE,
      emailDelivery
    };
  }

  public async getCurrentUser(input: {
    userId: string;
    sessionId: string;
  }): Promise<AuthenticatedUser> {
    const active = await this.repository.isSessionActive(
      input.sessionId,
      input.userId,
      this.now()
    );
    if (!active) {
      throw new AuthError(401, 'SESSION_REVOKED', 'Session is no longer active');
    }

    const user = await this.repository.findUserById(input.userId);
    if (!user) {
      throw new AuthError(401, 'INVALID_ACCESS_TOKEN', 'Invalid access token');
    }

    if (user.accountStatus !== 'active') {
      throw new AuthError(403, 'ACCOUNT_UNAVAILABLE', ACCOUNT_UNAVAILABLE_MESSAGE);
    }

    return toAuthenticatedUser(user);
  }

  public async verifySocketAuthorization(input: {
    userId: string;
    sessionId: string;
    subscribedBotIds?: string[];
  }): Promise<SocketAuthorizationVerification> {
    const now = this.now();
    if (this.repository.verifySocketAuthorization) {
      return this.repository.verifySocketAuthorization({
        userId: input.userId,
        sessionId: input.sessionId,
        subscribedBotIds: input.subscribedBotIds,
        now
      });
    }

    const sessionActive = await this.repository.isSessionActive(input.sessionId, input.userId, now);
    if (!sessionActive) {
      return {
        sessionActive: false,
        accountStatus: null,
        user: null,
        authorizedBotIds: [],
        botOwnershipVerified: false
      };
    }

    const userRecord = await this.repository.findUserById(input.userId);
    if (!userRecord) {
      return {
        sessionActive: true,
        accountStatus: null,
        user: null,
        authorizedBotIds: [],
        botOwnershipVerified: false
      };
    }

    const user = toAuthenticatedUser(userRecord);
    return {
      sessionActive: true,
      accountStatus: user.accountStatus,
      user,
      authorizedBotIds: [],
      botOwnershipVerified: false
    };
  }
}
