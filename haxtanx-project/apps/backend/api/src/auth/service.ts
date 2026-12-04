import type { ApiConfig } from '@haxtanx/config';
import type { Logger } from '@haxtanx/logger';
import {
  emailSchema,
  PASSWORD_MAX_LENGTH,
  passwordSchema,
  type AuthenticatedUser,
  type EmailDeliveryResult
} from '@haxtanx/shared';
import type { EmailDeliveryService } from './emailService.js';
import { AuthError } from './errors.js';
import type { PasswordHasher } from './password.js';
import type { RefreshGraceStore } from './refreshGraceStore.js';
import { toAuthenticatedUser, type AuthRepository } from './repository.js';
import type { AccessTokenClaims, TokenService } from './tokens.js';

export interface AuthServiceDependencies {
  config: ApiConfig;
  logger: Logger;
  repository: AuthRepository;
  passwordHasher: PasswordHasher;
  tokenService: TokenService;
  emailService: EmailDeliveryService;
  refreshGraceStore?: RefreshGraceStore;
  now?: () => Date;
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
  'If this email address is eligible for registration, verification instructions have been prepared.';
const GENERIC_RESEND_MESSAGE =
  'If an unverified active account exists for this email address, verification instructions have been prepared.';
const GENERIC_INVALID_CREDENTIALS_MESSAGE = 'Invalid email or password';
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
  private readonly now: () => Date;

  constructor(deps: AuthServiceDependencies) {
    this.config = deps.config;
    this.logger = deps.logger;
    this.repository = deps.repository;
    this.passwordHasher = deps.passwordHasher;
    this.tokenService = deps.tokenService;
    this.emailService = deps.emailService;
    this.refreshGraceStore = deps.refreshGraceStore;
    this.now = deps.now ?? (() => new Date());
  }

  public async register(input: {
    email: string;
    password: string;
    ipAddress?: string;
  }): Promise<RegisterResult> {
    const emailParsed = emailSchema.safeParse(input.email);
    if (!emailParsed.success) {
      throw new AuthError(400, 'INVALID_EMAIL', emailParsed.error.issues[0]?.message ?? 'Invalid email');
    }

    const passwordParsed = passwordSchema.safeParse(input.password);
    if (!passwordParsed.success) {
      throw new AuthError(
        400,
        'INVALID_PASSWORD',
        passwordParsed.error.issues[0]?.message ?? 'Invalid password'
      );
    }

    const normalizedEmail = emailParsed.data;
    const existing = await this.repository.findUserByEmail(normalizedEmail);

    if (existing) {
      // Equalize Argon2id computation time and return the exact same public emailDelivery
      // shape as a newly registered account so email existence cannot be enumerated.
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
        emailDelivery: this.emailService.getPublicDeliveryResult()
      };
    }

    const passwordHash = await this.passwordHasher.hash(passwordParsed.data);
    const rawVerificationToken = this.tokenService.generateOpaqueToken();
    const verificationTokenHash = this.tokenService.hashOpaqueToken(
      rawVerificationToken,
      'email_verification'
    );
    const verificationExpiresAt = new Date(
      this.now().getTime() + this.config.EMAIL_VERIFICATION_TOKEN_TTL_SECONDS * 1000
    );

    const creation = await this.repository.createCustomerWithVerificationToken({
      email: normalizedEmail,
      passwordHash,
      verificationTokenHash,
      verificationExpiresAt,
      ipAddress: input.ipAddress
    });

    if (creation.status === 'duplicate_email') {
      return {
        message: GENERIC_REGISTER_MESSAGE,
        emailDelivery: this.emailService.getPublicDeliveryResult()
      };
    }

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

  public async login(input: {
    email: string;
    password: string;
    userAgent?: string;
    ipAddress?: string;
  }): Promise<AuthSessionTokensResult> {
    const emailParsed = emailSchema.safeParse(input.email);
    if (
      !emailParsed.success ||
      typeof input.password !== 'string' ||
      input.password.length === 0 ||
      input.password.length > PASSWORD_MAX_LENGTH
    ) {
      throw new AuthError(400, 'INVALID_LOGIN_INPUT', 'Valid email and password are required');
    }

    const normalizedEmail = emailParsed.data;
    const user = await this.repository.findUserByEmail(normalizedEmail);

    if (!user) {
      await this.passwordHasher.verifyDummy(input.password);
      await this.repository.recordAuditEvent({
        actorUserId: null,
        action: 'auth.login_failed',
        targetType: 'auth',
        metadata: { reason: 'invalid_credentials' },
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
        metadata: { reason: 'invalid_credentials' },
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

      // Grace cache entry expired, missing, or failed authentication — treat as token replay
      // and revoke the entire session family immediately.
      await this.repository.revokeSessionFamilyOnReuse({
        familyId: rotation.successorSession.familyId,
        userId: rotation.user.id,
        compromisedSessionId: rotation.previousSessionId,
        now,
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

  public async logout(input: {
    rawRefreshToken?: string;
    accessClaims?: AccessTokenClaims;
    ipAddress?: string;
  }): Promise<void> {
    let revokedByCookie = false;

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
      if (this.refreshGraceStore) {
        await Promise.all(tokenHashes.map((hash) => this.refreshGraceStore!.delete(hash)));
      }
    }

    // If the refresh cookie was missing, stale, already rotated, or invalid, fall back
    // to revoking the active session bound to the verified Bearer access token (scoped strictly
    // by both sessionId AND userId so another user's session can never be affected).
    if (!revokedByCookie && input.accessClaims) {
      await this.repository.revokeSessionById(
        input.accessClaims.sid,
        input.accessClaims.sub,
        'user_logout',
        input.ipAddress
      );
    }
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
    if (!user || user.accountStatus !== 'active' || user.emailVerified) {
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
}
