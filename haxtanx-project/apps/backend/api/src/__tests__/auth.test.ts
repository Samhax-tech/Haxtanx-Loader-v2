import crypto from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { Writable } from 'node:stream';
import { afterEach, describe, expect, it } from 'vitest';
import { validateApiConfig, type ApiConfig } from '@haxtanx/config';
import { createLogger } from '@haxtanx/logger';
import {
  SYSTEM_ROLES,
  type AuthenticatedUser,
  type EmailDeliveryResult,
  type UserAccountStatus
} from '@haxtanx/shared';
import { createApp } from '../app.js';
import type { EmailDeliveryService, SendVerificationEmailInput } from '../auth/emailService.js';
import { Argon2idPasswordHasher } from '../auth/password.js';
import {
  BoundedMemoryRateLimitStore,
  ResilientRateLimitStore,
  type RateLimitStore
} from '../auth/rateLimiter.js';
import { InMemoryRefreshGraceStore } from '../auth/refreshGraceStore.js';
import {
  sanitizeAuditMetadata,
  type AuditEventInput,
  type AuthRepository,
  type AuthSessionRecord,
  type ConsumeVerificationTokenResult,
  type CreateCustomerInput,
  type CreateCustomerResult,
  type CreateSessionInput,
  type RevokedSessionInfo,
  type RotateRefreshSessionInput,
  type RotateRefreshSessionResult,
  type UserWithRolesRecord
} from '../auth/repository.js';
import { TokenService } from '../auth/tokens.js';

const TRUSTED_ORIGIN = 'http://localhost:5173';
const TRUSTED_PANEL_ORIGIN = 'http://localhost:5174';
const UNTRUSTED_ORIGIN = 'https://evil.example.net';
const ACCESS_SECRET_V1 = 'K8mN2pQ9rS4tV7wX1yZ5aB3cD6eF0gH2jL4mN8pQ';
const ACCESS_SECRET_V2 = 'R7sT1uV5wX9yZ3aB6cD0eF4gH8jK2mN6pQ1rS5tV';
const HASH_SECRET_V1 = 'Z9yX6wV3uT0sR7qP4oN1mL8kJ5iH2gF9eD6cB3aA';
const HASH_SECRET_V2 = 'M4nB7vC0xZ3lK6jH9gF2dS5aP8oI1uY4tR7eW0qA';

function makeTestConfig(overrides: Record<string, string | undefined> = {}): ApiConfig {
  return validateApiConfig({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: 'postgresql://user:pass@localhost:5432/haxtanx',
    REDIS_URL: 'redis://localhost:6379',
    API_PORT: '4000',
    TRUST_PROXY: 'false',
    ACCESS_TOKEN_SECRET: ACCESS_SECRET_V1,
    ACCESS_TOKEN_KID: 'v1',
    TOKEN_HASH_SECRET: HASH_SECRET_V1,
    ACCESS_TOKEN_TTL: '15m',
    REFRESH_TOKEN_TTL: '14d',
    REFRESH_CONCURRENCY_GRACE_SECONDS: '10',
    EMAIL_VERIFICATION_TOKEN_TTL: '1h',
    AUTH_COOKIE_NAME: 'haxtanx_refresh',
    AUTH_COOKIE_DOMAIN: '',
    AUTH_COOKIE_SECURE: 'false',
    AUTH_COOKIE_SAME_SITE: 'lax',
    CORS_ORIGINS: `${TRUSTED_ORIGIN},${TRUSTED_PANEL_ORIGIN}`,
    AUTH_ALLOWED_ORIGINS: `${TRUSTED_ORIGIN},${TRUSTED_PANEL_ORIGIN}`,
    EMAIL_PROVIDER: 'none',
    ARGON2_MEMORY_COST: '4096',
    ARGON2_TIME_COST: '2',
    ARGON2_PARALLELISM: '1',
    ARGON2_MAX_CONCURRENCY: '4',
    ...overrides
  });
}

function makeRegisterPayload(
  overrides: Partial<{
    name: string;
    email: string;
    phoneNumber: string;
    username: string;
    password: string;
    confirmPassword: string;
  }> = {}
) {
  const password = overrides.password ?? 'StrongPassword#2026';
  return {
    name: 'Alice Example',
    email: 'alice@example.com',
    phoneNumber: '+923001234567',
    username: 'alice_dev',
    password,
    confirmPassword: overrides.confirmPassword ?? password,
    ...overrides
  };
}

const testLogger = createLogger({
  service: 'haxtanx-api-auth-unit-test',
  level: 'silent',
  environment: 'test'
});

interface TestVerificationRecord {
  id: string;
  userId: string;
  tokenHash: string;
  expiresAt: Date;
  usedAt: Date | null;
  createdAt: Date;
}

function normalizeHashList(hashes: string | string[]): string[] {
  return Array.isArray(hashes) ? hashes : [hashes];
}

/**
 * Test-only repository double used exclusively inside Vitest unit tests.
 * Production runtime always uses PostgresAuthRepository backed by Drizzle + PostgreSQL.
 */
class UnitTestAuthRepository implements AuthRepository {
  public readonly users = new Map<string, UserWithRolesRecord>();
  public readonly sessions = new Map<string, AuthSessionRecord>();
  public readonly verificationTokens = new Map<string, TestVerificationRecord>();
  public readonly auditLogs: Array<AuditEventInput & { metadata: Record<string, unknown> }> = [];

  public async findUserByEmail(normalizedEmail: string): Promise<UserWithRolesRecord | null> {
    for (const user of this.users.values()) {
      if (user.email !== null && user.email.toLowerCase() === normalizedEmail) {
        return { ...user, roles: [...user.roles] };
      }
    }
    return null;
  }

  public async findUserByUsername(normalizedUsername: string): Promise<UserWithRolesRecord | null> {
    for (const user of this.users.values()) {
      if (user.username !== null && user.username.toLowerCase() === normalizedUsername) {
        return { ...user, roles: [...user.roles] };
      }
    }
    return null;
  }

  public async findUserByPhoneNumber(
    normalizedPhoneE164: string
  ): Promise<UserWithRolesRecord | null> {
    for (const user of this.users.values()) {
      if (user.phoneNumber !== null && user.phoneNumber === normalizedPhoneE164) {
        return { ...user, roles: [...user.roles] };
      }
    }
    return null;
  }

  public async findUserByAnyIdentity(input: {
    email?: string | null;
    username: string;
    phoneNumber?: string | null;
  }): Promise<UserWithRolesRecord | null> {
    for (const user of this.users.values()) {
      const emailMatch =
        Boolean(input.email) &&
        user.email !== null &&
        user.email.toLowerCase() === input.email!.toLowerCase();
      const usernameMatch =
        user.username !== null && user.username.toLowerCase() === input.username.toLowerCase();
      const phoneMatch =
        Boolean(input.phoneNumber) &&
        user.phoneNumber !== null &&
        user.phoneNumber === input.phoneNumber;

      if (emailMatch || usernameMatch || phoneMatch) {
        return { ...user, roles: [...user.roles] };
      }
    }
    return null;
  }

  public async findUserById(userId: string): Promise<UserWithRolesRecord | null> {
    const user = this.users.get(userId);
    return user ? { ...user, roles: [...user.roles] } : null;
  }

  public seedLegacyPhase2AUser(input: { email: string; passwordHash: string }): UserWithRolesRecord {
    const now = new Date();
    const user: UserWithRolesRecord = {
      id: crypto.randomUUID(),
      name: null,
      username: null,
      email: input.email.toLowerCase(),
      phoneNumber: null,
      passwordHash: input.passwordHash,
      emailVerified: true,
      emailVerifiedAt: now,
      phoneVerified: false,
      phoneVerifiedAt: null,
      accountStatus: 'active',
      roles: [SYSTEM_ROLES.CUSTOMER],
      createdAt: now,
      updatedAt: now,
      lastLoginAt: null
    };
    this.users.set(user.id, user);
    return { ...user, roles: [...user.roles] };
  }

  public async createCustomerWithVerificationToken(
    input: CreateCustomerInput
  ): Promise<CreateCustomerResult> {
    const existing = await this.findUserByAnyIdentity({
      email: input.email ? input.email.toLowerCase() : null,
      username: input.username.toLowerCase(),
      phoneNumber: input.phoneNumber
    });
    if (existing) {
      return { status: 'duplicate_identity' };
    }

    const now = new Date();
    const user: UserWithRolesRecord = {
      id: crypto.randomUUID(),
      name: input.name,
      username: input.username,
      email: input.email,
      phoneNumber: input.phoneNumber,
      passwordHash: input.passwordHash,
      emailVerified: false,
      emailVerifiedAt: null,
      phoneVerified: false,
      phoneVerifiedAt: null,
      accountStatus: 'active',
      roles: [SYSTEM_ROLES.CUSTOMER],
      createdAt: now,
      updatedAt: now,
      lastLoginAt: null
    };
    this.users.set(user.id, user);

    if (input.email && input.verificationTokenHash && input.verificationExpiresAt) {
      this.verificationTokens.set(input.verificationTokenHash, {
        id: crypto.randomUUID(),
        userId: user.id,
        tokenHash: input.verificationTokenHash,
        expiresAt: input.verificationExpiresAt,
        usedAt: null,
        createdAt: now
      });
    }

    await this.recordAuditEvent({
      actorUserId: user.id,
      action: 'auth.user_registered',
      targetType: 'user',
      targetId: user.id,
      metadata: {
        assignedRole: SYSTEM_ROLES.CUSTOMER,
        emailProvided: Boolean(input.email),
        phoneProvided: Boolean(input.phoneNumber),
        emailVerified: false,
        phoneVerified: false
      },
      ipAddress: input.ipAddress ?? null
    });

    return { status: 'created', user: { ...user, roles: [...user.roles] } };
  }

  public async createSessionAndUpdateLastLogin(
    input: CreateSessionInput
  ): Promise<AuthSessionRecord> {
    const now = new Date();
    const session: AuthSessionRecord = {
      id: crypto.randomUUID(),
      userId: input.userId,
      familyId: crypto.randomUUID(),
      refreshTokenHash: input.refreshTokenHash,
      replacedBySessionId: null,
      expiresAt: input.expiresAt,
      revokedAt: null,
      revokedReason: null,
      createdAt: now,
      lastUsedAt: now,
      userAgent: input.userAgent ?? null,
      ipAddress: input.ipAddress ?? null,
      deviceMetadata: input.deviceMetadata ?? null
    };
    this.sessions.set(session.id, session);

    const user = this.users.get(input.userId);
    if (user) {
      user.lastLoginAt = now;
      user.updatedAt = now;
    }

    await this.recordAuditEvent({
      actorUserId: input.userId,
      action: 'auth.login_succeeded',
      targetType: 'auth_session',
      targetId: session.id,
      metadata: { familyId: session.familyId },
      ipAddress: input.ipAddress ?? null
    });

    return { ...session };
  }

  public async rotateRefreshSession(
    input: RotateRefreshSessionInput
  ): Promise<RotateRefreshSessionResult> {
    const candidateSet = new Set(input.currentTokenHashes);
    const session = [...this.sessions.values()].find((s) => candidateSet.has(s.refreshTokenHash));
    if (!session) {
      return { outcome: 'not_found' };
    }

    if (session.revokedAt !== null || session.replacedBySessionId !== null) {
      const elapsedMs =
        session.revokedAt !== null ? input.now.getTime() - session.revokedAt.getTime() : Infinity;

      const withinGraceWindow =
        input.graceWindowMs > 0 &&
        session.revokedReason === 'rotated' &&
        session.replacedBySessionId !== null &&
        elapsedMs >= 0 &&
        elapsedMs <= input.graceWindowMs;

      if (withinGraceWindow && session.replacedBySessionId) {
        const successor = this.sessions.get(session.replacedBySessionId);
        if (
          successor &&
          successor.revokedAt === null &&
          successor.replacedBySessionId === null &&
          successor.expiresAt > input.now
        ) {
          const user = await this.findUserById(session.userId);
          if (!user || user.accountStatus !== 'active') {
            for (const candidate of this.sessions.values()) {
              if (candidate.familyId === session.familyId && candidate.revokedAt === null) {
                candidate.revokedAt = input.now;
                candidate.revokedReason = 'account_inactive';
              }
            }
            return { outcome: 'account_inactive', accountStatus: user?.accountStatus };
          }
          return {
            outcome: 'grace_candidate',
            matchedTokenHash: session.refreshTokenHash,
            previousSessionId: session.id,
            user,
            successorSession: { ...successor }
          };
        }
      }

      await this.revokeSessionFamilyOnReuse({
        familyId: session.familyId,
        userId: session.userId,
        compromisedSessionId: session.id,
        now: input.now,
        ipAddress: input.ipAddress
      });
      return { outcome: 'reused', userId: session.userId, familyId: session.familyId };
    }

    if (session.expiresAt <= input.now) {
      session.revokedAt = input.now;
      session.revokedReason = 'expired';
      return { outcome: 'expired' };
    }

    const user = await this.findUserById(session.userId);
    if (!user || user.accountStatus !== 'active') {
      for (const candidate of this.sessions.values()) {
        if (candidate.familyId === session.familyId && candidate.revokedAt === null) {
          candidate.revokedAt = input.now;
          candidate.revokedReason = 'account_inactive';
        }
      }
      return { outcome: 'account_inactive', accountStatus: user?.accountStatus };
    }

    const nextSession: AuthSessionRecord = {
      id: crypto.randomUUID(),
      userId: user.id,
      familyId: session.familyId,
      refreshTokenHash: input.nextTokenHash,
      replacedBySessionId: null,
      expiresAt: input.nextExpiresAt,
      revokedAt: null,
      revokedReason: null,
      createdAt: input.now,
      lastUsedAt: input.now,
      userAgent: input.userAgent ?? session.userAgent,
      ipAddress: input.ipAddress ?? session.ipAddress,
      deviceMetadata: input.deviceMetadata ?? session.deviceMetadata
    };

    this.sessions.set(nextSession.id, nextSession);
    session.revokedAt = input.now;
    session.revokedReason = 'rotated';
    session.replacedBySessionId = nextSession.id;
    session.lastUsedAt = input.now;

    await this.recordAuditEvent({
      actorUserId: user.id,
      action: 'auth.token_refreshed',
      targetType: 'auth_session',
      targetId: nextSession.id,
      metadata: { previousSessionId: session.id, familyId: session.familyId },
      ipAddress: input.ipAddress ?? null
    });

    if (input.onRotated) {
      await input.onRotated({
        previousTokenHash: session.refreshTokenHash,
        successorSession: { ...nextSession }
      });
    }

    return { outcome: 'rotated', user, session: { ...nextSession } };
  }

  public async revokeSessionFamilyOnReuse(input: {
    familyId: string;
    userId: string;
    compromisedSessionId: string;
    now: Date;
    ipAddress?: string;
  }): Promise<void> {
    for (const candidate of this.sessions.values()) {
      if (candidate.familyId === input.familyId && candidate.revokedAt === null) {
        candidate.revokedAt = input.now;
        candidate.revokedReason = 'refresh_token_reuse_detected';
      }
    }
    await this.recordAuditEvent({
      actorUserId: input.userId,
      action: 'auth.refresh_token_reuse_detected',
      targetType: 'auth_session_family',
      targetId: input.familyId,
      metadata: { compromisedSessionId: input.compromisedSessionId, familyId: input.familyId },
      ipAddress: input.ipAddress ?? null
    });
  }

  public async revokeSessionByRefreshTokenHash(
    tokenHashes: string | string[],
    reason: string,
    ipAddress?: string
  ): Promise<RevokedSessionInfo | null> {
    const candidateSet = new Set(normalizeHashList(tokenHashes));
    const matched = [...this.sessions.values()].find((s) => candidateSet.has(s.refreshTokenHash));
    if (!matched) {
      return null;
    }

    let target: AuthSessionRecord | undefined = matched;
    let hops = 0;
    while (
      target &&
      target.revokedAt !== null &&
      target.revokedReason === 'rotated' &&
      target.replacedBySessionId !== null &&
      hops < 10
    ) {
      hops += 1;
      const successor = this.sessions.get(target.replacedBySessionId);
      target = successor && successor.familyId === matched.familyId ? successor : undefined;
    }

    if (!target || target.revokedAt !== null) {
      return null;
    }
    target.revokedAt = new Date();
    target.revokedReason = reason;
    await this.recordAuditEvent({
      actorUserId: target.userId,
      action: 'auth.logout',
      targetType: 'auth_session',
      targetId: target.id,
      metadata: { familyId: target.familyId, reason },
      ipAddress: ipAddress ?? null
    });
    return {
      sessionId: target.id,
      userId: target.userId,
      familyId: target.familyId
    };
  }

  public async revokeSessionById(
    sessionId: string,
    userId: string,
    reason: string,
    ipAddress?: string
  ): Promise<RevokedSessionInfo | null> {
    const session = this.sessions.get(sessionId);
    if (!session || session.userId !== userId || session.revokedAt !== null) {
      return null;
    }
    session.revokedAt = new Date();
    session.revokedReason = reason;
    await this.recordAuditEvent({
      actorUserId: userId,
      action: 'auth.logout',
      targetType: 'auth_session',
      targetId: session.id,
      metadata: { familyId: session.familyId, reason },
      ipAddress: ipAddress ?? null
    });
    return {
      sessionId: session.id,
      userId: session.userId,
      familyId: session.familyId
    };
  }

  public async isSessionActive(sessionId: string, userId: string, now: Date): Promise<boolean> {
    const session = this.sessions.get(sessionId);
    return Boolean(
      session &&
        session.userId === userId &&
        session.revokedAt === null &&
        session.expiresAt > now
    );
  }

  public async consumeEmailVerificationToken(
    tokenHashes: string | string[],
    now: Date,
    ipAddress?: string
  ): Promise<ConsumeVerificationTokenResult> {
    const candidates = normalizeHashList(tokenHashes);
    const record = candidates
      .map((hash) => this.verificationTokens.get(hash))
      .find((entry) => entry !== undefined);
    if (!record) return { outcome: 'invalid' };
    if (record.usedAt !== null) return { outcome: 'already_used' };
    if (record.expiresAt <= now) return { outcome: 'expired' };

    const user = this.users.get(record.userId);
    if (!user || user.accountStatus !== 'active') {
      return { outcome: 'account_inactive' };
    }

    for (const candidate of this.verificationTokens.values()) {
      if (candidate.userId === user.id && candidate.usedAt === null) {
        candidate.usedAt = now;
      }
    }

    user.emailVerified = true;
    user.emailVerifiedAt = user.emailVerifiedAt ?? now;
    user.updatedAt = now;

    await this.recordAuditEvent({
      actorUserId: user.id,
      action: 'auth.email_verified',
      targetType: 'user',
      targetId: user.id,
      metadata: { verificationTokenId: record.id },
      ipAddress: ipAddress ?? null
    });

    return { outcome: 'verified', user: { ...user, roles: [...user.roles] } };
  }

  public async replaceVerificationToken(input: {
    userId: string;
    tokenHash: string;
    expiresAt: Date;
    now: Date;
    ipAddress?: string;
  }): Promise<void> {
    for (const candidate of this.verificationTokens.values()) {
      if (candidate.userId === input.userId && candidate.usedAt === null) {
        candidate.usedAt = input.now;
      }
    }
    this.verificationTokens.set(input.tokenHash, {
      id: crypto.randomUUID(),
      userId: input.userId,
      tokenHash: input.tokenHash,
      expiresAt: input.expiresAt,
      usedAt: null,
      createdAt: input.now
    });
    await this.recordAuditEvent({
      actorUserId: input.userId,
      action: 'auth.verification_requested',
      targetType: 'user',
      targetId: input.userId,
      metadata: { expiresAt: input.expiresAt.toISOString() },
      ipAddress: input.ipAddress ?? null
    });
  }

  public async recordAuditEvent(event: AuditEventInput): Promise<void> {
    this.auditLogs.push({
      ...event,
      metadata: sanitizeAuditMetadata(event.metadata)
    });
  }

  public setUserAccountStatus(email: string, status: UserAccountStatus): void {
    for (const user of this.users.values()) {
      if (user.email !== null && user.email === email.toLowerCase()) {
        user.accountStatus = status;
      }
    }
  }
}

class CapturingEmailService implements EmailDeliveryService {
  public readonly captured: SendVerificationEmailInput[] = [];
  private readonly publicResult: EmailDeliveryResult;

  constructor(publicResult?: EmailDeliveryResult) {
    this.publicResult = publicResult ?? {
      status: 'unavailable',
      provider: 'none',
      message: 'Email delivery is not configured yet. No verification email was sent.'
    };
  }

  public getPublicDeliveryResult(): EmailDeliveryResult {
    return { ...this.publicResult };
  }

  public async sendVerificationEmail(
    input: SendVerificationEmailInput
  ): Promise<EmailDeliveryResult> {
    this.captured.push(input);
    return this.getPublicDeliveryResult();
  }
}

function extractCookiePair(setCookieHeader: string | null, name: string): string {
  if (!setCookieHeader) return '';
  const match = new RegExp(`${name}=([^;]+)`).exec(setCookieHeader);
  return match ? `${name}=${match[1]}` : '';
}

function extractCookieValue(setCookieHeader: string | null, name: string): string {
  if (!setCookieHeader) return '';
  const match = new RegExp(`${name}=([^;]+)`).exec(setCookieHeader);
  return match?.[1] ?? '';
}

const activeServers: http.Server[] = [];

async function startServer(options?: {
  config?: ApiConfig;
  repo?: UnitTestAuthRepository;
  emailService?: EmailDeliveryService;
  rateLimitStore?: RateLimitStore;
  refreshGraceStore?: InMemoryRefreshGraceStore;
  now?: () => Date;
}) {
  const config = options?.config ?? makeTestConfig();
  const repo = options?.repo ?? new UnitTestAuthRepository();
  const emailService = options?.emailService ?? new CapturingEmailService();
  const tokenService = new TokenService({
    accessTokenSecret: config.ACCESS_TOKEN_SECRET,
    accessTokenSecretPrevious: config.ACCESS_TOKEN_SECRET_PREVIOUS,
    accessTokenKid: config.ACCESS_TOKEN_KID,
    tokenHashSecret: config.TOKEN_HASH_SECRET,
    tokenHashSecretPrevious: config.TOKEN_HASH_SECRET_PREVIOUS,
    accessTokenTtlSeconds: config.ACCESS_TOKEN_TTL_SECONDS
  });
  const refreshGraceStore =
    options?.refreshGraceStore ??
    new InMemoryRefreshGraceStore({
      cipher: tokenService.createRefreshGraceCipher(),
      now: options?.now
    });

  const app = createApp({
    config,
    logger: testLogger,
    checkDatabase: async () => ({ status: 'up', latencyMs: 1 }),
    checkRedis: async () => ({ status: 'up', latencyMs: 1 }),
    authRepository: repo,
    emailService,
    rateLimitStore: options?.rateLimitStore,
    refreshGraceStore,
    now: options?.now
  });

  let serverInstance!: http.Server;
  const baseUrl = await new Promise<string>((resolve) => {
    serverInstance = app.listen(0, '127.0.0.1', () => {
      const address = serverInstance.address() as AddressInfo;
      resolve(`http://127.0.0.1:${address.port}`);
    });
  });
  activeServers.push(serverInstance);

  return { baseUrl, repo, emailService, refreshGraceStore, tokenService };
}

afterEach(async () => {
  while (activeServers.length > 0) {
    const server = activeServers.pop()!;
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

describe('/api/v2/auth Phase 2A & 2A.1 endpoints (unit tests with repository double)', () => {
  it('validates registration fields (name, username, email, phone, password, confirmPassword), normalizes identities, and suppresses duplicates uniformly', async () => {
    const { baseUrl, repo, emailService } = await startServer({
      config: makeTestConfig({
        AUTH_RATE_LIMIT_REGISTER_IP_MAX: '50',
        AUTH_RATE_LIMIT_REGISTER_IP_IDENTIFIER_MAX: '20',
        AUTH_RATE_LIMIT_REGISTER_EMAIL_MAX: '20'
      })
    });

    const invalidCases: Array<{
      label: string;
      body: Record<string, unknown>;
      expectedCode?: string;
    }> = [
      {
        label: 'missing name',
        body: { ...makeRegisterPayload(), name: '' }
      },
      {
        label: 'missing username',
        body: { ...makeRegisterPayload(), username: '' }
      },
      {
        label: 'username starting with digit',
        body: { ...makeRegisterPayload(), username: '9alice' }
      },
      {
        label: 'username containing @',
        body: { ...makeRegisterPayload(), username: 'alice@dev' }
      },
      {
        label: 'username with consecutive punctuation',
        body: { ...makeRegisterPayload(), username: 'alice__dev' }
      },
      {
        label: 'invalid email',
        body: { ...makeRegisterPayload(), email: 'not-an-email' }
      },
      {
        label: 'local phone without country code',
        body: { ...makeRegisterPayload(), phoneNumber: '03001234567' }
      },
      {
        label: 'invalid phone with letters',
        body: { ...makeRegisterPayload(), phoneNumber: '+92abc12345' }
      },
      {
        label: 'password mismatch',
        body: makeRegisterPayload({
          password: 'StrongPassword#2026',
          confirmPassword: 'DifferentPassword#2026'
        }),
        expectedCode: 'PASSWORD_MISMATCH'
      },
      {
        label: 'weak password',
        body: makeRegisterPayload({ password: 'short', confirmPassword: 'short' })
      },
      {
        label: 'oversized password > 128 chars',
        body: makeRegisterPayload({
          password: `Aa1!${'x'.repeat(126)}`,
          confirmPassword: `Aa1!${'x'.repeat(126)}`
        })
      }
    ];

    for (const testCase of invalidCases) {
      const res = await fetch(`${baseUrl}/api/v2/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
        body: JSON.stringify(testCase.body)
      });
      expect(res.status, testCase.label).toBe(400);
      if (testCase.expectedCode) {
        const parsed = (await res.json()) as { error: { code: string } };
        expect(parsed.error.code, testCase.label).toBe(testCase.expectedCode);
      }
    }

    expect(repo.users.size).toBe(0);

    // Valid registration with mixed case & formatted phone number
    const secretPassword = 'StrongPassword#2026';
    const firstReg = await fetch(`${baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({
        name: '  Alice   Example  ',
        email: '  Alice@Example.COM ',
        phoneNumber: '+92 (300) 123-4567',
        username: '  Alice_Dev ',
        password: secretPassword,
        confirmPassword: secretPassword
      })
    });
    expect(firstReg.status).toBe(202);
    const firstBodyText = await firstReg.text();
    const firstBody = JSON.parse(firstBodyText) as {
      success: boolean;
      data: { message: string; emailDelivery: EmailDeliveryResult };
    };
    expect(firstBody.success).toBe(true);
    expect(firstBody.data.emailDelivery.status).toBe('unavailable');

    expect(repo.users.size).toBe(1);
    const createdUser = [...repo.users.values()][0]!;
    expect(createdUser.name).toBe('Alice Example');
    expect(createdUser.email).toBe('alice@example.com');
    expect(createdUser.username).toBe('alice_dev');
    expect(createdUser.phoneNumber).toBe('+923001234567');
    expect(createdUser.emailVerified).toBe(false);
    expect(createdUser.emailVerifiedAt).toBeNull();
    expect(createdUser.phoneVerified).toBe(false);
    expect(createdUser.phoneVerifiedAt).toBeNull();
    expect(createdUser.passwordHash.startsWith('$argon2id$')).toBe(true);
    expect(createdUser.roles).toEqual([SYSTEM_ROLES.CUSTOMER]);
    expect(createdUser.roles).not.toContain(SYSTEM_ROLES.FULL_OWNER);
    expect('confirmPassword' in (createdUser as unknown as Record<string, unknown>)).toBe(false);

    const captured = (emailService as CapturingEmailService).captured;
    expect(captured).toHaveLength(1);
    const rawVerificationToken = captured[0]!.verificationToken;
    expect(firstBodyText).not.toContain(rawVerificationToken);
    expect(firstBodyText).not.toContain(createdUser.passwordHash);
    expect(firstBodyText).not.toContain(secretPassword);
    expect(repo.verificationTokens.has(rawVerificationToken)).toBe(false);
    expect(JSON.stringify(repo.auditLogs)).not.toContain(secretPassword);
    expect(JSON.stringify(repo.auditLogs)).not.toContain('confirmPassword');

    // Duplicate email, duplicate username (different case), and duplicate phone (00-prefix formatted)
    // MUST all return the exact same 202 response without creating additional accounts
    const duplicatePayloads = [
      makeRegisterPayload({
        email: 'ALICE@example.com',
        username: 'brand_new_user_1',
        phoneNumber: '+923009990001'
      }),
      makeRegisterPayload({
        email: 'unique1@example.com',
        username: 'ALICE_DEV',
        phoneNumber: '+923009990002'
      }),
      makeRegisterPayload({
        email: 'unique2@example.com',
        username: 'brand_new_user_2',
        phoneNumber: '0092 300 123 4567'
      })
    ];

    for (const payload of duplicatePayloads) {
      const dupRes = await fetch(`${baseUrl}/api/v2/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
        body: JSON.stringify(payload)
      });
      expect(dupRes.status).toBe(202);
      expect(await dupRes.json()).toEqual(firstBody);
    }

    expect(repo.users.size).toBe(1);
    expect(captured).toHaveLength(1);
  });

  it('supports email-only, phone-only, and both-contact registration, rejects missing both or invalid supplied fields, skips verification tokens for phone-only accounts, and allows phone-only login', async () => {
    const sentEmailService = new CapturingEmailService({
      status: 'sent',
      provider: 'resend',
      message: 'Verification email dispatched.'
    });

    const { baseUrl, repo } = await startServer({
      emailService: sentEmailService,
      config: makeTestConfig({
        AUTH_RATE_LIMIT_REGISTER_IP_MAX: '60',
        AUTH_RATE_LIMIT_REGISTER_IP_IDENTIFIER_MAX: '20',
        AUTH_RATE_LIMIT_REGISTER_EMAIL_MAX: '20',
        AUTH_RATE_LIMIT_LOGIN_IP_MAX: '60',
        AUTH_RATE_LIMIT_LOGIN_IP_IDENTIFIER_MAX: '20'
      })
    });

    // 1. Missing both email and phoneNumber (omitted, null, whitespace) MUST be rejected
    const missingBothPayloads = [
      {
        name: 'No Contact',
        username: 'nocontact_1',
        password: 'StrongPassword#2026',
        confirmPassword: 'StrongPassword#2026'
      },
      {
        name: 'No Contact Null',
        username: 'nocontact_2',
        email: null,
        phoneNumber: null,
        password: 'StrongPassword#2026',
        confirmPassword: 'StrongPassword#2026'
      },
      {
        name: 'No Contact Blank',
        username: 'nocontact_3',
        email: '   ',
        phoneNumber: '   ',
        password: 'StrongPassword#2026',
        confirmPassword: 'StrongPassword#2026'
      }
    ];

    for (const payload of missingBothPayloads) {
      const res = await fetch(`${baseUrl}/api/v2/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
        body: JSON.stringify(payload)
      });
      expect(res.status).toBe(400);
      expect(((await res.json()) as { error: { code: string } }).error.code).toBe(
        'MISSING_CONTACT_METHOD'
      );
    }

    // 2. Invalid email supplied (even alongside a valid phone) MUST be rejected, never silently ignored
    const invalidEmailWithValidPhone = await fetch(`${baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({
        name: 'Bad Email User',
        username: 'bad_email_user',
        email: 'not-valid-email',
        phoneNumber: '+923001234999',
        password: 'StrongPassword#2026',
        confirmPassword: 'StrongPassword#2026'
      })
    });
    expect(invalidEmailWithValidPhone.status).toBe(400);
    expect(((await invalidEmailWithValidPhone.json()) as { error: { code: string } }).error.code).toBe(
      'INVALID_EMAIL'
    );

    // 3. Invalid phone supplied (even alongside a valid email) MUST be rejected, never silently ignored
    const invalidPhoneWithValidEmail = await fetch(`${baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({
        name: 'Bad Phone User',
        username: 'bad_phone_user',
        email: 'valid@example.com',
        phoneNumber: '03001234567',
        password: 'StrongPassword#2026',
        confirmPassword: 'StrongPassword#2026'
      })
    });
    expect(invalidPhoneWithValidEmail.status).toBe(400);
    expect(((await invalidPhoneWithValidEmail.json()) as { error: { code: string } }).error.code).toBe(
      'INVALID_PHONE_NUMBER'
    );

    expect(repo.users.size).toBe(0);
    expect(sentEmailService.captured).toHaveLength(0);

    // 4. Registration with EMAIL ONLY (no phoneNumber)
    const emailOnlyReg = await fetch(`${baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({
        name: 'Email Only User',
        username: 'email_only_user',
        email: '  EmailOnly@Example.COM ',
        password: 'EmailOnlyPassword#2026',
        confirmPassword: 'EmailOnlyPassword#2026'
      })
    });
    expect(emailOnlyReg.status).toBe(202);
    const emailOnlyBody = (await emailOnlyReg.json()) as {
      data: { message: string; emailDelivery: EmailDeliveryResult };
    };
    expect(emailOnlyBody.data.emailDelivery.status).toBe('sent');
    expect(sentEmailService.captured).toHaveLength(1);
    expect(repo.verificationTokens.size).toBe(1);

    const emailOnlyRecord = await repo.findUserByUsername('email_only_user');
    expect(emailOnlyRecord).not.toBeNull();
    expect(emailOnlyRecord!.email).toBe('emailonly@example.com');
    expect(emailOnlyRecord!.phoneNumber).toBeNull();
    expect(emailOnlyRecord!.emailVerified).toBe(false);
    expect(emailOnlyRecord!.phoneVerified).toBe(false);

    // 5. Registration with PHONE ONLY (no email) -> NO email token, NO email sent, emailDelivery = not_applicable
    const phoneOnlyReg = await fetch(`${baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({
        name: 'Phone Only User',
        username: 'phone_only_user',
        phoneNumber: '+92 (321) 555-0199',
        password: 'PhoneOnlyPassword#2026',
        confirmPassword: 'PhoneOnlyPassword#2026'
      })
    });
    expect(phoneOnlyReg.status).toBe(202);
    const phoneOnlyBody = (await phoneOnlyReg.json()) as {
      data: { message: string; emailDelivery: EmailDeliveryResult };
    };
    expect(phoneOnlyBody.data.emailDelivery.status).toBe('not_applicable');
    expect(sentEmailService.captured).toHaveLength(1); // unchanged — no email sent!
    expect(repo.verificationTokens.size).toBe(1); // unchanged — no verification token created!

    const phoneOnlyRecord = await repo.findUserByPhoneNumber('+923215550199');
    expect(phoneOnlyRecord).not.toBeNull();
    expect(phoneOnlyRecord!.email).toBeNull();
    expect(phoneOnlyRecord!.phoneNumber).toBe('+923215550199');
    expect(phoneOnlyRecord!.emailVerified).toBe(false);
    expect(phoneOnlyRecord!.emailVerifiedAt).toBeNull();
    expect(phoneOnlyRecord!.phoneVerified).toBe(false);
    expect(phoneOnlyRecord!.phoneVerifiedAt).toBeNull();

    // Second phone-only user also stores email = null cleanly (multiple NULL emails allowed!)
    const phoneOnlySecond = await fetch(`${baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({
        name: 'Second Phone User',
        username: 'phone_only_two',
        phoneNumber: '+14155550198',
        password: 'PhoneTwoPassword#2026',
        confirmPassword: 'PhoneTwoPassword#2026'
      })
    });
    expect(phoneOnlySecond.status).toBe(202);
    expect(repo.users.size).toBe(3);

    // 6. Duplicate phone-only registration (duplicate phone OR duplicate username) returns IDENTICAL 202 response
    const dupPhoneOnlyByPhone = await fetch(`${baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({
        name: 'Another Person',
        username: 'fresh_username_99',
        phoneNumber: '0092 321 555 0199',
        password: 'AnotherPassword#2026',
        confirmPassword: 'AnotherPassword#2026'
      })
    });
    expect(dupPhoneOnlyByPhone.status).toBe(202);
    expect(await dupPhoneOnlyByPhone.json()).toEqual(phoneOnlyBody);

    const dupPhoneOnlyByUsername = await fetch(`${baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({
        name: 'Another Person',
        username: 'PHONE_ONLY_USER',
        phoneNumber: '+14155550177',
        password: 'AnotherPassword#2026',
        confirmPassword: 'AnotherPassword#2026'
      })
    });
    expect(dupPhoneOnlyByUsername.status).toBe(202);
    expect(await dupPhoneOnlyByUsername.json()).toEqual(phoneOnlyBody);

    // Duplicate email-only registration returns IDENTICAL 202 response (status: 'sent') without leaking existence
    const dupEmailOnly = await fetch(`${baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({
        name: 'Duplicate Email',
        username: 'brand_new_email_user',
        email: 'emailonly@example.com',
        password: 'AnotherPassword#2026',
        confirmPassword: 'AnotherPassword#2026'
      })
    });
    expect(dupEmailOnly.status).toBe(202);
    expect(await dupEmailOnly.json()).toEqual(emailOnlyBody);
    expect(repo.users.size).toBe(3);
    expect(sentEmailService.captured).toHaveLength(1);
    expect(repo.verificationTokens.size).toBe(1);

    // 7. Phone-only user logs in cleanly with phone + password and username + password without phone verification
    const phoneLogin = await fetch(`${baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({
        identifier: '0092-321-555-0199',
        password: 'PhoneOnlyPassword#2026'
      })
    });
    expect(phoneLogin.status).toBe(200);
    const phoneLoginData = (await phoneLogin.json()) as {
      data: { accessToken: string; user: AuthenticatedUser };
    };
    expect(phoneLoginData.data.user.email).toBeNull();
    expect(phoneLoginData.data.user.emailVerified).toBe(false);
    expect(phoneLoginData.data.user.phoneNumber).toBe('+923215550199');
    expect(phoneLoginData.data.user.phoneVerified).toBe(false);

    const phoneMe = await fetch(`${baseUrl}/api/v2/auth/me`, {
      headers: { Authorization: `Bearer ${phoneLoginData.data.accessToken}` }
    });
    expect(phoneMe.status).toBe(200);
    const phoneMeUser = ((await phoneMe.json()) as { data: { user: AuthenticatedUser } }).data.user;
    expect(phoneMeUser.email).toBeNull();
    expect(phoneMeUser.phoneNumber).toBe('+923215550199');

    const phoneUsernameLogin = await fetch(`${baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({
        identifier: 'PHONE_ONLY_USER',
        password: 'PhoneOnlyPassword#2026'
      })
    });
    expect(phoneUsernameLogin.status).toBe(200);

    // 8. Email-only user logs in cleanly with email + password and retains full email verification flow
    const emailOnlyLogin = await fetch(`${baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({
        identifier: 'emailonly@example.com',
        password: 'EmailOnlyPassword#2026'
      })
    });
    expect(emailOnlyLogin.status).toBe(200);
    const emailOnlyLoginData = (await emailOnlyLogin.json()) as {
      data: { user: AuthenticatedUser };
    };
    expect(emailOnlyLoginData.data.user.email).toBe('emailonly@example.com');
    expect(emailOnlyLoginData.data.user.phoneNumber).toBeNull();

    const emailToken = sentEmailService.captured[0]!.verificationToken;
    const verifyRes = await fetch(`${baseUrl}/api/v2/auth/verify-email`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ token: emailToken })
    });
    expect(verifyRes.status).toBe(200);
    expect(
      ((await verifyRes.json()) as { data: { user: AuthenticatedUser } }).data.user.emailVerified
    ).toBe(true);

    // 9. Resend-verification never creates tokens for phone-only accounts and stays generic
    const resendForUnknown = await fetch(`${baseUrl}/api/v2/auth/resend-verification`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ email: 'notregistered@example.com' })
    });
    expect(resendForUnknown.status).toBe(202);
    expect(sentEmailService.captured).toHaveLength(1);
    expect(repo.verificationTokens.size).toBe(1);
  });

  it('redacts confirmPassword in structured logs and audit metadata', () => {
    const chunks: string[] = [];
    const destination = new Writable({
      write(chunk, _encoding, callback) {
        chunks.push(chunk.toString());
        callback();
      }
    });
    const logger = createLogger({
      service: 'redaction-test',
      level: 'info',
      environment: 'production',
      destination
    });
    logger.info(
      {
        password: 'SuperSecretPassword#1',
        confirmPassword: 'SuperSecretPassword#1',
        body: { confirmPassword: 'NestedConfirmSecret#2' }
      },
      'registration audit check'
    );
    const output = chunks.join('');
    expect(output).not.toContain('SuperSecretPassword#1');
    expect(output).not.toContain('NestedConfirmSecret#2');
    expect(output).toContain('[REDACTED]');

    const sanitized = sanitizeAuditMetadata({
      confirmPassword: 'NeverStoreThisPassword',
      safeField: 'allowed'
    });
    expect(sanitized).toEqual({ safeField: 'allowed' });
  });

  it('prevents email account enumeration on /register and /resend-verification when a real email provider returns status=sent (Fix 2)', async () => {
    const sentEmailService = new CapturingEmailService({
      status: 'sent',
      provider: 'resend',
      message: 'Verification email dispatched.'
    });

    const { baseUrl } = await startServer({ emailService: sentEmailService });

    const newReg = await fetch(`${baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify(
        makeRegisterPayload({
          email: 'realuser@example.com',
          username: 'real_user',
          phoneNumber: '+14155550101'
        })
      )
    });
    const dupReg = await fetch(`${baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify(
        makeRegisterPayload({
          email: 'realuser@example.com',
          username: 'other_user',
          phoneNumber: '+14155550102'
        })
      )
    });

    expect(newReg.status).toBe(202);
    expect(dupReg.status).toBe(202);
    const newRegBody = await newReg.json();
    const dupRegBody = await dupReg.json();
    expect(newRegBody).toEqual(dupRegBody);
    expect(
      (newRegBody as { data: { emailDelivery: { status: string } } }).data.emailDelivery.status
    ).toBe('sent');

    const resendExisting = await fetch(`${baseUrl}/api/v2/auth/resend-verification`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ email: 'realuser@example.com' })
    });
    const resendUnknown = await fetch(`${baseUrl}/api/v2/auth/resend-verification`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ email: 'nonexistent@example.com' })
    });

    expect(resendExisting.status).toBe(202);
    expect(resendUnknown.status).toBe(202);
    expect(await resendExisting.json()).toEqual(await resendUnknown.json());

    const latestToken =
      sentEmailService.captured[sentEmailService.captured.length - 1]!.verificationToken;
    const verifyRes = await fetch(`${baseUrl}/api/v2/auth/verify-email`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ token: latestToken })
    });
    expect(verifyRes.status).toBe(200);

    const resendVerified = await fetch(`${baseUrl}/api/v2/auth/resend-verification`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ email: 'realuser@example.com' })
    });
    expect(resendVerified.status).toBe(202);
    expect(
      ((await resendVerified.json()) as { data: { emailDelivery: { status: string } } }).data
        .emailDelivery.status
    ).toBe('sent');
  });

  it('supports login by email, username, or normalized E.164 phone number, allows unverified phone, handles legacy users, and returns generic 401 on any bad credential', async () => {
    const { baseUrl, repo } = await startServer({
      config: makeTestConfig({
        AUTH_RATE_LIMIT_LOGIN_IP_MAX: '50',
        AUTH_RATE_LIMIT_LOGIN_IP_IDENTIFIER_MAX: '20'
      })
    });

    await fetch(`${baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify(
        makeRegisterPayload({
          name: 'Bob Builder',
          email: 'bob@example.com',
          username: 'bob_builder',
          phoneNumber: '+923001112233',
          password: 'BobPassword#2026',
          confirmPassword: 'BobPassword#2026'
        })
      )
    });

    // Login by email (mixed case), username (uppercase), and phone (formatted + 00-prefix)
    const validIdentifiers = [
      '  BOB@EXAMPLE.COM ',
      'BOB_BUILDER',
      '+92 (300) 111-2233',
      '0092 300 111 2233'
    ];

    for (const identifier of validIdentifiers) {
      const loginRes = await fetch(`${baseUrl}/api/v2/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
        body: JSON.stringify({ identifier, password: 'BobPassword#2026' })
      });
      expect(loginRes.status, `login with ${identifier}`).toBe(200);
      const body = (await loginRes.json()) as {
        data: { accessToken: string; user: AuthenticatedUser };
      };
      expect(body.data.user.name).toBe('Bob Builder');
      expect(body.data.user.username).toBe('bob_builder');
      expect(body.data.user.email).toBe('bob@example.com');
      expect(body.data.user.phoneNumber).toBe('+923001112233');
      // Phone verification is NOT required for login
      expect(body.data.user.phoneVerified).toBe(false);
      expect(body.data.user.phoneVerifiedAt).toBeNull();
    }

    // All invalid / unknown identifier attempts MUST return the exact same generic 401 error
    const badAttempts = [
      { identifier: 'nobody@example.com', password: 'BobPassword#2026' },
      { identifier: 'nonexistent_user', password: 'BobPassword#2026' },
      { identifier: '+923009998877', password: 'BobPassword#2026' },
      { identifier: '03001112233', password: 'BobPassword#2026' },
      { identifier: 'bob@example.com', password: 'WrongPassword#2026' },
      { identifier: 'bob_builder', password: 'WrongPassword#2026' },
      { identifier: '+923001112233', password: 'WrongPassword#2026' }
    ];

    let baselineError: unknown = null;
    for (const attempt of badAttempts) {
      const res = await fetch(`${baseUrl}/api/v2/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
        body: JSON.stringify(attempt)
      });
      expect(res.status, `bad login ${attempt.identifier}`).toBe(401);
      const parsed = (await res.json()) as { error: { code: string; message: string } };
      expect(parsed.error.code).toBe('INVALID_CREDENTIALS');
      expect(parsed.error.message).toBe('Invalid credentials');
      if (baselineError === null) {
        baselineError = parsed.error;
      } else {
        expect(parsed.error).toEqual(baselineError);
      }
    }

    // Login with oversized 2000-character User-Agent -> clamped to 512 chars (Fix 10)
    const hugeUa = 'Mozilla/5.0 ' + 'X'.repeat(2000);
    const okLogin = await fetch(`${baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: TRUSTED_ORIGIN,
        'User-Agent': hugeUa
      },
      body: JSON.stringify({ identifier: 'bob_builder', password: 'BobPassword#2026' })
    });
    expect(okLogin.status).toBe(200);
    const sessions = [...repo.sessions.values()];
    const latestSession = sessions[sessions.length - 1]!;
    expect(latestSession.userAgent).toBeDefined();
    expect(latestSession.userAgent!.length).toBe(512);

    // Pre-Phase-2A.1 legacy user (nullable name, username, phoneNumber) still logs in seamlessly
    const passwordHasher = new Argon2idPasswordHasher({
      memoryCost: 4096,
      timeCost: 2,
      parallelism: 1,
      maxConcurrency: 2
    });
    const legacyHash = await passwordHasher.hash('LegacyPassword#2026');
    repo.seedLegacyPhase2AUser({ email: 'legacy@example.com', passwordHash: legacyHash });

    const legacyLogin = await fetch(`${baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ identifier: 'legacy@example.com', password: 'LegacyPassword#2026' })
    });
    expect(legacyLogin.status).toBe(200);
    const legacyPayload = (await legacyLogin.json()) as {
      data: { accessToken: string; user: AuthenticatedUser };
    };
    expect(legacyPayload.data.user.name).toBeNull();
    expect(legacyPayload.data.user.username).toBeNull();
    expect(legacyPayload.data.user.phoneNumber).toBeNull();
    expect(legacyPayload.data.user.phoneVerified).toBe(false);

    const legacyMe = await fetch(`${baseUrl}/api/v2/auth/me`, {
      headers: { Authorization: `Bearer ${legacyPayload.data.accessToken}` }
    });
    expect(legacyMe.status).toBe(200);

    // Suspended and disabled accounts remain blocked regardless of identifier type
    repo.setUserAccountStatus('bob@example.com', 'suspended');
    const suspendedRes = await fetch(`${baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ identifier: 'bob_builder', password: 'BobPassword#2026' })
    });
    expect(suspendedRes.status).toBe(403);

    repo.setUserAccountStatus('bob@example.com', 'disabled');
    const disabledRes = await fetch(`${baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ identifier: '+923001112233', password: 'BobPassword#2026' })
    });
    expect(disabledRes.status).toBe(403);
  });

  it('supports simultaneous multi-subdomain refresh within encrypted grace window while still revoking family on post-grace or ancestor replay (Fixes 3 & 4)', async () => {
    let currentTime = new Date('2026-12-04T12:00:00.000Z');
    const { baseUrl, repo, refreshGraceStore, tokenService } = await startServer({
      now: () => new Date(currentTime.getTime())
    });

    await fetch(`${baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify(
        makeRegisterPayload({
          email: 'carol@example.com',
          username: 'carol_dev',
          phoneNumber: '+14155550111',
          password: 'CarolPassword#2026',
          confirmPassword: 'CarolPassword#2026'
        })
      )
    });

    const loginRes = await fetch(`${baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ identifier: 'carol@example.com', password: 'CarolPassword#2026' })
    });
    expect(loginRes.status).toBe(200);

    // Fix 4: Host-only cookie by default (no Domain= attribute)
    const setCookie1 = loginRes.headers.get('set-cookie');
    expect(setCookie1).toContain('HttpOnly');
    expect(setCookie1).toContain('Path=/api/v2/auth');
    expect(setCookie1).toContain('SameSite=Lax');
    expect(setCookie1).not.toMatch(/;\s*Domain=/i);

    const cookie1 = extractCookiePair(setCookie1, 'haxtanx_refresh');
    const rawRefresh1 = extractCookieValue(setCookie1, 'haxtanx_refresh');

    // CSRF protection: refresh without Origin or with untrusted Origin must be rejected
    expect(
      (
        await fetch(`${baseUrl}/api/v2/auth/refresh`, {
          method: 'POST',
          headers: { Cookie: cookie1 }
        })
      ).status
    ).toBe(403);
    expect(
      (
        await fetch(`${baseUrl}/api/v2/auth/refresh`, {
          method: 'POST',
          headers: { Cookie: cookie1, Origin: UNTRUSTED_ORIGIN }
        })
      ).status
    ).toBe(403);

    // Tab 1 (billing) refreshes T0 -> T1
    const billingRefresh = await fetch(`${baseUrl}/api/v2/auth/refresh`, {
      method: 'POST',
      headers: { Cookie: cookie1, Origin: TRUSTED_ORIGIN }
    });
    expect(billingRefresh.status).toBe(200);
    const cookie2FromBilling = extractCookiePair(
      billingRefresh.headers.get('set-cookie'),
      'haxtanx_refresh'
    );
    const rawRefresh2 = extractCookieValue(
      billingRefresh.headers.get('set-cookie'),
      'haxtanx_refresh'
    );
    expect(cookie2FromBilling).not.toBe(cookie1);

    // Verify grace store holds ONLY AES-256-GCM ciphertext (never plaintext rawRefresh2!)
    const hashOfT0 = tokenService.hashOpaqueToken(rawRefresh1, 'refresh');
    const storedCiphertext = refreshGraceStore.getRawCiphertextForTesting(hashOfT0);
    expect(storedCiphertext).toBeDefined();
    expect(storedCiphertext!.startsWith('v1:')).toBe(true);
    expect(storedCiphertext).not.toContain(rawRefresh2);

    // Tab 2 (panel) sends simultaneous refresh with T0 2 seconds later (within 10s grace window)
    currentTime = new Date('2026-12-04T12:00:02.000Z');
    const panelRefresh = await fetch(`${baseUrl}/api/v2/auth/refresh`, {
      method: 'POST',
      headers: { Cookie: cookie1, Origin: TRUSTED_PANEL_ORIGIN }
    });
    expect(panelRefresh.status).toBe(200);
    const cookie2FromPanel = extractCookiePair(
      panelRefresh.headers.get('set-cookie'),
      'haxtanx_refresh'
    );
    expect(cookie2FromPanel).toBe(cookie2FromBilling);

    // Advance 15 seconds (past 10s grace window): replaying T0 MUST trigger full family revocation
    currentTime = new Date('2026-12-04T12:00:15.000Z');
    const postGraceReplay = await fetch(`${baseUrl}/api/v2/auth/refresh`, {
      method: 'POST',
      headers: { Cookie: cookie1, Origin: TRUSTED_ORIGIN }
    });
    expect(postGraceReplay.status).toBe(401);
    const replayBody = (await postGraceReplay.json()) as { error: { code: string } };
    expect(replayBody.error.code).toBe('REFRESH_TOKEN_REUSED');

    const compromisedFollowup = await fetch(`${baseUrl}/api/v2/auth/refresh`, {
      method: 'POST',
      headers: { Cookie: cookie2FromBilling, Origin: TRUSTED_ORIGIN }
    });
    expect(compromisedFollowup.status).toBe(401);

    const reuseAudit = repo.auditLogs.find(
      (entry) => entry.action === 'auth.refresh_token_reuse_detected'
    );
    expect(reuseAudit).toBeDefined();
    expect(JSON.stringify(repo.auditLogs)).not.toContain(rawRefresh1);
    expect(JSON.stringify(repo.auditLogs)).not.toContain(rawRefresh2);
  });

  it('revokes entire session family immediately when an older ancestor token T0 is replayed even inside grace window after T1 rotated to T2 (Fix 3)', async () => {
    let currentTime = new Date('2026-12-04T12:00:00.000Z');
    const { baseUrl } = await startServer({ now: () => new Date(currentTime.getTime()) });

    await fetch(`${baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify(
        makeRegisterPayload({
          email: 'ancestor@example.com',
          username: 'ancestor_user',
          phoneNumber: '+14155550112'
        })
      )
    });

    const loginRes = await fetch(`${baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ identifier: 'ancestor_user', password: 'StrongPassword#2026' })
    });
    const t0 = extractCookiePair(loginRes.headers.get('set-cookie'), 'haxtanx_refresh');

    const r1 = await fetch(`${baseUrl}/api/v2/auth/refresh`, {
      method: 'POST',
      headers: { Cookie: t0, Origin: TRUSTED_ORIGIN }
    });
    const t1 = extractCookiePair(r1.headers.get('set-cookie'), 'haxtanx_refresh');

    currentTime = new Date('2026-12-04T12:00:01.000Z');
    const r2 = await fetch(`${baseUrl}/api/v2/auth/refresh`, {
      method: 'POST',
      headers: { Cookie: t1, Origin: TRUSTED_ORIGIN }
    });
    expect(r2.status).toBe(200);
    const t2 = extractCookiePair(r2.headers.get('set-cookie'), 'haxtanx_refresh');

    currentTime = new Date('2026-12-04T12:00:02.000Z');
    const ancestorReplay = await fetch(`${baseUrl}/api/v2/auth/refresh`, {
      method: 'POST',
      headers: { Cookie: t0, Origin: TRUSTED_ORIGIN }
    });
    expect(ancestorReplay.status).toBe(401);
    expect(((await ancestorReplay.json()) as { error: { code: string } }).error.code).toBe(
      'REFRESH_TOKEN_REUSED'
    );

    const t2AfterCompromise = await fetch(`${baseUrl}/api/v2/auth/refresh`, {
      method: 'POST',
      headers: { Cookie: t2, Origin: TRUSTED_ORIGIN }
    });
    expect(t2AfterCompromise.status).toBe(401);
  });

  it('revokes session on logout and falls back to Bearer accessClaims.sid when refresh cookie is stale or invalid without affecting other users (Fix 8)', async () => {
    const { baseUrl } = await startServer();

    await fetch(`${baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify(
        makeRegisterPayload({
          email: 'dave@example.com',
          username: 'dave_user',
          phoneNumber: '+14155550113',
          password: 'DavePassword#2026',
          confirmPassword: 'DavePassword#2026'
        })
      )
    });
    await fetch(`${baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify(
        makeRegisterPayload({
          email: 'other@example.com',
          username: 'other_user',
          phoneNumber: '+14155550114',
          password: 'OtherPassword#2026',
          confirmPassword: 'OtherPassword#2026'
        })
      )
    });

    const daveLogin = await fetch(`${baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ identifier: 'dave_user', password: 'DavePassword#2026' })
    });
    const daveToken = ((await daveLogin.json()) as { data: { accessToken: string } }).data
      .accessToken;

    const otherLogin = await fetch(`${baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ identifier: 'other_user', password: 'OtherPassword#2026' })
    });
    const otherToken = ((await otherLogin.json()) as { data: { accessToken: string } }).data
      .accessToken;

    const logoutRes = await fetch(`${baseUrl}/api/v2/auth/logout`, {
      method: 'POST',
      headers: {
        Cookie: 'haxtanx_refresh=stale-already-rotated-or-invalid-token',
        Origin: TRUSTED_ORIGIN,
        Authorization: `Bearer ${daveToken}`
      }
    });
    expect(logoutRes.status).toBe(200);
    expect(logoutRes.headers.get('set-cookie')).toContain('haxtanx_refresh=;');

    const daveMeAfterLogout = await fetch(`${baseUrl}/api/v2/auth/me`, {
      headers: { Authorization: `Bearer ${daveToken}` }
    });
    expect(daveMeAfterLogout.status).toBe(401);

    const otherMeAfterDaveLogout = await fetch(`${baseUrl}/api/v2/auth/me`, {
      headers: { Authorization: `Bearer ${otherToken}` }
    });
    expect(otherMeAfterDaveLogout.status).toBe(200);
  });

  it('isolates credentialed CORS on /api/v2/auth strictly to AUTH_ALLOWED_ORIGINS even when CORS_ORIGINS is broader (Fix 7)', async () => {
    const config = makeTestConfig({
      CORS_ORIGINS: 'https://marketing.haxtanx.com,https://billing.haxtanx.com',
      AUTH_ALLOWED_ORIGINS: 'https://billing.haxtanx.com,https://panel.haxtanx.com'
    });
    const { baseUrl } = await startServer({ config });

    const healthMarketing = await fetch(`${baseUrl}/health`, {
      headers: { Origin: 'https://marketing.haxtanx.com' }
    });
    expect(healthMarketing.status).toBe(200);
    expect(healthMarketing.headers.get('access-control-allow-origin')).toBe(
      'https://marketing.haxtanx.com'
    );
    expect(healthMarketing.headers.get('access-control-allow-credentials')).toBeNull();

    const authMarketing = await fetch(`${baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://marketing.haxtanx.com'
      },
      body: JSON.stringify({ identifier: 'x@example.com', password: 'StrongPassword#2026' })
    });
    expect(authMarketing.status).toBe(403);
    expect(authMarketing.headers.get('access-control-allow-origin')).toBeNull();
    expect(authMarketing.headers.get('access-control-allow-credentials')).toBeNull();

    const authPanelPreflight = await fetch(`${baseUrl}/api/v2/auth/refresh`, {
      method: 'OPTIONS',
      headers: {
        Origin: 'https://panel.haxtanx.com',
        'Access-Control-Request-Method': 'POST'
      }
    });
    expect(authPanelPreflight.status).toBe(204);
    expect(authPanelPreflight.headers.get('access-control-allow-origin')).toBe(
      'https://panel.haxtanx.com'
    );
    expect(authPanelPreflight.headers.get('access-control-allow-credentials')).toBe('true');
  });

  it('supports seamless end-to-end key rotation for JWTs, refresh cookies, and email verification tokens (Fix 5)', async () => {
    const sharedRepo = new UnitTestAuthRepository();
    const sharedEmail = new CapturingEmailService();

    const v1Server = await startServer({
      config: makeTestConfig({
        ACCESS_TOKEN_SECRET: ACCESS_SECRET_V1,
        ACCESS_TOKEN_KID: 'v1',
        TOKEN_HASH_SECRET: HASH_SECRET_V1
      }),
      repo: sharedRepo,
      emailService: sharedEmail
    });

    await fetch(`${v1Server.baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify(
        makeRegisterPayload({
          email: 'rotate@example.com',
          username: 'rotate_user',
          phoneNumber: '+14155550115',
          password: 'RotatePassword#2026',
          confirmPassword: 'RotatePassword#2026'
        })
      )
    });
    const v1VerificationToken = sharedEmail.captured[0]!.verificationToken;

    const v1Login = await fetch(`${v1Server.baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ identifier: 'rotate@example.com', password: 'RotatePassword#2026' })
    });
    const v1Cookie = extractCookiePair(v1Login.headers.get('set-cookie'), 'haxtanx_refresh');
    const v1AccessToken = ((await v1Login.json()) as { data: { accessToken: string } }).data
      .accessToken;

    const v2Server = await startServer({
      config: makeTestConfig({
        ACCESS_TOKEN_SECRET: ACCESS_SECRET_V2,
        ACCESS_TOKEN_SECRET_PREVIOUS: ACCESS_SECRET_V1,
        ACCESS_TOKEN_KID: 'v2',
        TOKEN_HASH_SECRET: HASH_SECRET_V2,
        TOKEN_HASH_SECRET_PREVIOUS: HASH_SECRET_V1
      }),
      repo: sharedRepo,
      emailService: sharedEmail
    });

    expect(
      (
        await fetch(`${v2Server.baseUrl}/api/v2/auth/me`, {
          headers: { Authorization: `Bearer ${v1AccessToken}` }
        })
      ).status
    ).toBe(200);

    expect(
      (
        await fetch(`${v2Server.baseUrl}/api/v2/auth/verify-email`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
          body: JSON.stringify({ token: v1VerificationToken })
        })
      ).status
    ).toBe(200);

    const rotatedRes = await fetch(`${v2Server.baseUrl}/api/v2/auth/refresh`, {
      method: 'POST',
      headers: { Cookie: v1Cookie, Origin: TRUSTED_ORIGIN }
    });
    expect(rotatedRes.status).toBe(200);
  });

  it('prevents third-party account lockout across single and multiple attacker IPs, expires short-window distributed limits cleanly, handles Redis failures, and shares limits across multiple API instances', async () => {
    // 1. Spoofed X-Forwarded-For ignored when TRUST_PROXY=false
    const tightConfig = makeTestConfig({
      TRUST_PROXY: 'false',
      AUTH_RATE_LIMIT_LOGIN_IP_MAX: '2',
      AUTH_RATE_LIMIT_LOGIN_IP_WINDOW_SECONDS: '60',
      AUTH_RATE_LIMIT_LOGIN_IP_IDENTIFIER_MAX: '10',
      AUTH_RATE_LIMIT_LOGIN_IDENTIFIER_MAX: '10',
      AUTH_RATE_LIMIT_ME_IP_MAX: '2',
      AUTH_RATE_LIMIT_ME_IP_WINDOW_SECONDS: '60'
    });

    const { baseUrl } = await startServer({ config: tightConfig });

    for (let i = 0; i < 2; i += 1) {
      const res = await fetch(`${baseUrl}/api/v2/auth/login`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: TRUSTED_ORIGIN,
          'X-Forwarded-For': `203.0.113.${i + 10}`
        },
        body: JSON.stringify({ identifier: 'rate@example.com', password: 'WrongPassword#2026' })
      });
      expect(res.status).toBe(401);
    }

    const blockedRes = await fetch(`${baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: TRUSTED_ORIGIN,
        'X-Forwarded-For': '198.51.100.99'
      },
      body: JSON.stringify({ identifier: 'rate@example.com', password: 'WrongPassword#2026' })
    });
    expect(blockedRes.status).toBe(429);
    expect(Number(blockedRes.headers.get('retry-after'))).toBeGreaterThan(0);
    expect(((await blockedRes.json()) as { error: { code: string } }).error.code).toBe(
      'RATE_LIMITED'
    );

    expect((await fetch(`${baseUrl}/api/v2/auth/me`)).status).toBe(401);
    expect((await fetch(`${baseUrl}/api/v2/auth/me`)).status).toBe(401);
    expect((await fetch(`${baseUrl}/api/v2/auth/me`)).status).toBe(429);

    // 2. Anti-lockout test: single and multiple attacker IPs hammering a victim account
    //    must be short-circuited by per-(IP, identifier) BEFORE exhausting the global ceiling;
    //    distributed burst hitting global short window recovers cleanly after window expiry.
    let rateClock = new Date('2026-12-04T15:00:00.000Z');
    const sharedClockStore = new BoundedMemoryRateLimitStore({
      now: () => new Date(rateClock.getTime())
    });

    const antiLockoutConfig = makeTestConfig({
      TRUST_PROXY: '1',
      AUTH_RATE_LIMIT_LOGIN_IP_MAX: '50',
      AUTH_RATE_LIMIT_LOGIN_IP_IDENTIFIER_MAX: '2',
      AUTH_RATE_LIMIT_LOGIN_IP_IDENTIFIER_WINDOW_SECONDS: '900',
      AUTH_RATE_LIMIT_LOGIN_IDENTIFIER_MAX: '8',
      AUTH_RATE_LIMIT_LOGIN_IDENTIFIER_WINDOW_SECONDS: '180'
    });

    const proxyServer = await startServer({
      config: antiLockoutConfig,
      rateLimitStore: sharedClockStore,
      now: () => new Date(rateClock.getTime())
    });

    await fetch(`${proxyServer.baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: TRUSTED_ORIGIN,
        'X-Forwarded-For': '198.51.100.1'
      },
      body: JSON.stringify(
        makeRegisterPayload({
          email: 'victim@example.com',
          username: 'victim_user',
          phoneNumber: '+923007778899',
          password: 'VictimPassword#2026',
          confirmPassword: 'VictimPassword#2026'
        })
      )
    });

    // Attacker IP #1 sends 10 rapid bad logins against victim@example.com (mixed case).
    // Only the first 2 reach the global bucket; requests 3..10 short-circuit on login:ip_identifier!
    for (let attempt = 1; attempt <= 10; attempt += 1) {
      const res = await fetch(`${proxyServer.baseUrl}/api/v2/auth/login`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: TRUSTED_ORIGIN,
          'X-Forwarded-For': '203.0.113.10'
        },
        body: JSON.stringify({
          identifier: attempt % 2 === 0 ? 'VICTIM@EXAMPLE.COM' : 'victim@example.com',
          password: 'WrongPassword#2026'
        })
      });
      expect(res.status).toBe(attempt <= 2 ? 401 : 429);
    }

    // Attacker IPs #2 and #3 also hammer victim@example.com (2 allowed each -> global total = 6 < 8)
    for (const attackerIp of ['203.0.113.11', '203.0.113.12']) {
      for (let attempt = 1; attempt <= 4; attempt += 1) {
        const res = await fetch(`${proxyServer.baseUrl}/api/v2/auth/login`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Origin: TRUSTED_ORIGIN,
            'X-Forwarded-For': attackerIp
          },
          body: JSON.stringify({
            identifier: 'victim@example.com',
            password: 'WrongPassword#2026'
          })
        });
        expect(res.status).toBe(attempt <= 2 ? 401 : 429);
      }
    }

    // Legitimate user on their own IP can STILL log in cleanly despite 3 attacker IPs sending 18 requests!
    const victimLoginMidAttack = await fetch(`${proxyServer.baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: TRUSTED_ORIGIN,
        'X-Forwarded-For': '198.51.100.1'
      },
      body: JSON.stringify({ identifier: 'victim@example.com', password: 'VictimPassword#2026' })
    });
    expect(victimLoginMidAttack.status).toBe(200);

    // Now a 4th & 5th attacker IP push the short-window distributed ceiling (global max = 8)
    // Current global count is 7 (6 attacker + 1 legitimate). One more reaches 8; the 9th triggers 429.
    const eighthAttempt = await fetch(`${proxyServer.baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: TRUSTED_ORIGIN,
        'X-Forwarded-For': '203.0.113.13'
      },
      body: JSON.stringify({ identifier: 'victim@example.com', password: 'WrongPassword#2026' })
    });
    expect(eighthAttempt.status).toBe(401);

    const distributedBlocked = await fetch(`${proxyServer.baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: TRUSTED_ORIGIN,
        'X-Forwarded-For': '203.0.113.14'
      },
      body: JSON.stringify({ identifier: 'victim@example.com', password: 'WrongPassword#2026' })
    });
    expect(distributedBlocked.status).toBe(429);
    expect(Number(distributedBlocked.headers.get('retry-after'))).toBeGreaterThan(0);
    expect(Number(distributedBlocked.headers.get('retry-after'))).toBeLessThanOrEqual(180);

    // Advance clock past the 180s short distributed window -> legitimate user immediately recovers!
    rateClock = new Date('2026-12-04T15:03:05.000Z');
    const victimAfterWindowExpiry = await fetch(`${proxyServer.baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: TRUSTED_ORIGIN,
        'X-Forwarded-For': '198.51.100.1'
      },
      body: JSON.stringify({ identifier: 'victim@example.com', password: 'VictimPassword#2026' })
    });
    expect(victimAfterWindowExpiry.status).toBe(200);

    // 3. Multiple API instances sharing a single RateLimitStore enforce shared limits
    const sharedMultiInstanceStore = new BoundedMemoryRateLimitStore();
    const multiConfig = makeTestConfig({
      TRUST_PROXY: '1',
      AUTH_RATE_LIMIT_LOGIN_IP_MAX: '20',
      AUTH_RATE_LIMIT_LOGIN_IP_IDENTIFIER_MAX: '2',
      AUTH_RATE_LIMIT_LOGIN_IDENTIFIER_MAX: '20'
    });
    const instanceA = await startServer({
      config: multiConfig,
      rateLimitStore: sharedMultiInstanceStore
    });
    const instanceB = await startServer({
      config: multiConfig,
      rateLimitStore: sharedMultiInstanceStore
    });

    expect(
      (
        await fetch(`${instanceA.baseUrl}/api/v2/auth/login`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Origin: TRUSTED_ORIGIN,
            'X-Forwarded-For': '198.51.100.77'
          },
          body: JSON.stringify({ identifier: 'shared_user', password: 'WrongPassword#2026' })
        })
      ).status
    ).toBe(401);

    expect(
      (
        await fetch(`${instanceB.baseUrl}/api/v2/auth/login`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Origin: TRUSTED_ORIGIN,
            'X-Forwarded-For': '198.51.100.77'
          },
          body: JSON.stringify({ identifier: 'SHARED_USER', password: 'WrongPassword#2026' })
        })
      ).status
    ).toBe(401);

    // 3rd attempt hitting Instance A sees the combined count from A + B and returns 429!
    const thirdAcrossInstances = await fetch(`${instanceA.baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: TRUSTED_ORIGIN,
        'X-Forwarded-For': '198.51.100.77'
      },
      body: JSON.stringify({ identifier: 'shared_user', password: 'WrongPassword#2026' })
    });
    expect(thirdAcrossInstances.status).toBe(429);

    // 4. Redis failure behavior in both 'fallback' and 'fail_closed' modes
    const brokenPrimaryStore: RateLimitStore = {
      increment: async () => {
        throw new Error('ECONNREFUSED redis:6379');
      }
    };

    const fallbackStore = new ResilientRateLimitStore({
      primary: brokenPrimaryStore,
      fallback: new BoundedMemoryRateLimitStore(),
      failureMode: 'fallback',
      logger: testLogger
    });
    const fallbackServer = await startServer({
      config: makeTestConfig({ AUTH_RATE_LIMIT_ME_IP_MAX: '1' }),
      rateLimitStore: fallbackStore
    });
    expect((await fetch(`${fallbackServer.baseUrl}/api/v2/auth/me`)).status).toBe(401);
    expect((await fetch(`${fallbackServer.baseUrl}/api/v2/auth/me`)).status).toBe(429);

    const failClosedStore = new ResilientRateLimitStore({
      primary: brokenPrimaryStore,
      failureMode: 'fail_closed',
      logger: testLogger
    });
    const failClosedServer = await startServer({
      config: makeTestConfig({ AUTH_RATE_LIMIT_FAILURE_MODE: 'fail_closed' }),
      rateLimitStore: failClosedStore
    });
    const unavailableRes = await fetch(`${failClosedServer.baseUrl}/api/v2/auth/me`);
    expect(unavailableRes.status).toBe(503);
    expect(((await unavailableRes.json()) as { error: { code: string } }).error.code).toBe(
      'RATE_LIMITER_UNAVAILABLE'
    );
  });

  it('enforces single-use and expiry on email verification tokens and supports resend invalidation', async () => {
    let currentTime = new Date('2026-12-04T12:00:00.000Z');
    const { baseUrl, emailService } = await startServer({
      now: () => new Date(currentTime.getTime())
    });
    const captured = (emailService as CapturingEmailService).captured;

    await fetch(`${baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify(
        makeRegisterPayload({
          email: 'erin@example.com',
          username: 'erin_user',
          phoneNumber: '+14155550116',
          password: 'ErinPassword#2026',
          confirmPassword: 'ErinPassword#2026'
        })
      )
    });
    const firstToken = captured[0]!.verificationToken;

    const resendRes = await fetch(`${baseUrl}/api/v2/auth/resend-verification`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ email: 'erin@example.com' })
    });
    expect(resendRes.status).toBe(202);
    expect(captured).toHaveLength(2);
    const secondToken = captured[1]!.verificationToken;

    expect(
      (
        await fetch(`${baseUrl}/api/v2/auth/verify-email`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
          body: JSON.stringify({ token: firstToken })
        })
      ).status
    ).toBe(400);

    currentTime = new Date('2026-12-04T14:00:00.000Z');
    const expiredVerifyRes = await fetch(`${baseUrl}/api/v2/auth/verify-email`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ token: secondToken })
    });
    expect(expiredVerifyRes.status).toBe(400);
    expect(((await expiredVerifyRes.json()) as { error: { code: string } }).error.code).toBe(
      'VERIFICATION_TOKEN_EXPIRED'
    );

    await fetch(`${baseUrl}/api/v2/auth/resend-verification`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ email: 'erin@example.com' })
    });
    const thirdToken = captured[2]!.verificationToken;

    const okVerifyRes = await fetch(`${baseUrl}/api/v2/auth/verify-email`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ token: thirdToken })
    });
    expect(okVerifyRes.status).toBe(200);
    expect(
      (
        (await okVerifyRes.json()) as {
          data: { verified: boolean; user: { emailVerified: boolean; phoneVerified: boolean } };
        }
      ).data.user
    ).toMatchObject({ emailVerified: true, phoneVerified: false });

    expect(
      (
        await fetch(`${baseUrl}/api/v2/auth/verify-email`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
          body: JSON.stringify({ token: thirdToken })
        })
      ).status
    ).toBe(400);
  });

  it('strips sensitive keys from audit log metadata defensively', () => {
    const sanitized = sanitizeAuditMetadata({
      reason: 'login_failed',
      password: 'plaintext-password',
      confirmPassword: 'plaintext-password',
      passwordHash: '$argon2id$...',
      refreshToken: 'secret-refresh',
      nested: {
        safeField: 'kept',
        verificationToken: 'must-be-removed'
      }
    });

    expect(sanitized).toEqual({
      reason: 'login_failed',
      nested: {
        safeField: 'kept'
      }
    });
  });
});
