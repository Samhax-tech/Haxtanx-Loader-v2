import crypto from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { validateApiConfig, type ApiConfig } from '@haxtanx/config';
import { createLogger } from '@haxtanx/logger';
import { SYSTEM_ROLES, type EmailDeliveryResult, type UserAccountStatus } from '@haxtanx/shared';
import { createApp } from '../app.js';
import type { EmailDeliveryService, SendVerificationEmailInput } from '../auth/emailService.js';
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
      if (user.email.toLowerCase() === normalizedEmail) {
        return { ...user, roles: [...user.roles] };
      }
    }
    return null;
  }

  public async findUserById(userId: string): Promise<UserWithRolesRecord | null> {
    const user = this.users.get(userId);
    return user ? { ...user, roles: [...user.roles] } : null;
  }

  public async createCustomerWithVerificationToken(
    input: CreateCustomerInput
  ): Promise<CreateCustomerResult> {
    const existing = await this.findUserByEmail(input.email.toLowerCase());
    if (existing) {
      return { status: 'duplicate_email' };
    }

    const now = new Date();
    const user: UserWithRolesRecord = {
      id: crypto.randomUUID(),
      email: input.email,
      passwordHash: input.passwordHash,
      emailVerified: false,
      emailVerifiedAt: null,
      accountStatus: 'active',
      roles: [SYSTEM_ROLES.CUSTOMER],
      createdAt: now,
      updatedAt: now,
      lastLoginAt: null
    };
    this.users.set(user.id, user);

    this.verificationTokens.set(input.verificationTokenHash, {
      id: crypto.randomUUID(),
      userId: user.id,
      tokenHash: input.verificationTokenHash,
      expiresAt: input.verificationExpiresAt,
      usedAt: null,
      createdAt: now
    });

    await this.recordAuditEvent({
      actorUserId: user.id,
      action: 'auth.user_registered',
      targetType: 'user',
      targetId: user.id,
      metadata: { assignedRole: SYSTEM_ROLES.CUSTOMER, emailVerified: false },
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
  ): Promise<boolean> {
    const candidateSet = new Set(normalizeHashList(tokenHashes));
    const session = [...this.sessions.values()].find((s) => candidateSet.has(s.refreshTokenHash));
    if (!session || session.revokedAt !== null) {
      return false;
    }
    session.revokedAt = new Date();
    session.revokedReason = reason;
    await this.recordAuditEvent({
      actorUserId: session.userId,
      action: 'auth.logout',
      targetType: 'auth_session',
      targetId: session.id,
      metadata: { familyId: session.familyId, reason },
      ipAddress: ipAddress ?? null
    });
    return true;
  }

  public async revokeSessionById(
    sessionId: string,
    userId: string,
    reason: string,
    ipAddress?: string
  ): Promise<boolean> {
    const session = this.sessions.get(sessionId);
    if (!session || session.userId !== userId || session.revokedAt !== null) {
      return false;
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
    return true;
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
      if (user.email === email.toLowerCase()) {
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

describe('/api/v2/auth endpoints & Phase 2A security remediations (unit tests with repository double)', () => {
  it('validates registration input, normalizes email, never grants full_owner, and keeps responses identical for duplicate emails (Fix 2)', async () => {
    const { baseUrl, repo, emailService } = await startServer();

    const invalidEmailRes = await fetch(`${baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ email: 'not-an-email', password: 'ValidPassword123!' })
    });
    expect(invalidEmailRes.status).toBe(400);

    const weakPasswordRes = await fetch(`${baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ email: 'alice@example.com', password: 'short' })
    });
    expect(weakPasswordRes.status).toBe(400);

    const firstReg = await fetch(`${baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ email: '  Alice@Example.COM ', password: 'StrongPassword#2026' })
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
    expect(createdUser.email).toBe('alice@example.com');
    expect(createdUser.emailVerified).toBe(false);
    expect(createdUser.passwordHash.startsWith('$argon2id$')).toBe(true);
    expect(createdUser.roles).toEqual([SYSTEM_ROLES.CUSTOMER]);
    expect(createdUser.roles).not.toContain(SYSTEM_ROLES.FULL_OWNER);

    const captured = (emailService as CapturingEmailService).captured;
    expect(captured).toHaveLength(1);
    const rawVerificationToken = captured[0]!.verificationToken;
    expect(firstBodyText).not.toContain(rawVerificationToken);
    expect(firstBodyText).not.toContain(createdUser.passwordHash);
    expect(repo.verificationTokens.has(rawVerificationToken)).toBe(false);

    const dupReg = await fetch(`${baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ email: 'alice@example.com', password: 'AnotherPassword#2026' })
    });
    expect(dupReg.status).toBe(202);
    const dupBody = (await dupReg.json()) as {
      success: boolean;
      data: { message: string; emailDelivery: EmailDeliveryResult };
    };
    expect(dupBody).toEqual(firstBody);
    expect(repo.users.size).toBe(1);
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
      body: JSON.stringify({ email: 'realuser@example.com', password: 'StrongPassword#2026' })
    });
    const dupReg = await fetch(`${baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ email: 'realuser@example.com', password: 'OtherPassword#2026' })
    });

    expect(newReg.status).toBe(202);
    expect(dupReg.status).toBe(202);
    const newRegBody = await newReg.json();
    const dupRegBody = await dupReg.json();
    // Both new and duplicate registrations MUST return status: 'sent' identically!
    expect(newRegBody).toEqual(dupRegBody);
    expect((newRegBody as { data: { emailDelivery: { status: string } } }).data.emailDelivery.status).toBe(
      'sent'
    );

    // Resend for unverified existing account vs nonexistent account must be 100% identical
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

    // Verify account, then resend for verified account must STILL be identical
    const latestToken = sentEmailService.captured[sentEmailService.captured.length - 1]!.verificationToken;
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

  it('rejects bad login credentials generically, blocks suspended/disabled accounts, and clamps stored User-Agent to 512 chars (Fix 10)', async () => {
    const { baseUrl, repo } = await startServer();

    await fetch(`${baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ email: 'bob@example.com', password: 'BobPassword#2026' })
    });

    const unknownRes = await fetch(`${baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ email: 'nobody@example.com', password: 'BobPassword#2026' })
    });
    const wrongPassRes = await fetch(`${baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ email: 'bob@example.com', password: 'WrongPassword#2026' })
    });

    expect(unknownRes.status).toBe(401);
    expect(wrongPassRes.status).toBe(401);
    expect((await unknownRes.json() as { error: unknown }).error).toEqual(
      (await wrongPassRes.json() as { error: unknown }).error
    );

    // Login with oversized 2000-character User-Agent -> clamped to 512 chars
    const hugeUa = 'Mozilla/5.0 ' + 'X'.repeat(2000);
    const okLogin = await fetch(`${baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: TRUSTED_ORIGIN,
        'User-Agent': hugeUa
      },
      body: JSON.stringify({ email: 'bob@example.com', password: 'BobPassword#2026' })
    });
    expect(okLogin.status).toBe(200);
    const storedSession = [...repo.sessions.values()][0]!;
    expect(storedSession.userAgent).toBeDefined();
    expect(storedSession.userAgent!.length).toBe(512);

    repo.setUserAccountStatus('bob@example.com', 'suspended');
    const suspendedRes = await fetch(`${baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ email: 'bob@example.com', password: 'BobPassword#2026' })
    });
    expect(suspendedRes.status).toBe(403);

    repo.setUserAccountStatus('bob@example.com', 'disabled');
    const disabledRes = await fetch(`${baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ email: 'bob@example.com', password: 'BobPassword#2026' })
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
      body: JSON.stringify({ email: 'carol@example.com', password: 'CarolPassword#2026' })
    });

    const loginRes = await fetch(`${baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ email: 'carol@example.com', password: 'CarolPassword#2026' })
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
    // Both tabs converge on the exact same successor token T1 without revoking the session family
    expect(cookie2FromPanel).toBe(cookie2FromBilling);

    // Now advance 15 seconds (past 10s grace window): replaying T0 MUST trigger full family revocation!
    currentTime = new Date('2026-12-04T12:00:15.000Z');
    const postGraceReplay = await fetch(`${baseUrl}/api/v2/auth/refresh`, {
      method: 'POST',
      headers: { Cookie: cookie1, Origin: TRUSTED_ORIGIN }
    });
    expect(postGraceReplay.status).toBe(401);
    const replayBody = (await postGraceReplay.json()) as { error: { code: string } };
    expect(replayBody.error.code).toBe('REFRESH_TOKEN_REUSED');

    // Legitimate T1 in the same session family is now revoked too!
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
      body: JSON.stringify({ email: 'ancestor@example.com', password: 'StrongPassword#2026' })
    });

    const loginRes = await fetch(`${baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ email: 'ancestor@example.com', password: 'StrongPassword#2026' })
    });
    const t0 = extractCookiePair(loginRes.headers.get('set-cookie'), 'haxtanx_refresh');

    // T0 -> T1
    const r1 = await fetch(`${baseUrl}/api/v2/auth/refresh`, {
      method: 'POST',
      headers: { Cookie: t0, Origin: TRUSTED_ORIGIN }
    });
    const t1 = extractCookiePair(r1.headers.get('set-cookie'), 'haxtanx_refresh');

    // T1 -> T2 (1 second later)
    currentTime = new Date('2026-12-04T12:00:01.000Z');
    const r2 = await fetch(`${baseUrl}/api/v2/auth/refresh`, {
      method: 'POST',
      headers: { Cookie: t1, Origin: TRUSTED_ORIGIN }
    });
    expect(r2.status).toBe(200);
    const t2 = extractCookiePair(r2.headers.get('set-cookie'), 'haxtanx_refresh');

    // Attacker replays T0 just 2 seconds after T0 -> T1, but T1 is already rotated to T2 -> MUST revoke entire family!
    currentTime = new Date('2026-12-04T12:00:02.000Z');
    const ancestorReplay = await fetch(`${baseUrl}/api/v2/auth/refresh`, {
      method: 'POST',
      headers: { Cookie: t0, Origin: TRUSTED_ORIGIN }
    });
    expect(ancestorReplay.status).toBe(401);
    expect(((await ancestorReplay.json()) as { error: { code: string } }).error.code).toBe(
      'REFRESH_TOKEN_REUSED'
    );

    // T2 must now be revoked as well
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
      body: JSON.stringify({ email: 'dave@example.com', password: 'DavePassword#2026' })
    });
    await fetch(`${baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ email: 'other@example.com', password: 'OtherPassword#2026' })
    });

    const daveLogin = await fetch(`${baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ email: 'dave@example.com', password: 'DavePassword#2026' })
    });
    const daveToken = ((await daveLogin.json()) as { data: { accessToken: string } }).data
      .accessToken;

    const otherLogin = await fetch(`${baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ email: 'other@example.com', password: 'OtherPassword#2026' })
    });
    const otherToken = ((await otherLogin.json()) as { data: { accessToken: string } }).data
      .accessToken;

    // Dave logs out with a stale/invalid cookie value PLUS his valid Bearer access token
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

    // Dave's session MUST be revoked via fallback to accessClaims.sid
    const daveMeAfterLogout = await fetch(`${baseUrl}/api/v2/auth/me`, {
      headers: { Authorization: `Bearer ${daveToken}` }
    });
    expect(daveMeAfterLogout.status).toBe(401);

    // Other user's session MUST remain completely untouched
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

    // Broad CORS origin works on /health WITHOUT credentials
    const healthMarketing = await fetch(`${baseUrl}/health`, {
      headers: { Origin: 'https://marketing.haxtanx.com' }
    });
    expect(healthMarketing.status).toBe(200);
    expect(healthMarketing.headers.get('access-control-allow-origin')).toBe(
      'https://marketing.haxtanx.com'
    );
    expect(healthMarketing.headers.get('access-control-allow-credentials')).toBeNull();

    // Broad CORS origin MUST be rejected on /api/v2/auth/*
    const authMarketing = await fetch(`${baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://marketing.haxtanx.com'
      },
      body: JSON.stringify({ email: 'x@example.com', password: 'StrongPassword#2026' })
    });
    expect(authMarketing.status).toBe(403);
    expect(authMarketing.headers.get('access-control-allow-origin')).toBeNull();
    expect(authMarketing.headers.get('access-control-allow-credentials')).toBeNull();

    // Explicit AUTH_ALLOWED_ORIGINS (billing & panel) succeed with credentials: true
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

    // Step 1: Issue user, verification token, access token, and refresh cookie under Key V1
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
      body: JSON.stringify({ email: 'rotate@example.com', password: 'RotatePassword#2026' })
    });
    const v1VerificationToken = sharedEmail.captured[0]!.verificationToken;

    const v1Login = await fetch(`${v1Server.baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
      body: JSON.stringify({ email: 'rotate@example.com', password: 'RotatePassword#2026' })
    });
    const v1Cookie = extractCookiePair(v1Login.headers.get('set-cookie'), 'haxtanx_refresh');
    const v1AccessToken = ((await v1Login.json()) as { data: { accessToken: string } }).data
      .accessToken;

    // Step 2: Start V2 server with rotated keys + V1 in *_PREVIOUS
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

    // V1 JWT still works on /me
    expect(
      (
        await fetch(`${v2Server.baseUrl}/api/v2/auth/me`, {
          headers: { Authorization: `Bearer ${v1AccessToken}` }
        })
      ).status
    ).toBe(200);

    // V1 email verification token still verifies cleanly
    expect(
      (
        await fetch(`${v2Server.baseUrl}/api/v2/auth/verify-email`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Origin: TRUSTED_ORIGIN },
          body: JSON.stringify({ token: v1VerificationToken })
        })
      ).status
    ).toBe(200);

    // V1 refresh cookie rotates seamlessly and new session is stored hashed under Key V2
    const rotatedRes = await fetch(`${v2Server.baseUrl}/api/v2/auth/refresh`, {
      method: 'POST',
      headers: { Cookie: v1Cookie, Origin: TRUSTED_ORIGIN }
    });
    expect(rotatedRes.status).toBe(200);
  });

  it('enforces auth rate limits with HTTP 429 + Retry-After, ignores spoofed X-Forwarded-For, and handles Redis failure safely (Fix 1)', async () => {
    const tightConfig = makeTestConfig({
      TRUST_PROXY: 'false',
      AUTH_RATE_LIMIT_LOGIN_IP_MAX: '2',
      AUTH_RATE_LIMIT_LOGIN_IP_WINDOW_SECONDS: '60',
      AUTH_RATE_LIMIT_LOGIN_IP_EMAIL_MAX: '10',
      AUTH_RATE_LIMIT_LOGIN_EMAIL_MAX: '10',
      AUTH_RATE_LIMIT_ME_IP_MAX: '2',
      AUTH_RATE_LIMIT_ME_IP_WINDOW_SECONDS: '60'
    });

    const { baseUrl } = await startServer({ config: tightConfig });

    // Two login attempts allowed; 3rd attempt even with spoofed X-Forwarded-For MUST return 429!
    for (let i = 0; i < 2; i += 1) {
      const res = await fetch(`${baseUrl}/api/v2/auth/login`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: TRUSTED_ORIGIN,
          'X-Forwarded-For': `203.0.113.${i + 10}`
        },
        body: JSON.stringify({ email: 'rate@example.com', password: 'WrongPassword#2026' })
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
      body: JSON.stringify({ email: 'rate@example.com', password: 'WrongPassword#2026' })
    });
    expect(blockedRes.status).toBe(429);
    expect(Number(blockedRes.headers.get('retry-after'))).toBeGreaterThan(0);
    expect(((await blockedRes.json()) as { error: { code: string } }).error.code).toBe(
      'RATE_LIMITED'
    );

    // /me is also rate limited
    expect((await fetch(`${baseUrl}/api/v2/auth/me`)).status).toBe(401);
    expect((await fetch(`${baseUrl}/api/v2/auth/me`)).status).toBe(401);
    expect((await fetch(`${baseUrl}/api/v2/auth/me`)).status).toBe(429);

    // Verify per-(ip, email) prevents attacker IP from permanently locking out a legitimate user on another IP
    const proxyConfig = makeTestConfig({
      TRUST_PROXY: '1',
      AUTH_RATE_LIMIT_LOGIN_IP_MAX: '20',
      AUTH_RATE_LIMIT_LOGIN_IP_EMAIL_MAX: '2',
      AUTH_RATE_LIMIT_LOGIN_EMAIL_MAX: '20'
    });
    const proxyServer = await startServer({ config: proxyConfig });
    await fetch(`${proxyServer.baseUrl}/api/v2/auth/register`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: TRUSTED_ORIGIN,
        'X-Forwarded-For': '198.51.100.1'
      },
      body: JSON.stringify({ email: 'victim@example.com', password: 'VictimPassword#2026' })
    });

    // Attacker IP hits per-(ip, email) limit (2) targeting victim@example.com
    for (let i = 0; i < 2; i += 1) {
      await fetch(`${proxyServer.baseUrl}/api/v2/auth/login`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: TRUSTED_ORIGIN,
          'X-Forwarded-For': '203.0.113.55'
        },
        body: JSON.stringify({ email: 'victim@example.com', password: 'WrongPassword#2026' })
      });
    }
    const attackerBlocked = await fetch(`${proxyServer.baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: TRUSTED_ORIGIN,
        'X-Forwarded-For': '203.0.113.55'
      },
      body: JSON.stringify({ email: 'victim@example.com', password: 'WrongPassword#2026' })
    });
    expect(attackerBlocked.status).toBe(429);

    // Legitimate user from their own IP can STILL log in (no lockout by attacker!)
    const victimLogin = await fetch(`${proxyServer.baseUrl}/api/v2/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: TRUSTED_ORIGIN,
        'X-Forwarded-For': '198.51.100.1'
      },
      body: JSON.stringify({ email: 'victim@example.com', password: 'VictimPassword#2026' })
    });
    expect(victimLogin.status).toBe(200);

    // Verify Redis failure behavior in both 'fallback' and 'fail_closed' modes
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
      body: JSON.stringify({ email: 'erin@example.com', password: 'ErinPassword#2026' })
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
      ((await okVerifyRes.json()) as { data: { verified: boolean; user: { emailVerified: boolean } } })
        .data.user.emailVerified
    ).toBe(true);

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
