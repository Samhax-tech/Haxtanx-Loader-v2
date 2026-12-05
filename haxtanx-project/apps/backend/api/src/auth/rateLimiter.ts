import crypto from 'node:crypto';
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import type { ApiConfig, RateLimitFailureMode } from '@haxtanx/config';
import type { Logger } from '@haxtanx/logger';
import type { RedisClient } from '@haxtanx/queue';
import {
  normalizeEmail,
  normalizeIdentifierForRateLimit,
  normalizePhoneE164
} from '@haxtanx/shared';
import { AuthError } from './errors.js';

export interface RateLimitIncrementResult {
  count: number;
  retryAfterSeconds: number;
}

export interface RateLimitStore {
  increment(key: string, windowSeconds: number): Promise<RateLimitIncrementResult>;
}

/**
 * Atomic fixed-window counter in Redis using a single Lua script so INCR and
 * PEXPIRE never drift or leave immortal keys behind on process crashes.
 */
const REDIS_ATOMIC_RATE_LIMIT_LUA = `
local current = redis.call('INCR', KEYS[1])
if current == 1 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
local ttl = redis.call('PTTL', KEYS[1])
if ttl < 0 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
  ttl = tonumber(ARGV[1])
end
return { current, ttl }
`;

export class RedisRateLimitStore implements RateLimitStore {
  private readonly redis: RedisClient;
  private readonly keyPrefix: string;

  constructor(redis: RedisClient, keyPrefix = 'haxtanx:rl:auth:') {
    this.redis = redis;
    this.keyPrefix = keyPrefix;
  }

  public async increment(key: string, windowSeconds: number): Promise<RateLimitIncrementResult> {
    if (this.redis.status === 'wait') {
      await this.redis.connect();
    }

    const windowMs = Math.max(1000, windowSeconds * 1000);
    const result = (await this.redis.eval(
      REDIS_ATOMIC_RATE_LIMIT_LUA,
      1,
      `${this.keyPrefix}${key}`,
      String(windowMs)
    )) as [number | string, number | string];

    const count = Number(result[0]);
    const ttlMs = Math.max(1000, Number(result[1]));

    return {
      count,
      retryAfterSeconds: Math.max(1, Math.ceil(ttlMs / 1000))
    };
  }
}

interface MemoryBucket {
  count: number;
  resetAtMs: number;
}

/**
 * Bounded per-process in-memory fixed-window rate limiter used both for unit tests
 * and as a safe fallback when Redis is temporarily unreachable.
 */
export class BoundedMemoryRateLimitStore implements RateLimitStore {
  private readonly buckets = new Map<string, MemoryBucket>();
  private readonly maxEntries: number;
  private readonly now: () => Date;

  constructor(options: { maxEntries?: number; now?: () => Date } = {}) {
    this.maxEntries = Math.max(100, options.maxEntries ?? 10_000);
    this.now = options.now ?? (() => new Date());
  }

  private pruneIfNeeded(nowMs: number): void {
    if (this.buckets.size < this.maxEntries) {
      return;
    }

    for (const [key, bucket] of this.buckets.entries()) {
      if (bucket.resetAtMs <= nowMs) {
        this.buckets.delete(key);
      }
    }

    while (this.buckets.size >= this.maxEntries) {
      const oldestKey = this.buckets.keys().next().value;
      if (oldestKey === undefined) break;
      this.buckets.delete(oldestKey);
    }
  }

  public async increment(key: string, windowSeconds: number): Promise<RateLimitIncrementResult> {
    const nowMs = this.now().getTime();
    const existing = this.buckets.get(key);

    if (!existing || existing.resetAtMs <= nowMs) {
      this.pruneIfNeeded(nowMs);
      const resetAtMs = nowMs + windowSeconds * 1000;
      this.buckets.set(key, { count: 1, resetAtMs });
      return {
        count: 1,
        retryAfterSeconds: Math.max(1, windowSeconds)
      };
    }

    existing.count += 1;
    const remainingMs = Math.max(1000, existing.resetAtMs - nowMs);
    return {
      count: existing.count,
      retryAfterSeconds: Math.max(1, Math.ceil(remainingMs / 1000))
    };
  }
}

/**
 * Wraps a primary Redis store with deterministic failure handling:
 * - 'fallback': enforces bounded per-process memory limits and logs a warning
 * - 'fail_closed': rejects with HTTP 503 + Retry-After so auth never fails open
 */
export class ResilientRateLimitStore implements RateLimitStore {
  private readonly primary: RateLimitStore;
  private readonly fallback: RateLimitStore;
  private readonly failureMode: RateLimitFailureMode;
  private readonly logger: Logger;

  constructor(options: {
    primary: RateLimitStore;
    fallback?: RateLimitStore;
    failureMode: RateLimitFailureMode;
    logger: Logger;
  }) {
    this.primary = options.primary;
    this.fallback = options.fallback ?? new BoundedMemoryRateLimitStore();
    this.failureMode = options.failureMode;
    this.logger = options.logger;
  }

  public async increment(key: string, windowSeconds: number): Promise<RateLimitIncrementResult> {
    try {
      return await this.primary.increment(key, windowSeconds);
    } catch (error) {
      this.logger.warn(
        {
          err: error instanceof Error ? error.message : 'Unknown rate limiter store error',
          failureMode: this.failureMode
        },
        'Auth rate limiter backend unavailable'
      );

      if (this.failureMode === 'fail_closed') {
        throw new AuthError(
          503,
          'RATE_LIMITER_UNAVAILABLE',
          'Authentication service is temporarily unavailable. Please retry shortly.',
          15
        );
      }

      return this.fallback.increment(key, windowSeconds);
    }
  }
}

export interface RateLimitRule {
  scope: string;
  max: number;
  windowSeconds: number;
  keyBuilder: (req: Request) => string | null;
}

export interface AuthRateLimiters {
  register: RequestHandler;
  login: RequestHandler;
  refresh: RequestHandler;
  logout: RequestHandler;
  verifyEmail: RequestHandler;
  resendVerification: RequestHandler;
  me: RequestHandler;
}

function getTrustedClientIp(req: Request): string {
  // Relies strictly on Express's validated `trust proxy` hop count (`false` or `0..5`),
  // never reading raw untrusted X-Forwarded-For headers directly.
  return (req.ip || req.socket.remoteAddress || 'unknown').trim().toLowerCase();
}

function hashDimension(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex').slice(0, 32);
}

function extractNormalizedEmailFromBody(req: Request): string | null {
  const body = req.body as Record<string, unknown> | undefined;
  const email = body?.email;
  if (typeof email !== 'string') return null;
  const normalized = normalizeEmail(email);
  if (normalized.length === 0 || normalized.length > 254) return null;
  return normalized;
}

function extractNormalizedRegisterContactFromBody(req: Request): string | null {
  const email = extractNormalizedEmailFromBody(req);
  if (email) return `email:${email}`;

  const body = req.body as Record<string, unknown> | undefined;
  const phone = body?.phoneNumber;
  if (typeof phone !== 'string') return null;
  const normalizedPhone = normalizePhoneE164(phone);
  return normalizedPhone ? `phone:${normalizedPhone}` : null;
}

function extractNormalizedLoginIdentifierFromBody(req: Request): string | null {
  const body = req.body as Record<string, unknown> | undefined;
  const identifier = body?.identifier;
  if (typeof identifier !== 'string') return null;
  return normalizeIdentifierForRateLimit(identifier);
}

/**
 * Evaluates rules strictly in order and short-circuits on the first exceeded bucket.
 * Ordering per-IP and per-(IP + identifier) BEFORE the short-window global identifier
 * bucket prevents a single attacker IP (or small group of IPs) from exhausting a target
 * account's global budget and locking out a legitimate user.
 */
export function createRateLimitMiddleware(
  store: RateLimitStore,
  rules: RateLimitRule[]
): RequestHandler {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    try {
      let tightestLimit: number | null = null;
      let tightestRemaining: number | null = null;
      let tightestReset: number | null = null;

      for (const rule of rules) {
        const key = rule.keyBuilder(req);
        if (!key) continue;

        const { count, retryAfterSeconds } = await store.increment(
          `${rule.scope}:${key}`,
          rule.windowSeconds
        );
        const remaining = Math.max(0, rule.max - count);

        if (tightestRemaining === null || remaining < tightestRemaining) {
          tightestLimit = rule.max;
          tightestRemaining = remaining;
          tightestReset = retryAfterSeconds;
        }

        if (count > rule.max) {
          res.setHeader('Retry-After', String(retryAfterSeconds));
          res.setHeader('RateLimit-Limit', String(rule.max));
          res.setHeader('RateLimit-Remaining', '0');
          res.setHeader('RateLimit-Reset', String(retryAfterSeconds));
          next(
            new AuthError(
              429,
              'RATE_LIMITED',
              'Too many requests. Please wait before trying again.',
              retryAfterSeconds
            )
          );
          return;
        }
      }

      if (tightestLimit !== null && tightestRemaining !== null && tightestReset !== null) {
        res.setHeader('RateLimit-Limit', String(tightestLimit));
        res.setHeader('RateLimit-Remaining', String(tightestRemaining));
        res.setHeader('RateLimit-Reset', String(tightestReset));
      }

      next();
    } catch (error) {
      next(error);
    }
  };
}

export function createAuthRateLimiters(deps: {
  config: ApiConfig;
  store: RateLimitStore;
}): AuthRateLimiters {
  const { config, store } = deps;

  const ipKey = (req: Request): string => `ip:${hashDimension(getTrustedClientIp(req))}`;

  const emailKey = (req: Request): string | null => {
    const email = extractNormalizedEmailFromBody(req);
    return email ? `email:${hashDimension(email)}` : null;
  };

  const ipEmailKey = (req: Request): string | null => {
    const email = extractNormalizedEmailFromBody(req);
    if (!email) return null;
    return `ip_email:${hashDimension(`${getTrustedClientIp(req)}|${email}`)}`;
  };

  const loginIdentifierKey = (req: Request): string | null => {
    const normalized = extractNormalizedLoginIdentifierFromBody(req);
    return normalized ? `id:${hashDimension(normalized)}` : null;
  };

  const ipLoginIdentifierKey = (req: Request): string | null => {
    const normalized = extractNormalizedLoginIdentifierFromBody(req);
    if (!normalized) return null;
    return `ip_id:${hashDimension(`${getTrustedClientIp(req)}|${normalized}`)}`;
  };

  const registerContactKey = (req: Request): string | null => {
    const contact = extractNormalizedRegisterContactFromBody(req);
    return contact ? `contact:${hashDimension(contact)}` : null;
  };

  const ipRegisterContactKey = (req: Request): string | null => {
    const contact = extractNormalizedRegisterContactFromBody(req);
    if (!contact) return null;
    return `ip_contact:${hashDimension(`${getTrustedClientIp(req)}|${contact}`)}`;
  };

  return {
    register: createRateLimitMiddleware(store, [
      {
        scope: 'register:ip',
        max: config.AUTH_RATE_LIMIT_REGISTER_IP_MAX,
        windowSeconds: config.AUTH_RATE_LIMIT_REGISTER_IP_WINDOW_SECONDS,
        keyBuilder: ipKey
      },
      {
        scope: 'register:ip_contact',
        max: config.AUTH_RATE_LIMIT_REGISTER_IP_IDENTIFIER_MAX,
        windowSeconds: config.AUTH_RATE_LIMIT_REGISTER_IP_IDENTIFIER_WINDOW_SECONDS,
        keyBuilder: ipRegisterContactKey
      },
      {
        // Short-window global guard evaluated only after IP and (IP, contact) checks pass
        scope: 'register:contact',
        max: config.AUTH_RATE_LIMIT_REGISTER_EMAIL_MAX,
        windowSeconds: config.AUTH_RATE_LIMIT_REGISTER_EMAIL_WINDOW_SECONDS,
        keyBuilder: registerContactKey
      }
    ]),
    login: createRateLimitMiddleware(store, [
      {
        scope: 'login:ip',
        max: config.AUTH_RATE_LIMIT_LOGIN_IP_MAX,
        windowSeconds: config.AUTH_RATE_LIMIT_LOGIN_IP_WINDOW_SECONDS,
        keyBuilder: ipKey
      },
      {
        // Primary per-(IP, normalized identifier) throttle blocks single-source attacks
        // immediately without exhausting the target's global ceiling or affecting other IPs.
        scope: 'login:ip_identifier',
        max: config.AUTH_RATE_LIMIT_LOGIN_IP_IDENTIFIER_MAX,
        windowSeconds: config.AUTH_RATE_LIMIT_LOGIN_IP_IDENTIFIER_WINDOW_SECONDS,
        keyBuilder: ipLoginIdentifierKey
      },
      {
        // Bounded short-window (default 180s) distributed-attack guard evaluated ONLY
        // when per-IP and per-(IP, identifier) rules allow the request through.
        scope: 'login:identifier',
        max: config.AUTH_RATE_LIMIT_LOGIN_IDENTIFIER_MAX,
        windowSeconds: config.AUTH_RATE_LIMIT_LOGIN_IDENTIFIER_WINDOW_SECONDS,
        keyBuilder: loginIdentifierKey
      }
    ]),
    refresh: createRateLimitMiddleware(store, [
      {
        scope: 'refresh:ip',
        max: config.AUTH_RATE_LIMIT_REFRESH_IP_MAX,
        windowSeconds: config.AUTH_RATE_LIMIT_REFRESH_IP_WINDOW_SECONDS,
        keyBuilder: ipKey
      }
    ]),
    logout: createRateLimitMiddleware(store, [
      {
        scope: 'logout:ip',
        max: config.AUTH_RATE_LIMIT_LOGOUT_IP_MAX,
        windowSeconds: config.AUTH_RATE_LIMIT_LOGOUT_IP_WINDOW_SECONDS,
        keyBuilder: ipKey
      }
    ]),
    verifyEmail: createRateLimitMiddleware(store, [
      {
        scope: 'verify_email:ip',
        max: config.AUTH_RATE_LIMIT_VERIFY_EMAIL_IP_MAX,
        windowSeconds: config.AUTH_RATE_LIMIT_VERIFY_EMAIL_IP_WINDOW_SECONDS,
        keyBuilder: ipKey
      }
    ]),
    resendVerification: createRateLimitMiddleware(store, [
      {
        scope: 'resend:ip',
        max: config.AUTH_RATE_LIMIT_RESEND_IP_MAX,
        windowSeconds: config.AUTH_RATE_LIMIT_RESEND_IP_WINDOW_SECONDS,
        keyBuilder: ipKey
      },
      {
        scope: 'resend:ip_email',
        max: config.AUTH_RATE_LIMIT_RESEND_IP_EMAIL_MAX,
        windowSeconds: config.AUTH_RATE_LIMIT_RESEND_IP_EMAIL_WINDOW_SECONDS,
        keyBuilder: ipEmailKey
      },
      {
        scope: 'resend:email',
        max: config.AUTH_RATE_LIMIT_RESEND_EMAIL_MAX,
        windowSeconds: config.AUTH_RATE_LIMIT_RESEND_EMAIL_WINDOW_SECONDS,
        keyBuilder: emailKey
      }
    ]),
    me: createRateLimitMiddleware(store, [
      {
        scope: 'me:ip',
        max: config.AUTH_RATE_LIMIT_ME_IP_MAX,
        windowSeconds: config.AUTH_RATE_LIMIT_ME_IP_WINDOW_SECONDS,
        keyBuilder: ipKey
      }
    ])
  };
}
