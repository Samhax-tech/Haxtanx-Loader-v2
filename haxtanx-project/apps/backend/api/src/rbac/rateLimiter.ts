import crypto from 'node:crypto';
import type http from 'node:http';
import net from 'node:net';
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import type { ApiConfig } from '@haxtanx/config';
import type { Logger } from '@haxtanx/logger';
import { AuthError, isAuthError } from '../auth/errors.js';
import type { RequestAuthContext } from '../auth/middleware.js';
import type { RateLimitIncrementResult, RateLimitStore } from '../auth/rateLimiter.js';

export const PHASE2B_RATE_LIMIT_KEY_PREFIX = 'haxtanx:v2:rl:';
const RATE_LIMIT_HKDF_SALT = 'haxtanx-v2-token-salt';
const RATE_LIMIT_HKDF_INFO = 'phase2b-rate-limit-key';
const SAFE_RATE_LIMIT_KEY_REGEX = /^[a-z0-9:_-]{3,128}$/;
const DEFAULT_REDIS_COMMAND_TIMEOUT_MS = 2000;
const DEFAULT_UNAVAILABLE_RETRY_AFTER_SECONDS = 15;

export const PHASE2B_RATE_LIMIT_SCOPES = new Set([
  'bots:ip',
  'bots:user:read',
  'bots:user:write',
  'bots:user:mutate',
  'admin:ip',
  'admin:user:read',
  'admin:user:write',
  'ws_ticket:ip',
  'ws_ticket:user',
  'ws_upgrade:ip'
] as const);

export type Phase2BRateLimitScope =
  | 'bots:ip'
  | 'bots:user:read'
  | 'bots:user:write'
  | 'bots:user:mutate'
  | 'admin:ip'
  | 'admin:user:read'
  | 'admin:user:write'
  | 'ws_ticket:ip'
  | 'ws_ticket:user'
  | 'ws_upgrade:ip';

/**
 * Single-key atomic fixed-window counter in Redis.
 * Executes INCR + conditional PEXPIRE + PTTL inside a single Lua script so counters
 * and expirations are strictly atomic without race conditions or immortal keys.
 */
export const PHASE2B_ATOMIC_FIXED_WINDOW_LUA = `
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

export interface RateLimitRedisClient {
  status: string;
  options?: {
    enableOfflineQueue?: boolean;
    maxRetriesPerRequest?: number | null;
  };
  connect(): Promise<void>;
  eval(script: string, numkeys: number, ...args: string[]): Promise<unknown>;
}

function createRateLimitUnavailableError(): AuthError {
  return new AuthError(
    503,
    'RATE_LIMITER_UNAVAILABLE',
    'Rate limiting service is temporarily unavailable. Please retry shortly.',
    DEFAULT_UNAVAILABLE_RETRY_AFTER_SECONDS
  );
}

async function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
  // Prevent late unhandled rejections if the timeout wins the race first.
  promise.catch(() => undefined);
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          reject(new Error(`${label} timed out after ${timeoutMs}ms`));
        }, timeoutMs);
        timer.unref?.();
      })
    ]);
  } finally {
    if (timer) {
      clearTimeout(timer);
    }
  }
}

/**
 * Strictly fail-closed Redis-backed rate limit store for Phase 2B routes.
 * - Redis is authoritative; never falls back to per-process memory.
 * - Rejects with HTTP 503 whenever Redis is disconnected, unhealthy, times out, or errors.
 */
export class FailClosedRedisRateLimitStore implements RateLimitStore {
  private readonly redis: RateLimitRedisClient;
  private readonly logger: Logger;
  private readonly keyPrefix: string;
  private readonly commandTimeoutMs: number;

  constructor(options: {
    redis: RateLimitRedisClient;
    logger: Logger;
    keyPrefix?: string;
    commandTimeoutMs?: number;
  }) {
    this.redis = options.redis;
    this.logger = options.logger;
    this.keyPrefix = options.keyPrefix ?? PHASE2B_RATE_LIMIT_KEY_PREFIX;
    this.commandTimeoutMs = Math.max(
      100,
      Math.floor(options.commandTimeoutMs ?? DEFAULT_REDIS_COMMAND_TIMEOUT_MS)
    );
    if (this.redis.options && this.redis.options.enableOfflineQueue !== false) {
      this.logger.warn(
        {
          event: 'rate_limiter.redis_offline_queue_enabled',
          enableOfflineQueue: this.redis.options.enableOfflineQueue ?? true
        },
        'Phase 2B Redis rate limiter was constructed with offline queueing enabled; use createFailFastRedisConnection to prevent post-timeout command replay'
      );
    }
  }

  public async increment(key: string, windowSeconds: number): Promise<RateLimitIncrementResult> {
    if (!SAFE_RATE_LIMIT_KEY_REGEX.test(key)) {
      this.logger.warn(
        { event: 'rate_limiter.invalid_key_rejected' },
        'Rejected unsafe Phase 2B rate limiter key'
      );
      throw createRateLimitUnavailableError();
    }

    if (!Number.isFinite(windowSeconds) || windowSeconds < 1 || windowSeconds > 86_400) {
      throw createRateLimitUnavailableError();
    }

    try {
      if (this.redis.status === 'wait') {
        await withTimeout(this.redis.connect(), this.commandTimeoutMs, 'Redis connect');
      }

      if (this.redis.status !== 'ready') {
        throw new Error(`Redis client is not ready (status=${this.redis.status})`);
      }

      const windowMs = Math.max(1000, Math.floor(windowSeconds) * 1000);
      const rawResult = await withTimeout(
        this.redis.eval(
          PHASE2B_ATOMIC_FIXED_WINDOW_LUA,
          1,
          `${this.keyPrefix}${key}`,
          String(windowMs)
        ),
        this.commandTimeoutMs,
        'Redis rate limit eval'
      );

      if (!Array.isArray(rawResult) || rawResult.length < 2) {
        throw new Error('Malformed Redis rate limiter Lua response');
      }

      const [rawCountValue, rawTtlValue] = rawResult;
      const isNumericInput = (value: unknown): value is number | string =>
        typeof value === 'number' || (typeof value === 'string' && value.trim().length > 0);

      if (!isNumericInput(rawCountValue) || !isNumericInput(rawTtlValue)) {
        throw new Error('Non-numeric Redis rate limiter Lua response');
      }

      const count = Number(rawCountValue);
      const rawTtlMs = Number(rawTtlValue);

      if (!Number.isInteger(count) || count < 1 || !Number.isFinite(rawTtlMs)) {
        throw new Error('Invalid Redis rate limiter Lua response values');
      }

      const ttlMs = Math.max(1000, rawTtlMs);
      return {
        count,
        retryAfterSeconds: Math.max(1, Math.ceil(ttlMs / 1000))
      };
    } catch (error) {
      if (isAuthError(error)) {
        throw error;
      }
      this.logger.warn(
        {
          event: 'rate_limiter.redis_unavailable',
          err: error instanceof Error ? error.message : 'Unknown Redis error'
        },
        'Phase 2B Redis rate limiter unavailable; failing closed with HTTP 503'
      );
      throw createRateLimitUnavailableError();
    }
  }
}

/**
 * Fail-closed sentinel store used when Redis is not configured or unavailable.
 * Guarantees Phase 2B HTTP rate limiters never fall back to local memory.
 */
export class UnavailableRateLimitStore implements RateLimitStore {
  private readonly logger?: Logger;

  constructor(logger?: Logger) {
    this.logger = logger;
  }

  public async increment(): Promise<RateLimitIncrementResult> {
    this.logger?.warn(
      { event: 'rate_limiter.redis_unconfigured' },
      'Phase 2B Redis rate limiter backend is unavailable; failing closed with HTTP 503'
    );
    throw createRateLimitUnavailableError();
  }
}

export function normalizeIpAddress(raw: string | undefined | null): string {
  const normalized = (raw ?? 'unknown').trim().toLowerCase();
  if (normalized.length === 0) return 'unknown';
  return normalized.startsWith('::ffff:') ? normalized.slice('::ffff:'.length) : normalized;
}

/**
 * Extracts the trusted client IP from Express's `req.ip` (governed exclusively
 * by validated `TRUST_PROXY_VALUE`: `false` or integer `0..5`), normalizing
 * IPv4-mapped IPv6 addresses so `::ffff:127.0.0.1` and `127.0.0.1` share one bucket.
 */
export function getTrustedRequestIp(req: Request): string {
  return normalizeIpAddress(req.ip || req.socket.remoteAddress || 'unknown');
}

/**
 * Extracts the trusted client IP from a raw HTTP upgrade `IncomingMessage`
 * (where Express's `req.ip` does not run) using validated `TRUST_PROXY_VALUE`
 * (`false` or explicit integer hop count `0..5`). Rejects spoofed or malformed
 * `X-Forwarded-For` entries outside trusted hops.
 */
export function resolveTrustedUpgradeIp(
  req: http.IncomingMessage,
  trustProxyValue: false | number
): string {
  const socketIp = normalizeIpAddress(req.socket?.remoteAddress);
  if (trustProxyValue === false || trustProxyValue <= 0) {
    return socketIp;
  }

  const rawXff = req.headers['x-forwarded-for'];
  const headerValue = Array.isArray(rawXff) ? rawXff.join(',') : rawXff;
  if (typeof headerValue !== 'string' || headerValue.trim().length === 0) {
    return socketIp;
  }

  const xffEntries = headerValue
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);

  let resolved = socketIp;
  let hopsConsumed = 0;

  for (let i = xffEntries.length - 1; i >= 0 && hopsConsumed < trustProxyValue; i -= 1) {
    const candidate = normalizeIpAddress(xffEntries[i]);
    if (net.isIP(candidate) === 0) {
      break;
    }
    resolved = candidate;
    hopsConsumed += 1;
  }

  return resolved;
}

export interface Phase2BRateLimitRule {
  scope: Phase2BRateLimitScope;
  max: number;
  windowSeconds: number;
  keyBuilder: (req: Request, res: Response) => string | null;
}

export function createFailClosedRateLimitMiddleware(
  store: RateLimitStore,
  rules: readonly Phase2BRateLimitRule[],
  logger?: Logger
): RequestHandler {
  for (const rule of rules) {
    if (!PHASE2B_RATE_LIMIT_SCOPES.has(rule.scope)) {
      throw new Error(`Unsupported Phase 2B rate limit scope: ${String(rule.scope)}`);
    }
  }

  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    try {
      let tightestLimit: number | null = null;
      let tightestRemaining: number | null = null;
      let tightestReset: number | null = null;

      for (const rule of rules) {
        let rawKey: string | null;
        try {
          rawKey = rule.keyBuilder(req, res);
        } catch (keyError) {
          logger?.warn(
            {
              event: 'rate_limiter.key_builder_error',
              scope: rule.scope,
              err: keyError instanceof Error ? keyError.message : 'Unknown key builder error'
            },
            'Phase 2B rate limiter key builder threw unexpectedly; failing closed with HTTP 503'
          );
          next(createRateLimitUnavailableError());
          return;
        }

        const key = typeof rawKey === 'string' ? rawKey.trim() : '';
        if (key.length === 0) {
          logger?.warn(
            {
              event: 'rate_limiter.missing_key',
              scope: rule.scope
            },
            'Phase 2B rate limiter could not derive a valid key; failing closed with HTTP 503'
          );
          next(createRateLimitUnavailableError());
          return;
        }

        let incrementResult: RateLimitIncrementResult;
        try {
          incrementResult = await store.increment(`${rule.scope}:${key}`, rule.windowSeconds);
        } catch (storeError) {
          if (isAuthError(storeError)) {
            next(storeError);
            return;
          }
          logger?.warn(
            {
              event: 'rate_limiter.backend_error',
              scope: rule.scope,
              err: storeError instanceof Error ? storeError.message : 'Unknown store error'
            },
            'Phase 2B rate limiter failed unexpectedly; failing closed with HTTP 503'
          );
          next(createRateLimitUnavailableError());
          return;
        }

        const { count, retryAfterSeconds } = incrementResult;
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

export interface BotsRateLimiters {
  ip: RequestHandler;
  userRead: RequestHandler;
  userWrite: RequestHandler;
  userMutate: RequestHandler;
}

export interface AdminRateLimiters {
  ip: RequestHandler;
  userRead: RequestHandler;
  userWrite: RequestHandler;
  userByMethod: RequestHandler;
}

export interface WsTicketRateLimiters {
  ip: RequestHandler;
  user: RequestHandler;
}

export interface WsUpgradeRateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  retryAfterSeconds: number;
  trustedIp: string;
}

export interface WsUpgradeRateLimiter {
  checkIp(req: http.IncomingMessage): Promise<WsUpgradeRateLimitResult>;
}

export interface Phase2BRateLimiters {
  bots: BotsRateLimiters;
  admin: AdminRateLimiters;
  wsTicket: WsTicketRateLimiters;
  wsUpgrade: WsUpgradeRateLimiter;
}

function deriveRateLimitKeyMaterial(tokenHashSecret: string): Buffer {
  return Buffer.from(
    crypto.hkdfSync('sha256', tokenHashSecret, RATE_LIMIT_HKDF_SALT, RATE_LIMIT_HKDF_INFO, 32)
  );
}

export function createPhase2BRateLimiters(deps: {
  config: ApiConfig;
  store: RateLimitStore;
  logger?: Logger;
}): Phase2BRateLimiters {
  const { config, store, logger } = deps;
  const hmacKey = deriveRateLimitKeyMaterial(config.TOKEN_HASH_SECRET);

  const hashDimension = (dimension: string, value: string): string =>
    crypto
      .createHmac('sha256', hmacKey)
      .update(`${dimension}:${value}`, 'utf8')
      .digest('hex')
      .slice(0, 32);

  const ipKey = (req: Request): string => `ip_${hashDimension('ip', getTrustedRequestIp(req))}`;

  const authenticatedUserKey = (_req: Request, res: Response): string | null => {
    const auth = res.locals.auth as RequestAuthContext | undefined;
    const userId = typeof auth?.user?.id === 'string' ? auth.user.id.trim() : '';
    if (userId.length === 0) {
      return null;
    }
    return `u_${hashDimension('user', userId)}`;
  };

  const adminUserRead = createFailClosedRateLimitMiddleware(
    store,
    [
      {
        scope: 'admin:user:read',
        max: config.ADMIN_RATE_LIMIT_USER_READ_MAX,
        windowSeconds: config.ADMIN_RATE_LIMIT_USER_READ_WINDOW_SECONDS,
        keyBuilder: authenticatedUserKey
      }
    ],
    logger
  );

  const adminUserWrite = createFailClosedRateLimitMiddleware(
    store,
    [
      {
        scope: 'admin:user:write',
        max: config.ADMIN_RATE_LIMIT_USER_WRITE_MAX,
        windowSeconds: config.ADMIN_RATE_LIMIT_USER_WRITE_WINDOW_SECONDS,
        keyBuilder: authenticatedUserKey
      }
    ],
    logger
  );

  const adminUserByMethod: RequestHandler = (req, res, next) => {
    const method = req.method.toUpperCase();
    if (method === 'GET' || method === 'HEAD') {
      adminUserRead(req, res, next);
      return;
    }
    adminUserWrite(req, res, next);
  };

  return {
    bots: {
      ip: createFailClosedRateLimitMiddleware(
        store,
        [
          {
            scope: 'bots:ip',
            max: config.BOTS_RATE_LIMIT_IP_MAX,
            windowSeconds: config.BOTS_RATE_LIMIT_IP_WINDOW_SECONDS,
            keyBuilder: ipKey
          }
        ],
        logger
      ),
      userRead: createFailClosedRateLimitMiddleware(
        store,
        [
          {
            scope: 'bots:user:read',
            max: config.BOTS_RATE_LIMIT_USER_READ_MAX,
            windowSeconds: config.BOTS_RATE_LIMIT_USER_READ_WINDOW_SECONDS,
            keyBuilder: authenticatedUserKey
          }
        ],
        logger
      ),
      userWrite: createFailClosedRateLimitMiddleware(
        store,
        [
          {
            scope: 'bots:user:write',
            max: config.BOTS_RATE_LIMIT_USER_WRITE_MAX,
            windowSeconds: config.BOTS_RATE_LIMIT_USER_WRITE_WINDOW_SECONDS,
            keyBuilder: authenticatedUserKey
          }
        ],
        logger
      ),
      userMutate: createFailClosedRateLimitMiddleware(
        store,
        [
          {
            scope: 'bots:user:mutate',
            max: config.BOTS_RATE_LIMIT_USER_MUTATE_MAX,
            windowSeconds: config.BOTS_RATE_LIMIT_USER_MUTATE_WINDOW_SECONDS,
            keyBuilder: authenticatedUserKey
          }
        ],
        logger
      )
    },
    admin: {
      ip: createFailClosedRateLimitMiddleware(
        store,
        [
          {
            scope: 'admin:ip',
            max: config.ADMIN_RATE_LIMIT_IP_MAX,
            windowSeconds: config.ADMIN_RATE_LIMIT_IP_WINDOW_SECONDS,
            keyBuilder: ipKey
          }
        ],
        logger
      ),
      userRead: adminUserRead,
      userWrite: adminUserWrite,
      userByMethod: adminUserByMethod
    },
    wsTicket: {
      ip: createFailClosedRateLimitMiddleware(
        store,
        [
          {
            scope: 'ws_ticket:ip',
            max: config.WS_TICKET_RATE_LIMIT_IP_MAX,
            windowSeconds: config.WS_TICKET_RATE_LIMIT_IP_WINDOW_SECONDS,
            keyBuilder: ipKey
          }
        ],
        logger
      ),
      user: createFailClosedRateLimitMiddleware(
        store,
        [
          {
            scope: 'ws_ticket:user',
            max: config.WS_TICKET_RATE_LIMIT_USER_MAX,
            windowSeconds: config.WS_TICKET_RATE_LIMIT_USER_WINDOW_SECONDS,
            keyBuilder: authenticatedUserKey
          }
        ],
        logger
      )
    },
    wsUpgrade: {
      async checkIp(req: http.IncomingMessage): Promise<WsUpgradeRateLimitResult> {
        const trustedIp = resolveTrustedUpgradeIp(req, config.TRUST_PROXY_VALUE);
        const key = `ip_${hashDimension('ip', trustedIp)}`;
        let incrementResult: RateLimitIncrementResult;
        try {
          incrementResult = await store.increment(
            `ws_upgrade:ip:${key}`,
            config.WS_UPGRADE_RATE_LIMIT_IP_WINDOW_SECONDS
          );
        } catch (error) {
          if (isAuthError(error)) {
            throw error;
          }
          logger?.warn(
            {
              event: 'rate_limiter.ws_upgrade_backend_error',
              err: error instanceof Error ? error.message : 'Unknown store error'
            },
            'WebSocket upgrade rate limiter backend failed; failing closed with HTTP 503'
          );
          throw createRateLimitUnavailableError();
        }

        const limit = config.WS_UPGRADE_RATE_LIMIT_IP_MAX;
        const remaining = Math.max(0, limit - incrementResult.count);
        return {
          allowed: incrementResult.count <= limit,
          limit,
          remaining,
          retryAfterSeconds: incrementResult.retryAfterSeconds,
          trustedIp
        };
      }
    }
  };
}
