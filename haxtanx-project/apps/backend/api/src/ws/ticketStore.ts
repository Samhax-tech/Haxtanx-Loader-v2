import crypto from 'node:crypto';
import { z } from 'zod';
import type { Logger } from '@haxtanx/logger';
import { AuthError, isAuthError } from '../auth/errors.js';

export const WS_TICKET_KEY_PREFIX = 'haxtanx:v2:ws:ticket:';
export const WS_TICKET_DEFAULT_TTL_SECONDS = 30;
const WS_TICKET_HKDF_SALT = 'haxtanx-v2-token-salt';
const WS_TICKET_HKDF_INFO = 'ws-ticket-hmac';
const VALID_RAW_TICKET_REGEX = /^[A-Za-z0-9_-]{32,128}$/;
const DEFAULT_REDIS_COMMAND_TIMEOUT_MS = 2000;
const DEFAULT_UNAVAILABLE_RETRY_AFTER_SECONDS = 15;

/**
 * Atomic single-command Lua GET-and-DEL fallback for Redis servers < 6.2 that
 * do not support native GETDEL. Guarantees single-use consumption under concurrency.
 * Never implemented as separate client-side GET then DEL commands.
 */
export const WS_TICKET_ATOMIC_GETDEL_LUA = `
local v = redis.call('GET', KEYS[1])
if v then
  redis.call('DEL', KEYS[1])
end
return v
`;

export interface WsTicketRedisClient {
  status: string;
  options?: {
    enableOfflineQueue?: boolean;
    maxRetriesPerRequest?: number | null;
  };
  connect(): Promise<void>;
  set(key: string, value: string, expiryMode: 'EX', ttlSeconds: number): Promise<'OK' | null>;
  getdel(key: string): Promise<string | null>;
  eval(script: string, numkeys: number, ...args: string[]): Promise<unknown>;
}

export interface IssueWsTicketInput {
  userId: string;
  sessionId: string;
  origin: string;
}

export interface IssuedWsTicket {
  ticket: string;
  expiresInSeconds: number;
  expiresAt: string;
}

export interface VerifiedWsTicketPayload {
  userId: string;
  sessionId: string;
  origin: string;
  issuedAt: number;
  expiresAt: number;
}

export interface ConsumeWsTicketOptions {
  expectedOrigin: string | null;
  expectedUserId?: string;
  expectedSessionId?: string;
}

export type ConsumeWsTicketResult =
  | { outcome: 'valid'; ticket: VerifiedWsTicketPayload }
  | { outcome: 'invalid' }
  | { outcome: 'expired' }
  | { outcome: 'origin_mismatch' }
  | { outcome: 'binding_mismatch' };

export interface WsTicketStore {
  issue(input: IssueWsTicketInput): Promise<IssuedWsTicket>;
  consume(rawTicket: string, options: ConsumeWsTicketOptions): Promise<ConsumeWsTicketResult>;
}

const storedWsTicketSchema = z.object({
  v: z.literal(1),
  userId: z.string().uuid(),
  sessionId: z.string().uuid(),
  origin: z.string().min(1).max(255),
  issuedAt: z.number().int().positive(),
  expiresAt: z.number().int().positive()
});

function createTicketUnavailableError(): AuthError {
  return new AuthError(
    503,
    'WS_TICKET_STORE_UNAVAILABLE',
    'WebSocket ticket service is temporarily unavailable. Please retry shortly.',
    DEFAULT_UNAVAILABLE_RETRY_AFTER_SECONDS
  );
}

function deriveTicketHmacKey(secret: string): Buffer {
  return Buffer.from(
    crypto.hkdfSync('sha256', secret, WS_TICKET_HKDF_SALT, WS_TICKET_HKDF_INFO, 32)
  );
}

function isUnknownGetDelCommandError(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  return /unknown command/i.test(error.message) && /getdel/i.test(error.message);
}

function timingSafeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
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

export interface RedisWsTicketStoreOptions {
  redis: WsTicketRedisClient;
  tokenHashSecret: string;
  tokenHashSecretPrevious?: string;
  ttlSeconds?: number;
  useLuaConsume?: boolean;
  logger: Logger;
  keyPrefix?: string;
  commandTimeoutMs?: number;
  now?: () => Date;
}

/**
 * Authoritative Redis-backed single-use WebSocket ticket store.
 * - Stores only a keyed HMAC-SHA-256 digest of the opaque ticket as the Redis key.
 * - Never stores raw tickets in Redis keys, Redis values, logs, or error messages.
 * - Consumes tickets atomically via GETDEL (Redis >= 6.2) with automatic atomic Lua
 *   GET-and-DEL fallback if Redis reports `ERR unknown command 'GETDEL'`.
 * - Fails closed with HTTP 503 on Redis unavailability or errors (never in-memory fallback).
 */
export class RedisWsTicketStore implements WsTicketStore {
  private readonly redis: WsTicketRedisClient;
  private readonly primaryHmacKey: Buffer;
  private readonly previousHmacKey?: Buffer;
  private readonly ttlSeconds: number;
  private readonly logger: Logger;
  private readonly keyPrefix: string;
  private readonly commandTimeoutMs: number;
  private readonly now: () => Date;
  private forceLuaConsume: boolean;

  constructor(options: RedisWsTicketStoreOptions) {
    this.redis = options.redis;
    this.primaryHmacKey = deriveTicketHmacKey(options.tokenHashSecret);
    this.previousHmacKey = options.tokenHashSecretPrevious
      ? deriveTicketHmacKey(options.tokenHashSecretPrevious)
      : undefined;
    const rawTtl = options.ttlSeconds ?? WS_TICKET_DEFAULT_TTL_SECONDS;
    this.ttlSeconds = Math.max(10, Math.min(60, Math.floor(rawTtl)));
    this.forceLuaConsume = Boolean(options.useLuaConsume);
    this.logger = options.logger;
    this.keyPrefix = options.keyPrefix ?? WS_TICKET_KEY_PREFIX;
    this.commandTimeoutMs = Math.max(
      100,
      Math.floor(options.commandTimeoutMs ?? DEFAULT_REDIS_COMMAND_TIMEOUT_MS)
    );
    this.now = options.now ?? (() => new Date());
    if (this.redis.options && this.redis.options.enableOfflineQueue !== false) {
      this.logger.warn(
        {
          event: 'ws_ticket.redis_offline_queue_enabled',
          enableOfflineQueue: this.redis.options.enableOfflineQueue ?? true
        },
        'WebSocket ticket store was constructed with Redis offline queueing enabled; use createFailFastRedisConnection to prevent post-timeout command replay'
      );
    }
  }

  public isUsingLuaFallback(): boolean {
    return this.forceLuaConsume;
  }

  private hashWithKey(rawTicket: string, key: Buffer): string {
    return crypto.createHmac('sha256', key).update(rawTicket, 'utf8').digest('hex');
  }

  private candidateRedisKeys(rawTicket: string): string[] {
    const primary = `${this.keyPrefix}${this.hashWithKey(rawTicket, this.primaryHmacKey)}`;
    if (!this.previousHmacKey) {
      return [primary];
    }
    const previous = `${this.keyPrefix}${this.hashWithKey(rawTicket, this.previousHmacKey)}`;
    return previous === primary ? [primary] : [primary, previous];
  }

  private async ensureRedisReady(): Promise<void> {
    if (this.redis.status === 'wait') {
      await withTimeout(this.redis.connect(), this.commandTimeoutMs, 'Redis WS ticket connect');
    }
    if (this.redis.status !== 'ready') {
      throw new Error(`Redis client is not ready (status=${this.redis.status})`);
    }
  }

  private async atomicGetDel(redisKey: string): Promise<string | null> {
    if (!this.forceLuaConsume) {
      try {
        const value = await withTimeout(
          this.redis.getdel(redisKey),
          this.commandTimeoutMs,
          'Redis WS ticket GETDEL'
        );
        return typeof value === 'string' ? value : null;
      } catch (error) {
        if (isUnknownGetDelCommandError(error)) {
          this.forceLuaConsume = true;
          this.logger.warn(
            { event: 'ws_ticket.getdel_unsupported_using_lua_fallback' },
            'Redis server does not support GETDEL; switching to atomic Lua GET-and-DEL fallback'
          );
          // Fall through immediately to execute the atomic Lua script.
        } else {
          throw error;
        }
      }
    }

    const value = await withTimeout(
      this.redis.eval(WS_TICKET_ATOMIC_GETDEL_LUA, 1, redisKey),
      this.commandTimeoutMs,
      'Redis WS ticket Lua GETDEL'
    );
    return typeof value === 'string' ? value : null;
  }

  public async issue(input: IssueWsTicketInput): Promise<IssuedWsTicket> {
    const origin = input.origin.trim();
    if (!origin || !input.userId || !input.sessionId) {
      throw new AuthError(400, 'INVALID_WS_TICKET_REQUEST', 'Invalid WebSocket ticket request');
    }

    const rawTicket = crypto.randomBytes(32).toString('base64url');
    const digest = this.hashWithKey(rawTicket, this.primaryHmacKey);
    const redisKey = `${this.keyPrefix}${digest}`;

    const issuedAtMs = this.now().getTime();
    const expiresAtMs = issuedAtMs + this.ttlSeconds * 1000;

    const payload = JSON.stringify({
      v: 1,
      userId: input.userId,
      sessionId: input.sessionId,
      origin,
      issuedAt: issuedAtMs,
      expiresAt: expiresAtMs
    });

    try {
      await this.ensureRedisReady();
      const setResult = await withTimeout(
        this.redis.set(redisKey, payload, 'EX', this.ttlSeconds),
        this.commandTimeoutMs,
        'Redis WS ticket SET'
      );
      if (setResult !== 'OK') {
        throw new Error('Unexpected Redis SET result while storing WS ticket');
      }
    } catch (error) {
      if (isAuthError(error)) {
        throw error;
      }
      this.logger.warn(
        {
          event: 'ws_ticket.redis_issue_failed',
          err: error instanceof Error ? error.message : 'Unknown Redis error'
        },
        'Failed to store WebSocket ticket in Redis; failing closed with HTTP 503'
      );
      throw createTicketUnavailableError();
    }

    return {
      ticket: rawTicket,
      expiresInSeconds: this.ttlSeconds,
      expiresAt: new Date(expiresAtMs).toISOString()
    };
  }

  public async consume(
    rawTicket: string,
    options: ConsumeWsTicketOptions
  ): Promise<ConsumeWsTicketResult> {
    if (typeof rawTicket !== 'string' || !VALID_RAW_TICKET_REGEX.test(rawTicket)) {
      return { outcome: 'invalid' };
    }

    let rawStored: string | null = null;
    try {
      await this.ensureRedisReady();
      const keys = this.candidateRedisKeys(rawTicket);
      for (const redisKey of keys) {
        const value = await this.atomicGetDel(redisKey);
        if (value !== null) {
          rawStored = value;
          break;
        }
      }
    } catch (error) {
      if (isAuthError(error)) {
        throw error;
      }
      this.logger.warn(
        {
          event: 'ws_ticket.redis_consume_failed',
          err: error instanceof Error ? error.message : 'Unknown Redis error'
        },
        'Failed to consume WebSocket ticket from Redis; failing closed with HTTP 503'
      );
      throw createTicketUnavailableError();
    }

    if (rawStored === null) {
      return { outcome: 'invalid' };
    }

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(rawStored);
    } catch {
      return { outcome: 'invalid' };
    }

    const parsed = storedWsTicketSchema.safeParse(parsedJson);
    if (!parsed.success) {
      return { outcome: 'invalid' };
    }

    const record = parsed.data;
    const nowMs = this.now().getTime();
    if (record.expiresAt <= nowMs) {
      return { outcome: 'expired' };
    }

    const expectedOrigin =
      typeof options.expectedOrigin === 'string' ? options.expectedOrigin.trim() : '';
    if (!expectedOrigin || !timingSafeStringEqual(expectedOrigin, record.origin)) {
      return { outcome: 'origin_mismatch' };
    }

    if (
      options.expectedUserId !== undefined &&
      !timingSafeStringEqual(options.expectedUserId, record.userId)
    ) {
      return { outcome: 'binding_mismatch' };
    }

    if (
      options.expectedSessionId !== undefined &&
      !timingSafeStringEqual(options.expectedSessionId, record.sessionId)
    ) {
      return { outcome: 'binding_mismatch' };
    }

    return {
      outcome: 'valid',
      ticket: {
        userId: record.userId,
        sessionId: record.sessionId,
        origin: record.origin,
        issuedAt: record.issuedAt,
        expiresAt: record.expiresAt
      }
    };
  }
}

/**
 * Fail-closed sentinel ticket store used when Redis is not configured.
 * Guarantees WebSocket ticket issuance and consumption never fall back to local memory.
 */
export class UnavailableWsTicketStore implements WsTicketStore {
  private readonly logger?: Logger;

  constructor(logger?: Logger) {
    this.logger = logger;
  }

  public async issue(): Promise<IssuedWsTicket> {
    this.logger?.warn(
      { event: 'ws_ticket.redis_unconfigured' },
      'WebSocket ticket store backend is unavailable; failing closed with HTTP 503'
    );
    throw createTicketUnavailableError();
  }

  public async consume(): Promise<ConsumeWsTicketResult> {
    this.logger?.warn(
      { event: 'ws_ticket.redis_unconfigured' },
      'WebSocket ticket store backend is unavailable; failing closed with HTTP 503'
    );
    throw createTicketUnavailableError();
  }
}
