import crypto from 'node:crypto';
import { z } from 'zod';
import {
  createDedicatedListenerClient,
  sql,
  type Database
} from '@haxtanx/database';
import type { Logger } from '@haxtanx/logger';

export const PG_SECURITY_REVOCATIONS_CHANNEL = 'haxtanx_v2_security_revocations';

const PG_NOTIFY_HKDF_SALT = 'haxtanx-v2-token-salt';
const PG_NOTIFY_HKDF_INFO = 'pg-notify-hmac';
const MAX_NOTIFICATION_PAYLOAD_BYTES = 1024;
const DEFAULT_MAX_CLOCK_SKEW_MS = 60_000;
const DEFAULT_DEDUP_MAX_ENTRIES = 10_000;
const DEFAULT_DEDUP_TTL_MS = 5 * 60_000;
const DEFAULT_RECONNECT_BASE_MS = 500;
const DEFAULT_RECONNECT_MAX_MS = 10_000;
const SAFE_REASON_REGEX = /^[a-zA-Z0-9_.:-]{1,64}$/;
const HEX_SHA256_REGEX = /^[0-9a-f]{64}$/;

const idFieldSchema = z.string().trim().min(1).max(64);
const isoTimestampSchema = z
  .string()
  .trim()
  .min(1)
  .max(64)
  .refine((value) => Number.isFinite(Date.parse(value)), 'Invalid ISO timestamp');

const baseEnvelopeFields = {
  v: z.literal(1),
  eventId: idFieldSchema,
  originInstanceId: idFieldSchema,
  emittedAt: isoTimestampSchema,
  sig: z.string().regex(HEX_SHA256_REGEX, 'Invalid HMAC signature format')
};

const sessionRevokedSchema = z
  .object({
    ...baseEnvelopeFields,
    type: z.literal('session_revoked'),
    userId: idFieldSchema,
    sessionId: idFieldSchema,
    reason: z.string().regex(SAFE_REASON_REGEX, 'Invalid revocation reason')
  })
  .strict();

const userSuspendedSchema = z
  .object({
    ...baseEnvelopeFields,
    type: z.literal('user_suspended'),
    userId: idFieldSchema,
    status: z.enum(['suspended', 'disabled'])
  })
  .strict();

const fullOwnerRevokedSchema = z
  .object({
    ...baseEnvelopeFields,
    type: z.literal('full_owner_revoked'),
    userId: idFieldSchema
  })
  .strict();

const botDeletedSchema = z
  .object({
    ...baseEnvelopeFields,
    type: z.literal('bot_deleted'),
    botId: idFieldSchema
  })
  .strict();

const botTransferredSchema = z
  .object({
    ...baseEnvelopeFields,
    type: z.literal('bot_transferred'),
    botId: idFieldSchema,
    newOwnerUserId: idFieldSchema
  })
  .strict();

const signedNotificationSchema = z.discriminatedUnion('type', [
  sessionRevokedSchema,
  userSuspendedSchema,
  fullOwnerRevokedSchema,
  botDeletedSchema,
  botTransferredSchema
]);

export type SecurityRevocationNotificationInput =
  | {
      type: 'session_revoked';
      userId: string;
      sessionId: string;
      reason: string;
    }
  | {
      type: 'user_suspended';
      userId: string;
      status: 'suspended' | 'disabled';
    }
  | {
      type: 'full_owner_revoked';
      userId: string;
    }
  | {
      type: 'bot_deleted';
      botId: string;
    }
  | {
      type: 'bot_transferred';
      botId: string;
      newOwnerUserId: string;
    };

export type SignedSecurityRevocationNotification = z.infer<typeof signedNotificationSchema>;

type DistributiveOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never;
type UnsignedSecurityRevocationNotification = DistributiveOmit<
  SignedSecurityRevocationNotification,
  'sig'
>;

export type NotificationVerifyFailureReason =
  | 'payload_too_large'
  | 'invalid_json'
  | 'schema_rejected'
  | 'clock_skew_exceeded'
  | 'invalid_signature';

export type VerifyNotificationResult =
  | { ok: true; event: SignedSecurityRevocationNotification }
  | { ok: false; reason: NotificationVerifyFailureReason };

export type SqlExecutor = Pick<Database, 'execute'>;

export interface PostCommitRevocationEmitter {
  emitInTransaction(
    tx: SqlExecutor,
    input: SecurityRevocationNotificationInput
  ): Promise<SignedSecurityRevocationNotification>;
}

export interface PgRevocationSignerOptions {
  tokenHashSecret: string;
  tokenHashSecretPrevious?: string;
  instanceId?: string;
  maxClockSkewMs?: number;
  now?: () => Date;
}

function deriveNotifyHmacKey(secret: string): Buffer {
  return Buffer.from(
    crypto.hkdfSync('sha256', secret, PG_NOTIFY_HKDF_SALT, PG_NOTIFY_HKDF_INFO, 32)
  );
}

function normalizeRevocationReason(reason: string): string {
  const trimmed = reason.trim();
  if (SAFE_REASON_REGEX.test(trimmed)) {
    return trimmed;
  }
  return 'session_revoked';
}

function buildCanonicalSigningInput(payload: UnsignedSecurityRevocationNotification): string {
  switch (payload.type) {
    case 'session_revoked':
      return JSON.stringify([
        payload.v,
        payload.eventId,
        payload.originInstanceId,
        payload.emittedAt,
        payload.type,
        payload.userId,
        payload.sessionId,
        payload.reason
      ]);
    case 'user_suspended':
      return JSON.stringify([
        payload.v,
        payload.eventId,
        payload.originInstanceId,
        payload.emittedAt,
        payload.type,
        payload.userId,
        payload.status
      ]);
    case 'full_owner_revoked':
      return JSON.stringify([
        payload.v,
        payload.eventId,
        payload.originInstanceId,
        payload.emittedAt,
        payload.type,
        payload.userId
      ]);
    case 'bot_deleted':
      return JSON.stringify([
        payload.v,
        payload.eventId,
        payload.originInstanceId,
        payload.emittedAt,
        payload.type,
        payload.botId
      ]);
    case 'bot_transferred':
      return JSON.stringify([
        payload.v,
        payload.eventId,
        payload.originInstanceId,
        payload.emittedAt,
        payload.type,
        payload.botId,
        payload.newOwnerUserId
      ]);
  }
}

function computeHmacHex(key: Buffer, message: string): string {
  return crypto.createHmac('sha256', key).update(message, 'utf8').digest('hex');
}

function constantTimeHexEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}

export class PgRevocationSigner {
  private readonly primaryKey: Buffer;
  private readonly previousKey?: Buffer;
  private readonly instanceId: string;
  private readonly maxClockSkewMs: number;
  private readonly now: () => Date;

  constructor(options: PgRevocationSignerOptions) {
    this.primaryKey = deriveNotifyHmacKey(options.tokenHashSecret);
    this.previousKey = options.tokenHashSecretPrevious
      ? deriveNotifyHmacKey(options.tokenHashSecretPrevious)
      : undefined;
    this.instanceId = options.instanceId ?? crypto.randomUUID();
    this.maxClockSkewMs = options.maxClockSkewMs ?? DEFAULT_MAX_CLOCK_SKEW_MS;
    this.now = options.now ?? (() => new Date());
  }

  public getInstanceId(): string {
    return this.instanceId;
  }

  /**
   * Builds a strictly allowlisted, secret-free, HMAC-SHA-256 signed revocation notification.
   */
  public sign(input: SecurityRevocationNotificationInput): SignedSecurityRevocationNotification {
    const base = {
      v: 1 as const,
      eventId: crypto.randomUUID(),
      originInstanceId: this.instanceId,
      emittedAt: this.now().toISOString()
    };

    let signed: SignedSecurityRevocationNotification;
    switch (input.type) {
      case 'session_revoked': {
        const unsignedPayload = {
          ...base,
          type: 'session_revoked' as const,
          userId: input.userId.trim(),
          sessionId: input.sessionId.trim(),
          reason: normalizeRevocationReason(input.reason)
        };
        signed = {
          ...unsignedPayload,
          sig: computeHmacHex(this.primaryKey, buildCanonicalSigningInput(unsignedPayload))
        };
        break;
      }
      case 'user_suspended': {
        const unsignedPayload = {
          ...base,
          type: 'user_suspended' as const,
          userId: input.userId.trim(),
          status: input.status
        };
        signed = {
          ...unsignedPayload,
          sig: computeHmacHex(this.primaryKey, buildCanonicalSigningInput(unsignedPayload))
        };
        break;
      }
      case 'full_owner_revoked': {
        const unsignedPayload = {
          ...base,
          type: 'full_owner_revoked' as const,
          userId: input.userId.trim()
        };
        signed = {
          ...unsignedPayload,
          sig: computeHmacHex(this.primaryKey, buildCanonicalSigningInput(unsignedPayload))
        };
        break;
      }
      case 'bot_deleted': {
        const unsignedPayload = {
          ...base,
          type: 'bot_deleted' as const,
          botId: input.botId.trim()
        };
        signed = {
          ...unsignedPayload,
          sig: computeHmacHex(this.primaryKey, buildCanonicalSigningInput(unsignedPayload))
        };
        break;
      }
      case 'bot_transferred': {
        const unsignedPayload = {
          ...base,
          type: 'bot_transferred' as const,
          botId: input.botId.trim(),
          newOwnerUserId: input.newOwnerUserId.trim()
        };
        signed = {
          ...unsignedPayload,
          sig: computeHmacHex(this.primaryKey, buildCanonicalSigningInput(unsignedPayload))
        };
        break;
      }
    }

    const parsed = signedNotificationSchema.safeParse(signed);
    if (!parsed.success) {
      throw new Error('Failed to construct valid security revocation notification payload');
    }

    const serializedBytes = Buffer.byteLength(JSON.stringify(parsed.data), 'utf8');
    if (serializedBytes > MAX_NOTIFICATION_PAYLOAD_BYTES) {
      throw new Error('Security revocation notification exceeds maximum safe payload size');
    }

    return parsed.data;
  }

  public verify(rawPayload: string): VerifyNotificationResult {
    if (Buffer.byteLength(rawPayload, 'utf8') > MAX_NOTIFICATION_PAYLOAD_BYTES) {
      return { ok: false, reason: 'payload_too_large' };
    }

    let rawJson: unknown;
    try {
      rawJson = JSON.parse(rawPayload);
    } catch {
      return { ok: false, reason: 'invalid_json' };
    }

    const parsed = signedNotificationSchema.safeParse(rawJson);
    if (!parsed.success) {
      return { ok: false, reason: 'schema_rejected' };
    }

    const event = parsed.data;
    const emittedAtMs = Date.parse(event.emittedAt);
    const nowMs = this.now().getTime();
    if (!Number.isFinite(emittedAtMs) || Math.abs(nowMs - emittedAtMs) > this.maxClockSkewMs) {
      return { ok: false, reason: 'clock_skew_exceeded' };
    }

    const canonical = buildCanonicalSigningInput(event);

    const expectedPrimary = computeHmacHex(this.primaryKey, canonical);
    if (constantTimeHexEqual(event.sig, expectedPrimary)) {
      return { ok: true, event };
    }

    if (this.previousKey) {
      const expectedPrevious = computeHmacHex(this.previousKey, canonical);
      if (constantTimeHexEqual(event.sig, expectedPrevious)) {
        return { ok: true, event };
      }
    }

    return { ok: false, reason: 'invalid_signature' };
  }
}

/**
 * Emits a PostgreSQL NOTIFY inside an active database transaction.
 * Per PostgreSQL transactional NOTIFY semantics, pg_notify() queues the payload
 * and dispatches it ONLY if and when the enclosing transaction commits; rolled-back
 * transactions automatically discard queued notifications.
 */
export function createPgPostCommitRevocationEmitter(
  signer: PgRevocationSigner
): PostCommitRevocationEmitter {
  return {
    async emitInTransaction(
      tx: SqlExecutor,
      input: SecurityRevocationNotificationInput
    ): Promise<SignedSecurityRevocationNotification> {
      const signed = signer.sign(input);
      const serialized = JSON.stringify(signed);
      await tx.execute(
        sql`SELECT pg_notify(${PG_SECURITY_REVOCATIONS_CHANNEL}, ${serialized})`
      );
      return signed;
    }
  };
}

export interface PgNotificationMessage {
  channel: string;
  payload?: string;
}

export interface PgListenerClientLike {
  connect(): Promise<void>;
  query(text: string): Promise<unknown>;
  end(): Promise<void>;
  on(event: 'notification', listener: (msg: PgNotificationMessage) => void): this;
  on(event: 'error', listener: (err: Error) => void): this;
  on(event: 'end', listener: () => void): this;
  off?(event: 'notification', listener: (msg: PgNotificationMessage) => void): this;
  off?(event: 'error', listener: (err: Error) => void): this;
  off?(event: 'end', listener: () => void): this;
  removeListener?(event: 'notification', listener: (msg: PgNotificationMessage) => void): this;
  removeListener?(event: 'error', listener: (err: Error) => void): this;
  removeListener?(event: 'end', listener: () => void): this;
  removeAllListeners?(event?: string): this;
}

export interface EventDeduplicatorLike {
  hasSeenOrMark(eventId: string): boolean;
}

export interface PgRevocationListenerOptions {
  connectionString: string;
  signer: PgRevocationSigner;
  logger: Logger;
  onEvent: (event: SignedSecurityRevocationNotification) => void | Promise<void>;
  onDegraded?: (reason: string) => void | Promise<void>;
  onRecovered?: () => void | Promise<void>;
  onReady?: () => void | Promise<void>;
  onInvalidateLocalLeases?: (reason: string) => void;
  deduplicator?: EventDeduplicatorLike;
  clientFactory?: (connectionString: string) => PgListenerClientLike;
  dedupMaxEntries?: number;
  dedupTtlMs?: number;
  reconnectBaseMs?: number;
  reconnectMaxMs?: number;
  random?: () => number;
  now?: () => Date;
}

export class BoundedEventDeduplicator implements EventDeduplicatorLike {
  private readonly entries = new Map<string, number>();
  private readonly maxEntries: number;
  private readonly ttlMs: number;
  private readonly now: () => Date;

  constructor(
    maxEntries: number = DEFAULT_DEDUP_MAX_ENTRIES,
    ttlMs: number = DEFAULT_DEDUP_TTL_MS,
    now: () => Date = () => new Date()
  ) {
    this.maxEntries = maxEntries;
    this.ttlMs = ttlMs;
    this.now = now;
  }

  public hasSeenOrMark(eventId: string): boolean {
    const nowMs = this.now().getTime();
    const existingExpiry = this.entries.get(eventId);
    if (existingExpiry !== undefined && existingExpiry > nowMs) {
      return true;
    }

    if (this.entries.size >= this.maxEntries) {
      for (const [id, expiry] of this.entries) {
        if (expiry <= nowMs || this.entries.size >= this.maxEntries) {
          this.entries.delete(id);
          if (this.entries.size < this.maxEntries) {
            break;
          }
        }
      }
    }

    this.entries.set(eventId, nowMs + this.ttlMs);
    return false;
  }
}

export class PgRevocationListener {
  private readonly connectionString: string;
  private readonly signer: PgRevocationSigner;
  private readonly logger: Logger;
  private readonly onEvent: (event: SignedSecurityRevocationNotification) => void | Promise<void>;
  private readonly onDegraded?: (reason: string) => void | Promise<void>;
  private readonly onRecovered?: () => void | Promise<void>;
  private readonly onReady?: () => void | Promise<void>;
  private readonly onInvalidateLocalLeases?: (reason: string) => void;
  private readonly clientFactory: (connectionString: string) => PgListenerClientLike;
  private readonly deduplicator: EventDeduplicatorLike;
  private readonly reconnectBaseMs: number;
  private readonly reconnectMaxMs: number;
  private readonly random: () => number;

  private readonly clientHandlers = new WeakMap<
    PgListenerClientLike,
    {
      notification: (msg: PgNotificationMessage) => void;
      error: (err: Error) => void;
      end: () => void;
    }
  >();
  private activeClient: PgListenerClientLike | null = null;
  private reconnectTimer: NodeJS.Timeout | null = null;
  private started = false;
  private stopping = false;
  private healthy = false;
  private missedNotificationsPossible = true;
  private reconnectAttempts = 0;
  private generation = 0;

  constructor(options: PgRevocationListenerOptions) {
    this.connectionString = options.connectionString;
    this.signer = options.signer;
    this.logger = options.logger;
    this.onEvent = options.onEvent;
    this.onDegraded = options.onDegraded;
    this.onRecovered = options.onRecovered;
    this.onReady = options.onReady;
    this.onInvalidateLocalLeases = options.onInvalidateLocalLeases;
    this.clientFactory =
      options.clientFactory ??
      ((connectionString) =>
        createDedicatedListenerClient({
          connectionString
        }) as unknown as PgListenerClientLike);
    this.deduplicator =
      options.deduplicator ??
      new BoundedEventDeduplicator(
        options.dedupMaxEntries ?? DEFAULT_DEDUP_MAX_ENTRIES,
        options.dedupTtlMs ?? DEFAULT_DEDUP_TTL_MS,
        options.now ?? (() => new Date())
      );
    this.reconnectBaseMs = options.reconnectBaseMs ?? DEFAULT_RECONNECT_BASE_MS;
    this.reconnectMaxMs = options.reconnectMaxMs ?? DEFAULT_RECONNECT_MAX_MS;
    this.random = options.random ?? Math.random;
  }

  public isHealthy(): boolean {
    return this.healthy;
  }

  public isMissedNotificationsPossible(): boolean {
    return this.missedNotificationsPossible;
  }

  public async start(): Promise<void> {
    if (this.started) {
      return;
    }
    this.started = true;
    this.stopping = false;
    this.healthy = false;
    this.missedNotificationsPossible = true;
    this.reconnectAttempts = 0;
    this.generation += 1;
    const activeGeneration = this.generation;

    // Remain degraded until initial LISTEN handshake and mandatory recovery sweep succeed.
    this.notifyDegraded('initial_startup');
    await this.connectAndListen(activeGeneration);
  }

  public async stop(): Promise<void> {
    this.stopping = true;
    this.started = false;
    this.healthy = false;
    this.missedNotificationsPossible = true;
    this.generation += 1;

    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }

    const client = this.activeClient;
    this.activeClient = null;
    if (!client) {
      return;
    }

    await this.cleanupClient(client, true);
  }

  private notifyDegraded(reason: string): void {
    if (this.onInvalidateLocalLeases) {
      try {
        this.onInvalidateLocalLeases(`pg_listener:${reason}`);
      } catch (err) {
        this.logger.warn(
          {
            event: 'ws.pg_listener_invalidate_leases_failed',
            reason,
            err: err instanceof Error ? err.message : 'Unknown error'
          },
          'Listener local lease invalidation hook threw synchronously'
        );
      }
    }

    if (!this.onDegraded) {
      return;
    }

    try {
      void Promise.resolve(this.onDegraded(reason)).catch((err: unknown) => {
        this.logger.warn(
          {
            event: 'ws.pg_listener_degraded_hook_failed',
            reason,
            err: err instanceof Error ? err.message : 'Unknown error'
          },
          'Listener degraded callback failed'
        );
      });
    } catch (err) {
      this.logger.warn(
        {
          event: 'ws.pg_listener_degraded_hook_failed',
          reason,
          err: err instanceof Error ? err.message : 'Unknown error'
        },
        'Listener degraded callback threw synchronously'
      );
    }
  }

  private async cleanupClient(
    target: PgListenerClientLike,
    shouldUnlisten: boolean
  ): Promise<void> {
    if (this.activeClient === target) {
      this.activeClient = null;
    }

    const teardownErrorTrap = (_err: Error): void => {
      // Absorb async PG socket errors emitted while UNLISTEN / client.end() settles.
    };
    target.on('error', teardownErrorTrap);

    const handlers = this.clientHandlers.get(target);
    this.clientHandlers.delete(target);

    if (target.off || target.removeListener) {
      if (handlers) {
        if (target.off) {
          target.off('notification', handlers.notification);
          target.off('error', handlers.error);
          target.off('end', handlers.end);
        } else if (target.removeListener) {
          target.removeListener('notification', handlers.notification);
          target.removeListener('error', handlers.error);
          target.removeListener('end', handlers.end);
        }
      }
    } else {
      target.removeAllListeners?.('notification');
      target.removeAllListeners?.('end');
    }

    try {
      if (shouldUnlisten) {
        await target.query(`UNLISTEN ${PG_SECURITY_REVOCATIONS_CHANNEL}`).catch(() => undefined);
      }
      await target.end().catch(() => undefined);
    } finally {
      if (target.off) {
        target.off('error', teardownErrorTrap);
      } else if (target.removeListener) {
        target.removeListener('error', teardownErrorTrap);
      }
      if (!target.off && !target.removeListener) {
        target.removeAllListeners?.('error');
      }
    }
  }

  private async connectAndListen(generation: number): Promise<void> {
    const isStale = (): boolean => this.stopping || generation !== this.generation;
    if (isStale()) {
      return;
    }

    let client: PgListenerClientLike | null = null;
    let listened = false;
    let disconnectedHandled = false;

    const handleDisconnect = (reason: string, errMessage?: string): void => {
      if (disconnectedHandled || isStale()) {
        return;
      }
      disconnectedHandled = true;

      if (client) {
        void this.cleanupClient(client, false);
      }

      this.healthy = false;
      this.missedNotificationsPossible = true;

      this.logger.warn(
        {
          event: 'ws.pg_listener_disconnected',
          channel: PG_SECURITY_REVOCATIONS_CHANNEL,
          reason,
          err: errMessage
        },
        'PostgreSQL revocation listener disconnected; scheduling reconnect'
      );

      this.notifyDegraded(reason);
      this.scheduleReconnect(generation);
    };

    try {
      const createdClient = this.clientFactory(this.connectionString);
      client = createdClient;

      if (isStale()) {
        await this.cleanupClient(createdClient, false);
        return;
      }

      this.activeClient = createdClient;

      const notificationHandler = (msg: PgNotificationMessage): void => {
        if (isStale() || disconnectedHandled) {
          return;
        }
        if (msg.channel !== PG_SECURITY_REVOCATIONS_CHANNEL || typeof msg.payload !== 'string') {
          return;
        }
        void this.handleNotificationPayload(msg.payload);
      };
      const errorHandler = (err: Error): void => {
        handleDisconnect('client_error', err.message);
      };
      const endHandler = (): void => {
        handleDisconnect('client_ended');
      };

      this.clientHandlers.set(createdClient, {
        notification: notificationHandler,
        error: errorHandler,
        end: endHandler
      });

      createdClient.on('notification', notificationHandler);
      createdClient.on('error', errorHandler);
      createdClient.on('end', endHandler);

      await createdClient.connect();
      if (isStale() || disconnectedHandled) {
        await this.cleanupClient(createdClient, false);
        return;
      }

      await createdClient.query(`LISTEN ${PG_SECURITY_REVOCATIONS_CHANNEL}`);
      listened = true;
      if (isStale() || disconnectedHandled) {
        await this.cleanupClient(createdClient, true);
        return;
      }

      if (this.missedNotificationsPossible && this.onRecovered) {
        await this.onRecovered();
      }

      if (isStale() || disconnectedHandled) {
        await this.cleanupClient(createdClient, listened);
        return;
      }

      this.missedNotificationsPossible = false;
      this.healthy = true;
      this.reconnectAttempts = 0;

      if (this.onReady) {
        await this.onReady();
        if (isStale() || disconnectedHandled) {
          this.healthy = false;
          this.missedNotificationsPossible = true;
          await this.cleanupClient(createdClient, listened);
          return;
        }
      }

      this.logger.info(
        {
          event: 'ws.pg_listener_connected',
          channel: PG_SECURITY_REVOCATIONS_CHANNEL
        },
        'PostgreSQL revocation listener active'
      );
    } catch (error) {
      if (isStale()) {
        if (client) {
          await this.cleanupClient(client, listened);
        }
        return;
      }
      const message = error instanceof Error ? error.message : 'PostgreSQL listener connect failed';
      handleDisconnect('connect_or_recovery_failed', message);
    }
  }

  private async handleNotificationPayload(rawPayload: string): Promise<void> {
    const verified = this.signer.verify(rawPayload);
    if (!verified.ok) {
      this.logger.warn(
        {
          event: 'ws.pg_notification_rejected',
          channel: PG_SECURITY_REVOCATIONS_CHANNEL,
          reason: verified.reason
        },
        'Rejected invalid PostgreSQL security revocation notification'
      );
      return;
    }

    if (this.deduplicator.hasSeenOrMark(verified.event.eventId)) {
      return;
    }

    try {
      await this.onEvent(verified.event);
    } catch (error) {
      this.logger.warn(
        {
          event: 'ws.pg_notification_dispatch_failed',
          notificationType: verified.event.type,
          eventId: verified.event.eventId,
          err: error instanceof Error ? error.message : 'Unknown dispatch error'
        },
        'Failed to dispatch verified PostgreSQL revocation notification'
      );
    }
  }

  private scheduleReconnect(generation: number): void {
    if (this.stopping || generation !== this.generation || this.reconnectTimer) {
      return;
    }

    const exponent = Math.min(this.reconnectAttempts, 6);
    const baseDelay = Math.min(this.reconnectMaxMs, this.reconnectBaseMs * Math.pow(2, exponent));
    const jitterMultiplier = 1 + Math.max(0, Math.min(1, this.random())) * 0.25;
    const delayMs = Math.min(this.reconnectMaxMs, Math.round(baseDelay * jitterMultiplier));
    this.reconnectAttempts += 1;

    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (this.stopping || generation !== this.generation) {
        return;
      }
      void this.connectAndListen(generation);
    }, delayMs);
    this.reconnectTimer.unref();
  }
}
