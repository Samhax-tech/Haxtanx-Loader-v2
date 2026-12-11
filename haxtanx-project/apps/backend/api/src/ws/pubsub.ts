import crypto from 'node:crypto';
import { z } from 'zod';
import type { Logger } from '@haxtanx/logger';
import { sanitizeFreeText, sanitizeSecurityMetadata } from '@haxtanx/shared';
import { AuthError } from '../auth/errors.js';
import {
  BoundedEventDeduplicator,
  type EventDeduplicatorLike,
  type SecurityRevocationNotificationInput
} from './pgRevocationListener.js';

export const WS_CONTROL_CHANNEL = 'haxtanx:v2:ws:control';
export const WS_EVENTS_CHANNEL = 'haxtanx:v2:ws:events';

const WS_PUBSUB_HKDF_SALT = 'haxtanx-v2-token-salt';
const WS_PUBSUB_HKDF_INFO = 'ws-pubsub-hmac';
const MAX_CONTROL_PAYLOAD_BYTES = 1024;
const MAX_BOT_EVENT_PAYLOAD_BYTES = 8192;
const DEFAULT_MAX_CLOCK_SKEW_MS = 60_000;
const DEFAULT_COMMAND_TIMEOUT_MS = 2000;
const DEFAULT_RECONNECT_BASE_MS = 500;
const DEFAULT_RECONNECT_MAX_MS = 10_000;
const DEFAULT_RETRY_AFTER_SECONDS = 15;
const SAFE_REASON_REGEX = /^[a-zA-Z0-9_.:-]{1,64}$/;
const SAFE_EVENT_TYPE_REGEX = /^[a-zA-Z0-9_.:-]{1,64}$/;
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

const sessionRevokedControlSchema = z
  .object({
    ...baseEnvelopeFields,
    type: z.literal('session_revoked'),
    userId: idFieldSchema,
    sessionId: idFieldSchema,
    reason: z.string().regex(SAFE_REASON_REGEX, 'Invalid revocation reason')
  })
  .strict();

const userSuspendedControlSchema = z
  .object({
    ...baseEnvelopeFields,
    type: z.literal('user_suspended'),
    userId: idFieldSchema,
    status: z.enum(['suspended', 'disabled'])
  })
  .strict();

const fullOwnerRevokedControlSchema = z
  .object({
    ...baseEnvelopeFields,
    type: z.literal('full_owner_revoked'),
    userId: idFieldSchema
  })
  .strict();

const botDeletedControlSchema = z
  .object({
    ...baseEnvelopeFields,
    type: z.literal('bot_deleted'),
    botId: idFieldSchema
  })
  .strict();

const botTransferredControlSchema = z
  .object({
    ...baseEnvelopeFields,
    type: z.literal('bot_transferred'),
    botId: idFieldSchema,
    newOwnerUserId: idFieldSchema
  })
  .strict();

const signedControlMessageSchema = z.discriminatedUnion('type', [
  sessionRevokedControlSchema,
  userSuspendedControlSchema,
  fullOwnerRevokedControlSchema,
  botDeletedControlSchema,
  botTransferredControlSchema
]);

const signedBotEventMessageSchema = z
  .object({
    ...baseEnvelopeFields,
    type: z.literal('bot_event'),
    botId: idFieldSchema,
    eventType: z.string().regex(SAFE_EVENT_TYPE_REGEX, 'Invalid bot eventType'),
    payload: z.record(z.string(), z.unknown())
  })
  .strict();

export type SignedWsControlMessage = z.infer<typeof signedControlMessageSchema>;
export type SignedWsBotEventMessage = z.infer<typeof signedBotEventMessageSchema>;

type DistributiveOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never;
type UnsignedWsControlMessage = DistributiveOmit<SignedWsControlMessage, 'sig'>;

export interface WsBotEventInput {
  botId: string;
  eventType: string;
  payload: Record<string, unknown>;
}

export type WsPubSubVerifyFailureReason =
  | 'payload_too_large'
  | 'invalid_json'
  | 'schema_rejected'
  | 'clock_skew_exceeded'
  | 'invalid_signature';

export type VerifyWsControlResult =
  | { ok: true; event: SignedWsControlMessage }
  | { ok: false; reason: WsPubSubVerifyFailureReason };

export type VerifyWsBotEventResult =
  | { ok: true; event: SignedWsBotEventMessage }
  | { ok: false; reason: WsPubSubVerifyFailureReason };

export interface PubSubPublisherClient {
  status: string;
  options?: {
    enableOfflineQueue?: boolean;
    maxRetriesPerRequest?: number | null;
  };
  connect(): Promise<void>;
  publish(channel: string, message: string): Promise<number>;
  ping?(): Promise<unknown>;
}

export interface PubSubSubscriberClient {
  status: string;
  options?: {
    enableOfflineQueue?: boolean;
    maxRetriesPerRequest?: number | null;
  };
  connect(): Promise<void>;
  subscribe(...channels: string[]): Promise<unknown>;
  unsubscribe(...channels: string[]): Promise<unknown>;
  quit(): Promise<unknown>;
  disconnect(reconnect?: boolean): void;
  on(event: 'message', listener: (channel: string, message: string) => void): this;
  on(event: 'error', listener: (err: Error) => void): this;
  on(event: 'end', listener: () => void): this;
  on(event: 'close', listener: () => void): this;
  on(event: 'ready', listener: () => void): this;
  off?(event: 'message', listener: (channel: string, message: string) => void): this;
  off?(event: 'error', listener: (err: Error) => void): this;
  off?(event: 'end' | 'close' | 'ready', listener: () => void): this;
  removeListener?(event: 'message', listener: (channel: string, message: string) => void): this;
  removeListener?(event: 'error', listener: (err: Error) => void): this;
  removeListener?(event: 'end' | 'close' | 'ready', listener: () => void): this;
  removeAllListeners?(event?: string): this;
}

export interface WsPubSubSignerOptions {
  tokenHashSecret: string;
  tokenHashSecretPrevious?: string;
  instanceId?: string;
  maxClockSkewMs?: number;
  now?: () => Date;
}

function derivePubSubHmacKey(secret: string): Buffer {
  return Buffer.from(
    crypto.hkdfSync('sha256', secret, WS_PUBSUB_HKDF_SALT, WS_PUBSUB_HKDF_INFO, 32)
  );
}

function normalizeRevocationReason(reason: string): string {
  const trimmed = reason.trim();
  if (SAFE_REASON_REGEX.test(trimmed)) {
    return trimmed;
  }
  const cleaned = sanitizeFreeText(trimmed, 64).replace(/[^a-zA-Z0-9_.:-]/g, '_');
  return SAFE_REASON_REGEX.test(cleaned) ? cleaned : 'session_revoked';
}

function canonicalizeValue(value: unknown): unknown {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeValue(item));
  }
  const sortedKeys = Object.keys(value as Record<string, unknown>).sort();
  const normalized: Record<string, unknown> = {};
  for (const key of sortedKeys) {
    normalized[key] = canonicalizeValue((value as Record<string, unknown>)[key]);
  }
  return normalized;
}

function buildCanonicalControlSigningInput(payload: UnsignedWsControlMessage): string {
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

function buildCanonicalBotEventSigningInput(
  payload: Omit<SignedWsBotEventMessage, 'sig'>
): string {
  return JSON.stringify([
    payload.v,
    payload.eventId,
    payload.originInstanceId,
    payload.emittedAt,
    payload.type,
    payload.botId,
    payload.eventType,
    canonicalizeValue(payload.payload)
  ]);
}

function computeHmacHex(key: Buffer, message: string): string {
  return crypto.createHmac('sha256', key).update(message, 'utf8').digest('hex');
}

function constantTimeHexEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}

async function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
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

function createControlPlaneUnavailableError(): AuthError {
  return new AuthError(
    503,
    'WS_CONTROL_PLANE_UNAVAILABLE',
    'WebSocket security control plane is temporarily unavailable.',
    DEFAULT_RETRY_AFTER_SECONDS
  );
}

export class WsPubSubSigner {
  private readonly primaryKey: Buffer;
  private readonly previousKey?: Buffer;
  private readonly instanceId: string;
  private readonly maxClockSkewMs: number;
  private readonly now: () => Date;

  constructor(options: WsPubSubSignerOptions) {
    this.primaryKey = derivePubSubHmacKey(options.tokenHashSecret);
    this.previousKey = options.tokenHashSecretPrevious
      ? derivePubSubHmacKey(options.tokenHashSecretPrevious)
      : undefined;
    this.instanceId = options.instanceId ?? crypto.randomUUID();
    this.maxClockSkewMs = options.maxClockSkewMs ?? DEFAULT_MAX_CLOCK_SKEW_MS;
    this.now = options.now ?? (() => new Date());
  }

  public getInstanceId(): string {
    return this.instanceId;
  }

  public signControl(
    input: SecurityRevocationNotificationInput,
    options?: { eventId?: string }
  ): SignedWsControlMessage {
    const base = {
      v: 1 as const,
      eventId: options?.eventId?.trim() || crypto.randomUUID(),
      originInstanceId: this.instanceId,
      emittedAt: this.now().toISOString()
    };

    let signed: SignedWsControlMessage;
    switch (input.type) {
      case 'session_revoked': {
        const unsigned = {
          ...base,
          type: 'session_revoked' as const,
          userId: input.userId.trim(),
          sessionId: input.sessionId.trim(),
          reason: normalizeRevocationReason(input.reason)
        };
        signed = {
          ...unsigned,
          sig: computeHmacHex(this.primaryKey, buildCanonicalControlSigningInput(unsigned))
        };
        break;
      }
      case 'user_suspended': {
        const unsigned = {
          ...base,
          type: 'user_suspended' as const,
          userId: input.userId.trim(),
          status: input.status
        };
        signed = {
          ...unsigned,
          sig: computeHmacHex(this.primaryKey, buildCanonicalControlSigningInput(unsigned))
        };
        break;
      }
      case 'full_owner_revoked': {
        const unsigned = {
          ...base,
          type: 'full_owner_revoked' as const,
          userId: input.userId.trim()
        };
        signed = {
          ...unsigned,
          sig: computeHmacHex(this.primaryKey, buildCanonicalControlSigningInput(unsigned))
        };
        break;
      }
      case 'bot_deleted': {
        const unsigned = {
          ...base,
          type: 'bot_deleted' as const,
          botId: input.botId.trim()
        };
        signed = {
          ...unsigned,
          sig: computeHmacHex(this.primaryKey, buildCanonicalControlSigningInput(unsigned))
        };
        break;
      }
      case 'bot_transferred': {
        const unsigned = {
          ...base,
          type: 'bot_transferred' as const,
          botId: input.botId.trim(),
          newOwnerUserId: input.newOwnerUserId.trim()
        };
        signed = {
          ...unsigned,
          sig: computeHmacHex(this.primaryKey, buildCanonicalControlSigningInput(unsigned))
        };
        break;
      }
    }

    const parsed = signedControlMessageSchema.safeParse(signed);
    if (!parsed.success) {
      throw new Error('Failed to construct valid WS control Pub/Sub message');
    }
    if (Buffer.byteLength(JSON.stringify(parsed.data), 'utf8') > MAX_CONTROL_PAYLOAD_BYTES) {
      throw new Error('WS control Pub/Sub message exceeds maximum safe size');
    }
    return parsed.data;
  }

  public signBotEvent(
    input: WsBotEventInput,
    options?: { eventId?: string }
  ): SignedWsBotEventMessage {
    const sanitizedPayload = sanitizeSecurityMetadata(input.payload);
    const unsigned = {
      v: 1 as const,
      eventId: options?.eventId?.trim() || crypto.randomUUID(),
      originInstanceId: this.instanceId,
      emittedAt: this.now().toISOString(),
      type: 'bot_event' as const,
      botId: input.botId.trim(),
      eventType: input.eventType.trim(),
      payload: sanitizedPayload
    };

    const signed: SignedWsBotEventMessage = {
      ...unsigned,
      sig: computeHmacHex(this.primaryKey, buildCanonicalBotEventSigningInput(unsigned))
    };

    const parsed = signedBotEventMessageSchema.safeParse(signed);
    if (!parsed.success) {
      throw new Error('Failed to construct valid WS bot event Pub/Sub message');
    }
    if (Buffer.byteLength(JSON.stringify(parsed.data), 'utf8') > MAX_BOT_EVENT_PAYLOAD_BYTES) {
      throw new Error('WS bot event Pub/Sub message exceeds maximum safe size');
    }
    return parsed.data;
  }

  public verifyControl(rawPayload: string): VerifyWsControlResult {
    if (Buffer.byteLength(rawPayload, 'utf8') > MAX_CONTROL_PAYLOAD_BYTES) {
      return { ok: false, reason: 'payload_too_large' };
    }

    let rawJson: unknown;
    try {
      rawJson = JSON.parse(rawPayload);
    } catch {
      return { ok: false, reason: 'invalid_json' };
    }

    const parsed = signedControlMessageSchema.safeParse(rawJson);
    if (!parsed.success) {
      return { ok: false, reason: 'schema_rejected' };
    }

    const event = parsed.data;
    const emittedAtMs = Date.parse(event.emittedAt);
    const nowMs = this.now().getTime();
    if (!Number.isFinite(emittedAtMs) || Math.abs(nowMs - emittedAtMs) > this.maxClockSkewMs) {
      return { ok: false, reason: 'clock_skew_exceeded' };
    }

    const canonical = buildCanonicalControlSigningInput(event);
    if (this.verifyHmac(canonical, event.sig)) {
      return { ok: true, event };
    }
    return { ok: false, reason: 'invalid_signature' };
  }

  public verifyBotEvent(rawPayload: string): VerifyWsBotEventResult {
    if (Buffer.byteLength(rawPayload, 'utf8') > MAX_BOT_EVENT_PAYLOAD_BYTES) {
      return { ok: false, reason: 'payload_too_large' };
    }

    let rawJson: unknown;
    try {
      rawJson = JSON.parse(rawPayload);
    } catch {
      return { ok: false, reason: 'invalid_json' };
    }

    const parsed = signedBotEventMessageSchema.safeParse(rawJson);
    if (!parsed.success) {
      return { ok: false, reason: 'schema_rejected' };
    }

    const event = parsed.data;
    const emittedAtMs = Date.parse(event.emittedAt);
    const nowMs = this.now().getTime();
    if (!Number.isFinite(emittedAtMs) || Math.abs(nowMs - emittedAtMs) > this.maxClockSkewMs) {
      return { ok: false, reason: 'clock_skew_exceeded' };
    }

    const canonical = buildCanonicalBotEventSigningInput(event);
    if (!this.verifyHmac(canonical, event.sig)) {
      return { ok: false, reason: 'invalid_signature' };
    }

    return {
      ok: true,
      event: {
        ...event,
        payload: sanitizeSecurityMetadata(event.payload)
      }
    };
  }

  private verifyHmac(canonical: string, signatureHex: string): boolean {
    const expectedPrimary = computeHmacHex(this.primaryKey, canonical);
    if (constantTimeHexEqual(signatureHex, expectedPrimary)) {
      return true;
    }

    if (this.previousKey) {
      const expectedPrevious = computeHmacHex(this.previousKey, canonical);
      if (constantTimeHexEqual(signatureHex, expectedPrevious)) {
        return true;
      }
    }

    return false;
  }
}

export interface WsPubSubBusOptions {
  publisher: PubSubPublisherClient;
  subscriber: PubSubSubscriberClient;
  signer: WsPubSubSigner;
  logger: Logger;
  deduplicator?: EventDeduplicatorLike;
  onControlEvent: (event: SignedWsControlMessage) => void | Promise<void>;
  onBotEvent: (event: SignedWsBotEventMessage) => void | Promise<void>;
  onDegraded?: (reason: string) => void | Promise<void>;
  onRecovered?: () => void | Promise<void>;
  commandTimeoutMs?: number;
  reconnectBaseMs?: number;
  reconnectMaxMs?: number;
  random?: () => number;
  now?: () => Date;
}

export class WsPubSubBus {
  private readonly publisher: PubSubPublisherClient;
  private readonly subscriber: PubSubSubscriberClient;
  private readonly signer: WsPubSubSigner;
  private readonly logger: Logger;
  private readonly deduplicator: EventDeduplicatorLike;
  private readonly onControlEvent: (event: SignedWsControlMessage) => void | Promise<void>;
  private readonly onBotEvent: (event: SignedWsBotEventMessage) => void | Promise<void>;
  private readonly onDegraded?: (reason: string) => void | Promise<void>;
  private readonly onRecovered?: () => void | Promise<void>;
  private readonly commandTimeoutMs: number;
  private readonly reconnectBaseMs: number;
  private readonly reconnectMaxMs: number;
  private readonly random: () => number;

  private started = false;
  private stopping = false;
  private healthy = false;
  private controlSubscribed = false;
  private publisherHealthy = false;
  private missedControlPossible = true;
  private reconnectTimer: NodeJS.Timeout | null = null;
  private reconnectAttempts = 0;
  private generation = 0;
  private subscriberEpoch = 0;
  private inflightRecoveryPromise: Promise<void> | null = null;
  private registeredListeners: {
    message: (channel: string, message: string) => void;
    error: (err: Error) => void;
    end: () => void;
    close: () => void;
  } | null = null;

  constructor(options: WsPubSubBusOptions) {
    this.publisher = options.publisher;
    this.subscriber = options.subscriber;
    this.signer = options.signer;
    this.logger = options.logger;
    this.deduplicator =
      options.deduplicator ??
      new BoundedEventDeduplicator(10_000, 5 * 60_000, options.now ?? (() => new Date()));
    this.onControlEvent = options.onControlEvent;
    this.onBotEvent = options.onBotEvent;
    this.onDegraded = options.onDegraded;
    this.onRecovered = options.onRecovered;
    this.commandTimeoutMs = Math.max(
      200,
      Math.floor(options.commandTimeoutMs ?? DEFAULT_COMMAND_TIMEOUT_MS)
    );
    this.reconnectBaseMs = options.reconnectBaseMs ?? DEFAULT_RECONNECT_BASE_MS;
    this.reconnectMaxMs = options.reconnectMaxMs ?? DEFAULT_RECONNECT_MAX_MS;
    this.random = options.random ?? Math.random;

    if (this.publisher.options && this.publisher.options.enableOfflineQueue !== false) {
      this.logger.warn(
        {
          event: 'ws.pubsub_publisher_offline_queue_enabled',
          enableOfflineQueue: this.publisher.options.enableOfflineQueue ?? true
        },
        'WS Pub/Sub publisher was constructed with offline queueing enabled; use createFailFastRedisConnection'
      );
    }

    if (this.subscriber.options && this.subscriber.options.enableOfflineQueue !== false) {
      this.logger.warn(
        {
          event: 'ws.pubsub_subscriber_offline_queue_enabled',
          enableOfflineQueue: this.subscriber.options.enableOfflineQueue ?? true
        },
        'WS Pub/Sub subscriber was constructed with offline queueing enabled; use createRedisSubscriberConnection'
      );
    }
  }

  public isHealthy(): boolean {
    return (
      this.healthy &&
      this.controlSubscribed &&
      this.publisherHealthy &&
      this.publisher.status === 'ready' &&
      this.subscriber.status === 'ready'
    );
  }

  public isControlSubscribed(): boolean {
    return this.controlSubscribed && this.subscriber.status === 'ready';
  }

  public isPublisherSocketReady(): boolean {
    return this.publisher.status === 'ready';
  }

  public async start(): Promise<void> {
    if (this.started) {
      return;
    }

    this.started = true;
    this.stopping = false;
    this.healthy = false;
    this.controlSubscribed = false;
    this.publisherHealthy = false;
    this.missedControlPossible = true;
    this.reconnectAttempts = 0;
    this.generation += 1;
    this.subscriberEpoch += 1;
    const activeGeneration = this.generation;

    this.attachSubscriberListeners(activeGeneration);
    await this.connectAndSubscribe(activeGeneration);
  }

  public async stop(): Promise<void> {
    this.stopping = true;
    this.started = false;
    this.healthy = false;
    this.controlSubscribed = false;
    this.publisherHealthy = false;
    this.missedControlPossible = true;
    this.generation += 1;
    this.subscriberEpoch += 1;

    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }

    const teardownErrorTrap = (_err: Error): void => {
      // Absorb async Redis client errors emitted while UNSUBSCRIBE / QUIT completes.
    };
    this.subscriber.on('error', teardownErrorTrap);
    this.detachSubscriberOperationalListeners(true);

    try {
      if (this.subscriber.status === 'ready') {
        await withTimeout(
          this.subscriber.unsubscribe(WS_CONTROL_CHANNEL, WS_EVENTS_CHANNEL),
          this.commandTimeoutMs,
          'Redis Pub/Sub unsubscribe'
        ).catch(() => undefined);
      }

      if (this.subscriber.status !== 'end') {
        try {
          await withTimeout(
            this.subscriber.quit(),
            this.commandTimeoutMs,
            'Redis Pub/Sub subscriber quit'
          );
        } catch {
          try {
            this.subscriber.disconnect(false);
          } catch {
            // Ignore close errors during shutdown
          }
        }
      }

      if (this.inflightRecoveryPromise) {
        await this.inflightRecoveryPromise.catch(() => undefined);
      }
      if (this.reconnectTimer) {
        clearTimeout(this.reconnectTimer);
        this.reconnectTimer = null;
      }
    } finally {
      if (this.subscriber.off) {
        this.subscriber.off('error', teardownErrorTrap);
      } else if (this.subscriber.removeListener) {
        this.subscriber.removeListener('error', teardownErrorTrap);
      }
      if (!this.subscriber.off && !this.subscriber.removeListener) {
        this.subscriber.removeAllListeners?.('error');
      }
    }
  }

  public async publishControl(
    input: SecurityRevocationNotificationInput,
    options?: { eventId?: string }
  ): Promise<SignedWsControlMessage> {
    const signed = this.signer.signControl(input, options);
    const serialized = JSON.stringify(signed);

    // Suppress self-echo when this replica's subscriber receives its own publish,
    // while keeping remote replicas unaffected (distinct deduplicator caches).
    this.deduplicator.hasSeenOrMark(signed.eventId);

    try {
      if (this.publisher.status === 'wait') {
        await withTimeout(this.publisher.connect(), this.commandTimeoutMs, 'Redis publish connect');
      }
      if (this.publisher.status !== 'ready') {
        throw new Error(`Redis publisher is not ready (status=${this.publisher.status})`);
      }

      await withTimeout(
        this.publisher.publish(WS_CONTROL_CHANNEL, serialized),
        this.commandTimeoutMs,
        'Redis control PUBLISH'
      );
      return signed;
    } catch (error) {
      this.markPublisherDegraded('control_publish_failed', error);
      this.scheduleReconnect(this.generation);
      throw createControlPlaneUnavailableError();
    }
  }

  public async publishBotEvent(
    input: WsBotEventInput,
    options?: { eventId?: string }
  ): Promise<SignedWsBotEventMessage> {
    const signed = this.signer.signBotEvent(input, options);
    const serialized = JSON.stringify(signed);

    this.deduplicator.hasSeenOrMark(signed.eventId);

    try {
      if (this.publisher.status === 'wait') {
        await withTimeout(this.publisher.connect(), this.commandTimeoutMs, 'Redis publish connect');
      }
      if (this.publisher.status !== 'ready') {
        throw new Error(`Redis publisher is not ready (status=${this.publisher.status})`);
      }

      await withTimeout(
        this.publisher.publish(WS_EVENTS_CHANNEL, serialized),
        this.commandTimeoutMs,
        'Redis event PUBLISH'
      );
      return signed;
    } catch (error) {
      this.markPublisherDegraded('event_publish_failed', error);
      this.scheduleReconnect(this.generation);
      throw createControlPlaneUnavailableError();
    }
  }

  private detachSubscriberOperationalListeners(preserveUnknownErrorListeners: boolean): void {
    const current = this.registeredListeners;
    this.registeredListeners = null;

    if (this.subscriber.off || this.subscriber.removeListener) {
      if (current) {
        if (this.subscriber.off) {
          this.subscriber.off('message', current.message);
          this.subscriber.off('error', current.error);
          this.subscriber.off('end', current.end);
          this.subscriber.off('close', current.close);
        } else if (this.subscriber.removeListener) {
          this.subscriber.removeListener('message', current.message);
          this.subscriber.removeListener('error', current.error);
          this.subscriber.removeListener('end', current.end);
          this.subscriber.removeListener('close', current.close);
        }
      }
      return;
    }

    this.subscriber.removeAllListeners?.('message');
    this.subscriber.removeAllListeners?.('end');
    this.subscriber.removeAllListeners?.('close');
    this.subscriber.removeAllListeners?.('ready');
    if (!preserveUnknownErrorListeners) {
      this.subscriber.removeAllListeners?.('error');
    }
  }

  private attachSubscriberListeners(generation: number): void {
    this.detachSubscriberOperationalListeners(false);

    const isStale = (): boolean => this.stopping || generation !== this.generation;

    const handleDrop = (reason: string, err?: Error): void => {
      if (isStale()) return;
      this.subscriberEpoch += 1;
      this.markSubscriberDegraded(reason, err);
      this.scheduleReconnect(generation);
    };

    const messageHandler = (channel: string, message: string): void => {
      if (isStale()) return;
      void this.handleMessage(channel, message);
    };
    const errorHandler = (err: Error): void => {
      handleDrop('subscriber_error', err);
    };
    const endHandler = (): void => {
      handleDrop('subscriber_ended');
    };
    const closeHandler = (): void => {
      handleDrop('subscriber_closed');
    };

    this.registeredListeners = {
      message: messageHandler,
      error: errorHandler,
      end: endHandler,
      close: closeHandler
    };

    this.subscriber.on('message', messageHandler);
    this.subscriber.on('error', errorHandler);
    this.subscriber.on('end', endHandler);
    this.subscriber.on('close', closeHandler);
  }

  private markSubscriberDegraded(reason: string, error?: unknown): void {
    const wasHealthy = this.healthy || this.controlSubscribed;
    this.healthy = false;
    this.controlSubscribed = false;
    this.missedControlPossible = true;

    if (wasHealthy) {
      this.logger.warn(
        {
          event: 'ws.pubsub_control_plane_degraded',
          reason,
          err: error instanceof Error ? sanitizeFreeText(error.message, 200) : undefined
        },
        'Redis WebSocket Pub/Sub subscriber degraded; failing closed'
      );
    }

    this.notifyDegraded(reason);
  }

  private markPublisherDegraded(reason: string, error?: unknown): void {
    const wasHealthy = this.healthy || this.publisherHealthy;
    this.healthy = false;
    this.publisherHealthy = false;
    this.missedControlPossible = true;

    if (wasHealthy) {
      this.logger.warn(
        {
          event: 'ws.pubsub_control_plane_degraded',
          reason,
          err: error instanceof Error ? sanitizeFreeText(error.message, 200) : undefined
        },
        'Redis WebSocket Pub/Sub publisher degraded; failing closed'
      );
    }

    this.notifyDegraded(reason);
  }

  private notifyDegraded(reason: string): void {
    if (!this.onDegraded) return;
    try {
      void Promise.resolve(this.onDegraded(reason)).catch((err: unknown) => {
        this.logger.warn(
          {
            event: 'ws.pubsub_degraded_hook_failed',
            reason,
            err: err instanceof Error ? err.message : 'Unknown error'
          },
          'Pub/Sub degraded hook failed'
        );
      });
    } catch (err) {
      this.logger.warn(
        {
          event: 'ws.pubsub_degraded_hook_failed',
          reason,
          err: err instanceof Error ? err.message : 'Unknown error'
        },
        'Pub/Sub degraded hook threw synchronously'
      );
    }
  }

  private async probePublisherReady(): Promise<void> {
    if (this.publisher.status === 'wait') {
      await withTimeout(
        this.publisher.connect(),
        this.commandTimeoutMs,
        'Redis Pub/Sub publisher connect'
      );
    }
    if (this.publisher.status !== 'ready') {
      throw new Error(`Redis publisher not ready (status=${this.publisher.status})`);
    }
    if (typeof this.publisher.ping === 'function') {
      await withTimeout(
        this.publisher.ping(),
        this.commandTimeoutMs,
        'Redis Pub/Sub publisher PING'
      );
    }
  }

  private connectAndSubscribe(generation: number): Promise<void> {
    if (this.stopping || generation !== this.generation) {
      return Promise.resolve();
    }
    if (this.inflightRecoveryPromise) {
      return this.inflightRecoveryPromise;
    }

    const attemptPromise = this.executeRecoveryAttempt(generation).finally(() => {
      if (this.inflightRecoveryPromise === attemptPromise) {
        this.inflightRecoveryPromise = null;
      }
    });
    this.inflightRecoveryPromise = attemptPromise;
    return attemptPromise;
  }

  private async executeRecoveryAttempt(generation: number): Promise<void> {
    const isStale = (): boolean => this.stopping || generation !== this.generation;
    if (isStale()) return;

    const attemptEpoch = this.subscriberEpoch;
    const wasControlSubscribedAtStart = this.controlSubscribed;

    try {
      await this.probePublisherReady();

      if (isStale() || attemptEpoch !== this.subscriberEpoch) {
        if (!isStale()) {
          this.scheduleReconnect(generation);
        }
        return;
      }

      if (this.subscriber.status === 'wait') {
        await withTimeout(
          this.subscriber.connect(),
          this.commandTimeoutMs,
          'Redis Pub/Sub subscriber connect'
        );
      }

      if (isStale() || attemptEpoch !== this.subscriberEpoch) {
        if (!isStale()) {
          this.scheduleReconnect(generation);
        }
        return;
      }

      if (this.subscriber.status !== 'ready') {
        throw new Error(`Redis subscriber not ready (status=${this.subscriber.status})`);
      }

      if (!wasControlSubscribedAtStart || !this.controlSubscribed) {
        await withTimeout(
          this.subscriber.subscribe(WS_CONTROL_CHANNEL, WS_EVENTS_CHANNEL),
          this.commandTimeoutMs,
          'Redis Pub/Sub SUBSCRIBE'
        );
      }

      if (
        isStale() ||
        attemptEpoch !== this.subscriberEpoch ||
        this.subscriber.status !== 'ready'
      ) {
        if (!isStale()) {
          this.markSubscriberDegraded('subscriber_dropped_during_subscribe');
          this.scheduleReconnect(generation);
        }
        return;
      }

      this.controlSubscribed = true;

      if (this.missedControlPossible && this.onRecovered) {
        await this.onRecovered();
      }

      // Post-sweep invariant re-verification: abort health restoration if subscriber dropped
      // or publisher lost readiness at any point during the authorization sweep.
      if (
        isStale() ||
        attemptEpoch !== this.subscriberEpoch ||
        !this.controlSubscribed ||
        this.subscriber.status !== 'ready'
      ) {
        if (!isStale()) {
          this.markSubscriberDegraded('subscriber_dropped_during_recovery');
          this.scheduleReconnect(generation);
        }
        return;
      }

      await this.probePublisherReady();

      if (
        isStale() ||
        attemptEpoch !== this.subscriberEpoch ||
        !this.controlSubscribed ||
        this.subscriber.status !== 'ready'
      ) {
        if (!isStale()) {
          this.markSubscriberDegraded('subscriber_dropped_after_probe');
          this.scheduleReconnect(generation);
        }
        return;
      }

      this.missedControlPossible = false;
      this.publisherHealthy = true;
      this.healthy = true;
      this.reconnectAttempts = 0;

      this.logger.info(
        {
          event: 'ws.pubsub_control_plane_ready',
          channels: [WS_CONTROL_CHANNEL, WS_EVENTS_CHANNEL]
        },
        'Redis WebSocket Pub/Sub control plane active'
      );
    } catch (error) {
      if (isStale()) return;
      if (!this.controlSubscribed || this.subscriber.status !== 'ready') {
        this.markSubscriberDegraded('subscribe_or_recovery_failed', error);
      } else {
        this.markPublisherDegraded('publisher_or_recovery_failed', error);
      }
      this.scheduleReconnect(generation);
    }
  }

  private scheduleReconnect(generation: number): void {
    if (this.stopping || generation !== this.generation || this.reconnectTimer) {
      return;
    }

    const exponent = Math.min(this.reconnectAttempts, 6);
    const baseDelay = Math.min(this.reconnectMaxMs, this.reconnectBaseMs * Math.pow(2, exponent));
    const jitter = 1 + Math.max(0, Math.min(1, this.random())) * 0.25;
    const delayMs = Math.min(this.reconnectMaxMs, Math.round(baseDelay * jitter));
    this.reconnectAttempts += 1;

    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (this.stopping || generation !== this.generation) {
        return;
      }
      void this.connectAndSubscribe(generation);
    }, delayMs);
    this.reconnectTimer.unref();
  }

  private async handleMessage(channel: string, rawPayload: string): Promise<void> {
    if (channel === WS_CONTROL_CHANNEL) {
      const verified = this.signer.verifyControl(rawPayload);
      if (!verified.ok) {
        this.logger.warn(
          {
            event: 'ws.pubsub_control_rejected',
            channel,
            reason: verified.reason
          },
          'Rejected invalid WS control Pub/Sub message'
        );
        return;
      }

      if (this.deduplicator.hasSeenOrMark(verified.event.eventId)) {
        return;
      }

      try {
        await this.onControlEvent(verified.event);
      } catch (error) {
        this.logger.warn(
          {
            event: 'ws.pubsub_control_dispatch_failed',
            type: verified.event.type,
            eventId: verified.event.eventId,
            err: error instanceof Error ? sanitizeFreeText(error.message, 200) : 'Dispatch error'
          },
          'Failed to dispatch verified WS control Pub/Sub event'
        );
      }
      return;
    }

    if (channel === WS_EVENTS_CHANNEL) {
      const verified = this.signer.verifyBotEvent(rawPayload);
      if (!verified.ok) {
        this.logger.warn(
          {
            event: 'ws.pubsub_event_rejected',
            channel,
            reason: verified.reason
          },
          'Rejected invalid WS bot event Pub/Sub message'
        );
        return;
      }

      if (this.deduplicator.hasSeenOrMark(verified.event.eventId)) {
        return;
      }

      try {
        await this.onBotEvent(verified.event);
      } catch (error) {
        this.logger.warn(
          {
            event: 'ws.pubsub_event_dispatch_failed',
            botId: verified.event.botId,
            eventType: verified.event.eventType,
            eventId: verified.event.eventId,
            err: error instanceof Error ? sanitizeFreeText(error.message, 200) : 'Dispatch error'
          },
          'Failed to dispatch verified WS bot event Pub/Sub message'
        );
      }
    }
  }
}
