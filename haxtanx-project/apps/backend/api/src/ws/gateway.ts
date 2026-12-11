import crypto from 'node:crypto';
import type http from 'node:http';
import type { Duplex } from 'node:stream';
import { WebSocket, WebSocketServer } from 'ws';
import { z } from 'zod';
import type { ApiConfig } from '@haxtanx/config';
import type { Logger } from '@haxtanx/logger';
import {
  hasPermission,
  PERMISSIONS,
  sanitizeFreeText,
  type AuthenticatedUser
} from '@haxtanx/shared';
import { AuthError, isAuthError } from '../auth/errors.js';
import type { SocketAuthorizationVerification } from '../auth/repository.js';
import type { AuthService } from '../auth/service.js';
import type { TokenService } from '../auth/tokens.js';
import { sanitizeSecurityMetadata } from '../rbac/audit.js';
import { isValidUuid, type AuditRecorder, type BotLookupRepository } from '../rbac/middleware.js';
import {
  resolveTrustedUpgradeIp,
  type WsUpgradeRateLimiter
} from '../rbac/rateLimiter.js';
import type {
  ActiveWsLease,
  WsConnectionLeaseManager
} from './connectionLeaseStore.js';
import type { SignedSecurityRevocationNotification } from './pgRevocationListener.js';
import type { SignedWsBotEventMessage, SignedWsControlMessage, WsPubSubBus } from './pubsub.js';
import type { WsTicketStore } from './ticketStore.js';

export const WS_ENDPOINT_PATH = '/ws/v2';
export const WS_SUBPROTOCOL = 'haxtanx.v2';
export const WS_CLOSE_CODE_POLICY_VIOLATION = 1008;
export const WS_CLOSE_CODE_MESSAGE_TOO_BIG = 1009;
export const WS_CLOSE_CODE_SERVER_ERROR = 1011;
export const WS_CLOSE_CODE_TRY_AGAIN_LATER = 1013;
export const WS_CLOSE_CODE_UNAUTHORIZED = 4401;
export const WS_CLOSE_CODE_FORBIDDEN = 4403;
export const WS_CLOSE_CODE_CONTROL_PLANE_UNAVAILABLE = 4503;

const BEARER_PROTOCOL_PREFIX = 'bearer.';
const TICKET_PROTOCOL_PREFIX = 'ticket.';
export const MAX_WS_PAYLOAD_BYTES = 16 * 1024;
const MAX_CONSECUTIVE_DB_ERRORS = 3;
const DEFAULT_UNAVAILABLE_RETRY_AFTER_SECONDS = 15;

const FORBIDDEN_QUERY_PARAMS = new Set([
  'token',
  'access_token',
  'accesstoken',
  'jwt',
  'ticket',
  'ws_ticket',
  'wsticket',
  'auth',
  'authorization',
  'userid',
  'user_id',
  'ownerid',
  'owner_id',
  'role',
  'roles'
]);

const subscribeFrameSchema = z.object({
  type: z.literal('subscribe'),
  channel: z.enum(['bot', 'admin:bots']),
  botId: z.string().optional(),
  // Intentionally captured only to detect/audit spoofing attempts; NEVER trusted for authorization.
  userId: z.unknown().optional(),
  ownerId: z.unknown().optional(),
  roles: z.unknown().optional()
});

const unsubscribeFrameSchema = z.object({
  type: z.literal('unsubscribe'),
  channel: z.enum(['bot', 'admin:bots']),
  botId: z.string().optional()
});

const pingFrameSchema = z.object({
  type: z.literal('ping')
});

const publishFrameSchema = z.object({
  type: z.literal('publish')
});

const inboundMessageSchema = z.union([
  subscribeFrameSchema,
  unsubscribeFrameSchema,
  pingFrameSchema,
  publishFrameSchema
]);

export interface WebSocketSecurityNotifier {
  publishBotEvent(event: {
    botId: string;
    eventType: string;
    payload: Record<string, unknown>;
  }): void;
  disconnectSession(sessionId: string, reason: string): void;
  disconnectUser(userId: string, reason: string, closeCode?: number): void;
  revokeAdminSubscriptionsForUser(userId: string): Promise<void>;
  revokeBotSubscriptionsForNonOwner(botId: string, newOwnerUserId: string, reason: string): void;
  revokeBotSubscriptionsForBot(botId: string, reason: string): void;
}

export interface WebSocketGatewayDependencies {
  config: ApiConfig;
  logger: Logger;
  tokenService: TokenService;
  authService: AuthService;
  botsRepository: BotLookupRepository;
  auditRecorder: AuditRecorder;
  wsTicketStore?: WsTicketStore;
  wsPubSubBus?: WsPubSubBus;
  wsConnectionLeaseStore?: WsConnectionLeaseManager;
  wsUpgradeRateLimiter?: WsUpgradeRateLimiter;
  requirePgListenerHealth?: boolean;
  requireWsControlPlane?: boolean;
  coalesceSessionChecks?: boolean;
  now?: () => Date;
}

interface AuthenticatedConnection {
  connectionId: string;
  ws: WebSocket;
  user: AuthenticatedUser;
  sessionId: string;
  ipAddress: string | null;
  subscribedBotIds: Set<string>;
  subscribedAdminBots: boolean;
  lease: ActiveWsLease | null;
  leaseReleased: boolean;
  authLeaseValidUntilMs: number;
  adminAuthLeaseValidUntilMs: number;
  unverifiedDbError: boolean;
  consecutiveDbErrors: number;
  frameWindowStartMs: number;
  frameWindowCount: number;
}

type RevalidationOutcome =
  | { status: 'valid'; user: AuthenticatedUser }
  | { status: 'revoked' }
  | { status: 'infra_error'; error: unknown };

type CoalescedSessionCheckResult =
  | {
      status: 'ok';
      verification: SocketAuthorizationVerification;
      queriedBotIds: Set<string>;
    }
  | { status: 'auth_error'; error: AuthError }
  | { status: 'infra_error'; error: unknown };

function getHttpReasonPhrase(statusCode: number): string {
  switch (statusCode) {
    case 401:
      return 'Unauthorized';
    case 403:
      return 'Forbidden';
    case 404:
      return 'Not Found';
    case 429:
      return 'Too Many Requests';
    case 503:
      return 'Service Unavailable';
    default:
      return 'Error';
  }
}

function getDefaultErrorCode(statusCode: number): string {
  switch (statusCode) {
    case 401:
      return 'UNAUTHORIZED';
    case 403:
      return 'FORBIDDEN';
    case 429:
      return 'RATE_LIMITED';
    case 503:
      return 'SERVICE_UNAVAILABLE';
    default:
      return 'NOT_FOUND';
  }
}

function writeHttpRejection(
  socket: Duplex,
  statusCode: number,
  reasonText: string,
  options?: {
    code?: string;
    retryAfterSeconds?: number;
  }
): void {
  if (socket.destroyed) return;
  const errorCode = options?.code ?? getDefaultErrorCode(statusCode);
  const body = JSON.stringify({
    success: false,
    error: {
      code: errorCode,
      message: reasonText
    }
  });
  const canWrite = socket.writable && !socket.writableEnded && !socket.writableFinished;
  if (canWrite) {
    try {
      const retryHeader =
        options?.retryAfterSeconds !== undefined
          ? `Retry-After: ${Math.max(1, Math.ceil(options.retryAfterSeconds))}\r\n`
          : '';
      socket.write(
        `HTTP/1.1 ${statusCode} ${getHttpReasonPhrase(statusCode)}\r\n` +
          'Content-Type: application/json\r\n' +
          `Content-Length: ${Buffer.byteLength(body)}\r\n` +
          retryHeader +
          'Connection: close\r\n\r\n' +
          body
      );
    } catch {
      // Socket became unusable concurrently; fall through to safe destruction.
    }
  }
  if (!socket.destroyed) {
    try {
      socket.destroy();
    } catch {
      // Ignore secondary socket destruction errors.
    }
  }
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

type UpgradeCredential =
  | { kind: 'bearer_header'; token: string }
  | { kind: 'ws_ticket'; ticket: string }
  | { kind: 'forbidden_subprotocol_jwt' }
  | { kind: 'invalid_subprotocol_ticket' }
  | { kind: 'missing' };

function extractUpgradeCredential(req: http.IncomingMessage): UpgradeCredential {
  const rawProtocols = req.headers['sec-websocket-protocol'];
  if (typeof rawProtocols === 'string' && rawProtocols.trim().length > 0) {
    const protocols = rawProtocols
      .split(',')
      .map((entry) => entry.trim())
      .filter((entry) => entry.length > 0);

    // Reject long-lived API JWTs inside Sec-WebSocket-Protocol unconditionally.
    if (protocols.some((entry) => entry.toLowerCase().startsWith(BEARER_PROTOCOL_PREFIX))) {
      return { kind: 'forbidden_subprotocol_jwt' };
    }

    const ticketEntries = protocols.filter((entry) =>
      entry.toLowerCase().startsWith(TICKET_PROTOCOL_PREFIX)
    );
    if (ticketEntries.length > 0) {
      if (ticketEntries.length !== 1) {
        return { kind: 'invalid_subprotocol_ticket' };
      }
      const candidate = ticketEntries[0]!.slice(TICKET_PROTOCOL_PREFIX.length).trim();
      if (candidate.length === 0) {
        return { kind: 'invalid_subprotocol_ticket' };
      }
      return { kind: 'ws_ticket', ticket: candidate };
    }
  }

  const authHeader = req.headers.authorization;
  if (typeof authHeader === 'string') {
    const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
    const candidate = match?.[1]?.trim();
    if (candidate && candidate.length > 0) {
      return { kind: 'bearer_header', token: candidate };
    }
  }

  return { kind: 'missing' };
}

function getRawDataByteLength(rawData: WebSocket.RawData): number {
  if (typeof rawData === 'string') {
    return Buffer.byteLength(rawData, 'utf8');
  }
  if (Buffer.isBuffer(rawData)) {
    return rawData.length;
  }
  if (Array.isArray(rawData)) {
    return rawData.reduce((sum, chunk) => sum + chunk.length, 0);
  }
  return rawData.byteLength;
}

function sendJson(ws: WebSocket, payload: Record<string, unknown>): void {
  if (ws.readyState !== WebSocket.OPEN) return;
  ws.send(JSON.stringify(payload));
}

export class AuthenticatedWebSocketGateway implements WebSocketSecurityNotifier {
  private readonly config: ApiConfig;
  private readonly logger: Logger;
  private readonly tokenService: TokenService;
  private readonly authService: AuthService;
  private readonly botsRepository: BotLookupRepository;
  private readonly auditRecorder: AuditRecorder;
  private readonly wsTicketStore?: WsTicketStore;
  private readonly wsPubSubBus?: WsPubSubBus;
  private readonly wsConnectionLeaseStore?: WsConnectionLeaseManager;
  private readonly wsUpgradeRateLimiter?: WsUpgradeRateLimiter;
  private readonly controlPlaneRequired: boolean;
  private readonly coalesceSessionChecks: boolean;
  private readonly now: () => Date;
  private readonly allowedOrigins: Set<string>;
  private readonly wss: WebSocketServer;
  private readonly connections = new Map<string, AuthenticatedConnection>();
  private readonly inflightSessionChecks = new Map<string, Promise<CoalescedSessionCheckResult>>();
  private revalidationTimer: NodeJS.Timeout | null = null;
  private leaseRenewTimer: NodeJS.Timeout | null = null;
  private attachedServer: http.Server | null = null;
  private pgListenerDegraded: boolean;
  private pubSubDegraded: boolean;
  private leaseStoreDegraded = false;
  private pgDegradedEpoch = 0;
  private pubSubDegradedEpoch = 0;
  private leaseDegradedEpoch = 0;
  private pgListenerHealthCheck: (() => boolean) | null = null;
  private renewingLeases = false;
  private activeRevalidationPromise: Promise<void> | null = null;
  private upgradeListener:
    | ((req: http.IncomingMessage, socket: Duplex, head: Buffer) => void)
    | null = null;

  constructor(deps: WebSocketGatewayDependencies) {
    this.config = deps.config;
    this.logger = deps.logger;
    this.tokenService = deps.tokenService;
    this.authService = deps.authService;
    this.botsRepository = deps.botsRepository;
    this.auditRecorder = deps.auditRecorder;
    this.wsTicketStore = deps.wsTicketStore;
    this.wsPubSubBus = deps.wsPubSubBus;
    this.wsConnectionLeaseStore = deps.wsConnectionLeaseStore;
    this.wsUpgradeRateLimiter = deps.wsUpgradeRateLimiter;
    this.controlPlaneRequired = Boolean(
      deps.requireWsControlPlane ??
        (deps.config.NODE_ENV !== 'test' ||
          deps.wsPubSubBus ||
          deps.wsConnectionLeaseStore ||
          deps.wsUpgradeRateLimiter)
    );
    this.coalesceSessionChecks = deps.coalesceSessionChecks ?? true;
    this.now = deps.now ?? (() => new Date());
    this.allowedOrigins = new Set(deps.config.AUTH_ALLOWED_ORIGINS);
    this.pgListenerDegraded = Boolean(deps.requirePgListenerHealth);
    this.pubSubDegraded = Boolean(
      deps.wsPubSubBus ? !deps.wsPubSubBus.isHealthy() : deps.requireWsControlPlane
    );

    this.wss = new WebSocketServer({
      noServer: true,
      maxPayload: MAX_WS_PAYLOAD_BYTES,
      handleProtocols: (protocols) => {
        // Never echo ticket.<opaque> (or any credential) back to the client; only negotiate our application protocol.
        if (protocols.has(WS_SUBPROTOCOL)) {
          return WS_SUBPROTOCOL;
        }
        return false;
      }
    });
  }

  public attach(server: http.Server): void {
    if (this.attachedServer) {
      return;
    }

    this.attachedServer = server;
    this.upgradeListener = (req, socket, head) => {
      void this.handleUpgrade(req, socket, head).catch((error: unknown) => {
        this.logger.warn(
          {
            event: 'ws.upgrade_unexpected_error',
            err:
              error instanceof Error
                ? sanitizeFreeText(error.message, 200)
                : 'Unexpected WebSocket upgrade error'
          },
          'Unexpected error during WebSocket upgrade; terminating socket safely'
        );
        writeHttpRejection(socket, 503, 'WebSocket service temporarily unavailable', {
          retryAfterSeconds: DEFAULT_UNAVAILABLE_RETRY_AFTER_SECONDS
        });
      });
    };
    server.on('upgrade', this.upgradeListener);

    const intervalMs = this.config.WS_SESSION_REVALIDATION_INTERVAL_SECONDS * 1000;
    this.revalidationTimer = setInterval(() => {
      void this.revalidateAllConnections().catch((err: unknown) => {
        this.logger.warn(
          {
            event: 'ws.periodic_revalidation_failed',
            err: err instanceof Error ? err.message : 'Unknown error'
          },
          'Periodic WebSocket revalidation sweep completed with database verification errors'
        );
      });
    }, intervalMs);
    this.revalidationTimer.unref();

    if (this.wsConnectionLeaseStore) {
      const renewIntervalMs = this.config.WS_CONNECTION_LEASE_RENEW_INTERVAL_SECONDS * 1000;
      this.leaseRenewTimer = setInterval(() => {
        void this.renewActiveLeases().catch((err: unknown) => {
          this.logger.warn(
            {
              event: 'ws.lease_renewal_sweep_failed',
              err: err instanceof Error ? err.message : 'Unknown error'
            },
            'WebSocket connection lease renewal sweep failed'
          );
        });
      }, renewIntervalMs);
      this.leaseRenewTimer.unref();
    }
  }

  public getActiveConnectionCount(): number {
    return this.connections.size;
  }

  public setPgListenerHealthCheck(check: (() => boolean) | null): void {
    this.pgListenerHealthCheck = check;
  }

  public isPgListenerDegraded(): boolean {
    return (
      this.pgListenerDegraded ||
      (this.pgListenerHealthCheck ? !this.pgListenerHealthCheck() : false)
    );
  }

  public setPgListenerDegraded(degraded: boolean): void {
    if (degraded) {
      this.pgListenerDegraded = true;
      this.pgDegradedEpoch += 1;
      this.invalidateAllLocalLeases('pg_listener_degraded');
      return;
    }
    if (this.pgListenerHealthCheck && !this.pgListenerHealthCheck()) {
      this.pgListenerDegraded = true;
      this.pgDegradedEpoch += 1;
      return;
    }
    this.pgListenerDegraded = false;
  }

  public isLeaseStoreDegraded(): boolean {
    return (
      this.leaseStoreDegraded ||
      (this.wsConnectionLeaseStore?.isHealthy ? !this.wsConnectionLeaseStore.isHealthy() : false)
    );
  }

  public isControlPlaneDegraded(): boolean {
    return (
      this.isPgListenerDegraded() ||
      this.pubSubDegraded ||
      this.isLeaseStoreDegraded() ||
      (this.wsPubSubBus ? !this.wsPubSubBus.isHealthy() : false)
    );
  }

  public setControlPlaneDegraded(degraded: boolean, reason = 'control_plane_unavailable'): void {
    if (degraded) {
      const wasDegraded = this.pubSubDegraded;
      this.pubSubDegraded = true;
      this.pubSubDegradedEpoch += 1;
      this.invalidateAllLocalLeases(reason);
      if (!wasDegraded) {
        this.logger.warn(
          {
            event: 'ws.control_plane_degraded',
            reason,
            activeConnections: this.connections.size
          },
          'WebSocket Redis control plane degraded; closing active sockets cleanly'
        );
      }
      for (const conn of Array.from(this.connections.values())) {
        this.closeConnection(
          conn,
          WS_CLOSE_CODE_CONTROL_PLANE_UNAVAILABLE,
          'CONTROL_PLANE_UNAVAILABLE'
        );
      }
      return;
    }

    this.pubSubDegraded = false;
  }

  public setLeaseStoreDegraded(degraded: boolean, reason = 'lease_store_unavailable'): void {
    if (degraded) {
      const wasDegraded = this.leaseStoreDegraded;
      this.leaseStoreDegraded = true;
      this.leaseDegradedEpoch += 1;
      this.invalidateAllLocalLeases(reason);
      if (!wasDegraded) {
        this.logger.warn(
          {
            event: 'ws.lease_store_control_plane_degraded',
            reason,
            activeConnections: this.connections.size
          },
          'WebSocket Redis lease store degraded; closing active sockets cleanly'
        );
      }
      for (const conn of Array.from(this.connections.values())) {
        this.closeConnection(
          conn,
          WS_CLOSE_CODE_CONTROL_PLANE_UNAVAILABLE,
          'CONTROL_PLANE_UNAVAILABLE'
        );
      }
      return;
    }

    this.leaseStoreDegraded = false;
  }

  public async handleControlPlaneRecovered(): Promise<void> {
    const startEpoch = this.pubSubDegradedEpoch;
    if (
      this.wsPubSubBus &&
      (!this.wsPubSubBus.isControlSubscribed() || !this.wsPubSubBus.isPublisherSocketReady())
    ) {
      this.setControlPlaneDegraded(true, 'pubsub_not_subscribed');
      throw new Error('Cannot recover WS control plane before Redis SUBSCRIBE acknowledgment');
    }

    this.invalidateAllLocalLeases('control_plane_recovering');
    await this.revalidateAllConnections({ requireFreshSweep: true });

    if (
      startEpoch !== this.pubSubDegradedEpoch ||
      (this.wsPubSubBus &&
        (!this.wsPubSubBus.isControlSubscribed() || !this.wsPubSubBus.isPublisherSocketReady()))
    ) {
      this.setControlPlaneDegraded(true, 'pubsub_dropped_during_recovery');
      throw new Error('Cannot recover WS control plane: subscriber or publisher dropped during recovery');
    }

    this.pubSubDegraded = false;
  }

  public async handleLeaseStoreRecovered(): Promise<void> {
    const startEpoch = this.leaseDegradedEpoch;
    if (this.wsConnectionLeaseStore?.isRedisReady && !this.wsConnectionLeaseStore.isRedisReady()) {
      this.setLeaseStoreDegraded(true, 'lease_redis_not_ready');
      throw new Error('Cannot recover WS lease store before Redis readiness check');
    }

    this.invalidateAllLocalLeases('lease_store_recovering');
    await this.revalidateAllConnections({ requireFreshSweep: true });

    if (
      startEpoch !== this.leaseDegradedEpoch ||
      (this.wsConnectionLeaseStore?.isRedisReady && !this.wsConnectionLeaseStore.isRedisReady())
    ) {
      this.setLeaseStoreDegraded(true, 'lease_redis_dropped_during_recovery');
      throw new Error('Cannot recover WS lease store: Redis unavailable during recovery sweep');
    }

    this.leaseStoreDegraded = false;
  }

  public invalidateAllLocalLeases(reason = 'manual_invalidation'): void {
    for (const conn of this.connections.values()) {
      conn.authLeaseValidUntilMs = 0;
      conn.adminAuthLeaseValidUntilMs = 0;
    }
    if (this.connections.size > 0) {
      this.logger.info(
        {
          event: 'ws.local_auth_leases_invalidated',
          reason,
          connectionCount: this.connections.size
        },
        'Invalidated local WebSocket authorization leases'
      );
    }
  }

  public isConnectionUnverifiedDbError(connectionId: string): boolean {
    return this.connections.get(connectionId)?.unverifiedDbError ?? false;
  }

  public applyRemoteBotEvent(event: SignedWsBotEventMessage): void {
    void this.deliverBotEvent(
      {
        botId: event.botId,
        eventType: event.eventType,
        payload: event.payload
      },
      'remote'
    ).catch((err: unknown) => {
      this.logger.warn(
        {
          event: 'ws.remote_bot_event_delivery_failed',
          botId: event.botId,
          eventType: event.eventType,
          err: err instanceof Error ? err.message : 'Unknown delivery error'
        },
        'Failed to deliver remote WebSocket bot event'
      );
    });
  }

  public applySecurityRevocationEvent(
    event: SignedSecurityRevocationNotification | SignedWsControlMessage
  ): void {
    switch (event.type) {
      case 'session_revoked':
        this.applyLocalSessionDisconnect(event.sessionId, 'SESSION_REVOKED');
        return;
      case 'user_suspended':
        this.applyLocalUserDisconnect(event.userId, 'ACCOUNT_UNAVAILABLE', WS_CLOSE_CODE_FORBIDDEN);
        return;
      case 'full_owner_revoked':
        this.applyLocalUserDisconnect(event.userId, 'ROLE_REVOKED', WS_CLOSE_CODE_UNAUTHORIZED);
        return;
      case 'bot_deleted':
        this.applyLocalBotDeleted(event.botId, 'bot_deleted');
        return;
      case 'bot_transferred':
        this.applyLocalBotTransferred(
          event.botId,
          event.newOwnerUserId,
          'bot_ownership_transferred'
        );
        return;
    }
  }

  public async publishSessionRevocation(input: {
    sessionId?: string;
    userId?: string;
    reason: string;
  }): Promise<void> {
    if (input.sessionId) {
      this.applyLocalSessionDisconnect(input.sessionId, input.reason);
      if (this.wsPubSubBus) {
        try {
          await this.wsPubSubBus.publishControl({
            type: 'session_revoked',
            userId: input.userId ?? 'unknown',
            sessionId: input.sessionId,
            reason: input.reason
          });
        } catch (error) {
          this.setControlPlaneDegraded(true, 'session_revocation_publish_failed');
          throw error;
        }
      }
      return;
    }

    if (input.userId) {
      this.applyLocalUserDisconnect(input.userId, input.reason, WS_CLOSE_CODE_UNAUTHORIZED);
      if (this.wsPubSubBus) {
        try {
          await this.wsPubSubBus.publishControl({
            type: 'user_suspended',
            userId: input.userId,
            status: 'suspended'
          });
        } catch (error) {
          this.setControlPlaneDegraded(true, 'user_revocation_publish_failed');
          throw error;
        }
      }
    }
  }

  public async close(): Promise<void> {
    if (this.revalidationTimer) {
      clearInterval(this.revalidationTimer);
      this.revalidationTimer = null;
    }

    if (this.leaseRenewTimer) {
      clearInterval(this.leaseRenewTimer);
      this.leaseRenewTimer = null;
    }

    if (this.attachedServer && this.upgradeListener) {
      this.attachedServer.off('upgrade', this.upgradeListener);
      this.attachedServer = null;
      this.upgradeListener = null;
    }

    const closingConns = Array.from(this.connections.values());
    this.connections.clear();

    const releasePromises: Promise<void>[] = [];
    for (const conn of closingConns) {
      if (conn.lease && !conn.leaseReleased && this.wsConnectionLeaseStore) {
        conn.leaseReleased = true;
        releasePromises.push(this.wsConnectionLeaseStore.releaseLease(conn.lease));
      }
      try {
        conn.ws.close(1001, 'Server shutting down');
      } catch {
        // Ignore close errors during shutdown
      }
    }

    await Promise.allSettled([
      ...releasePromises,
      new Promise<void>((resolve) => {
        this.wss.close(() => resolve());
      })
    ]);
  }

  private async safeRecordAudit(
    event: Parameters<AuditRecorder['recordAuditEvent']>[0],
    logEvent = 'ws.audit_record_failed'
  ): Promise<void> {
    try {
      await this.auditRecorder.recordAuditEvent(event);
    } catch (error) {
      this.logger.warn(
        {
          event: logEvent,
          auditAction: event.action,
          err:
            error instanceof Error
              ? sanitizeFreeText(error.message, 200)
              : 'Audit recording failed'
        },
        'Failed to record WebSocket security audit event'
      );
    }
  }

  private releaseConnectionLease(conn: AuthenticatedConnection): void {
    if (!conn.lease || conn.leaseReleased || !this.wsConnectionLeaseStore) {
      return;
    }
    conn.leaseReleased = true;
    void this.wsConnectionLeaseStore.releaseLease(conn.lease);
  }

  private async handleUpgrade(
    req: http.IncomingMessage,
    socket: Duplex,
    head: Buffer
  ): Promise<void> {
    let finalized = false;
    const rejectUpgrade = (
      statusCode: number,
      reasonText: string,
      options?: { code?: string; retryAfterSeconds?: number }
    ): void => {
      if (finalized) return;
      finalized = true;
      writeHttpRejection(socket, statusCode, reasonText, options);
    };

    try {
      const ipAddress = resolveTrustedUpgradeIp(req, this.config.TRUST_PROXY_VALUE);
      const parsedUrl = new URL(req.url ?? '/', 'http://localhost');
      const normalizedPath = parsedUrl.pathname.replace(/\/+$/, '') || '/';

      if (normalizedPath !== WS_ENDPOINT_PATH) {
        rejectUpgrade(404, 'WebSocket route not found');
        return;
      }

      // Enforce fail-closed upgrade IP rate limit BEFORE DB lookups, audit persistence, or ticket consumption.
      if (this.wsUpgradeRateLimiter) {
        let rateLimitResult;
        try {
          rateLimitResult = await this.wsUpgradeRateLimiter.checkIp(req);
        } catch (error) {
          const retryAfter = isAuthError(error)
            ? error.retryAfterSeconds
            : DEFAULT_UNAVAILABLE_RETRY_AFTER_SECONDS;
          rejectUpgrade(503, 'WebSocket rate limiting service temporarily unavailable', {
            code: 'RATE_LIMITER_UNAVAILABLE',
            retryAfterSeconds: retryAfter
          });
          return;
        }

        if (!rateLimitResult.allowed) {
          rejectUpgrade(429, 'Too many WebSocket upgrade attempts. Please retry later.', {
            code: 'RATE_LIMITED',
            retryAfterSeconds: rateLimitResult.retryAfterSeconds
          });
          return;
        }
      } else if (this.controlPlaneRequired) {
        rejectUpgrade(503, 'WebSocket rate limiting service temporarily unavailable', {
          code: 'RATE_LIMITER_UNAVAILABLE',
          retryAfterSeconds: DEFAULT_UNAVAILABLE_RETRY_AFTER_SECONDS
        });
        return;
      }

      // Reject upgrades fail-closed when Redis or required PG control plane is unready or degraded.
      if (this.isUpgradeBlockedByControlPlane()) {
        rejectUpgrade(503, 'WebSocket control plane is temporarily unavailable', {
          code: 'WS_CONTROL_PLANE_UNAVAILABLE',
          retryAfterSeconds: DEFAULT_UNAVAILABLE_RETRY_AFTER_SECONDS
        });
        return;
      }

      // Reject query-string tokens or client identity/role parameters outright.
      for (const key of parsedUrl.searchParams.keys()) {
        if (FORBIDDEN_QUERY_PARAMS.has(key.toLowerCase())) {
          await this.safeRecordAudit(
            {
              actorUserId: null,
              action: 'ws.auth_rejected',
              targetType: 'websocket',
              targetId: WS_ENDPOINT_PATH,
              metadata: {
                reason: 'forbidden_query_parameter',
                parameter: key
              },
              ipAddress
            },
            'ws.upgrade_audit_failed'
          );
          rejectUpgrade(401, 'Query-string credentials or identity parameters are not allowed');
          return;
        }
      }

      // Enforce Origin allowlist for browser clients.
      const origin = req.headers.origin;
      if (typeof origin === 'string' && origin.trim().length > 0 && !this.allowedOrigins.has(origin)) {
        await this.safeRecordAudit(
          {
            actorUserId: null,
            action: 'ws.origin_rejected',
            targetType: 'websocket',
            targetId: WS_ENDPOINT_PATH,
            metadata: {
              origin
            },
            ipAddress
          },
          'ws.upgrade_audit_failed'
        );
        rejectUpgrade(403, 'WebSocket origin not allowed');
        return;
      }

      const credential = extractUpgradeCredential(req);
      if (credential.kind === 'forbidden_subprotocol_jwt') {
        await this.safeRecordAudit(
          {
            actorUserId: null,
            action: 'ws.auth_rejected',
            targetType: 'websocket',
            targetId: WS_ENDPOINT_PATH,
            metadata: { reason: 'subprotocol_jwt_forbidden' },
            ipAddress
          },
          'ws.upgrade_audit_failed'
        );
        rejectUpgrade(
          401,
          'Long-lived Bearer tokens are not permitted in Sec-WebSocket-Protocol; use a single-use WebSocket ticket'
        );
        return;
      }

      if (credential.kind === 'invalid_subprotocol_ticket') {
        await this.safeRecordAudit(
          {
            actorUserId: null,
            action: 'ws.auth_rejected',
            targetType: 'websocket',
            targetId: WS_ENDPOINT_PATH,
            metadata: { reason: 'invalid_ws_ticket' },
            ipAddress
          },
          'ws.upgrade_audit_failed'
        );
        rejectUpgrade(401, 'Invalid or expired WebSocket ticket');
        return;
      }

      if (credential.kind === 'missing') {
        await this.safeRecordAudit(
          {
            actorUserId: null,
            action: 'ws.auth_rejected',
            targetType: 'websocket',
            targetId: WS_ENDPOINT_PATH,
            metadata: { reason: 'missing_access_token' },
            ipAddress
          },
          'ws.upgrade_audit_failed'
        );
        rejectUpgrade(401, 'Authentication is required');
        return;
      }

      let userId: string | undefined;
      let sessionId: string;
      let user: AuthenticatedUser;
      const authTimeoutMs = this.config.WS_AUTH_CHECK_TIMEOUT_MS;

      if (credential.kind === 'ws_ticket') {
        const normalizedOrigin = typeof origin === 'string' ? origin.trim() : '';
        if (normalizedOrigin.length === 0) {
          await this.safeRecordAudit(
            {
              actorUserId: null,
              action: 'ws.origin_rejected',
              targetType: 'websocket',
              targetId: WS_ENDPOINT_PATH,
              metadata: { reason: 'missing_origin' },
              ipAddress
            },
            'ws.upgrade_audit_failed'
          );
          rejectUpgrade(403, 'Origin header is required for WebSocket ticket authentication');
          return;
        }

        if (!this.wsTicketStore) {
          rejectUpgrade(503, 'WebSocket ticket service temporarily unavailable', {
            retryAfterSeconds: DEFAULT_UNAVAILABLE_RETRY_AFTER_SECONDS
          });
          return;
        }

        let ticketResult;
        try {
          ticketResult = await this.wsTicketStore.consume(credential.ticket, {
            expectedOrigin: normalizedOrigin
          });
        } catch (error) {
          this.logger.warn(
            {
              event: 'ws.upgrade_ticket_store_unavailable',
              err:
                error instanceof Error
                  ? sanitizeFreeText(error.message, 200)
                  : 'WebSocket ticket service unavailable'
            },
            'WebSocket upgrade rejected because ticket store is temporarily unavailable'
          );
          rejectUpgrade(503, 'WebSocket ticket service temporarily unavailable', {
            retryAfterSeconds: DEFAULT_UNAVAILABLE_RETRY_AFTER_SECONDS
          });
          return;
        }

        if (ticketResult.outcome === 'origin_mismatch') {
          await this.safeRecordAudit(
            {
              actorUserId: null,
              action: 'ws.origin_rejected',
              targetType: 'websocket',
              targetId: WS_ENDPOINT_PATH,
              metadata: { reason: 'ticket_origin_mismatch', origin: normalizedOrigin },
              ipAddress
            },
            'ws.upgrade_audit_failed'
          );
          rejectUpgrade(403, 'WebSocket ticket origin mismatch');
          return;
        }

        if (ticketResult.outcome !== 'valid') {
          await this.safeRecordAudit(
            {
              actorUserId: null,
              action: 'ws.auth_rejected',
              targetType: 'websocket',
              targetId: WS_ENDPOINT_PATH,
              metadata: {
                reason:
                  ticketResult.outcome === 'expired' ? 'expired_ws_ticket' : 'invalid_ws_ticket'
              },
              ipAddress
            },
            'ws.upgrade_audit_failed'
          );
          rejectUpgrade(401, 'Invalid or expired WebSocket ticket');
          return;
        }

        userId = ticketResult.ticket.userId;
        sessionId = ticketResult.ticket.sessionId;
        try {
          user = await withTimeout(
            this.authService.getCurrentUser({
              userId,
              sessionId
            }),
            authTimeoutMs,
            'WebSocket ticket user verification'
          );
        } catch (error) {
          if (!isAuthError(error)) {
            this.logger.warn(
              {
                event: 'ws.upgrade_auth_verification_unavailable',
                err:
                  error instanceof Error
                    ? sanitizeFreeText(error.message, 200)
                    : 'Authorization verification unavailable'
              },
              'WebSocket upgrade rejected because authorization verification is temporarily unavailable'
            );
            rejectUpgrade(503, 'Authorization verification temporarily unavailable', {
              retryAfterSeconds: DEFAULT_UNAVAILABLE_RETRY_AFTER_SECONDS
            });
            return;
          }

          await this.safeRecordAudit(
            {
              actorUserId: userId,
              action: 'ws.auth_rejected',
              targetType: 'websocket',
              targetId: WS_ENDPOINT_PATH,
              metadata: { reason: error.code },
              ipAddress
            },
            'ws.upgrade_audit_failed'
          );
          rejectUpgrade(
            error.statusCode === 403 ? 403 : 401,
            error.statusCode === 403 ? 'Account is not active' : 'Invalid or expired WebSocket ticket'
          );
          return;
        }
      } else {
        let claims;
        try {
          claims = await this.tokenService.verifyAccessToken(credential.token);
          userId = claims.sub;
          sessionId = claims.sid;
          user = await withTimeout(
            this.authService.getCurrentUser({
              userId,
              sessionId
            }),
            authTimeoutMs,
            'WebSocket bearer user verification'
          );
        } catch (error) {
          if (!isAuthError(error)) {
            this.logger.warn(
              {
                event: 'ws.upgrade_auth_verification_unavailable',
                err:
                  error instanceof Error
                    ? sanitizeFreeText(error.message, 200)
                    : 'Authorization verification unavailable'
              },
              'WebSocket upgrade rejected because authorization verification is temporarily unavailable'
            );
            rejectUpgrade(503, 'Authorization verification temporarily unavailable', {
              retryAfterSeconds: DEFAULT_UNAVAILABLE_RETRY_AFTER_SECONDS
            });
            return;
          }

          const statusCode = error.statusCode;
          const code = error.code;
          await this.safeRecordAudit(
            {
              actorUserId: claims?.sub ?? null,
              action: 'ws.auth_rejected',
              targetType: 'websocket',
              targetId: WS_ENDPOINT_PATH,
              metadata: { reason: code },
              ipAddress
            },
            'ws.upgrade_audit_failed'
          );
          rejectUpgrade(
            statusCode === 403 ? 403 : 401,
            statusCode === 403 ? 'Account is not active' : 'Invalid or expired access token'
          );
          return;
        }
      }

      if (finalized || socket.destroyed) {
        return;
      }

      const connectionId = crypto.randomUUID();
      let acquiredLease: ActiveWsLease | null = null;
      if (this.wsConnectionLeaseStore) {
        const leaseResult = await this.wsConnectionLeaseStore.acquireLease({
          connectionId,
          userId: user.id,
          ipAddress
        });
        if (leaseResult.outcome === 'rejected') {
          if (leaseResult.code === 'WS_CONTROL_PLANE_UNAVAILABLE') {
            this.setLeaseStoreDegraded(true, 'lease_acquire_unavailable');
          }
          rejectUpgrade(leaseResult.statusCode, leaseResult.message, {
            code: leaseResult.code,
            retryAfterSeconds: leaseResult.retryAfterSeconds
          });
          return;
        }
        acquiredLease = leaseResult.lease;
      }

      const degradedBeforeUpgrade = this.isUpgradeBlockedByControlPlane();
      if (finalized || socket.destroyed || degradedBeforeUpgrade) {
        const shouldRejectDegraded = !finalized && !socket.destroyed && degradedBeforeUpgrade;
        if (acquiredLease && this.wsConnectionLeaseStore) {
          await this.wsConnectionLeaseStore.releaseLease(acquiredLease);
          acquiredLease = null;
        }
        if (shouldRejectDegraded) {
          rejectUpgrade(503, 'WebSocket control plane is temporarily unavailable', {
            code: 'WS_CONTROL_PLANE_UNAVAILABLE',
            retryAfterSeconds: DEFAULT_UNAVAILABLE_RETRY_AFTER_SECONDS
          });
        }
        return;
      }
      finalized = true;

      let upgradeCompleted = false;
      const cleanupPreOpenLease = (): void => {
        if (!upgradeCompleted && acquiredLease && this.wsConnectionLeaseStore) {
          const leaseToRelease = acquiredLease;
          acquiredLease = null;
          void this.wsConnectionLeaseStore.releaseLease(leaseToRelease);
        }
      };
      socket.once('close', cleanupPreOpenLease);

      this.wss.handleUpgrade(req, socket, head, (ws) => {
        upgradeCompleted = true;
        socket.off('close', cleanupPreOpenLease);

        const nowMs = this.now().getTime();
        const connection: AuthenticatedConnection = {
          connectionId,
          ws,
          user,
          sessionId,
          ipAddress,
          subscribedBotIds: new Set<string>(),
          subscribedAdminBots: false,
          lease: acquiredLease,
          leaseReleased: false,
          authLeaseValidUntilMs: 0,
          adminAuthLeaseValidUntilMs: 0,
          unverifiedDbError: false,
          consecutiveDbErrors: 0,
          frameWindowStartMs: nowMs,
          frameWindowCount: 0
        };

        this.connections.set(connection.connectionId, connection);

        sendJson(ws, {
          type: 'connected',
          userId: user.id,
          roles: user.roles,
          timestamp: this.now().toISOString()
        });

        ws.on('message', (rawData) => {
          void this.handleClientMessage(connection, rawData);
        });

        ws.on('close', () => {
          this.connections.delete(connection.connectionId);
          this.releaseConnectionLease(connection);
        });

        ws.on('error', (err) => {
          this.logger.warn(
            { connectionId: connection.connectionId, err: sanitizeFreeText(err.message, 200) },
            'WebSocket client error'
          );
          this.connections.delete(connection.connectionId);
          this.releaseConnectionLease(connection);
          const isPayloadTooBig = /max payload size exceeded/i.test(err.message);
          if (
            isPayloadTooBig &&
            (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)
          ) {
            try {
              ws.close(WS_CLOSE_CODE_MESSAGE_TOO_BIG, 'MESSAGE_TOO_BIG');
            } catch {
              // Ignore secondary close error
            }
          }
        });
      });
    } catch (error) {
      this.logger.warn(
        {
          event: 'ws.upgrade_unexpected_error',
          err:
            error instanceof Error
              ? sanitizeFreeText(error.message, 200)
              : 'Unexpected WebSocket upgrade error'
        },
        'Unexpected error during WebSocket upgrade; terminating socket safely'
      );
      rejectUpgrade(503, 'WebSocket service temporarily unavailable', {
        retryAfterSeconds: DEFAULT_UNAVAILABLE_RETRY_AFTER_SECONDS
      });
    }
  }

  private async handleClientMessage(
    conn: AuthenticatedConnection,
    rawData: WebSocket.RawData
  ): Promise<void> {
    if (getRawDataByteLength(rawData) > MAX_WS_PAYLOAD_BYTES) {
      this.closeConnection(conn, WS_CLOSE_CODE_MESSAGE_TOO_BIG, 'MESSAGE_TOO_BIG');
      return;
    }

    const nowMs = this.now().getTime();
    const frameWindowMs = this.config.WS_FRAME_RATE_LIMIT_WINDOW_SECONDS * 1000;
    if (nowMs - conn.frameWindowStartMs >= frameWindowMs) {
      conn.frameWindowStartMs = nowMs;
      conn.frameWindowCount = 0;
    }
    conn.frameWindowCount += 1;
    if (conn.frameWindowCount > this.config.WS_FRAME_RATE_LIMIT_MAX) {
      this.logger.warn(
        {
          event: 'ws.frame_rate_limit_exceeded',
          connectionId: conn.connectionId,
          userId: conn.user.id,
          count: conn.frameWindowCount,
          limit: this.config.WS_FRAME_RATE_LIMIT_MAX
        },
        'Closed WebSocket connection after exceeding inbound frame rate limit'
      );
      void this.safeRecordAudit({
        actorUserId: conn.user.id,
        action: 'ws.frame_rate_limit_exceeded',
        targetType: 'websocket',
        targetId: conn.connectionId,
        metadata: {
          count: conn.frameWindowCount,
          limit: this.config.WS_FRAME_RATE_LIMIT_MAX
        },
        ipAddress: conn.ipAddress
      });
      this.closeConnection(conn, WS_CLOSE_CODE_POLICY_VIOLATION, 'FRAME_RATE_LIMIT_EXCEEDED');
      return;
    }

    let rawJson: unknown;
    try {
      const text =
        typeof rawData === 'string'
          ? rawData
          : Buffer.isBuffer(rawData)
            ? rawData.toString('utf8')
            : Array.isArray(rawData)
              ? Buffer.concat(rawData).toString('utf8')
              : Buffer.from(rawData).toString('utf8');
      rawJson = JSON.parse(text);
    } catch {
      sendJson(conn.ws, {
        type: 'error',
        code: 'INVALID_JSON',
        message: 'Malformed WebSocket JSON frame'
      });
      return;
    }

    const parsed = inboundMessageSchema.safeParse(rawJson);
    if (!parsed.success) {
      sendJson(conn.ws, {
        type: 'error',
        code: 'INVALID_FRAME',
        message: 'Unsupported or invalid WebSocket message payload'
      });
      return;
    }

    const frame = parsed.data;

    if (frame.type === 'ping') {
      sendJson(conn.ws, { type: 'pong', timestamp: this.now().toISOString() });
      return;
    }

    if (frame.type === 'publish') {
      await this.safeRecordAudit({
        actorUserId: conn.user.id,
        action: 'ws.client_publish_rejected',
        targetType: 'websocket',
        targetId: conn.connectionId,
        metadata: { reason: 'client_publish_forbidden' },
        ipAddress: conn.ipAddress
      });
      sendJson(conn.ws, {
        type: 'error',
        code: 'CLIENT_PUBLISH_FORBIDDEN',
        message: 'Clients are not permitted to publish events'
      });
      return;
    }

    if (frame.type === 'unsubscribe') {
      if (frame.channel === 'admin:bots') {
        conn.subscribedAdminBots = false;
        sendJson(conn.ws, {
          type: 'unsubscribed',
          channel: 'admin:bots'
        });
        return;
      }

      const botId = typeof frame.botId === 'string' ? frame.botId.trim() : '';
      if (!isValidUuid(botId)) {
        sendJson(conn.ws, {
          type: 'error',
          code: 'INVALID_BOT_ID',
          message: 'A valid botId UUID is required to unsubscribe'
        });
        return;
      }

      conn.subscribedBotIds.delete(botId);
      sendJson(conn.ws, {
        type: 'unsubscribed',
        channel: 'bot',
        botId
      });
      return;
    }

    // Fail closed while PG listener or Redis control plane is degraded.
    if (this.isControlPlaneDegraded()) {
      sendJson(conn.ws, {
        type: 'error',
        code: 'REVOCATION_CONTROL_PLANE_DEGRADED',
        message: 'Subscriptions are temporarily unavailable while revocation verification recovers'
      });
      return;
    }

    // Revalidate session + latest DB roles before granting any new subscription.
    const revalidation = await this.revalidateConnection(conn, {
      forceFresh: true
    });
    if (revalidation.status !== 'valid') {
      if (revalidation.status === 'infra_error' && this.connections.has(conn.connectionId)) {
        sendJson(conn.ws, {
          type: 'error',
          code: 'AUTH_VERIFICATION_UNAVAILABLE',
          message: 'Authorization verification is temporarily unavailable'
        });
      }
      return;
    }
    const refreshedUser = revalidation.user;

    if (frame.channel === 'admin:bots') {
      if (!hasPermission(refreshedUser.roles, PERMISSIONS.WS_SUBSCRIBE_ADMIN)) {
        await this.safeRecordAudit({
          actorUserId: refreshedUser.id,
          action: 'ws.unauthorized_admin_subscription',
          targetType: 'websocket_channel',
          targetId: 'admin:bots',
          metadata: {
            attemptedIdentityOverride:
              frame.userId !== undefined || frame.ownerId !== undefined || frame.roles !== undefined
          },
          ipAddress: conn.ipAddress
        });
        sendJson(conn.ws, {
          type: 'error',
          code: 'FORBIDDEN',
          message: 'Full Owner privileges are required to subscribe to admin bot events'
        });
        return;
      }

      conn.subscribedAdminBots = true;
      conn.adminAuthLeaseValidUntilMs =
        this.config.WS_ADMIN_AUTH_LEASE_TTL_SECONDS > 0
          ? this.now().getTime() + this.config.WS_ADMIN_AUTH_LEASE_TTL_SECONDS * 1000
          : 0;
      sendJson(conn.ws, {
        type: 'subscribed',
        channel: 'admin:bots'
      });
      return;
    }

    const botId = typeof frame.botId === 'string' ? frame.botId.trim() : '';
    if (!isValidUuid(botId)) {
      sendJson(conn.ws, {
        type: 'error',
        code: 'INVALID_BOT_ID',
        message: 'A valid botId UUID is required'
      });
      return;
    }

    let bot;
    try {
      bot = await withTimeout(
        this.botsRepository.findBotById(botId),
        this.config.WS_AUTH_CHECK_TIMEOUT_MS,
        'WebSocket bot subscription lookup'
      );
    } catch (error) {
      this.logger.warn(
        {
          event: 'ws.bot_subscription_lookup_unavailable',
          connectionId: conn.connectionId,
          botId,
          err: error instanceof Error ? error.message : 'Database lookup unavailable'
        },
        'Bot subscription lookup failed due to transient database error; failing closed'
      );
      this.closeConnection(conn, WS_CLOSE_CODE_TRY_AGAIN_LATER, 'AUTH_VERIFICATION_UNAVAILABLE');
      return;
    }

    if (!bot) {
      sendJson(conn.ws, {
        type: 'error',
        code: 'BOT_NOT_FOUND',
        message: 'Bot not found'
      });
      return;
    }

    const canAccessAny = hasPermission(refreshedUser.roles, PERMISSIONS.WS_SUBSCRIBE_ANY_BOT);
    const canAccessOwn =
      hasPermission(refreshedUser.roles, PERMISSIONS.WS_SUBSCRIBE_OWN_BOT) &&
      bot.ownerUserId === refreshedUser.id;

    if (!canAccessAny && !canAccessOwn) {
      await this.safeRecordAudit({
        actorUserId: refreshedUser.id,
        action: 'ws.unauthorized_subscription_attempt',
        targetType: 'bot',
        targetId: bot.id,
        metadata: {
          channel: 'bot',
          attemptedIdentityOverride:
            frame.userId !== undefined || frame.ownerId !== undefined || frame.roles !== undefined
        },
        ipAddress: conn.ipAddress
      });

      // Uniform 404 policy: non-owners receive exact same error as nonexistent bots.
      if (bot.ownerUserId !== refreshedUser.id) {
        sendJson(conn.ws, {
          type: 'error',
          code: 'BOT_NOT_FOUND',
          message: 'Bot not found'
        });
        return;
      }

      sendJson(conn.ws, {
        type: 'error',
        code: 'FORBIDDEN',
        message: 'You do not have permission to subscribe to this bot'
      });
      return;
    }

    conn.subscribedBotIds.add(bot.id);
    sendJson(conn.ws, {
      type: 'subscribed',
      channel: 'bot',
      botId: bot.id
    });
  }

  public publishBotEvent(event: {
    botId: string;
    eventType: string;
    payload: Record<string, unknown>;
  }): void {
    void this.deliverBotEvent(event, 'local').catch((err: unknown) => {
      this.logger.warn(
        {
          event: 'ws.bot_event_delivery_failed',
          botId: event.botId,
          eventType: event.eventType,
          err: err instanceof Error ? err.message : 'Unknown error'
        },
        'Failed during WebSocket bot event delivery'
      );
    });
  }

  private async deliverBotEvent(
    event: {
      botId: string;
      eventType: string;
      payload: Record<string, unknown>;
    },
    origin: 'local' | 'remote'
  ): Promise<void> {
    if (this.isControlPlaneDegraded()) {
      this.logger.warn(
        {
          event: 'ws.event_delivery_suppressed_degraded',
          botId: event.botId,
          eventType: event.eventType
        },
        'Suppressed WebSocket bot event delivery while control plane is degraded'
      );
      return;
    }

    const sanitizedData = sanitizeSecurityMetadata(event.payload);
    if (origin === 'local' && this.wsPubSubBus) {
      try {
        await this.wsPubSubBus.publishBotEvent({
          botId: event.botId,
          eventType: event.eventType,
          payload: sanitizedData
        });
      } catch {
        this.setControlPlaneDegraded(true, 'event_publish_failed');
        return;
      }
    }

    const timestamp = this.now().toISOString();
    const candidates = Array.from(this.connections.values()).filter(
      (conn) =>
        conn.ws.readyState === WebSocket.OPEN &&
        !conn.unverifiedDbError &&
        (conn.subscribedBotIds.has(event.botId) || conn.subscribedAdminBots)
    );

    if (candidates.length === 0) {
      return;
    }

    const deliverToConnection = async (conn: AuthenticatedConnection): Promise<void> => {
      if (this.isControlPlaneDegraded() || conn.ws.readyState !== WebSocket.OPEN) {
        return;
      }
      if (conn.unverifiedDbError) {
        return;
      }

      const wantsBot = conn.subscribedBotIds.has(event.botId);
      const wantsAdmin = conn.subscribedAdminBots;
      const nowMs = this.now().getTime();

      const needsAdminVerify =
        wantsAdmin &&
        (this.config.WS_ADMIN_AUTH_LEASE_TTL_SECONDS <= 0 ||
          nowMs >= conn.adminAuthLeaseValidUntilMs);
      const needsBotVerify = wantsBot && nowMs >= conn.authLeaseValidUntilMs;

      if (needsAdminVerify || needsBotVerify) {
        const verification = await this.revalidateConnection(conn);
        if (verification.status !== 'valid' || conn.unverifiedDbError) {
          return;
        }
      }

      if (
        this.isControlPlaneDegraded() ||
        conn.unverifiedDbError ||
        !this.connections.has(conn.connectionId) ||
        conn.ws.readyState !== WebSocket.OPEN
      ) {
        return;
      }

      if (conn.subscribedBotIds.has(event.botId)) {
        sendJson(conn.ws, {
          type: 'event',
          channel: 'bot',
          botId: event.botId,
          eventType: event.eventType,
          data: sanitizedData,
          timestamp
        });
      }

      if (
        conn.subscribedAdminBots &&
        hasPermission(conn.user.roles, PERMISSIONS.WS_SUBSCRIBE_ADMIN)
      ) {
        sendJson(conn.ws, {
          type: 'event',
          channel: 'admin:bots',
          botId: event.botId,
          eventType: event.eventType,
          data: sanitizedData,
          timestamp
        });
      }
    };

    const maxConcurrency = Math.max(1, this.config.WS_REVALIDATION_CONCURRENCY);
    let nextIndex = 0;
    const worker = async (): Promise<void> => {
      while (nextIndex < candidates.length) {
        const current = candidates[nextIndex];
        nextIndex += 1;
        if (current) {
          await deliverToConnection(current);
        }
      }
    };

    await Promise.all(
      Array.from({ length: Math.min(maxConcurrency, candidates.length) }, () => worker())
    );
  }

  private publishControlBestEffort(
    event: Parameters<WsPubSubBus['publishControl']>[0]
  ): void {
    if (!this.wsPubSubBus) return;
    void this.wsPubSubBus.publishControl(event).catch(() => {
      this.setControlPlaneDegraded(true, `control_publish_failed:${event.type}`);
    });
  }

  private applyLocalSessionDisconnect(sessionId: string, reason: string): string | undefined {
    let matchedUserId: string | undefined;
    for (const conn of Array.from(this.connections.values())) {
      if (conn.sessionId !== sessionId) continue;
      matchedUserId = conn.user.id;
      this.closeConnection(conn, WS_CLOSE_CODE_UNAUTHORIZED, reason);
    }
    return matchedUserId;
  }

  private applyLocalUserDisconnect(userId: string, reason: string, closeCode: number): void {
    for (const conn of Array.from(this.connections.values())) {
      if (conn.user.id !== userId) continue;
      this.closeConnection(conn, closeCode, reason);
    }
  }

  private applyLocalBotTransferred(
    botId: string,
    newOwnerUserId: string,
    reason: string
  ): void {
    for (const conn of this.connections.values()) {
      if (!conn.subscribedBotIds.has(botId)) continue;
      const isStillAuthorized =
        conn.user.id === newOwnerUserId ||
        hasPermission(conn.user.roles, PERMISSIONS.BOTS_READ_ANY);
      if (!isStillAuthorized) {
        conn.subscribedBotIds.delete(botId);
        sendJson(conn.ws, {
          type: 'subscription_revoked',
          channel: 'bot',
          botId,
          reason
        });
      }
    }
  }

  private applyLocalBotDeleted(botId: string, reason: string): void {
    for (const conn of this.connections.values()) {
      if (!conn.subscribedBotIds.has(botId)) continue;
      conn.subscribedBotIds.delete(botId);
      sendJson(conn.ws, {
        type: 'subscription_revoked',
        channel: 'bot',
        botId,
        reason
      });
    }
  }

  public disconnectSession(sessionId: string, reason: string): void {
    const matchedUserId = this.applyLocalSessionDisconnect(sessionId, reason);
    this.publishControlBestEffort({
      type: 'session_revoked',
      userId: matchedUserId ?? 'unknown',
      sessionId,
      reason
    });
  }

  public disconnectUser(userId: string, reason: string, closeCode = WS_CLOSE_CODE_UNAUTHORIZED): void {
    this.applyLocalUserDisconnect(userId, reason, closeCode);
    if (closeCode === WS_CLOSE_CODE_UNAUTHORIZED && reason === 'ROLE_REVOKED') {
      this.publishControlBestEffort({
        type: 'full_owner_revoked',
        userId
      });
    } else {
      this.publishControlBestEffort({
        type: 'user_suspended',
        userId,
        status: closeCode === WS_CLOSE_CODE_FORBIDDEN ? 'suspended' : 'disabled'
      });
    }
  }

  public async revokeAdminSubscriptionsForUser(userId: string): Promise<void> {
    for (const conn of Array.from(this.connections.values())) {
      if (conn.user.id !== userId) continue;

      conn.adminAuthLeaseValidUntilMs = 0;
      conn.authLeaseValidUntilMs = 0;

      // Refresh roles from DB if possible; strip full_owner defensively either way.
      conn.user = {
        ...conn.user,
        roles: conn.user.roles.filter((r) => r !== 'full_owner')
      };

      if (conn.subscribedAdminBots) {
        conn.subscribedAdminBots = false;
        sendJson(conn.ws, {
          type: 'subscription_revoked',
          channel: 'admin:bots',
          reason: 'role_revoked'
        });
      }

      for (const botId of Array.from(conn.subscribedBotIds)) {
        try {
          const bot = await withTimeout(
            this.botsRepository.findBotById(botId),
            this.config.WS_AUTH_CHECK_TIMEOUT_MS,
            'WebSocket role-revoke bot lookup'
          );
          if (!bot || bot.ownerUserId !== conn.user.id) {
            conn.subscribedBotIds.delete(botId);
            sendJson(conn.ws, {
              type: 'subscription_revoked',
              channel: 'bot',
              botId,
              reason: 'role_revoked'
            });
          }
        } catch {
          conn.subscribedBotIds.delete(botId);
          conn.unverifiedDbError = true;
        }
      }
    }

    if (this.wsPubSubBus) {
      try {
        await this.wsPubSubBus.publishControl({
          type: 'full_owner_revoked',
          userId
        });
      } catch {
        this.setControlPlaneDegraded(true, 'full_owner_revoke_publish_failed');
      }
    }
  }

  public revokeBotSubscriptionsForNonOwner(
    botId: string,
    newOwnerUserId: string,
    reason: string
  ): void {
    this.applyLocalBotTransferred(botId, newOwnerUserId, reason);
    this.publishControlBestEffort({
      type: 'bot_transferred',
      botId,
      newOwnerUserId
    });
  }

  public revokeBotSubscriptionsForBot(botId: string, reason: string): void {
    this.applyLocalBotDeleted(botId, reason);
    this.publishControlBestEffort({
      type: 'bot_deleted',
      botId
    });
  }

  private isUpgradeBlockedByControlPlane(): boolean {
    if (
      this.pubSubDegraded ||
      this.isLeaseStoreDegraded() ||
      (this.wsPubSubBus && !this.wsPubSubBus.isHealthy())
    ) {
      return true;
    }

    // Preserve Step 2 legacy mode when controlPlaneRequired is false: Step 2 connects and
    // fails closed on subscribe if pgListenerDegraded is true. In full control-plane mode,
    // PG listener degradation or missing lease store blocks upgrades fail-closed.
    if (this.controlPlaneRequired) {
      if (!this.wsConnectionLeaseStore || this.isPgListenerDegraded()) {
        return true;
      }
    }

    return false;
  }

  private async renewActiveLeases(): Promise<void> {
    const leaseStore = this.wsConnectionLeaseStore;
    if (!leaseStore || this.renewingLeases) return;

    this.renewingLeases = true;
    try {
      const leasedConns = Array.from(this.connections.values()).filter(
        (conn) => conn.lease && !conn.leaseReleased
      );
      if (leasedConns.length === 0) return;

      const maxConcurrency = Math.max(1, this.config.WS_REVALIDATION_CONCURRENCY);
      let nextIndex = 0;
      let storeUnavailable = false;

      const worker = async (): Promise<void> => {
        while (nextIndex < leasedConns.length) {
          const conn = leasedConns[nextIndex];
          nextIndex += 1;
          if (!conn || !conn.lease || conn.leaseReleased) continue;

          const outcome = await leaseStore.renewLease(conn.lease);
          if (outcome.outcome === 'expired') {
            this.logger.warn(
              {
                event: 'ws.connection_lease_expired',
                connectionId: conn.connectionId,
                userId: conn.user.id
              },
              'WebSocket Redis connection lease expired; closing socket cleanly'
            );
            conn.leaseReleased = true;
            this.closeConnection(conn, WS_CLOSE_CODE_CONTROL_PLANE_UNAVAILABLE, 'LEASE_EXPIRED');
          } else if (outcome.outcome === 'unavailable') {
            storeUnavailable = true;
          }
        }
      };

      await Promise.all(
        Array.from({ length: Math.min(maxConcurrency, leasedConns.length) }, () => worker())
      );

      if (storeUnavailable) {
        this.setLeaseStoreDegraded(true, 'lease_renew_unavailable');
        leaseStore.markDegraded?.('lease_renew_unavailable');
      }
    } finally {
      this.renewingLeases = false;
    }
  }

  public async revalidateAllConnections(options?: {
    requireFreshSweep?: boolean;
  }): Promise<void> {
    const requireFreshSweep = options?.requireFreshSweep ?? false;

    if (this.activeRevalidationPromise) {
      if (!requireFreshSweep) {
        return this.activeRevalidationPromise;
      }

      // Serialize recovery sweeps behind any in-flight periodic sweep so concurrent
      // sweeps never overlap or multiply database pool concurrency.
      while (this.activeRevalidationPromise) {
        await this.activeRevalidationPromise.catch(() => undefined);
      }
    }

    const sweepPromise = this.executeRevalidationSweep(requireFreshSweep).finally(() => {
      if (this.activeRevalidationPromise === sweepPromise) {
        this.activeRevalidationPromise = null;
      }
    });
    this.activeRevalidationPromise = sweepPromise;
    return sweepPromise;
  }

  private async executeRevalidationSweep(requireFreshSweep: boolean): Promise<void> {
    const active = Array.from(this.connections.values());
    if (active.length === 0) {
      return;
    }

    const sweepCache = this.coalesceSessionChecks
      ? new Map<string, Promise<CoalescedSessionCheckResult>>()
      : undefined;

    const maxConcurrency = Math.max(1, this.config.WS_REVALIDATION_CONCURRENCY);
    let nextIndex = 0;
    let infraFailureCount = 0;
    let firstInfraError: unknown = null;

    const worker = async (): Promise<void> => {
      while (nextIndex < active.length) {
        const current = active[nextIndex];
        nextIndex += 1;
        if (current) {
          const outcome = await this.revalidateConnection(current, {
            requireFreshSweep,
            sweepCache
          });
          if (outcome.status === 'infra_error') {
            infraFailureCount += 1;
            if (firstInfraError === null) {
              firstInfraError = outcome.error;
            }
          }
        }
      }
    };

    const workerCount = Math.min(maxConcurrency, active.length);
    await Promise.all(Array.from({ length: workerCount }, () => worker()));

    if (infraFailureCount > 0) {
      if (!this.controlPlaneRequired || requireFreshSweep) {
        this.pgListenerDegraded = true;
        this.pgDegradedEpoch += 1;
      }
      const errMessage =
        firstInfraError instanceof Error
          ? firstInfraError.message
          : 'Authorization verification database unavailable';
      throw new Error(
        `WebSocket revalidation sweep failed for ${infraFailureCount} connection(s): ${errMessage}`
      );
    }
  }

  private closeConnection(conn: AuthenticatedConnection, code: number, reason: string): void {
    this.connections.delete(conn.connectionId);
    this.releaseConnectionLease(conn);
    try {
      conn.ws.close(code, reason.slice(0, 120));
    } catch {
      // Ignore close errors
    }
  }

  private async runSessionVerificationCheck(
    userId: string,
    sessionId: string,
    subscribedBotIds: string[],
    forceFresh: boolean,
    sweepCache?: Map<string, Promise<CoalescedSessionCheckResult>>
  ): Promise<CoalescedSessionCheckResult> {
    const coalesceKey = `${userId}:${sessionId}`;

    if (this.coalesceSessionChecks && !forceFresh) {
      const existing = sweepCache?.get(coalesceKey) ?? this.inflightSessionChecks.get(coalesceKey);
      if (existing) {
        const shared = await existing;
        if (
          shared.status !== 'ok' ||
          subscribedBotIds.every((botId) => shared.queriedBotIds.has(botId))
        ) {
          return shared;
        }
      }
    }

    const executeSingle = async (): Promise<CoalescedSessionCheckResult> => {
      const unionIds = new Set<string>(subscribedBotIds);
      if (this.coalesceSessionChecks) {
        for (const candidate of this.connections.values()) {
          if (candidate.user.id === userId && candidate.sessionId === sessionId) {
            for (const botId of candidate.subscribedBotIds) {
              unionIds.add(botId);
            }
          }
        }
      }
      const queryBotIds = Array.from(unionIds);

      try {
        const verification = await withTimeout(
          this.authService.verifySocketAuthorization({
            userId,
            sessionId,
            subscribedBotIds: queryBotIds
          }),
          this.config.WS_AUTH_CHECK_TIMEOUT_MS,
          'WebSocket socket authorization check'
        );
        return {
          status: 'ok',
          verification,
          queriedBotIds: unionIds
        };
      } catch (error) {
        if (isAuthError(error)) {
          return { status: 'auth_error', error };
        }
        return { status: 'infra_error', error };
      }
    };

    if (!this.coalesceSessionChecks || forceFresh) {
      return executeSingle();
    }

    const promise = executeSingle().finally(() => {
      if (this.inflightSessionChecks.get(coalesceKey) === promise) {
        this.inflightSessionChecks.delete(coalesceKey);
      }
    });
    this.inflightSessionChecks.set(coalesceKey, promise);
    sweepCache?.set(coalesceKey, promise);
    return promise;
  }

  private async revalidateConnection(
    conn: AuthenticatedConnection,
    options?: {
      forceFresh?: boolean;
      requireFreshSweep?: boolean;
      sweepCache?: Map<string, Promise<CoalescedSessionCheckResult>>;
    }
  ): Promise<RevalidationOutcome> {
    const previouslyHadFullOwner = hasPermission(conn.user.roles, PERMISSIONS.WS_SUBSCRIBE_ADMIN);
    const subscribedBotIdsSnapshot = Array.from(conn.subscribedBotIds);
    const checkResult = await this.runSessionVerificationCheck(
      conn.user.id,
      conn.sessionId,
      subscribedBotIdsSnapshot,
      options?.forceFresh ?? false,
      options?.sweepCache
    );

    if (checkResult.status === 'auth_error') {
      const closeCode =
        checkResult.error.statusCode === 403
          ? WS_CLOSE_CODE_FORBIDDEN
          : WS_CLOSE_CODE_UNAUTHORIZED;
      this.closeConnection(conn, closeCode, checkResult.error.code);
      return { status: 'revoked' };
    }

    if (checkResult.status === 'infra_error') {
      conn.authLeaseValidUntilMs = 0;
      conn.adminAuthLeaseValidUntilMs = 0;

      // Preserve Step 2 recovery-sweep contract when legacy no-control-plane mode is active.
      if (!this.controlPlaneRequired && options?.requireFreshSweep) {
        this.logger.warn(
          {
            event: 'ws.revalidation_unavailable',
            connectionId: conn.connectionId,
            userId: conn.user.id,
            sessionId: conn.sessionId,
            err:
              checkResult.error instanceof Error
                ? checkResult.error.message
                : 'Unknown database error'
          },
          'WebSocket authorization verification failed due to transient database error; failing closed'
        );
        this.closeConnection(conn, WS_CLOSE_CODE_TRY_AGAIN_LATER, 'AUTH_VERIFICATION_UNAVAILABLE');
        return { status: 'infra_error', error: checkResult.error };
      }

      conn.unverifiedDbError = true;
      conn.consecutiveDbErrors += 1;

      this.logger.warn(
        {
          event: 'ws.revalidation_db_error',
          connectionId: conn.connectionId,
          userId: conn.user.id,
          sessionId: conn.sessionId,
          consecutiveDbErrors: conn.consecutiveDbErrors,
          err:
            checkResult.error instanceof Error
              ? sanitizeFreeText(checkResult.error.message, 200)
              : 'Unknown database error'
        },
        'WebSocket authorization check failed; pausing sensitive delivery'
      );

      if (conn.consecutiveDbErrors >= MAX_CONSECUTIVE_DB_ERRORS) {
        this.closeConnection(conn, WS_CLOSE_CODE_SERVER_ERROR, 'SERVER_ERROR');
      }

      return { status: 'infra_error', error: checkResult.error };
    }

    const { verification } = checkResult;

    if (!verification.sessionActive || !verification.user) {
      this.closeConnection(conn, WS_CLOSE_CODE_UNAUTHORIZED, 'SESSION_REVOKED');
      return { status: 'revoked' };
    }

    if (verification.accountStatus !== 'active' || verification.user.accountStatus !== 'active') {
      this.closeConnection(conn, WS_CLOSE_CODE_FORBIDDEN, 'ACCOUNT_UNAVAILABLE');
      return { status: 'revoked' };
    }

    const freshUser = verification.user;
    const currentlyHasFullOwner = hasPermission(freshUser.roles, PERMISSIONS.WS_SUBSCRIBE_ADMIN);

    if (previouslyHadFullOwner && !currentlyHasFullOwner) {
      this.closeConnection(conn, WS_CLOSE_CODE_UNAUTHORIZED, 'ROLE_REVOKED');
      return { status: 'revoked' };
    }

    const nowMs = this.now().getTime();
    conn.user = freshUser;
    conn.consecutiveDbErrors = 0;
    conn.unverifiedDbError = false;
    conn.authLeaseValidUntilMs = nowMs + this.config.WS_AUTH_LEASE_TTL_SECONDS * 1000;
    conn.adminAuthLeaseValidUntilMs =
      this.config.WS_ADMIN_AUTH_LEASE_TTL_SECONDS > 0
        ? nowMs + this.config.WS_ADMIN_AUTH_LEASE_TTL_SECONDS * 1000
        : 0;

    if (conn.subscribedAdminBots && !currentlyHasFullOwner) {
      conn.subscribedAdminBots = false;
      sendJson(conn.ws, {
        type: 'subscription_revoked',
        channel: 'admin:bots',
        reason: 'role_revoked'
      });
    }

    if (subscribedBotIdsSnapshot.length > 0) {
      if (verification.botOwnershipVerified) {
        const authorizedSet = new Set(verification.authorizedBotIds);
        for (const botId of subscribedBotIdsSnapshot) {
          if (!authorizedSet.has(botId) && conn.subscribedBotIds.has(botId)) {
            conn.subscribedBotIds.delete(botId);
            sendJson(conn.ws, {
              type: 'subscription_revoked',
              channel: 'bot',
              botId,
              reason: 'ownership_or_role_changed'
            });
          }
        }
      } else if (!hasPermission(freshUser.roles, PERMISSIONS.WS_SUBSCRIBE_ANY_BOT)) {
        for (const botId of subscribedBotIdsSnapshot) {
          if (!conn.subscribedBotIds.has(botId)) continue;
          try {
            const bot = await withTimeout(
              this.botsRepository.findBotById(botId),
              this.config.WS_AUTH_CHECK_TIMEOUT_MS,
              'WebSocket fallback bot lookup'
            );
            if (!bot || bot.ownerUserId !== freshUser.id) {
              conn.subscribedBotIds.delete(botId);
              sendJson(conn.ws, {
                type: 'subscription_revoked',
                channel: 'bot',
                botId,
                reason: 'ownership_or_role_changed'
              });
            }
          } catch (error) {
            conn.unverifiedDbError = true;
            conn.authLeaseValidUntilMs = 0;
            conn.consecutiveDbErrors += 1;
            if (conn.consecutiveDbErrors >= MAX_CONSECUTIVE_DB_ERRORS) {
              this.closeConnection(conn, WS_CLOSE_CODE_SERVER_ERROR, 'SERVER_ERROR');
            }
            return { status: 'infra_error', error };
          }
        }
      }
    }

    return { status: 'valid', user: freshUser };
  }
}
