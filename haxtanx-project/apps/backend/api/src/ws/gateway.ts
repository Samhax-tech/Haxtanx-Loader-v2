import crypto from 'node:crypto';
import type http from 'node:http';
import type { Duplex } from 'node:stream';
import { WebSocket, WebSocketServer } from 'ws';
import { z } from 'zod';
import type { ApiConfig } from '@haxtanx/config';
import type { Logger } from '@haxtanx/logger';
import { hasPermission, PERMISSIONS, type AuthenticatedUser } from '@haxtanx/shared';
import { isAuthError } from '../auth/errors.js';
import type { AuthService } from '../auth/service.js';
import type { TokenService } from '../auth/tokens.js';
import { sanitizeSecurityMetadata } from '../rbac/audit.js';
import { isValidUuid, type AuditRecorder, type BotLookupRepository } from '../rbac/middleware.js';

export const WS_ENDPOINT_PATH = '/ws/v2';
export const WS_SUBPROTOCOL = 'haxtanx.v2';
const BEARER_PROTOCOL_PREFIX = 'bearer.';
const MAX_WS_PAYLOAD_BYTES = 16 * 1024;

const FORBIDDEN_QUERY_PARAMS = new Set([
  'token',
  'access_token',
  'accesstoken',
  'jwt',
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
}

interface AuthenticatedConnection {
  connectionId: string;
  ws: WebSocket;
  user: AuthenticatedUser;
  sessionId: string;
  ipAddress: string | null;
  subscribedBotIds: Set<string>;
  subscribedAdminBots: boolean;
}

function writeHttpRejection(socket: Duplex, statusCode: number, reasonText: string): void {
  if (socket.destroyed) return;
  const body = JSON.stringify({
    success: false,
    error: {
      code: statusCode === 401 ? 'UNAUTHORIZED' : statusCode === 403 ? 'FORBIDDEN' : 'NOT_FOUND',
      message: reasonText
    }
  });
  socket.write(
    `HTTP/1.1 ${statusCode} ${reasonText}\r\n` +
      'Content-Type: application/json\r\n' +
      `Content-Length: ${Buffer.byteLength(body)}\r\n` +
      'Connection: close\r\n\r\n' +
      body
  );
  socket.destroy();
}

function extractRequestIp(req: http.IncomingMessage): string | null {
  return req.socket.remoteAddress ?? null;
}

function extractAccessTokenFromUpgrade(req: http.IncomingMessage): {
  token: string | null;
  negotiatedProtocol?: string;
} {
  const authHeader = req.headers.authorization;
  if (typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
    const candidate = authHeader.slice('Bearer '.length).trim();
    if (candidate.length > 0) {
      return { token: candidate };
    }
  }

  const rawProtocols = req.headers['sec-websocket-protocol'];
  if (typeof rawProtocols === 'string' && rawProtocols.trim().length > 0) {
    const protocols = rawProtocols
      .split(',')
      .map((entry) => entry.trim())
      .filter((entry) => entry.length > 0);
    const bearerProto = protocols.find((entry) => entry.startsWith(BEARER_PROTOCOL_PREFIX));
    if (bearerProto) {
      const candidate = bearerProto.slice(BEARER_PROTOCOL_PREFIX.length).trim();
      if (candidate.length > 0) {
        return {
          token: candidate,
          negotiatedProtocol: protocols.includes(WS_SUBPROTOCOL) ? WS_SUBPROTOCOL : undefined
        };
      }
    }
  }

  return { token: null };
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
  private readonly allowedOrigins: Set<string>;
  private readonly wss: WebSocketServer;
  private readonly connections = new Map<string, AuthenticatedConnection>();
  private revalidationTimer: NodeJS.Timeout | null = null;
  private attachedServer: http.Server | null = null;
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
    this.allowedOrigins = new Set(deps.config.AUTH_ALLOWED_ORIGINS);

    this.wss = new WebSocketServer({
      noServer: true,
      maxPayload: MAX_WS_PAYLOAD_BYTES,
      handleProtocols: (protocols) => {
        // Never echo bearer.<jwt> back to the client; only negotiate our application protocol.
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
      void this.handleUpgrade(req, socket, head);
    };
    server.on('upgrade', this.upgradeListener);

    const intervalMs = this.config.WS_SESSION_REVALIDATION_INTERVAL_SECONDS * 1000;
    this.revalidationTimer = setInterval(() => {
      void this.revalidateAllConnections();
    }, intervalMs);
    this.revalidationTimer.unref();
  }

  public getActiveConnectionCount(): number {
    return this.connections.size;
  }

  public async close(): Promise<void> {
    if (this.revalidationTimer) {
      clearInterval(this.revalidationTimer);
      this.revalidationTimer = null;
    }

    if (this.attachedServer && this.upgradeListener) {
      this.attachedServer.off('upgrade', this.upgradeListener);
      this.attachedServer = null;
      this.upgradeListener = null;
    }

    for (const conn of this.connections.values()) {
      try {
        conn.ws.close(1001, 'Server shutting down');
      } catch {
        // Ignore close errors during shutdown
      }
    }
    this.connections.clear();

    await new Promise<void>((resolve) => {
      this.wss.close(() => resolve());
    });
  }

  private async handleUpgrade(
    req: http.IncomingMessage,
    socket: Duplex,
    head: Buffer
  ): Promise<void> {
    const ipAddress = extractRequestIp(req);
    const parsedUrl = new URL(req.url ?? '/', 'http://localhost');
    const normalizedPath = parsedUrl.pathname.replace(/\/+$/, '') || '/';

    if (normalizedPath !== WS_ENDPOINT_PATH) {
      writeHttpRejection(socket, 404, 'WebSocket route not found');
      return;
    }

    // Reject query-string tokens or client identity/role parameters outright.
    for (const key of parsedUrl.searchParams.keys()) {
      if (FORBIDDEN_QUERY_PARAMS.has(key.toLowerCase())) {
        await this.auditRecorder.recordAuditEvent({
          actorUserId: null,
          action: 'ws.auth_rejected',
          targetType: 'websocket',
          targetId: WS_ENDPOINT_PATH,
          metadata: {
            reason: 'forbidden_query_parameter',
            parameter: key
          },
          ipAddress
        });
        writeHttpRejection(
          socket,
          401,
          'Query-string credentials or identity parameters are not allowed'
        );
        return;
      }
    }

    // Enforce Origin allowlist for browser clients.
    const origin = req.headers.origin;
    if (typeof origin === 'string' && origin.trim().length > 0 && !this.allowedOrigins.has(origin)) {
      await this.auditRecorder.recordAuditEvent({
        actorUserId: null,
        action: 'ws.origin_rejected',
        targetType: 'websocket',
        targetId: WS_ENDPOINT_PATH,
        metadata: {
          origin
        },
        ipAddress
      });
      writeHttpRejection(socket, 403, 'WebSocket origin not allowed');
      return;
    }

    const { token } = extractAccessTokenFromUpgrade(req);
    if (!token) {
      await this.auditRecorder.recordAuditEvent({
        actorUserId: null,
        action: 'ws.auth_rejected',
        targetType: 'websocket',
        targetId: WS_ENDPOINT_PATH,
        metadata: { reason: 'missing_access_token' },
        ipAddress
      });
      writeHttpRejection(socket, 401, 'Authentication is required');
      return;
    }

    let claims;
    let user: AuthenticatedUser;
    try {
      claims = await this.tokenService.verifyAccessToken(token);
      user = await this.authService.getCurrentUser({
        userId: claims.sub,
        sessionId: claims.sid
      });
    } catch (error) {
      const statusCode = isAuthError(error) ? error.statusCode : 401;
      const code = isAuthError(error) ? error.code : 'INVALID_ACCESS_TOKEN';
      await this.auditRecorder.recordAuditEvent({
        actorUserId: claims?.sub ?? null,
        action: 'ws.auth_rejected',
        targetType: 'websocket',
        targetId: WS_ENDPOINT_PATH,
        metadata: { reason: code },
        ipAddress
      });
      writeHttpRejection(
        socket,
        statusCode === 403 ? 403 : 401,
        statusCode === 403 ? 'Account is not active' : 'Invalid or expired access token'
      );
      return;
    }

    this.wss.handleUpgrade(req, socket, head, (ws) => {
      const connection: AuthenticatedConnection = {
        connectionId: crypto.randomUUID(),
        ws,
        user,
        sessionId: claims.sid,
        ipAddress,
        subscribedBotIds: new Set<string>(),
        subscribedAdminBots: false
      };

      this.connections.set(connection.connectionId, connection);

      sendJson(ws, {
        type: 'connected',
        userId: user.id,
        roles: user.roles,
        timestamp: new Date().toISOString()
      });

      ws.on('message', (rawData) => {
        void this.handleClientMessage(connection, rawData);
      });

      ws.on('close', () => {
        this.connections.delete(connection.connectionId);
      });

      ws.on('error', (err) => {
        this.logger.warn(
          { connectionId: connection.connectionId, err: err.message },
          'WebSocket client error'
        );
        this.connections.delete(connection.connectionId);
      });
    });
  }

  private async handleClientMessage(
    conn: AuthenticatedConnection,
    rawData: WebSocket.RawData
  ): Promise<void> {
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
      sendJson(conn.ws, { type: 'pong', timestamp: new Date().toISOString() });
      return;
    }

    if (frame.type === 'publish') {
      await this.auditRecorder.recordAuditEvent({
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

    // Revalidate session + latest DB roles before granting any new subscription.
    const refreshedUser = await this.revalidateConnection(conn);
    if (!refreshedUser) {
      return;
    }

    if (frame.channel === 'admin:bots') {
      if (!hasPermission(refreshedUser.roles, PERMISSIONS.WS_SUBSCRIBE_ADMIN)) {
        await this.auditRecorder.recordAuditEvent({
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

    const bot = await this.botsRepository.findBotById(botId);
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
      await this.auditRecorder.recordAuditEvent({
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
    const sanitizedData = sanitizeSecurityMetadata(event.payload);
    const timestamp = new Date().toISOString();

    for (const conn of this.connections.values()) {
      if (conn.ws.readyState !== WebSocket.OPEN) continue;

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
    }
  }

  public disconnectSession(sessionId: string, reason: string): void {
    for (const conn of Array.from(this.connections.values())) {
      if (conn.sessionId !== sessionId) continue;
      this.connections.delete(conn.connectionId);
      try {
        conn.ws.close(4401, reason.slice(0, 120));
      } catch {
        // Ignore close errors
      }
    }
  }

  public disconnectUser(userId: string, reason: string, closeCode = 4401): void {
    for (const conn of Array.from(this.connections.values())) {
      if (conn.user.id !== userId) continue;
      this.connections.delete(conn.connectionId);
      try {
        conn.ws.close(closeCode, reason.slice(0, 120));
      } catch {
        // Ignore close errors
      }
    }
  }

  public async revokeAdminSubscriptionsForUser(userId: string): Promise<void> {
    for (const conn of Array.from(this.connections.values())) {
      if (conn.user.id !== userId) continue;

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
        const bot = await this.botsRepository.findBotById(botId);
        if (!bot || bot.ownerUserId !== conn.user.id) {
          conn.subscribedBotIds.delete(botId);
          sendJson(conn.ws, {
            type: 'subscription_revoked',
            channel: 'bot',
            botId,
            reason: 'role_revoked'
          });
        }
      }
    }
  }

  public revokeBotSubscriptionsForNonOwner(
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

  public revokeBotSubscriptionsForBot(botId: string, reason: string): void {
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

  public async revalidateAllConnections(): Promise<void> {
    const active = Array.from(this.connections.values());
    await Promise.all(active.map((conn) => this.revalidateConnection(conn)));
  }

  private async revalidateConnection(
    conn: AuthenticatedConnection
  ): Promise<AuthenticatedUser | null> {
    try {
      const freshUser = await this.authService.getCurrentUser({
        userId: conn.user.id,
        sessionId: conn.sessionId
      });
      conn.user = freshUser;

      if (
        conn.subscribedAdminBots &&
        !hasPermission(freshUser.roles, PERMISSIONS.WS_SUBSCRIBE_ADMIN)
      ) {
        conn.subscribedAdminBots = false;
        sendJson(conn.ws, {
          type: 'subscription_revoked',
          channel: 'admin:bots',
          reason: 'role_revoked'
        });
      }

      if (!hasPermission(freshUser.roles, PERMISSIONS.WS_SUBSCRIBE_ANY_BOT)) {
        for (const botId of Array.from(conn.subscribedBotIds)) {
          const bot = await this.botsRepository.findBotById(botId);
          if (!bot || bot.ownerUserId !== freshUser.id) {
            conn.subscribedBotIds.delete(botId);
            sendJson(conn.ws, {
              type: 'subscription_revoked',
              channel: 'bot',
              botId,
              reason: 'ownership_or_role_changed'
            });
          }
        }
      }

      return freshUser;
    } catch (error) {
      const statusCode = isAuthError(error) ? error.statusCode : 401;
      const closeCode = statusCode === 403 ? 4403 : 4401;
      const reason = isAuthError(error) ? error.code : 'SESSION_REVOKED';
      this.connections.delete(conn.connectionId);
      try {
        conn.ws.close(closeCode, reason);
      } catch {
        // Ignore close errors
      }
      return null;
    }
  }
}
