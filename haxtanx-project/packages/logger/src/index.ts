import pino, { type DestinationStream, type Logger as PinoLogger, type LoggerOptions } from 'pino';
import type { LogLevel } from '@haxtanx/shared';

export type Logger = PinoLogger;

export const DEFAULT_REDACT_PATHS: string[] = [
  'password',
  '*.password',
  'passwordHash',
  '*.passwordHash',
  'secret',
  '*.secret',
  'jwtSecret',
  '*.jwtSecret',
  'JWT_SECRET',
  'ACCESS_TOKEN_SECRET',
  'ACCESS_TOKEN_SECRET_PREVIOUS',
  'TOKEN_HASH_SECRET',
  'TOKEN_HASH_SECRET_PREVIOUS',
  'accessTokenSecret',
  '*.accessTokenSecret',
  'tokenHashSecret',
  '*.tokenHashSecret',
  'rawRefreshToken',
  '*.rawRefreshToken',
  'token',
  '*.token',
  'tokenHash',
  '*.tokenHash',
  'accessToken',
  '*.accessToken',
  'refreshToken',
  '*.refreshToken',
  'refreshTokenHash',
  '*.refreshTokenHash',
  'verificationToken',
  '*.verificationToken',
  'verificationUrl',
  '*.verificationUrl',
  'newPassword',
  '*.newPassword',
  'currentPassword',
  '*.currentPassword',
  'confirmPassword',
  '*.confirmPassword',
  'apiKey',
  '*.apiKey',
  'authorization',
  '*.authorization',
  'cookie',
  '*.cookie',
  'cookies',
  '*.cookies',
  'req.headers.authorization',
  'req.headers.cookie',
  'req.headers["x-api-key"]',
  'req.headers["sec-websocket-protocol"]',
  'res.headers["set-cookie"]',
  'headers.authorization',
  'headers.cookie',
  'headers["set-cookie"]',
  'headers["sec-websocket-protocol"]',
  '["sec-websocket-protocol"]',
  '*["sec-websocket-protocol"]',
  'wsTicket',
  '*.wsTicket',
  'ws_ticket',
  '*.ws_ticket',
  'ticket',
  '*.ticket',
  'DATABASE_URL',
  'REDIS_URL',
  'creds',
  '*.creds',
  'privateKey',
  '*.privateKey',
  'noiseKey',
  '*.noiseKey',
  'signedIdentityKey',
  '*.signedIdentityKey'
];

export interface CreateLoggerOptions {
  service: string;
  level?: LogLevel;
  environment?: string;
  redactPaths?: string[];
  destination?: DestinationStream;
}

export function createLogger(options: CreateLoggerOptions): Logger {
  const pinoOptions: LoggerOptions = {
    level: options.level ?? 'info',
    base: {
      service: options.service,
      env: options.environment ?? process.env.NODE_ENV ?? 'development'
    },
    timestamp: pino.stdTimeFunctions.isoTime,
    redact: {
      paths: [...DEFAULT_REDACT_PATHS, ...(options.redactPaths ?? [])],
      censor: '[REDACTED]'
    }
  };

  return options.destination ? pino(pinoOptions, options.destination) : pino(pinoOptions);
}

/**
 * Strips credentials from connection URLs (PostgreSQL / Redis) before logging.
 */
export function redactUrlCredentials(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.username || parsed.password) {
      parsed.username = parsed.username ? '***' : '';
      parsed.password = parsed.password ? '***' : '';
    }
    return parsed.toString();
  } catch {
    return '[UNPARSEABLE_URL]';
  }
}
