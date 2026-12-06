import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import { z } from 'zod';
import { isValidOrigin, parseCsvList, parseDurationToSeconds } from '@haxtanx/shared';

const NODE_ENV_VALUES = ['development', 'test', 'staging', 'production'] as const;
const LOG_LEVEL_VALUES = ['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent'] as const;
const COOKIE_SAME_SITE_VALUES = ['lax', 'strict', 'none'] as const;
const EMAIL_PROVIDER_VALUES = ['none', 'smtp', 'resend', 'postmark'] as const;
const RATE_LIMIT_FAILURE_MODES = ['fallback', 'fail_closed'] as const;

export type CookieSameSite = (typeof COOKIE_SAME_SITE_VALUES)[number];
export type EmailProviderType = (typeof EMAIL_PROVIDER_VALUES)[number];
export type RateLimitFailureMode = (typeof RATE_LIMIT_FAILURE_MODES)[number];

const postgresUrlSchema = z
  .string()
  .trim()
  .min(1, 'DATABASE_URL is required')
  .refine(
    (val) => val.startsWith('postgres://') || val.startsWith('postgresql://'),
    'DATABASE_URL must start with postgres:// or postgresql://'
  );

const redisUrlSchema = z
  .string()
  .trim()
  .min(1, 'REDIS_URL is required')
  .refine(
    (val) => val.startsWith('redis://') || val.startsWith('rediss://'),
    'REDIS_URL must start with redis:// or rediss://'
  );

const PLACEHOLDER_SECRET_REGEX =
  /^(changeme|replace[_-]?me|placeholder|secret|your[_-]?secret|example|default|dev[_-]?secret|insecure)/i;

function strongSecretSchema(fieldName: string) {
  return z
    .string()
    .trim()
    .min(32, `${fieldName} must be at least 32 characters long`)
    .refine(
      (val) => !PLACEHOLDER_SECRET_REGEX.test(val),
      `${fieldName} must not use an insecure placeholder value`
    )
    .refine(
      (val) => new Set(val).size >= 8,
      `${fieldName} must have sufficient character entropy`
    );
}

function optionalStrongSecretSchema(fieldName: string) {
  return z
    .string()
    .optional()
    .transform((val) => {
      if (val === undefined) return undefined;
      const trimmed = val.trim();
      return trimmed.length > 0 ? trimmed : undefined;
    })
    .superRefine((val, ctx) => {
      if (val === undefined) return;
      const check = strongSecretSchema(fieldName).safeParse(val);
      if (!check.success) {
        for (const issue of check.error.issues) {
          ctx.addIssue({
            code: 'custom',
            message: issue.message
          });
        }
      }
    });
}

function optionalTrimmedString() {
  return z
    .string()
    .optional()
    .transform((val) => {
      if (val === undefined) return undefined;
      const trimmed = val.trim();
      return trimmed.length > 0 ? trimmed : undefined;
    });
}

function optionalBooleanString() {
  return z
    .string()
    .optional()
    .transform((val) => {
      if (val === undefined || val.trim() === '') return undefined;
      const normalized = val.trim().toLowerCase();
      if (normalized === 'true' || normalized === '1') return true;
      if (normalized === 'false' || normalized === '0') return false;
      return normalized;
    })
    .refine(
      (val): val is boolean | undefined => val === undefined || typeof val === 'boolean',
      'Must be a boolean string ("true" or "false")'
    );
}

const TRUST_PROXY_REGEX = /^(false|[0-5])$/;

const trustProxySchema = z
  .string()
  .optional()
  .transform((val) => {
    if (val === undefined || val.trim() === '') return 'false';
    return val.trim().toLowerCase();
  })
  .refine(
    (val) => TRUST_PROXY_REGEX.test(val),
    'TRUST_PROXY must be "false" or an explicit integer proxy hop count from "0" to "5" (boolean "true" and arbitrary strings are rejected to prevent X-Forwarded-For spoofing)'
  );

function parseValidatedTrustProxy(val: string): false | number {
  if (val === 'false') return false;
  return Number.parseInt(val, 10);
}

function durationStringSchema(fieldName: string, minSeconds: number, maxSeconds: number) {
  return z
    .string()
    .trim()
    .superRefine((val, ctx) => {
      try {
        const seconds = parseDurationToSeconds(val);
        if (seconds < minSeconds || seconds > maxSeconds) {
          ctx.addIssue({
            code: 'custom',
            message: `${fieldName} must be between ${minSeconds}s and ${maxSeconds}s`
          });
        }
      } catch (error) {
        ctx.addIssue({
          code: 'custom',
          message: error instanceof Error ? error.message : `Invalid ${fieldName}`
        });
      }
    });
}

function parseOriginsList(raw: string | undefined): string[] {
  if (!raw) return [];
  return parseCsvList(raw);
}

const COOKIE_NAME_REGEX = /^[A-Za-z0-9_.-]{1,64}$/;
const COOKIE_DOMAIN_REGEX =
  /^\.?[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+$/;
const KEY_ID_REGEX = /^[A-Za-z0-9_-]{1,32}$/;
const WHATSAPP_JID_REGEX = /^[1-9]\d{6,15}@s\.whatsapp(\.net)?$/;

export const baseEnvSchema = z.object({
  NODE_ENV: z.enum(NODE_ENV_VALUES).default('development'),
  LOG_LEVEL: z.enum(LOG_LEVEL_VALUES).default('info')
});

export const databaseEnvSchema = baseEnvSchema.extend({
  DATABASE_URL: postgresUrlSchema
});

export const redisEnvSchema = baseEnvSchema.extend({
  REDIS_URL: redisUrlSchema
});

const apiEnvRawSchema = databaseEnvSchema.extend({
  ...redisEnvSchema.shape,
  API_HOST: z.string().trim().min(1).default('0.0.0.0'),
  API_PORT: z.coerce.number().int().min(1).max(65535).default(4000),
  TRUST_PROXY: trustProxySchema,
  ACCESS_TOKEN_SECRET: strongSecretSchema('ACCESS_TOKEN_SECRET'),
  ACCESS_TOKEN_SECRET_PREVIOUS: optionalStrongSecretSchema('ACCESS_TOKEN_SECRET_PREVIOUS'),
  ACCESS_TOKEN_KID: z
    .string()
    .trim()
    .regex(KEY_ID_REGEX, 'ACCESS_TOKEN_KID must contain 1-32 alphanumeric, dash, or underscore characters')
    .default('v1'),
  TOKEN_HASH_SECRET: strongSecretSchema('TOKEN_HASH_SECRET'),
  TOKEN_HASH_SECRET_PREVIOUS: optionalStrongSecretSchema('TOKEN_HASH_SECRET_PREVIOUS'),
  ACCESS_TOKEN_TTL: durationStringSchema('ACCESS_TOKEN_TTL', 60, 3600).default('15m'),
  REFRESH_TOKEN_TTL: durationStringSchema('REFRESH_TOKEN_TTL', 3600, 90 * 86400).default('14d'),
  REFRESH_CONCURRENCY_GRACE_SECONDS: z.coerce.number().int().min(0).max(30).default(10),
  EMAIL_VERIFICATION_TOKEN_TTL: durationStringSchema(
    'EMAIL_VERIFICATION_TOKEN_TTL',
    300,
    7 * 86400
  ).default('24h'),
  AUTH_COOKIE_NAME: z
    .string()
    .trim()
    .regex(COOKIE_NAME_REGEX, 'AUTH_COOKIE_NAME contains invalid cookie characters')
    .default('haxtanx_refresh'),
  AUTH_COOKIE_DOMAIN: optionalTrimmedString().refine(
    (val) => val === undefined || COOKIE_DOMAIN_REGEX.test(val),
    'AUTH_COOKIE_DOMAIN must be empty (recommended host-only cookie) or a valid domain without protocol or port'
  ),
  AUTH_COOKIE_SECURE: optionalBooleanString(),
  AUTH_COOKIE_SAME_SITE: z.enum(COOKIE_SAME_SITE_VALUES).default('lax'),
  CORS_ORIGINS: optionalTrimmedString(),
  AUTH_ALLOWED_ORIGINS: optionalTrimmedString(),
  EMAIL_PROVIDER: z.enum(EMAIL_PROVIDER_VALUES).default('none'),
  EMAIL_FROM: optionalTrimmedString(),
  EMAIL_VERIFICATION_BASE_URL: optionalTrimmedString().refine((val) => {
    if (val === undefined) return true;
    try {
      const parsed = new URL(val);
      return parsed.protocol === 'http:' || parsed.protocol === 'https:';
    } catch {
      return false;
    }
  }, 'EMAIL_VERIFICATION_BASE_URL must be a valid http(s) URL'),
  ARGON2_MEMORY_COST: z.coerce.number().int().min(4096).max(524288).default(65536),
  ARGON2_TIME_COST: z.coerce.number().int().min(2).max(10).default(3),
  ARGON2_PARALLELISM: z.coerce.number().int().min(1).max(16).default(4),
  ARGON2_MAX_CONCURRENCY: z.coerce.number().int().min(1).max(32).default(4),
  AUTH_RATE_LIMIT_FAILURE_MODE: z.enum(RATE_LIMIT_FAILURE_MODES).default('fallback'),
  AUTH_RATE_LIMIT_REGISTER_IP_MAX: z.coerce.number().int().min(1).max(1000).default(10),
  AUTH_RATE_LIMIT_REGISTER_IP_WINDOW_SECONDS: z.coerce.number().int().min(10).max(86400).default(3600),
  AUTH_RATE_LIMIT_REGISTER_IP_IDENTIFIER_MAX: z.coerce.number().int().min(1).max(100).default(5),
  AUTH_RATE_LIMIT_REGISTER_IP_IDENTIFIER_WINDOW_SECONDS: z.coerce.number().int().min(10).max(86400).default(900),
  AUTH_RATE_LIMIT_REGISTER_EMAIL_MAX: z.coerce.number().int().min(1).max(200).default(15),
  AUTH_RATE_LIMIT_REGISTER_EMAIL_WINDOW_SECONDS: z.coerce.number().int().min(10).max(600).default(300),
  AUTH_RATE_LIMIT_LOGIN_IP_MAX: z.coerce.number().int().min(1).max(1000).default(20),
  AUTH_RATE_LIMIT_LOGIN_IP_WINDOW_SECONDS: z.coerce.number().int().min(10).max(86400).default(900),
  AUTH_RATE_LIMIT_LOGIN_IP_IDENTIFIER_MAX: z.coerce.number().int().min(1).max(100).default(8),
  AUTH_RATE_LIMIT_LOGIN_IP_IDENTIFIER_WINDOW_SECONDS: z.coerce.number().int().min(10).max(86400).default(900),
  AUTH_RATE_LIMIT_LOGIN_IDENTIFIER_MAX: z.coerce.number().int().min(1).max(500).default(40),
  AUTH_RATE_LIMIT_LOGIN_IDENTIFIER_WINDOW_SECONDS: z.coerce.number().int().min(10).max(600).default(180),
  AUTH_RATE_LIMIT_REFRESH_IP_MAX: z.coerce.number().int().min(1).max(1000).default(60),
  AUTH_RATE_LIMIT_REFRESH_IP_WINDOW_SECONDS: z.coerce.number().int().min(10).max(86400).default(300),
  AUTH_RATE_LIMIT_LOGOUT_IP_MAX: z.coerce.number().int().min(1).max(1000).default(30),
  AUTH_RATE_LIMIT_LOGOUT_IP_WINDOW_SECONDS: z.coerce.number().int().min(10).max(86400).default(300),
  AUTH_RATE_LIMIT_VERIFY_EMAIL_IP_MAX: z.coerce.number().int().min(1).max(1000).default(15),
  AUTH_RATE_LIMIT_VERIFY_EMAIL_IP_WINDOW_SECONDS: z.coerce.number().int().min(10).max(86400).default(900),
  AUTH_RATE_LIMIT_RESEND_IP_MAX: z.coerce.number().int().min(1).max(1000).default(10),
  AUTH_RATE_LIMIT_RESEND_IP_WINDOW_SECONDS: z.coerce.number().int().min(10).max(86400).default(3600),
  AUTH_RATE_LIMIT_RESEND_IP_EMAIL_MAX: z.coerce.number().int().min(1).max(100).default(5),
  AUTH_RATE_LIMIT_RESEND_IP_EMAIL_WINDOW_SECONDS: z.coerce.number().int().min(10).max(86400).default(900),
  AUTH_RATE_LIMIT_RESEND_EMAIL_MAX: z.coerce.number().int().min(1).max(200).default(15),
  AUTH_RATE_LIMIT_RESEND_EMAIL_WINDOW_SECONDS: z.coerce.number().int().min(10).max(600).default(300),
  AUTH_RATE_LIMIT_ME_IP_MAX: z.coerce.number().int().min(1).max(5000).default(120),
  AUTH_RATE_LIMIT_ME_IP_WINDOW_SECONDS: z.coerce.number().int().min(10).max(86400).default(60),
  /**
   * Optional server-side configuration metadata for the planned Main Owner WhatsApp JID.
   * NEVER used for authentication, authorization bypass, or automatic Full Owner assignment.
   */
  MAIN_OWNER_WHATSAPP_IDENTITY: optionalTrimmedString().refine(
    (val) => val === undefined || WHATSAPP_JID_REGEX.test(val),
    'MAIN_OWNER_WHATSAPP_IDENTITY must match <digits>@s.whatsapp or <digits>@s.whatsapp.net'
  ),
  /**
   * Maximum fallback revocation detection interval for idle WebSocket connections (5..30s).
   */
  WS_SESSION_REVALIDATION_INTERVAL_SECONDS: z.coerce.number().int().min(5).max(30).default(15),
  WS_AUTH_LEASE_TTL_SECONDS: z.coerce.number().int().min(5).max(15).default(10),
  WS_ADMIN_AUTH_LEASE_TTL_SECONDS: z.coerce.number().int().min(0).max(5).default(0),
  WS_AUTH_CHECK_TIMEOUT_MS: z.coerce.number().int().min(500).max(10000).default(2000),
  WS_TICKET_TTL_SECONDS: z.coerce.number().int().min(10).max(60).default(30),
  WS_TICKET_USE_LUA_CONSUME: optionalBooleanString(),
  WS_REPLICA_HEARTBEAT_INTERVAL_SECONDS: z.coerce.number().int().min(1).max(10).default(3),
  WS_REPLICA_HEARTBEAT_TTL_SECONDS: z.coerce.number().int().min(5).max(30).default(10),
  WS_MAX_CONNECTIONS_PER_USER: z.coerce.number().int().min(1).max(100).default(5),
  WS_MAX_CONNECTIONS_PER_IP: z.coerce.number().int().min(1).max(500).default(20),
  WS_MAX_TOTAL_CONNECTIONS: z.coerce.number().int().min(10).max(50000).default(1000),
  WS_CONNECTION_LEASE_TTL_SECONDS: z.coerce.number().int().min(20).max(300).default(60),
  WS_CONNECTION_LEASE_RENEW_INTERVAL_SECONDS: z.coerce.number().int().min(5).max(100).default(20),
  WS_REVALIDATION_CONCURRENCY: z.coerce.number().int().min(1).max(8).default(4),
  WS_FRAME_RATE_LIMIT_MAX: z.coerce.number().int().min(5).max(200).default(20),
  WS_FRAME_RATE_LIMIT_WINDOW_SECONDS: z.coerce.number().int().min(1).max(60).default(10),
  BOTS_RATE_LIMIT_IP_MAX: z.coerce.number().int().min(10).max(5000).default(180),
  BOTS_RATE_LIMIT_IP_WINDOW_SECONDS: z.coerce.number().int().min(10).max(3600).default(60),
  BOTS_RATE_LIMIT_USER_READ_MAX: z.coerce.number().int().min(10).max(5000).default(120),
  BOTS_RATE_LIMIT_USER_READ_WINDOW_SECONDS: z.coerce.number().int().min(10).max(3600).default(60),
  BOTS_RATE_LIMIT_USER_WRITE_MAX: z.coerce.number().int().min(5).max(1000).default(30),
  BOTS_RATE_LIMIT_USER_WRITE_WINDOW_SECONDS: z.coerce.number().int().min(10).max(3600).default(60),
  BOTS_RATE_LIMIT_USER_MUTATE_MAX: z.coerce.number().int().min(1).max(500).default(15),
  BOTS_RATE_LIMIT_USER_MUTATE_WINDOW_SECONDS: z.coerce.number().int().min(10).max(86400).default(900),
  ADMIN_RATE_LIMIT_IP_MAX: z.coerce.number().int().min(5).max(2000).default(60),
  ADMIN_RATE_LIMIT_IP_WINDOW_SECONDS: z.coerce.number().int().min(10).max(3600).default(60),
  ADMIN_RATE_LIMIT_USER_READ_MAX: z.coerce.number().int().min(5).max(2000).default(60),
  ADMIN_RATE_LIMIT_USER_READ_WINDOW_SECONDS: z.coerce.number().int().min(10).max(3600).default(60),
  ADMIN_RATE_LIMIT_USER_WRITE_MAX: z.coerce.number().int().min(1).max(500).default(20),
  ADMIN_RATE_LIMIT_USER_WRITE_WINDOW_SECONDS: z.coerce.number().int().min(10).max(3600).default(60),
  WS_TICKET_RATE_LIMIT_IP_MAX: z.coerce.number().int().min(5).max(1000).default(30),
  WS_TICKET_RATE_LIMIT_IP_WINDOW_SECONDS: z.coerce.number().int().min(10).max(3600).default(60),
  WS_TICKET_RATE_LIMIT_USER_MAX: z.coerce.number().int().min(5).max(1000).default(20),
  WS_TICKET_RATE_LIMIT_USER_WINDOW_SECONDS: z.coerce.number().int().min(10).max(3600).default(60),
  WS_UPGRADE_RATE_LIMIT_IP_MAX: z.coerce.number().int().min(5).max(1000).default(30),
  WS_UPGRADE_RATE_LIMIT_IP_WINDOW_SECONDS: z.coerce.number().int().min(10).max(3600).default(60)
});

export const apiEnvSchema = apiEnvRawSchema
  .superRefine((data, ctx) => {
    // Separate cryptographic keys for JWT signing vs opaque token HMAC/encryption
    if (data.TOKEN_HASH_SECRET === data.ACCESS_TOKEN_SECRET) {
      ctx.addIssue({
        code: 'custom',
        path: ['TOKEN_HASH_SECRET'],
        message: 'TOKEN_HASH_SECRET must be distinct from ACCESS_TOKEN_SECRET'
      });
    }

    if (
      data.TOKEN_HASH_SECRET_PREVIOUS &&
      (data.TOKEN_HASH_SECRET_PREVIOUS === data.ACCESS_TOKEN_SECRET ||
        data.TOKEN_HASH_SECRET_PREVIOUS === data.ACCESS_TOKEN_SECRET_PREVIOUS)
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['TOKEN_HASH_SECRET_PREVIOUS'],
        message: 'TOKEN_HASH_SECRET_PREVIOUS must be distinct from ACCESS_TOKEN_SECRET values'
      });
    }

    const isDeployedEnv = data.NODE_ENV === 'production' || data.NODE_ENV === 'staging';
    const authOrigins = parseOriginsList(data.AUTH_ALLOWED_ORIGINS);
    const corsOrigins = parseOriginsList(data.CORS_ORIGINS);

    if (isDeployedEnv && authOrigins.length === 0) {
      ctx.addIssue({
        code: 'custom',
        path: ['AUTH_ALLOWED_ORIGINS'],
        message:
          'AUTH_ALLOWED_ORIGINS must be explicitly configured in staging and production (cannot fall back to CORS_ORIGINS)'
      });
    }

    const resolvedAuthOrigins = authOrigins.length > 0 ? authOrigins : corsOrigins;
    const resolvedCorsOrigins = corsOrigins.length > 0 ? corsOrigins : authOrigins;

    if (resolvedAuthOrigins.length === 0) {
      ctx.addIssue({
        code: 'custom',
        path: ['AUTH_ALLOWED_ORIGINS'],
        message: 'AUTH_ALLOWED_ORIGINS (or CORS_ORIGINS in development/test) must specify at least one valid origin'
      });
    }

    for (const origin of resolvedAuthOrigins) {
      if (origin === '*' || !isValidOrigin(origin)) {
        ctx.addIssue({
          code: 'custom',
          path: ['AUTH_ALLOWED_ORIGINS'],
          message: `Origin "${origin}" is invalid. Wildcards are forbidden; use exact http(s)://host[:port] origins.`
        });
      } else if (isDeployedEnv && !origin.startsWith('https://')) {
        ctx.addIssue({
          code: 'custom',
          path: ['AUTH_ALLOWED_ORIGINS'],
          message: `AUTH_ALLOWED_ORIGINS origin "${origin}" must use https:// in ${data.NODE_ENV}`
        });
      }
    }

    for (const origin of resolvedCorsOrigins) {
      if (origin === '*' || !isValidOrigin(origin)) {
        ctx.addIssue({
          code: 'custom',
          path: ['CORS_ORIGINS'],
          message: `Origin "${origin}" is invalid. Wildcards are forbidden; use exact http(s)://host[:port] origins.`
        });
      }
    }

    const cookieSecure = data.AUTH_COOKIE_SECURE ?? isDeployedEnv;

    if (isDeployedEnv && !cookieSecure) {
      ctx.addIssue({
        code: 'custom',
        path: ['AUTH_COOKIE_SECURE'],
        message: `AUTH_COOKIE_SECURE must be true in ${data.NODE_ENV}`
      });
    }

    if (data.AUTH_COOKIE_SAME_SITE === 'none' && !cookieSecure) {
      ctx.addIssue({
        code: 'custom',
        path: ['AUTH_COOKIE_SAME_SITE'],
        message: 'AUTH_COOKIE_SAME_SITE=none requires AUTH_COOKIE_SECURE=true'
      });
    }

    if (isDeployedEnv && data.ARGON2_MEMORY_COST < 19456) {
      ctx.addIssue({
        code: 'custom',
        path: ['ARGON2_MEMORY_COST'],
        message: `ARGON2_MEMORY_COST must be at least 19456 KiB (19 MiB) in ${data.NODE_ENV}`
      });
    }

    if (data.EMAIL_PROVIDER !== 'none') {
      if (!data.EMAIL_FROM || !z.string().email().safeParse(data.EMAIL_FROM).success) {
        ctx.addIssue({
          code: 'custom',
          path: ['EMAIL_FROM'],
          message: 'EMAIL_FROM must be a valid email address when EMAIL_PROVIDER is enabled'
        });
      }
    }
    if (data.WS_CONNECTION_LEASE_RENEW_INTERVAL_SECONDS >= data.WS_CONNECTION_LEASE_TTL_SECONDS / 2) {
      ctx.addIssue({
        code: 'custom',
        path: ['WS_CONNECTION_LEASE_RENEW_INTERVAL_SECONDS'],
        message:
          'WS_CONNECTION_LEASE_RENEW_INTERVAL_SECONDS must be strictly less than half of WS_CONNECTION_LEASE_TTL_SECONDS'
      });
    }

    if (data.WS_REPLICA_HEARTBEAT_INTERVAL_SECONDS >= data.WS_REPLICA_HEARTBEAT_TTL_SECONDS) {
      ctx.addIssue({
        code: 'custom',
        path: ['WS_REPLICA_HEARTBEAT_INTERVAL_SECONDS'],
        message:
          'WS_REPLICA_HEARTBEAT_INTERVAL_SECONDS must be strictly less than WS_REPLICA_HEARTBEAT_TTL_SECONDS'
      });
    }
  })
  .transform((data) => {
    const isDeployedEnv = data.NODE_ENV === 'production' || data.NODE_ENV === 'staging';
    const rawAuthOrigins = parseOriginsList(data.AUTH_ALLOWED_ORIGINS);
    const rawCorsOrigins = parseOriginsList(data.CORS_ORIGINS);
    const authAllowedOrigins = rawAuthOrigins.length > 0 ? rawAuthOrigins : rawCorsOrigins;
    const corsOrigins = rawCorsOrigins.length > 0 ? rawCorsOrigins : rawAuthOrigins;
    const authCookieSecure = data.AUTH_COOKIE_SECURE ?? isDeployedEnv;

    return {
      ...data,
      TRUST_PROXY_VALUE: parseValidatedTrustProxy(data.TRUST_PROXY),
      CORS_ORIGINS: corsOrigins,
      AUTH_ALLOWED_ORIGINS: authAllowedOrigins,
      AUTH_COOKIE_SECURE: authCookieSecure,
      WS_TICKET_USE_LUA_CONSUME: data.WS_TICKET_USE_LUA_CONSUME ?? false,
      ACCESS_TOKEN_TTL_SECONDS: parseDurationToSeconds(data.ACCESS_TOKEN_TTL),
      REFRESH_TOKEN_TTL_SECONDS: parseDurationToSeconds(data.REFRESH_TOKEN_TTL),
      EMAIL_VERIFICATION_TOKEN_TTL_SECONDS: parseDurationToSeconds(
        data.EMAIL_VERIFICATION_TOKEN_TTL
      )
    };
  });

export const workerEnvSchema = databaseEnvSchema.extend({
  ...redisEnvSchema.shape,
  WORKER_CONCURRENCY: z.coerce.number().int().min(1).max(100).default(5),
  WORKER_HEARTBEAT_INTERVAL_MS: z.coerce.number().int().min(1000).max(300000).default(30000)
});

export type BaseConfig = z.infer<typeof baseEnvSchema>;
export type DatabaseConfig = z.infer<typeof databaseEnvSchema>;
export type RedisConfig = z.infer<typeof redisEnvSchema>;
export type ApiConfig = z.infer<typeof apiEnvSchema>;
export type WorkerConfig = z.infer<typeof workerEnvSchema>;

/**
 * Walks up from cwd to find the nearest monorepo .env file without overwriting
 * already-defined process environment variables.
 */
export function loadEnv(startDir: string = process.cwd()): string | null {
  let current = path.resolve(startDir);
  for (let depth = 0; depth < 6; depth += 1) {
    const candidate = path.join(current, '.env');
    if (fs.existsSync(candidate)) {
      dotenv.config({ path: candidate, override: false });
      return candidate;
    }
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return null;
}

function formatZodError(scope: string, error: z.ZodError): Error {
  const details = error.issues
    .map((issue) => `  - ${issue.path.join('.') || 'env'}: ${issue.message}`)
    .join('\n');
  return new Error(`Invalid ${scope} environment configuration:\n${details}`);
}

export function validateDatabaseConfig(env: NodeJS.ProcessEnv = process.env): DatabaseConfig {
  const result = databaseEnvSchema.safeParse(env);
  if (!result.success) {
    throw formatZodError('database', result.error);
  }
  return result.data;
}

export function validateRedisConfig(env: NodeJS.ProcessEnv = process.env): RedisConfig {
  const result = redisEnvSchema.safeParse(env);
  if (!result.success) {
    throw formatZodError('redis', result.error);
  }
  return result.data;
}

export function validateApiConfig(env: NodeJS.ProcessEnv = process.env): ApiConfig {
  const result = apiEnvSchema.safeParse(env);
  if (!result.success) {
    throw formatZodError('API', result.error);
  }
  return result.data;
}

export function validateWorkerConfig(env: NodeJS.ProcessEnv = process.env): WorkerConfig {
  const result = workerEnvSchema.safeParse(env);
  if (!result.success) {
    throw formatZodError('bot-worker', result.error);
  }
  return result.data;
}
