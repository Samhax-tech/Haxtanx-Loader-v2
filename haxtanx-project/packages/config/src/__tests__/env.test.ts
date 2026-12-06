import { describe, expect, it } from 'vitest';
import {
  validateApiConfig,
  validateDatabaseConfig,
  validateRedisConfig,
  validateWorkerConfig
} from '../index.js';

const validAccessSecret = 'K8mN2pQ9rS4tV7wX1yZ5aB3cD6eF0gH2jL4mN8pQ';
const validAccessSecretPrev = 'R7sT1uV5wX9yZ3aB6cD0eF4gH8jK2mN6pQ1rS5tV';
const validTokenHashSecret = 'Z9yX6wV3uT0sR7qP4oN1mL8kJ5iH2gF9eD6cB3aA';
const validTokenHashSecretPrev = 'M4nB7vC0xZ3lK6jH9gF2dS5aP8oI1uY4tR7eW0qA';

function baseApiEnv(overrides: Record<string, string | undefined> = {}): Record<string, string | undefined> {
  return {
    NODE_ENV: 'test',
    LOG_LEVEL: 'debug',
    DATABASE_URL: 'postgresql://user:pass@localhost:5432/haxtanx',
    REDIS_URL: 'redis://:pass@localhost:6379',
    API_PORT: '4050',
    ACCESS_TOKEN_SECRET: validAccessSecret,
    TOKEN_HASH_SECRET: validTokenHashSecret,
    AUTH_ALLOWED_ORIGINS: 'http://localhost:5173',
    ...overrides
  };
}

describe('@haxtanx/config environment validation', () => {
  it('validates complete API config, parses origins, durations, host-only cookie defaults, and key rotation vars', () => {
    const cfg = validateApiConfig(
      baseApiEnv({
        ACCESS_TOKEN_SECRET_PREVIOUS: validAccessSecretPrev,
        ACCESS_TOKEN_KID: 'v2',
        TOKEN_HASH_SECRET_PREVIOUS: validTokenHashSecretPrev,
        ACCESS_TOKEN_TTL: '15m',
        REFRESH_TOKEN_TTL: '14d',
        REFRESH_CONCURRENCY_GRACE_SECONDS: '10',
        EMAIL_VERIFICATION_TOKEN_TTL: '24h',
        AUTH_COOKIE_NAME: 'haxtanx_refresh',
        AUTH_COOKIE_SECURE: 'false',
        AUTH_COOKIE_SAME_SITE: 'lax',
        CORS_ORIGINS: 'http://localhost:5173, https://panel.example.com',
        AUTH_ALLOWED_ORIGINS: 'http://localhost:5173, https://billing.example.com',
        TRUST_PROXY: '1',
        ARGON2_MAX_CONCURRENCY: '6',
        EMAIL_PROVIDER: 'none'
      })
    );

    expect(cfg.API_PORT).toBe(4050);
    expect(cfg.CORS_ORIGINS).toEqual(['http://localhost:5173', 'https://panel.example.com']);
    expect(cfg.AUTH_ALLOWED_ORIGINS).toEqual([
      'http://localhost:5173',
      'https://billing.example.com'
    ]);
    expect(cfg.ACCESS_TOKEN_TTL_SECONDS).toBe(900);
    expect(cfg.REFRESH_TOKEN_TTL_SECONDS).toBe(14 * 86400);
    expect(cfg.REFRESH_CONCURRENCY_GRACE_SECONDS).toBe(10);
    expect(cfg.EMAIL_VERIFICATION_TOKEN_TTL_SECONDS).toBe(86400);
    expect(cfg.AUTH_COOKIE_DOMAIN).toBeUndefined();
    expect(cfg.AUTH_COOKIE_SECURE).toBe(false);
    expect(cfg.TRUST_PROXY).toBe('1');
    expect(cfg.TRUST_PROXY_VALUE).toBe(1);
    expect(cfg.ACCESS_TOKEN_KID).toBe('v2');
    expect(cfg.ARGON2_MAX_CONCURRENCY).toBe(6);
    expect(cfg.AUTH_RATE_LIMIT_FAILURE_MODE).toBe('fallback');
    expect(cfg.AUTH_RATE_LIMIT_LOGIN_IP_IDENTIFIER_MAX).toBe(8);
    expect(cfg.AUTH_RATE_LIMIT_LOGIN_IP_IDENTIFIER_WINDOW_SECONDS).toBe(900);
    expect(cfg.AUTH_RATE_LIMIT_LOGIN_IDENTIFIER_MAX).toBe(40);
    expect(cfg.AUTH_RATE_LIMIT_LOGIN_IDENTIFIER_WINDOW_SECONDS).toBe(180);
    expect(cfg.NODE_ENV).toBe('test');

    // Global identifier window is strictly bounded (<= 600s) so no long-lived third-party lockout can be configured
    expect(() =>
      validateApiConfig(
        baseApiEnv({
          AUTH_RATE_LIMIT_LOGIN_IDENTIFIER_WINDOW_SECONDS: '3600'
        })
      )
    ).toThrow(/AUTH_RATE_LIMIT_LOGIN_IDENTIFIER_WINDOW_SECONDS/);
  });

  it('rejects missing required variables, placeholder secrets, identical token/access secrets, and wildcard origins', () => {
    expect(() => validateApiConfig({})).toThrow(/Invalid API environment configuration/);

    expect(() =>
      validateApiConfig(
        baseApiEnv({
          ACCESS_TOKEN_SECRET: 'placeholder_value_that_is_over_32_chars_long'
        })
      )
    ).toThrow(/ACCESS_TOKEN_SECRET/);

    expect(() =>
      validateApiConfig(
        baseApiEnv({
          ACCESS_TOKEN_SECRET: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        })
      )
    ).toThrow(/entropy/);

    // Fix 5: TOKEN_HASH_SECRET is required and must differ from ACCESS_TOKEN_SECRET
    expect(() =>
      validateApiConfig(
        baseApiEnv({
          TOKEN_HASH_SECRET: undefined
        })
      )
    ).toThrow(/TOKEN_HASH_SECRET/);

    expect(() =>
      validateApiConfig(
        baseApiEnv({
          TOKEN_HASH_SECRET: validAccessSecret
        })
      )
    ).toThrow(/TOKEN_HASH_SECRET must be distinct from ACCESS_TOKEN_SECRET/);

    expect(() =>
      validateApiConfig(
        baseApiEnv({
          AUTH_ALLOWED_ORIGINS: '*'
        })
      )
    ).toThrow(/Wildcards are forbidden/);

    expect(() =>
      validateApiConfig(
        baseApiEnv({
          CORS_ORIGINS: '*'
        })
      )
    ).toThrow(/Wildcards are forbidden/);
  });

  it('enforces strict TRUST_PROXY validation (Fix 12)', () => {
    expect(validateApiConfig(baseApiEnv({ TRUST_PROXY: 'false' })).TRUST_PROXY_VALUE).toBe(false);
    expect(validateApiConfig(baseApiEnv({ TRUST_PROXY: '0' })).TRUST_PROXY_VALUE).toBe(0);
    expect(validateApiConfig(baseApiEnv({ TRUST_PROXY: '2' })).TRUST_PROXY_VALUE).toBe(2);
    expect(validateApiConfig(baseApiEnv({ TRUST_PROXY: '5' })).TRUST_PROXY_VALUE).toBe(5);

    expect(() => validateApiConfig(baseApiEnv({ TRUST_PROXY: 'true' }))).toThrow(/TRUST_PROXY/);
    expect(() => validateApiConfig(baseApiEnv({ TRUST_PROXY: '-1' }))).toThrow(/TRUST_PROXY/);
    expect(() => validateApiConfig(baseApiEnv({ TRUST_PROXY: '6' }))).toThrow(/TRUST_PROXY/);
    expect(() => validateApiConfig(baseApiEnv({ TRUST_PROXY: 'loopback' }))).toThrow(/TRUST_PROXY/);
  });

  it('enforces secure cookie defaults and strict invariants in both staging and production (Fixes 4, 7, 11)', () => {
    // Production defaults to Secure=true and host-only cookie (AUTH_COOKIE_DOMAIN=undefined)
    const prodCfg = validateApiConfig(
      baseApiEnv({
        NODE_ENV: 'production',
        AUTH_ALLOWED_ORIGINS: 'https://billing.haxtanx.com,https://panel.haxtanx.com',
        AUTH_COOKIE_SECURE: ''
      })
    );
    expect(prodCfg.AUTH_COOKIE_SECURE).toBe(true);
    expect(prodCfg.AUTH_COOKIE_DOMAIN).toBeUndefined();

    // Staging also defaults to Secure=true when AUTH_COOKIE_SECURE is empty
    const stagingCfg = validateApiConfig(
      baseApiEnv({
        NODE_ENV: 'staging',
        AUTH_ALLOWED_ORIGINS: 'https://staging-panel.haxtanx.com',
        AUTH_COOKIE_SECURE: ''
      })
    );
    expect(stagingCfg.AUTH_COOKIE_SECURE).toBe(true);

    // Reject AUTH_COOKIE_SECURE=false in BOTH production and staging
    expect(() =>
      validateApiConfig(
        baseApiEnv({
          NODE_ENV: 'production',
          AUTH_ALLOWED_ORIGINS: 'https://panel.haxtanx.com',
          AUTH_COOKIE_SECURE: 'false'
        })
      )
    ).toThrow(/AUTH_COOKIE_SECURE must be true in production/);

    expect(() =>
      validateApiConfig(
        baseApiEnv({
          NODE_ENV: 'staging',
          AUTH_ALLOWED_ORIGINS: 'https://staging-panel.haxtanx.com',
          AUTH_COOKIE_SECURE: 'false'
        })
      )
    ).toThrow(/AUTH_COOKIE_SECURE must be true in staging/);

    // Fix 7: staging/production require explicit https AUTH_ALLOWED_ORIGINS (no silent fallback to CORS_ORIGINS)
    expect(() =>
      validateApiConfig(
        baseApiEnv({
          NODE_ENV: 'production',
          CORS_ORIGINS: 'https://marketing.haxtanx.com',
          AUTH_ALLOWED_ORIGINS: undefined
        })
      )
    ).toThrow(/AUTH_ALLOWED_ORIGINS must be explicitly configured/);

    expect(() =>
      validateApiConfig(
        baseApiEnv({
          NODE_ENV: 'production',
          AUTH_ALLOWED_ORIGINS: 'http://panel.haxtanx.com'
        })
      )
    ).toThrow(/must use https/);

    expect(() =>
      validateApiConfig(
        baseApiEnv({
          NODE_ENV: 'development',
          AUTH_ALLOWED_ORIGINS: 'http://localhost:5173',
          AUTH_COOKIE_SECURE: 'false',
          AUTH_COOKIE_SAME_SITE: 'none'
        })
      )
    ).toThrow(/AUTH_COOKIE_SAME_SITE=none requires AUTH_COOKIE_SECURE=true/);

    expect(() =>
      validateApiConfig(
        baseApiEnv({
          NODE_ENV: 'development',
          AUTH_ALLOWED_ORIGINS: 'http://localhost:5173',
          EMAIL_PROVIDER: 'smtp'
        })
      )
    ).toThrow(/EMAIL_FROM/);
  });

  it('validates Phase 2B WhatsApp metadata, tightened WS revalidation bounds, leases, tickets, and rate limits', () => {
    const valid = validateApiConfig(
      baseApiEnv({
        MAIN_OWNER_WHATSAPP_IDENTITY: '923294288735@s.whatsapp',
        WS_SESSION_REVALIDATION_INTERVAL_SECONDS: '20',
        WS_TICKET_USE_LUA_CONSUME: 'true',
        WS_AUTH_LEASE_TTL_SECONDS: '8',
        WS_ADMIN_AUTH_LEASE_TTL_SECONDS: '0',
        WS_CONNECTION_LEASE_TTL_SECONDS: '90',
        WS_CONNECTION_LEASE_RENEW_INTERVAL_SECONDS: '30'
      })
    );
    expect(valid.MAIN_OWNER_WHATSAPP_IDENTITY).toBe('923294288735@s.whatsapp');
    expect(valid.WS_SESSION_REVALIDATION_INTERVAL_SECONDS).toBe(20);
    expect(valid.WS_TICKET_USE_LUA_CONSUME).toBe(true);
    expect(valid.WS_AUTH_LEASE_TTL_SECONDS).toBe(8);
    expect(valid.WS_ADMIN_AUTH_LEASE_TTL_SECONDS).toBe(0);
    expect(valid.WS_CONNECTION_LEASE_TTL_SECONDS).toBe(90);
    expect(valid.WS_CONNECTION_LEASE_RENEW_INTERVAL_SECONDS).toBe(30);

    const omitted = validateApiConfig(baseApiEnv({ MAIN_OWNER_WHATSAPP_IDENTITY: '' }));
    expect(omitted.MAIN_OWNER_WHATSAPP_IDENTITY).toBeUndefined();
    expect(omitted.WS_SESSION_REVALIDATION_INTERVAL_SECONDS).toBe(15);
    expect(omitted.WS_AUTH_LEASE_TTL_SECONDS).toBe(10);
    expect(omitted.WS_ADMIN_AUTH_LEASE_TTL_SECONDS).toBe(0);
    expect(omitted.WS_AUTH_CHECK_TIMEOUT_MS).toBe(2000);
    expect(omitted.WS_TICKET_TTL_SECONDS).toBe(30);
    expect(omitted.WS_TICKET_USE_LUA_CONSUME).toBe(false);
    expect(omitted.WS_REPLICA_HEARTBEAT_INTERVAL_SECONDS).toBe(3);
    expect(omitted.WS_REPLICA_HEARTBEAT_TTL_SECONDS).toBe(10);
    expect(omitted.WS_MAX_CONNECTIONS_PER_USER).toBe(5);
    expect(omitted.WS_MAX_CONNECTIONS_PER_IP).toBe(20);
    expect(omitted.WS_MAX_TOTAL_CONNECTIONS).toBe(1000);
    expect(omitted.WS_CONNECTION_LEASE_TTL_SECONDS).toBe(60);
    expect(omitted.WS_CONNECTION_LEASE_RENEW_INTERVAL_SECONDS).toBe(20);
    expect(omitted.WS_REVALIDATION_CONCURRENCY).toBe(4);
    expect(omitted.WS_FRAME_RATE_LIMIT_MAX).toBe(20);
    expect(omitted.WS_FRAME_RATE_LIMIT_WINDOW_SECONDS).toBe(10);
    expect(omitted.BOTS_RATE_LIMIT_USER_READ_MAX).toBe(120);
    expect(omitted.ADMIN_RATE_LIMIT_USER_WRITE_MAX).toBe(20);
    expect(omitted.WS_TICKET_RATE_LIMIT_USER_MAX).toBe(20);
    expect(omitted.WS_UPGRADE_RATE_LIMIT_IP_MAX).toBe(30);

    expect(() =>
      validateApiConfig(
        baseApiEnv({
          MAIN_OWNER_WHATSAPP_IDENTITY: 'invalid-whatsapp-id'
        })
      )
    ).toThrow(/MAIN_OWNER_WHATSAPP_IDENTITY/);

    expect(() =>
      validateApiConfig(
        baseApiEnv({
          WS_SESSION_REVALIDATION_INTERVAL_SECONDS: '2'
        })
      )
    ).toThrow(/WS_SESSION_REVALIDATION_INTERVAL_SECONDS/);

    expect(() =>
      validateApiConfig(
        baseApiEnv({
          WS_SESSION_REVALIDATION_INTERVAL_SECONDS: '45'
        })
      )
    ).toThrow(/WS_SESSION_REVALIDATION_INTERVAL_SECONDS/);

    expect(() =>
      validateApiConfig(
        baseApiEnv({
          WS_CONNECTION_LEASE_TTL_SECONDS: '40',
          WS_CONNECTION_LEASE_RENEW_INTERVAL_SECONDS: '20'
        })
      )
    ).toThrow(/WS_CONNECTION_LEASE_RENEW_INTERVAL_SECONDS/);

    expect(() =>
      validateApiConfig(
        baseApiEnv({
          WS_REPLICA_HEARTBEAT_INTERVAL_SECONDS: '10',
          WS_REPLICA_HEARTBEAT_TTL_SECONDS: '10'
        })
      )
    ).toThrow(/WS_REPLICA_HEARTBEAT_INTERVAL_SECONDS/);
  });

  it('validates worker, database, and redis schemas independently', () => {
    const workerCfg = validateWorkerConfig({
      DATABASE_URL: 'postgresql://u:p@localhost:5432/db',
      REDIS_URL: 'redis://localhost:6379',
      WORKER_CONCURRENCY: '8'
    });
    expect(workerCfg.WORKER_CONCURRENCY).toBe(8);

    expect(() => validateDatabaseConfig({ DATABASE_URL: 'mysql://bad' })).toThrow(/DATABASE_URL/);
    expect(() => validateRedisConfig({ REDIS_URL: 'http://bad' })).toThrow(/REDIS_URL/);
  });
});
