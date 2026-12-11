import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { PassThrough } from 'node:stream';
import { afterEach, describe, expect, it } from 'vitest';
import { validateApiConfig } from '@haxtanx/config';
import { createLogger } from '@haxtanx/logger';
import { createApp } from '../app.js';

const testConfig = validateApiConfig({
  NODE_ENV: 'test',
  LOG_LEVEL: 'silent',
  DATABASE_URL: 'postgresql://user:pass@localhost:5432/haxtanx',
  REDIS_URL: 'redis://localhost:6379',
  API_PORT: '4000',
  ACCESS_TOKEN_SECRET: 'K8mN2pQ9rS4tV7wX1yZ5aB3cD6eF0gH2jL4mN8pQ',
  TOKEN_HASH_SECRET: 'Z9yX6wV3uT0sR7qP4oN1mL8kJ5iH2gF9eD6cB3aA',
  CORS_ORIGINS: 'http://localhost:5173',
  AUTH_ALLOWED_ORIGINS: 'http://localhost:5173'
});

const testLogger = createLogger({
  service: 'haxtanx-api-test',
  level: 'silent',
  environment: 'test'
});

let activeServer: http.Server | null = null;

async function startTestServer(app: ReturnType<typeof createApp>): Promise<string> {
  return new Promise((resolve) => {
    activeServer = app.listen(0, '127.0.0.1', () => {
      const address = activeServer!.address() as AddressInfo;
      resolve(`http://127.0.0.1:${address.port}`);
    });
  });
}

afterEach(async () => {
  if (!activeServer) return;
  await new Promise<void>((resolve) => activeServer!.close(() => resolve()));
  activeServer = null;
});

describe('@haxtanx/api health, logging, and skeleton routes', () => {
  it('returns 200 on GET /health, fails closed on /api/v2/admin/status by default, and mounts skeleton only with explicit test opt-in', async () => {
    const defaultApp = createApp({
      config: testConfig,
      logger: testLogger,
      checkDatabase: async () => ({ status: 'up', latencyMs: 1 }),
      checkRedis: async () => ({ status: 'up', latencyMs: 1 })
    });

    const defaultBaseUrl = await startTestServer(defaultApp);
    const healthRes = await fetch(`${defaultBaseUrl}/health`, {
      headers: { Origin: 'http://localhost:5173' }
    });
    expect(healthRes.status).toBe(200);
    expect(healthRes.headers.get('access-control-allow-origin')).toBe('http://localhost:5173');
    expect(healthRes.headers.get('access-control-allow-credentials')).toBeNull();
    const healthBody = (await healthRes.json()) as { status: string; service: string };
    expect(healthBody.status).toBe('ok');
    expect(healthBody.service).toBe('haxtanx-api');

    const readyRes = await fetch(`${defaultBaseUrl}/health/ready`);
    expect(readyRes.status).toBe(200);

    // Default behavior when authRepository is omitted MUST fail closed with 503.
    const adminDefaultRes = await fetch(`${defaultBaseUrl}/api/v2/admin/status`);
    expect(adminDefaultRes.status).toBe(503);
    const adminDefaultBody = (await adminDefaultRes.json()) as {
      success: boolean;
      error: { code: string };
    };
    expect(adminDefaultBody.success).toBe(false);
    expect(adminDefaultBody.error.code).toBe('ADMIN_SERVICE_UNAVAILABLE');

    await new Promise<void>((resolve) => activeServer!.close(() => resolve()));
    activeServer = null;

    // Explicit test-only opt-in mounts the Phase 1 skeleton in NODE_ENV=test.
    const optInApp = createApp({
      config: testConfig,
      logger: testLogger,
      checkDatabase: async () => ({ status: 'up', latencyMs: 1 }),
      checkRedis: async () => ({ status: 'up', latencyMs: 1 }),
      allowUnauthenticatedAdminSkeletonForTests: true
    });

    const optInBaseUrl = await startTestServer(optInApp);
    const adminOptInRes = await fetch(`${optInBaseUrl}/api/v2/admin/status`);
    expect(adminOptInRes.status).toBe(200);
    const adminBody = (await adminOptInRes.json()) as { success: boolean; data: { module: string } };
    expect(adminBody.success).toBe(true);
    expect(adminBody.data.module).toBe('@haxtanx/admin');
  });

  it('returns 503 on GET /health/ready when a dependency is down', async () => {
    const app = createApp({
      config: testConfig,
      logger: testLogger,
      checkDatabase: async () => ({ status: 'down', message: 'connection refused' }),
      checkRedis: async () => ({ status: 'up', latencyMs: 2 })
    });

    const baseUrl = await startTestServer(app);
    const readyRes = await fetch(`${baseUrl}/health/ready`);
    expect(readyRes.status).toBe(503);
    const body = (await readyRes.json()) as { status: string };
    expect(body.status).toBe('degraded');
  });

  it('logs req.path only without query string parameters (Fix 10)', async () => {
    const logChunks: string[] = [];
    const sink = new PassThrough();
    sink.on('data', (chunk: Buffer) => {
      logChunks.push(chunk.toString('utf8'));
    });

    const capturingLogger = createLogger({
      service: 'haxtanx-api-log-test',
      level: 'info',
      environment: 'test',
      destination: sink
    });

    const app = createApp({
      config: testConfig,
      logger: capturingLogger,
      checkDatabase: async () => ({ status: 'up', latencyMs: 1 }),
      checkRedis: async () => ({ status: 'up', latencyMs: 1 })
    });

    const baseUrl = await startTestServer(app);
    const res = await fetch(`${baseUrl}/health?token=top-secret-query-value&email=a@b.com`);
    expect(res.status).toBe(200);

    // Give finish listener a tick to flush
    await new Promise((resolve) => setTimeout(resolve, 25));
    const combinedLogs = logChunks.join('');
    expect(combinedLogs).toContain('"/health"');
    expect(combinedLogs).not.toContain('top-secret-query-value');
    expect(combinedLogs).not.toContain('a@b.com');
  });
});
