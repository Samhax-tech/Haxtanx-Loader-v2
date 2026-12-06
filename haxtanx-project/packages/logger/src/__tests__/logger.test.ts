import { Writable } from 'node:stream';
import { describe, expect, it } from 'vitest';
import { createLogger, redactUrlCredentials } from '../index.js';

describe('@haxtanx/logger redaction and structured output', () => {
  it('redacts sensitive secrets, tokens, passwords, and auth headers', () => {
    const chunks: string[] = [];
    const sink = new Writable({
      write(chunk, _encoding, callback) {
        chunks.push(chunk.toString('utf8'));
        callback();
      }
    });

    const logger = createLogger({
      service: 'test-service',
      level: 'info',
      environment: 'test',
      destination: sink
    });

    logger.info(
      {
        password: 'super-secret-password',
        jwtSecret: 'jwt-super-secret-value',
        req: {
          headers: {
            authorization: 'Bearer secret-token',
            cookie: 'session=abc123'
          }
        },
        nested: {
          apiKey: 'live_key_12345',
          safeField: 'visible-value'
        }
      },
      'Redaction test log'
    );

    const parsed = JSON.parse(chunks.join('')) as Record<string, unknown>;
    expect(parsed.service).toBe('test-service');
    expect(parsed.password).toBe('[REDACTED]');
    expect(parsed.jwtSecret).toBe('[REDACTED]');
    expect((parsed.req as { headers: Record<string, string> }).headers.authorization).toBe('[REDACTED]');
    expect((parsed.req as { headers: Record<string, string> }).headers.cookie).toBe('[REDACTED]');
    expect((parsed.nested as Record<string, string>).apiKey).toBe('[REDACTED]');
    expect((parsed.nested as Record<string, string>).safeField).toBe('visible-value');
  });

  it('strips embedded credentials from connection URLs', () => {
    const redactedPg = redactUrlCredentials('postgresql://admin:s3cr3t@db.internal:5432/haxtanx');
    expect(redactedPg).not.toContain('s3cr3t');
    expect(redactedPg).toContain('db.internal:5432/haxtanx');

    const redactedRedis = redactUrlCredentials('redis://:redisPass99@redis:6379');
    expect(redactedRedis).not.toContain('redisPass99');
    expect(redactedRedis).toContain('redis:6379');
  });

  it('redacts sec-websocket-protocol headers and WebSocket ticket fields (AUD-2B-006)', () => {
    const chunks: string[] = [];
    const sink = new Writable({
      write(chunk, _encoding, callback) {
        chunks.push(chunk.toString('utf8'));
        callback();
      }
    });

    const logger = createLogger({
      service: 'ws-test-service',
      level: 'info',
      environment: 'test',
      destination: sink
    });

    logger.info(
      {
        'sec-websocket-protocol': 'haxtanx.v2, ticket.top_secret_top_level',
        wsTicket: 'opaque-ticket-1',
        ws_ticket: 'opaque-ticket-2',
        ticket: 'opaque-ticket-3',
        req: {
          headers: {
            'sec-websocket-protocol': 'haxtanx.v2, ticket.req_secret_value'
          }
        },
        headers: {
          'sec-websocket-protocol': 'haxtanx.v2, ticket.headers_secret_value'
        },
        nested: {
          'sec-websocket-protocol': 'haxtanx.v2, ticket.nested_secret_value',
          wsTicket: 'nested-opaque-1',
          ws_ticket: 'nested-opaque-2',
          ticket: 'nested-opaque-3',
          protocol: 'haxtanx.v2'
        }
      },
      'WS redaction test'
    );

    const rawOutput = chunks.join('');
    expect(rawOutput).not.toContain('top_secret_top_level');
    expect(rawOutput).not.toContain('req_secret_value');
    expect(rawOutput).not.toContain('headers_secret_value');
    expect(rawOutput).not.toContain('nested_secret_value');
    expect(rawOutput).not.toContain('opaque-ticket-');
    expect(rawOutput).not.toContain('nested-opaque-');

    const parsed = JSON.parse(rawOutput) as Record<string, unknown>;
    expect(parsed['sec-websocket-protocol']).toBe('[REDACTED]');
    expect(parsed.wsTicket).toBe('[REDACTED]');
    expect(parsed.ws_ticket).toBe('[REDACTED]');
    expect(parsed.ticket).toBe('[REDACTED]');
    expect(
      (parsed.req as { headers: Record<string, string> }).headers['sec-websocket-protocol']
    ).toBe('[REDACTED]');
    expect((parsed.headers as Record<string, string>)['sec-websocket-protocol']).toBe('[REDACTED]');
    expect((parsed.nested as Record<string, string>)['sec-websocket-protocol']).toBe('[REDACTED]');
    expect((parsed.nested as Record<string, string>).wsTicket).toBe('[REDACTED]');
    expect((parsed.nested as Record<string, string>).ws_ticket).toBe('[REDACTED]');
    expect((parsed.nested as Record<string, string>).ticket).toBe('[REDACTED]');
    expect((parsed.nested as Record<string, string>).protocol).toBe('haxtanx.v2');
  });
});
