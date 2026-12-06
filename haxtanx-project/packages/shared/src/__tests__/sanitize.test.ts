import { describe, expect, it } from 'vitest';
import {
  isSensitiveMetadataKey,
  sanitizeFreeText,
  sanitizeSecurityMetadata
} from '../sanitize.js';

const FAKE_JWT =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTEyMyIsInNpZCI6InNlc3MtMSJ9.abcDEF1234567890_-xyz';

describe('@haxtanx/shared canonical security metadata sanitization (AUD-2B-004)', () => {
  it('strips camelCase, snake_case, kebab-case, and uppercase sensitive keys recursively', () => {
    const sanitized = sanitizeSecurityMetadata({
      actionType: 'admin_review',
      api_key: 'live_api_key',
      private_key: '-----BEGIN PRIVATE KEY-----',
      private_message: 'secret dm',
      message_content: 'hello private whatsapp body',
      auth_state: { keys: 'noise' },
      session_key: 'sess-key-1',
      confirm_password: 'Password123!',
      passwd: 'Password123!',
      'API-KEY': 'header-key',
      WS_TICKET: 'opaque-ws-ticket-value',
      wsTicket: 'opaque-ws-ticket-value',
      ticket: 'opaque-ticket-value',
      noise_key: 'noise-1',
      signed_identity_key: 'sig-1',
      nested: {
        safeCount: 3,
        raw_message: 'hidden',
        chat_body: 'hidden',
        refresh_token: 'hidden'
      }
    });

    expect(sanitized).toEqual({
      actionType: 'admin_review',
      nested: {
        safeCount: 3
      }
    });
  });

  it('recursively sanitizes arrays of objects, nested arrays, Maps, Sets, and Dates', () => {
    const ts = new Date('2026-01-15T12:00:00.000Z');
    const nestedMap = new Map<string, unknown>([
      ['safeKey', 'ok'],
      ['api_key', 'must-strip'],
      ['timestamp', ts]
    ]);
    const nestedSet = new Set<unknown>([
      { ok: true, private_message: 'must-strip' },
      `Bearer secretBearerValue12345`
    ]);

    const sanitized = sanitizeSecurityMetadata({
      items: [
        { id: '1', password_hash: 'argon2id', nested: [{ ok: 'yes', session_key: 'drop' }] },
        ts
      ],
      mapData: nestedMap,
      setData: nestedSet
    });

    expect(sanitized).toEqual({
      items: [{ id: '1', nested: [{ ok: 'yes' }] }, '2026-01-15T12:00:00.000Z'],
      mapData: {
        safeKey: 'ok',
        timestamp: '2026-01-15T12:00:00.000Z'
      },
      setData: [{ ok: true }, 'Bearer [REDACTED]']
    });
  });

  it('redacts Buffer, Uint8Array, and ArrayBuffer as [REDACTED_BINARY] without enumerating bytes', () => {
    const sanitized = sanitizeSecurityMetadata({
      rawBuf: Buffer.from('super-secret-binary-state'),
      typed: new Uint8Array([1, 2, 3, 4]),
      arrayBuf: new ArrayBuffer(16),
      safe: 'kept'
    });

    expect(sanitized).toEqual({
      rawBuf: '[REDACTED_BINARY]',
      typed: '[REDACTED_BINARY]',
      arrayBuf: '[REDACTED_BINARY]',
      safe: 'kept'
    });
  });

  it('guards circular references, preserves non-circular shared objects, and caps recursion depth', () => {
    const cyclic: Record<string, unknown> = { label: 'root' };
    cyclic.self = cyclic;

    const sharedLeaf = { tag: 'reused-safe-leaf' };
    const deep: Record<string, unknown> = { level: 0 };
    let cursor = deep;
    for (let i = 1; i <= 10; i += 1) {
      const next: Record<string, unknown> = { level: i };
      cursor.child = next;
      cursor = next;
    }

    const sanitized = sanitizeSecurityMetadata({
      cyclic,
      first: sharedLeaf,
      second: sharedLeaf,
      deep
    });

    expect(sanitized.cyclic).toEqual({ label: 'root', self: '[CIRCULAR]' });
    expect(sanitized.first).toEqual({ tag: 'reused-safe-leaf' });
    expect(sanitized.second).toEqual({ tag: 'reused-safe-leaf' });

    const serializedDeep = JSON.stringify(sanitized.deep);
    expect(serializedDeep).toContain('[MAX_DEPTH]');
  });

  it('scrubs inline Bearer tokens, 3-part JWTs, and C0/DEL control characters from strings', () => {
    const dirtyReason = `Revoked\r\nby\u0000admin\tusing Bearer superSecretToken12345 and ${FAKE_JWT}\u007F`;
    const cleaned = sanitizeFreeText(dirtyReason);

    expect(cleaned).not.toContain('superSecretToken12345');
    expect(cleaned).not.toContain(FAKE_JWT);
    const hasControlChar = [...cleaned].some((ch) => {
      const code = ch.charCodeAt(0);
      return code < 0x20 || code === 0x7f;
    });
    expect(hasControlChar).toBe(false);
    expect(cleaned).toContain('Bearer [REDACTED]');
    expect(cleaned).toContain('[REDACTED_JWT]');

    const meta = sanitizeSecurityMetadata({
      reason: dirtyReason,
      err: new Error(`Failed with ${FAKE_JWT}`)
    });
    expect(meta.reason).toBe(cleaned);
    expect(meta.err).toEqual({
      name: 'Error',
      message: 'Failed with [REDACTED_JWT]'
    });
  });

  it('redacts Bearer tokens and JWT signatures ending in hyphen or non-word token characters', () => {
    const shortHyphenBearer = 'Bearer abcdefg-';
    const longHyphenBearer = 'Bearer superSecretToken12345-';
    const paddedBase64Bearer = 'Bearer dGVzdFRva2VuMTIz==';
    const shortHyphenJwt =
      'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.1234567-';
    const longHyphenJwt =
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTEyMyIsInNpZCI6InNlc3MtMSJ9.abcDEF1234567890_-';

    expect(sanitizeFreeText(shortHyphenBearer)).toBe('Bearer [REDACTED]');
    expect(sanitizeFreeText(longHyphenBearer)).toBe('Bearer [REDACTED]');
    expect(sanitizeFreeText(paddedBase64Bearer)).toBe('Bearer [REDACTED]');
    expect(sanitizeFreeText(`auth=${shortHyphenBearer}, next=ok`)).toBe(
      'auth=Bearer [REDACTED], next=ok'
    );

    expect(sanitizeFreeText(shortHyphenJwt)).toBe('[REDACTED_JWT]');
    expect(sanitizeFreeText(longHyphenJwt)).toBe('[REDACTED_JWT]');
    expect(sanitizeFreeText(`prefix ${shortHyphenJwt} suffix`)).toBe(
      'prefix [REDACTED_JWT] suffix'
    );

    const sanitizedMeta = sanitizeSecurityMetadata({
      reason: `Rejected ${longHyphenBearer} and ${longHyphenJwt}`,
      nested: {
        note: shortHyphenJwt,
        headerNote: shortHyphenBearer
      }
    });

    expect(sanitizedMeta).toEqual({
      reason: 'Rejected Bearer [REDACTED] and [REDACTED_JWT]',
      nested: {
        note: '[REDACTED_JWT]',
        headerNote: 'Bearer [REDACTED]'
      }
    });
    expect(JSON.stringify(sanitizedMeta)).not.toContain('abcdefg-');
    expect(JSON.stringify(sanitizedMeta)).not.toContain('1234567-');
    expect(JSON.stringify(sanitizedMeta)).not.toContain('abcDEF1234567890_-');
  });

  it('recognizes normalized sensitive keys while preserving safe audit metadata keys', () => {
    expect(isSensitiveMetadataKey('api_key')).toBe(true);
    expect(isSensitiveMetadataKey('ws-ticket')).toBe(true);
    expect(isSensitiveMetadataKey('private_message')).toBe(true);
    expect(isSensitiveMetadataKey('familyId')).toBe(false);
    expect(isSensitiveMetadataKey('assignedRole')).toBe(false);
    expect(isSensitiveMetadataKey('botId')).toBe(false);
  });
});
