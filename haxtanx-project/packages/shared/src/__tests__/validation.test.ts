import { describe, expect, it } from 'vitest';
import {
  isNonEmptyString,
  isValidIdentifier,
  isValidPhoneE164,
  normalizePhoneDigits,
  paginationQuerySchema,
  parseCsvList,
  safeIdSchema
} from '../validation.js';

describe('@haxtanx/shared validation utilities', () => {
  it('validates non-empty strings accurately', () => {
    expect(isNonEmptyString('haxtanx')).toBe(true);
    expect(isNonEmptyString('   ')).toBe(false);
    expect(isNonEmptyString(null)).toBe(false);
  });

  it('validates E.164 phone numbers and normalizes digits', () => {
    expect(isValidPhoneE164('+923001234567')).toBe(true);
    expect(isValidPhoneE164('923001234567')).toBe(true);
    expect(isValidPhoneE164('00123')).toBe(false);
    expect(normalizePhoneDigits('+92 (300) 123-4567')).toBe('923001234567');
  });

  it('validates safe identifiers and rejects path traversal characters', () => {
    expect(isValidIdentifier('session_01-alpha')).toBe(true);
    expect(isValidIdentifier('../etc/passwd')).toBe(false);
    expect(safeIdSchema.safeParse('bot_node_1').success).toBe(true);
    expect(safeIdSchema.safeParse('a').success).toBe(false);
  });

  it('parses CSV lists trimming whitespace and dropping empty entries', () => {
    expect(parseCsvList(' http://localhost:5173, , https://app.example.com ')).toEqual([
      'http://localhost:5173',
      'https://app.example.com'
    ]);
  });

  it('parses and clamps pagination queries', () => {
    expect(paginationQuerySchema.parse({})).toEqual({ page: 1, pageSize: 20 });
    expect(paginationQuerySchema.parse({ page: '3', pageSize: '50' })).toEqual({
      page: 3,
      pageSize: 50
    });
    expect(paginationQuerySchema.safeParse({ page: 0, pageSize: 500 }).success).toBe(false);
  });
});
