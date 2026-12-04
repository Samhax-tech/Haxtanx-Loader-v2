import { describe, expect, it } from 'vitest';
import {
  fullNameSchema,
  isNonEmptyString,
  isValidIdentifier,
  isValidPhoneE164,
  normalizeIdentifierForRateLimit,
  normalizePhoneDigits,
  normalizePhoneE164,
  paginationQuerySchema,
  parseCsvList,
  parseLoginIdentifier,
  phoneNumberSchema,
  safeIdSchema,
  usernameSchema
} from '../validation.js';

describe('@haxtanx/shared validation utilities', () => {
  it('validates non-empty strings accurately', () => {
    expect(isNonEmptyString('haxtanx')).toBe(true);
    expect(isNonEmptyString('   ')).toBe(false);
    expect(isNonEmptyString(null)).toBe(false);
  });

  it('validates and normalizes E.164 phone numbers cleanly', () => {
    expect(isValidPhoneE164('+923001234567')).toBe(true);
    expect(isValidPhoneE164('923001234567')).toBe(true);
    expect(isValidPhoneE164('00123')).toBe(false);
    expect(normalizePhoneDigits('+92 (300) 123-4567')).toBe('923001234567');

    expect(normalizePhoneE164('+92 (300) 123-4567')).toBe('+923001234567');
    expect(normalizePhoneE164('0092 300 1234567')).toBe('+923001234567');
    expect(normalizePhoneE164('923001234567')).toBe('+923001234567');
    // Reject local leading 0 (ambiguous country code), too short, or alphabetic characters
    expect(normalizePhoneE164('03001234567')).toBeNull();
    expect(normalizePhoneE164('+0123456789')).toBeNull();
    expect(normalizePhoneE164('+12345')).toBeNull();
    expect(normalizePhoneE164('+92300abc4567')).toBeNull();
    expect(phoneNumberSchema.parse('+1 (415) 555-2671')).toBe('+14155552671');
    expect(phoneNumberSchema.safeParse('03001234567').success).toBe(false);
  });

  it('validates full names and usernames without identity ambiguity', () => {
    expect(fullNameSchema.parse('  Alice   Khan  ')).toBe('Alice Khan');
    expect(fullNameSchema.safeParse('A').success).toBe(false);
    expect(fullNameSchema.safeParse('A'.repeat(101)).success).toBe(false);
    expect(fullNameSchema.safeParse('Bad\x00Name').success).toBe(false);

    expect(usernameSchema.parse('  Alice_Dev.01 ')).toBe('alice_dev.01');
    // Cannot start with digit or '+' (prevents phone ambiguity) or contain '@' (email ambiguity)
    expect(usernameSchema.safeParse('923001234567').success).toBe(false);
    expect(usernameSchema.safeParse('+alice').success).toBe(false);
    expect(usernameSchema.safeParse('alice@dev').success).toBe(false);
    expect(usernameSchema.safeParse('alice__dev').success).toBe(false);
    expect(usernameSchema.safeParse('alice_').success).toBe(false);
    expect(usernameSchema.safeParse('ab').success).toBe(false);
  });

  it('classifies login identifiers unambiguously across email, phone, and username', () => {
    expect(parseLoginIdentifier('  Alice@Example.COM ')).toEqual({
      type: 'email',
      value: 'alice@example.com'
    });
    expect(parseLoginIdentifier('+92 (300) 123-4567')).toEqual({
      type: 'phone',
      value: '+923001234567'
    });
    expect(parseLoginIdentifier('00923001234567')).toEqual({
      type: 'phone',
      value: '+923001234567'
    });
    expect(parseLoginIdentifier('Alice_Khan')).toEqual({
      type: 'username',
      value: 'alice_khan'
    });
    expect(parseLoginIdentifier('03001234567')).toBeNull();
    expect(parseLoginIdentifier('   ')).toBeNull();

    // Formatting/case variants normalize to the exact same rate-limit key
    expect(normalizeIdentifierForRateLimit('Alice@Example.com')).toBe(
      normalizeIdentifierForRateLimit('alice@example.com')
    );
    expect(normalizeIdentifierForRateLimit('+92 (300) 123-4567')).toBe(
      normalizeIdentifierForRateLimit('00923001234567')
    );
    expect(normalizeIdentifierForRateLimit('Alice_Khan')).toBe(
      normalizeIdentifierForRateLimit('alice_khan')
    );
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
