import { z } from 'zod';
import type { LoginIdentifierType } from './types.js';

const E164_REGEX = /^\+?[1-9]\d{6,14}$/;
const STRICT_E164_REGEX = /^\+[1-9]\d{6,14}$/;
const SAFE_IDENTIFIER_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9_-]{1,63}$/;
function hasControlCharacters(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
}

export const NAME_MIN_LENGTH = 2;
export const NAME_MAX_LENGTH = 100;
export const USERNAME_MIN_LENGTH = 3;
export const USERNAME_MAX_LENGTH = 32;
export const EMAIL_MAX_LENGTH = 254;
export const PHONE_MAX_INPUT_LENGTH = 32;
export const PASSWORD_MIN_LENGTH = 10;
export const PASSWORD_MAX_LENGTH = 128;

/**
 * Usernames MUST start with an ASCII letter so they can never collide with
 * E.164 phone numbers (leading '+' or digit) and cannot contain '@' (emails).
 * They must end with an alphanumeric character and disallow consecutive punctuation.
 */
const USERNAME_REGEX = /^[a-z][a-z0-9._-]{1,30}[a-z0-9]$/;
const USERNAME_CONSECUTIVE_PUNCT_REGEX = /[._-]{2,}/;

export function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

export function isValidPhoneE164(phone: string): boolean {
  return E164_REGEX.test(phone.trim());
}

export function normalizePhoneDigits(phone: string): string {
  return phone.replace(/\D/g, '');
}

/**
 * Normalizes an international phone number into strict E.164 format (+[1-9]\d{6,14}).
 * Strips common visual separators (spaces, dashes, parentheses, dots) and converts a
 * leading "00" international dial prefix to "+".
 * Rejects local numbers with a single leading "0" (missing country code) or invalid characters.
 */
export function normalizePhoneE164(raw: string): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > PHONE_MAX_INPUT_LENGTH) {
    return null;
  }

  // Only digits, optional leading '+', and common phone formatting separators are permitted
  if (!/^[+\d\s\-().]+$/.test(trimmed)) {
    return null;
  }

  const compact = trimmed.replace(/[\s\-().]/g, '');
  let candidate: string;

  if (compact.startsWith('+')) {
    candidate = compact;
  } else if (compact.startsWith('00')) {
    candidate = `+${compact.slice(2)}`;
  } else if (/^[1-9]/.test(compact)) {
    candidate = `+${compact}`;
  } else {
    // Rejects leading single '0' (ambiguous local number without country code)
    return null;
  }

  return STRICT_E164_REGEX.test(candidate) ? candidate : null;
}

export function isValidIdentifier(identifier: string): boolean {
  return SAFE_IDENTIFIER_REGEX.test(identifier.trim());
}

export function parseCsvList(raw: string): string[] {
  return raw
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

export const paginationQuerySchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  pageSize: z.coerce.number().int().min(1).max(100).default(20)
});

export type PaginationQuery = z.infer<typeof paginationQuerySchema>;

export const safeIdSchema = z
  .string()
  .trim()
  .regex(SAFE_IDENTIFIER_REGEX, 'Identifier must be 2-64 alphanumeric, dash, or underscore characters');

export function normalizeName(name: string): string {
  return name.trim().replace(/\s+/g, ' ');
}

export const fullNameSchema = z
  .string()
  .transform((value) => normalizeName(value))
  .refine(
    (value) => value.length >= NAME_MIN_LENGTH,
    `Full name must be at least ${NAME_MIN_LENGTH} characters long`
  )
  .refine(
    (value) => value.length <= NAME_MAX_LENGTH,
    `Full name must be at most ${NAME_MAX_LENGTH} characters long`
  )
  .refine(
    (value) => !hasControlCharacters(value),
    'Full name contains unsupported control characters'
  );

export function normalizeUsername(username: string): string {
  return username.trim().toLowerCase();
}

export const usernameSchema = z
  .string()
  .transform((value) => normalizeUsername(value))
  .refine(
    (value) => value.length >= USERNAME_MIN_LENGTH && value.length <= USERNAME_MAX_LENGTH,
    `Username must be between ${USERNAME_MIN_LENGTH} and ${USERNAME_MAX_LENGTH} characters`
  )
  .refine(
    (value) => USERNAME_REGEX.test(value) && !USERNAME_CONSECUTIVE_PUNCT_REGEX.test(value),
    'Username must start with a letter, end with a letter or digit, and use only letters, digits, ".", "_", or "-" without consecutive punctuation'
  );

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export const emailSchema = z
  .string()
  .trim()
  .min(3, 'Email address is required')
  .max(EMAIL_MAX_LENGTH, `Email address must be at most ${EMAIL_MAX_LENGTH} characters`)
  .email('Invalid email address')
  .transform((value) => normalizeEmail(value));

export const phoneNumberSchema = z
  .string()
  .trim()
  .min(7, 'Phone number is required')
  .max(PHONE_MAX_INPUT_LENGTH, 'Phone number is too long')
  .transform((value, ctx) => {
    const normalized = normalizePhoneE164(value);
    if (!normalized) {
      ctx.addIssue({
        code: 'custom',
        message: 'Phone number must be a valid international E.164 number (e.g. +923001234567)'
      });
      return z.NEVER;
    }
    return normalized;
  });

export const passwordSchema = z
  .string()
  .min(PASSWORD_MIN_LENGTH, `Password must be at least ${PASSWORD_MIN_LENGTH} characters long`)
  .max(PASSWORD_MAX_LENGTH, `Password must be at most ${PASSWORD_MAX_LENGTH} characters long`)
  .refine((value) => value.trim().length > 0, 'Password cannot be only whitespace');

export interface ParsedLoginIdentifier {
  type: LoginIdentifierType;
  value: string;
}

/**
 * Unambiguously classifies and normalizes a login identifier into email, E.164 phone,
 * or lowercase username. Returns null if the raw string does not match any valid identity format.
 */
export function parseLoginIdentifier(raw: string): ParsedLoginIdentifier | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > EMAIL_MAX_LENGTH) {
    return null;
  }

  // 1. Email: contains '@'
  if (trimmed.includes('@')) {
    const emailResult = emailSchema.safeParse(trimmed);
    return emailResult.success ? { type: 'email', value: emailResult.data } : null;
  }

  // 2. Phone: starts with '+', digit, or '('
  if (/^[+\d(]/.test(trimmed)) {
    const normalizedPhone = normalizePhoneE164(trimmed);
    return normalizedPhone ? { type: 'phone', value: normalizedPhone } : null;
  }

  // 3. Username: starts with ASCII letter
  if (/^[a-zA-Z]/.test(trimmed)) {
    const usernameResult = usernameSchema.safeParse(trimmed);
    return usernameResult.success ? { type: 'username', value: usernameResult.data } : null;
  }

  return null;
}

/**
 * Normalizes any raw login identifier string into a canonical rate-limit bucket value
 * so formatting/case variants of the same email, phone, or username share one bucket.
 */
export function normalizeIdentifierForRateLimit(raw: string): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > EMAIL_MAX_LENGTH) {
    return null;
  }
  const parsed = parseLoginIdentifier(trimmed);
  if (parsed) {
    return `${parsed.type}:${parsed.value}`;
  }
  return `raw:${trimmed.toLowerCase()}`;
}

const DURATION_REGEX = /^(\d+)(s|m|h|d)?$/i;

/**
 * Parses a duration string such as "15m", "14d", "24h", "900s", or "900" into whole seconds.
 */
export function parseDurationToSeconds(raw: string): number {
  const trimmed = raw.trim();
  const match = DURATION_REGEX.exec(trimmed);
  if (!match) {
    throw new Error(`Invalid duration format: "${raw}". Expected e.g. "15m", "24h", "14d", or "900s".`);
  }

  const amount = Number.parseInt(match[1] ?? '', 10);
  const unit = (match[2] ?? 's').toLowerCase();

  if (!Number.isSafeInteger(amount) || amount <= 0) {
    throw new Error(`Duration must be a positive integer: "${raw}"`);
  }

  switch (unit) {
    case 's':
      return amount;
    case 'm':
      return amount * 60;
    case 'h':
      return amount * 3600;
    case 'd':
      return amount * 86400;
    default:
      throw new Error(`Unsupported duration unit in "${raw}"`);
  }
}

export function isValidOrigin(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return false;
    }
    return parsed.origin === raw;
  } catch {
    return false;
  }
}
