import { z } from 'zod';

const E164_REGEX = /^\+?[1-9]\d{6,14}$/;
const SAFE_IDENTIFIER_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9_-]{1,63}$/;

export function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

export function isValidPhoneE164(phone: string): boolean {
  return E164_REGEX.test(phone.trim());
}

export function normalizePhoneDigits(phone: string): string {
  return phone.replace(/\D/g, '');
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

export const EMAIL_MAX_LENGTH = 254;
export const PASSWORD_MIN_LENGTH = 10;
export const PASSWORD_MAX_LENGTH = 128;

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

export const passwordSchema = z
  .string()
  .min(PASSWORD_MIN_LENGTH, `Password must be at least ${PASSWORD_MIN_LENGTH} characters long`)
  .max(PASSWORD_MAX_LENGTH, `Password must be at most ${PASSWORD_MAX_LENGTH} characters long`)
  .refine((value) => value.trim().length > 0, 'Password cannot be only whitespace');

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

