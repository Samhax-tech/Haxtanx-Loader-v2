const NORMALIZED_SENSITIVE_KEY_REGEX =
  /(password|passwd|pwd|passphrase|secret|token|cookie|authorization|authheader|authstate|credential|creds|hash|jwt|privatekey|apikey|sessionkey|noisekey|signedidentitykey|messagecontent|privatemessage|rawmessage|chatbody|wsticket|ticket)/i;

const FORBIDDEN_OBJECT_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const BEARER_INLINE_REGEX = /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}(?=$|[^A-Za-z0-9._~+/=-])/gi;
const JWT_INLINE_REGEX =
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?=$|[^A-Za-z0-9_-])/g;
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS_REGEX = /[\u0000-\u001F\u007F]+/g;

export const DEFAULT_SANITIZE_MAX_DEPTH = 8;

export interface SanitizeSecurityMetadataOptions {
  maxDepth?: number;
}

/**
 * Normalizes a metadata key by stripping separators (spaces, underscores, hyphens)
 * so camelCase, snake_case, kebab-case, and uppercase variants are matched identically.
 */
export function isSensitiveMetadataKey(key: string): boolean {
  const normalized = key.replace(/[\s_-]+/g, '');
  return NORMALIZED_SENSITIVE_KEY_REGEX.test(normalized);
}

function isBinaryValue(value: unknown): boolean {
  if (ArrayBuffer.isView(value)) return true;
  if (value instanceof ArrayBuffer) return true;
  if (typeof SharedArrayBuffer !== 'undefined' && value instanceof SharedArrayBuffer) {
    return true;
  }
  return false;
}

/**
 * Strips C0/DEL control characters and scrubs inline Bearer tokens or 3-part JWTs
 * from free-text strings (e.g., audit reasons, error diagnostics, metadata strings).
 */
export function sanitizeFreeText(value: string, maxLength?: number): string {
  const cleaned = value
    .replace(CONTROL_CHARS_REGEX, ' ')
    .replace(BEARER_INLINE_REGEX, 'Bearer [REDACTED]')
    .replace(JWT_INLINE_REGEX, '[REDACTED_JWT]')
    .trim();

  if (maxLength !== undefined && maxLength >= 0 && cleaned.length > maxLength) {
    return cleaned.slice(0, maxLength);
  }
  return cleaned;
}

function sanitizeValue(
  value: unknown,
  depth: number,
  maxDepth: number,
  ancestors: Set<object>
): unknown {
  if (value === null || value === undefined) {
    return value;
  }

  if (typeof value === 'string') {
    return sanitizeFreeText(value);
  }

  if (typeof value === 'number' || typeof value === 'boolean') {
    return value;
  }

  if (typeof value === 'bigint') {
    return value.toString();
  }

  if (typeof value === 'symbol' || typeof value === 'function') {
    return undefined;
  }

  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? null : value.toISOString();
  }

  if (isBinaryValue(value)) {
    return '[REDACTED_BINARY]';
  }

  if (typeof value === 'object') {
    if (ancestors.has(value)) {
      return '[CIRCULAR]';
    }

    if (depth >= maxDepth) {
      return '[MAX_DEPTH]';
    }

    ancestors.add(value);
    try {
      if (Array.isArray(value)) {
        return value.map((item) => sanitizeValue(item, depth + 1, maxDepth, ancestors));
      }

      if (value instanceof Set) {
        return Array.from(value, (item) => sanitizeValue(item, depth + 1, maxDepth, ancestors));
      }

      if (value instanceof Map) {
        const mapped: Record<string, unknown> = {};
        for (const [rawKey, entryVal] of value.entries()) {
          const key = String(rawKey);
          if (FORBIDDEN_OBJECT_KEYS.has(key) || isSensitiveMetadataKey(key)) {
            continue;
          }
          const sanitized = sanitizeValue(entryVal, depth + 1, maxDepth, ancestors);
          if (sanitized !== undefined) {
            mapped[key] = sanitized;
          }
        }
        return mapped;
      }

      if (value instanceof Error) {
        return {
          name: sanitizeFreeText(value.name),
          message: sanitizeFreeText(value.message)
        };
      }

      if (value instanceof RegExp) {
        return value.toString();
      }

      const result: Record<string, unknown> = {};
      for (const [key, entryVal] of Object.entries(value as Record<string, unknown>)) {
        if (FORBIDDEN_OBJECT_KEYS.has(key) || isSensitiveMetadataKey(key)) {
          continue;
        }
        const sanitized = sanitizeValue(entryVal, depth + 1, maxDepth, ancestors);
        if (sanitized !== undefined) {
          result[key] = sanitized;
        }
      }
      return result;
    } finally {
      ancestors.delete(value);
    }
  }

  return undefined;
}

/**
 * Canonical recursive metadata sanitizer used across authentication, RBAC,
 * audit_logs persistence, and WebSocket payloads.
 *
 * Guarantees:
 * - Strips camelCase, snake_case, kebab-case, and uppercase sensitive keys.
 * - Recursively sanitizes plain objects, arrays (including nested arrays), Maps, and Sets.
 * - Redacts Buffer / TypedArray / ArrayBuffer values as '[REDACTED_BINARY]'.
 * - Prevents stack overflow via cycle detection ('[CIRCULAR]') and bounded depth ('[MAX_DEPTH]').
 * - Scrubs inline Bearer tokens, 3-part JWTs, and C0/DEL control characters from strings.
 */
export function sanitizeSecurityMetadata(
  input: Record<string, unknown> | undefined,
  options?: SanitizeSecurityMetadataOptions
): Record<string, unknown> {
  if (!input || typeof input !== 'object' || Array.isArray(input) || isBinaryValue(input)) {
    return {};
  }

  const maxDepth = Math.max(1, options?.maxDepth ?? DEFAULT_SANITIZE_MAX_DEPTH);
  const ancestors = new Set<object>();
  const sanitized = sanitizeValue(input, 0, maxDepth, ancestors);

  if (sanitized && typeof sanitized === 'object' && !Array.isArray(sanitized)) {
    return sanitized as Record<string, unknown>;
  }
  return {};
}
