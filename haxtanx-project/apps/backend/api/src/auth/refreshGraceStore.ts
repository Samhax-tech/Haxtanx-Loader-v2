import crypto from 'node:crypto';
import type { Logger } from '@haxtanx/logger';
import type { RedisClient } from '@haxtanx/queue';

export interface RefreshGraceEntry {
  rawRefreshToken: string;
  successorSessionId: string;
  userId: string;
  familyId: string;
  expiresAtIso: string;
}

export interface RefreshGraceStore {
  set(previousTokenHash: string, entry: RefreshGraceEntry, ttlSeconds: number): Promise<void>;
  get(previousTokenHash: string, expectedFamilyId: string): Promise<RefreshGraceEntry | null>;
  delete(previousTokenHash: string): Promise<void>;
}

export interface RefreshGraceCipher {
  encrypt(entry: RefreshGraceEntry, previousTokenHash: string): string;
  decrypt(
    ciphertext: string,
    previousTokenHash: string,
    expectedFamilyId: string
  ): RefreshGraceEntry | null;
}

const CIPHER_PREFIX = 'v1';

/**
 * Authenticated AES-256-GCM encryption for the short-lived multi-subdomain
 * concurrent refresh grace cache. Never stores raw refresh tokens in plaintext
 * in Redis or memory, and binds AAD to (previousTokenHash, familyId).
 */
export class AesGcmRefreshGraceCipher implements RefreshGraceCipher {
  private readonly primaryKey: Buffer;
  private readonly previousKey?: Buffer;

  constructor(options: { primaryKey: Buffer; previousKey?: Buffer }) {
    this.primaryKey = options.primaryKey;
    this.previousKey = options.previousKey;
  }

  public encrypt(entry: RefreshGraceEntry, previousTokenHash: string): string {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.primaryKey, iv);
    const aad = Buffer.from(`${previousTokenHash}:${entry.familyId}`, 'utf8');
    cipher.setAAD(aad);

    const plaintext = Buffer.from(JSON.stringify(entry), 'utf8');
    const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const authTag = cipher.getAuthTag();

    return [
      CIPHER_PREFIX,
      iv.toString('base64url'),
      authTag.toString('base64url'),
      encrypted.toString('base64url')
    ].join(':');
  }

  private decryptWithKey(
    key: Buffer,
    iv: Buffer,
    authTag: Buffer,
    encrypted: Buffer,
    aad: Buffer
  ): RefreshGraceEntry | null {
    try {
      const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
      decipher.setAAD(aad);
      decipher.setAuthTag(authTag);
      const decrypted = Buffer.concat([decipher.update(encrypted), decipher.final()]);
      const parsed = JSON.parse(decrypted.toString('utf8')) as Partial<RefreshGraceEntry>;
      if (
        typeof parsed.rawRefreshToken !== 'string' ||
        typeof parsed.successorSessionId !== 'string' ||
        typeof parsed.userId !== 'string' ||
        typeof parsed.familyId !== 'string' ||
        typeof parsed.expiresAtIso !== 'string'
      ) {
        return null;
      }
      return parsed as RefreshGraceEntry;
    } catch {
      return null;
    }
  }

  public decrypt(
    ciphertext: string,
    previousTokenHash: string,
    expectedFamilyId: string
  ): RefreshGraceEntry | null {
    const parts = ciphertext.split(':');
    if (parts.length !== 4 || parts[0] !== CIPHER_PREFIX) {
      return null;
    }

    const iv = Buffer.from(parts[1] ?? '', 'base64url');
    const authTag = Buffer.from(parts[2] ?? '', 'base64url');
    const encrypted = Buffer.from(parts[3] ?? '', 'base64url');
    if (iv.length !== 12 || authTag.length !== 16 || encrypted.length === 0) {
      return null;
    }

    const aad = Buffer.from(`${previousTokenHash}:${expectedFamilyId}`, 'utf8');
    const primaryAttempt = this.decryptWithKey(this.primaryKey, iv, authTag, encrypted, aad);
    if (primaryAttempt) {
      return primaryAttempt;
    }

    if (this.previousKey) {
      return this.decryptWithKey(this.previousKey, iv, authTag, encrypted, aad);
    }

    return null;
  }
}

export class RedisRefreshGraceStore implements RefreshGraceStore {
  private readonly redis: RedisClient;
  private readonly cipher: RefreshGraceCipher;
  private readonly logger: Logger;
  private readonly keyPrefix: string;

  constructor(options: {
    redis: RedisClient;
    cipher: RefreshGraceCipher;
    logger: Logger;
    keyPrefix?: string;
  }) {
    this.redis = options.redis;
    this.cipher = options.cipher;
    this.logger = options.logger;
    this.keyPrefix = options.keyPrefix ?? 'haxtanx:auth:refresh_grace:';
  }

  private async ensureConnected(): Promise<void> {
    if (this.redis.status === 'wait') {
      await this.redis.connect();
    }
  }

  public async set(
    previousTokenHash: string,
    entry: RefreshGraceEntry,
    ttlSeconds: number
  ): Promise<void> {
    if (ttlSeconds <= 0) return;
    try {
      await this.ensureConnected();
      const ciphertext = this.cipher.encrypt(entry, previousTokenHash);
      await this.redis.set(
        `${this.keyPrefix}${previousTokenHash}`,
        ciphertext,
        'EX',
        Math.max(1, Math.floor(ttlSeconds))
      );
    } catch (error) {
      this.logger.warn(
        { err: error instanceof Error ? error.message : 'Unknown Redis error' },
        'Failed to store encrypted refresh grace entry in Redis'
      );
    }
  }

  public async get(
    previousTokenHash: string,
    expectedFamilyId: string
  ): Promise<RefreshGraceEntry | null> {
    try {
      await this.ensureConnected();
      const ciphertext = await this.redis.get(`${this.keyPrefix}${previousTokenHash}`);
      if (!ciphertext) return null;
      return this.cipher.decrypt(ciphertext, previousTokenHash, expectedFamilyId);
    } catch (error) {
      this.logger.warn(
        { err: error instanceof Error ? error.message : 'Unknown Redis error' },
        'Failed to read encrypted refresh grace entry from Redis'
      );
      return null;
    }
  }

  public async delete(previousTokenHash: string): Promise<void> {
    try {
      await this.ensureConnected();
      await this.redis.del(`${this.keyPrefix}${previousTokenHash}`);
    } catch {
      // Best-effort cleanup
    }
  }
}

/**
 * In-memory encrypted refresh grace store for unit testing without live Redis.
 * Uses the exact same AES-256-GCM cipher and strict TTL expiry as RedisRefreshGraceStore.
 */
export class InMemoryRefreshGraceStore implements RefreshGraceStore {
  private readonly cipher: RefreshGraceCipher;
  private readonly now: () => Date;
  private readonly entries = new Map<string, { ciphertext: string; expiresAtMs: number }>();

  constructor(options: { cipher: RefreshGraceCipher; now?: () => Date }) {
    this.cipher = options.cipher;
    this.now = options.now ?? (() => new Date());
  }

  public getRawCiphertextForTesting(previousTokenHash: string): string | undefined {
    return this.entries.get(previousTokenHash)?.ciphertext;
  }

  public async set(
    previousTokenHash: string,
    entry: RefreshGraceEntry,
    ttlSeconds: number
  ): Promise<void> {
    if (ttlSeconds <= 0) return;
    const ciphertext = this.cipher.encrypt(entry, previousTokenHash);
    this.entries.set(previousTokenHash, {
      ciphertext,
      expiresAtMs: this.now().getTime() + ttlSeconds * 1000
    });
  }

  public async get(
    previousTokenHash: string,
    expectedFamilyId: string
  ): Promise<RefreshGraceEntry | null> {
    const record = this.entries.get(previousTokenHash);
    if (!record) return null;
    if (record.expiresAtMs <= this.now().getTime()) {
      this.entries.delete(previousTokenHash);
      return null;
    }
    return this.cipher.decrypt(record.ciphertext, previousTokenHash, expectedFamilyId);
  }

  public async delete(previousTokenHash: string): Promise<void> {
    this.entries.delete(previousTokenHash);
  }
}
