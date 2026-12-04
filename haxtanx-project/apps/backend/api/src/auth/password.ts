import argon2 from 'argon2';
import { PASSWORD_MAX_LENGTH, PASSWORD_MIN_LENGTH } from '@haxtanx/shared';
import { AuthError } from './errors.js';

export interface Argon2Params {
  memoryCost: number;
  timeCost: number;
  parallelism: number;
  maxConcurrency?: number;
  maxQueueSize?: number;
}

export interface PasswordHasher {
  hash(plaintext: string): Promise<string>;
  verify(hash: string, plaintext: string): Promise<boolean>;
  verifyDummy(plaintext: string): Promise<void>;
}

/**
 * Argon2id password hasher with bounded concurrency to protect VM RAM/CPU
 * against credential-stuffing or registration bursts (each Argon2id op uses
 * `memoryCost` KiB, e.g. 64 MiB).
 */
export class Argon2idPasswordHasher implements PasswordHasher {
  private readonly params: Argon2Params;
  private readonly maxConcurrency: number;
  private readonly maxQueueSize: number;
  private activeCount = 0;
  private readonly waitQueue: Array<() => void> = [];
  private dummyHashPromise: Promise<string> | null = null;

  constructor(params: Argon2Params) {
    this.params = params;
    this.maxConcurrency = Math.max(1, params.maxConcurrency ?? 4);
    this.maxQueueSize = Math.max(0, params.maxQueueSize ?? this.maxConcurrency * 4);
  }

  public getConcurrencyStats(): { active: number; queued: number; maxConcurrency: number } {
    return {
      active: this.activeCount,
      queued: this.waitQueue.length,
      maxConcurrency: this.maxConcurrency
    };
  }

  private async runBounded<T>(operation: () => Promise<T>): Promise<T> {
    if (this.activeCount >= this.maxConcurrency) {
      if (this.waitQueue.length >= this.maxQueueSize) {
        throw new AuthError(
          503,
          'AUTH_OVERLOADED',
          'Authentication service is temporarily busy. Please try again shortly.',
          5
        );
      }

      await new Promise<void>((resolve) => {
        this.waitQueue.push(resolve);
      });
    }

    this.activeCount += 1;
    try {
      return await operation();
    } finally {
      this.activeCount -= 1;
      const next = this.waitQueue.shift();
      if (next) {
        next();
      }
    }
  }

  public async hash(plaintext: string): Promise<string> {
    if (
      typeof plaintext !== 'string' ||
      plaintext.length < PASSWORD_MIN_LENGTH ||
      plaintext.length > PASSWORD_MAX_LENGTH ||
      plaintext.trim().length === 0
    ) {
      throw new AuthError(
        400,
        'INVALID_PASSWORD',
        `Password must be between ${PASSWORD_MIN_LENGTH} and ${PASSWORD_MAX_LENGTH} characters`
      );
    }

    return this.runBounded(() =>
      argon2.hash(plaintext, {
        type: argon2.argon2id,
        memoryCost: this.params.memoryCost,
        timeCost: this.params.timeCost,
        parallelism: this.params.parallelism
      })
    );
  }

  public async verify(hash: string, plaintext: string): Promise<boolean> {
    if (
      typeof hash !== 'string' ||
      !hash.startsWith('$argon2id$') ||
      typeof plaintext !== 'string' ||
      plaintext.length === 0 ||
      plaintext.length > PASSWORD_MAX_LENGTH
    ) {
      return false;
    }

    return this.runBounded(async () => {
      try {
        return await argon2.verify(hash, plaintext);
      } catch {
        return false;
      }
    });
  }

  /**
   * Executes a real Argon2id verification against a precomputed dummy hash
   * to equalize timing when a login/register attempt targets a nonexistent/duplicate email.
   */
  public async verifyDummy(plaintext: string): Promise<void> {
    if (!this.dummyHashPromise) {
      this.dummyHashPromise = this.runBounded(() =>
        argon2.hash('dummy-timing-equalizer-password-v2', {
          type: argon2.argon2id,
          memoryCost: this.params.memoryCost,
          timeCost: this.params.timeCost,
          parallelism: this.params.parallelism
        })
      );
    }
    const dummyHash = await this.dummyHashPromise;
    const boundedInput =
      typeof plaintext === 'string' ? plaintext.slice(0, PASSWORD_MAX_LENGTH) : 'invalid';
    await this.runBounded(async () => {
      try {
        await argon2.verify(dummyHash, boundedInput);
      } catch {
        // Ignore dummy verification errors
      }
    });
  }
}
