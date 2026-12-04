import argon2 from 'argon2';
import { PASSWORD_MAX_LENGTH, PASSWORD_MIN_LENGTH } from '@haxtanx/shared';
import { AuthError, isAuthError } from './errors.js';

export type Argon2HashFn = (
  plain: string,
  options: {
    type: typeof argon2.argon2id;
    memoryCost: number;
    timeCost: number;
    parallelism: number;
  }
) => Promise<string>;

export type Argon2VerifyFn = (hash: string, plain: string) => Promise<boolean>;

export interface Argon2Params {
  memoryCost: number;
  timeCost: number;
  parallelism: number;
  maxConcurrency?: number;
  maxQueueSize?: number;
  hashFn?: Argon2HashFn;
  verifyFn?: Argon2VerifyFn;
}

export interface PasswordHasher {
  hash(plaintext: string): Promise<string>;
  verify(hash: string, plaintext: string): Promise<boolean>;
  verifyDummy(plaintext: string): Promise<void>;
}

/**
 * Argon2id password hasher with bounded concurrency and self-healing dummy hash
 * initialization to protect VM RAM/CPU against burst traffic while maintaining
 * timing equalization for unknown-identifier login/registration attempts.
 */
export class Argon2idPasswordHasher implements PasswordHasher {
  private readonly params: Argon2Params;
  private readonly maxConcurrency: number;
  private readonly maxQueueSize: number;
  private readonly hashFn: Argon2HashFn;
  private readonly verifyFn: Argon2VerifyFn;
  private activeCount = 0;
  private readonly waitQueue: Array<() => void> = [];
  private dummyHash: string | null = null;
  private dummyHashInitPromise: Promise<string> | null = null;

  constructor(params: Argon2Params) {
    this.params = params;
    this.maxConcurrency = Math.max(1, params.maxConcurrency ?? 4);
    this.maxQueueSize = Math.max(0, params.maxQueueSize ?? this.maxConcurrency * 4);
    this.hashFn = params.hashFn ?? ((plain, options) => argon2.hash(plain, options));
    this.verifyFn = params.verifyFn ?? ((hash, plain) => argon2.verify(hash, plain));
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

  /**
   * Initializes the timing-equalizer dummy hash once using a single shared in-flight
   * promise so concurrent callers never spawn redundant dummy hash computations.
   * If initialization fails for any reason, the cached promise is immediately cleared
   * so subsequent requests can retry cleanly instead of sticking on a rejected promise.
   */
  private getOrInitializeDummyHash(): Promise<string> {
    if (this.dummyHash !== null) {
      return Promise.resolve(this.dummyHash);
    }

    if (!this.dummyHashInitPromise) {
      this.dummyHashInitPromise = this.runBounded(() =>
        this.hashFn('dummy-timing-equalizer-password-v2', {
          type: argon2.argon2id,
          memoryCost: this.params.memoryCost,
          timeCost: this.params.timeCost,
          parallelism: this.params.parallelism
        })
      )
        .then((computed) => {
          this.dummyHash = computed;
          this.dummyHashInitPromise = null;
          return computed;
        })
        .catch((error: unknown) => {
          this.dummyHashInitPromise = null;
          throw error;
        });
    }

    return this.dummyHashInitPromise;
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
      this.hashFn(plaintext, {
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
        return await this.verifyFn(hash, plaintext);
      } catch {
        return false;
      }
    });
  }

  /**
   * Executes a real Argon2id verification against a lazily initialized dummy hash
   * to equalize timing when a login/register attempt targets an unknown or duplicate identity.
   * Never leaks internal initialization errors to unauthenticated callers.
   */
  public async verifyDummy(plaintext: string): Promise<void> {
    let dummyHash: string;
    try {
      dummyHash = await this.getOrInitializeDummyHash();
    } catch (error) {
      if (isAuthError(error)) {
        throw error;
      }
      throw new AuthError(
        503,
        'AUTH_TEMPORARILY_UNAVAILABLE',
        'Authentication service is temporarily unavailable. Please try again shortly.',
        5
      );
    }

    const boundedInput =
      typeof plaintext === 'string' ? plaintext.slice(0, PASSWORD_MAX_LENGTH) : 'invalid';
    await this.runBounded(async () => {
      try {
        await this.verifyFn(dummyHash, boundedInput);
      } catch {
        // Ignore internal dummy verification errors safely without leaking details
      }
    });
  }
}
