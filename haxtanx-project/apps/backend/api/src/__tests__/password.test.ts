import { describe, expect, it, vi } from 'vitest';
import { AuthError } from '../auth/errors.js';
import { Argon2idPasswordHasher } from '../auth/password.js';

const testHasher = new Argon2idPasswordHasher({
  memoryCost: 4096,
  timeCost: 2,
  parallelism: 1,
  maxConcurrency: 2,
  maxQueueSize: 4
});

describe('Argon2idPasswordHasher (unit)', () => {
  it('hashes passwords with Argon2id, unique salts, and verifies valid passwords', async () => {
    const hash1 = await testHasher.hash('CorrectHorseBattery99!');
    const hash2 = await testHasher.hash('CorrectHorseBattery99!');

    expect(hash1.startsWith('$argon2id$')).toBe(true);
    expect(hash2.startsWith('$argon2id$')).toBe(true);
    expect(hash1).not.toBe(hash2);

    await expect(testHasher.verify(hash1, 'CorrectHorseBattery99!')).resolves.toBe(true);
    await expect(testHasher.verify(hash2, 'CorrectHorseBattery99!')).resolves.toBe(true);
  });

  it('rejects incorrect passwords and non-Argon2id hash formats', async () => {
    const hash = await testHasher.hash('StrongPassphrase!2026');

    await expect(testHasher.verify(hash, 'WrongPassphrase!2026')).resolves.toBe(false);
    await expect(testHasher.verify(hash, '')).resolves.toBe(false);
    await expect(
      testHasher.verify(
        'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        'StrongPassphrase!2026'
      )
    ).resolves.toBe(false);
  });

  it('enforces minimum and maximum password lengths', async () => {
    await expect(testHasher.hash('short123')).rejects.toThrow(/between 10 and 128/);
    await expect(testHasher.hash('a'.repeat(129))).rejects.toThrow(/between 10 and 128/);
    await expect(testHasher.hash('            ')).rejects.toThrow(/between 10 and 128/);
  });

  it('initializes dummy hash once and caches it for subsequent verifyDummy calls', async () => {
    const hashSpy = vi.fn(async () => '$argon2id$v=19$m=4096,t=2,p=1$c2FsdA$aGFzaA');
    const verifySpy = vi.fn(async () => false);

    const hasher = new Argon2idPasswordHasher({
      memoryCost: 4096,
      timeCost: 2,
      parallelism: 1,
      hashFn: hashSpy,
      verifyFn: verifySpy
    });

    await hasher.verifyDummy('attempt-1');
    await hasher.verifyDummy('attempt-2');
    await hasher.verifyDummy('attempt-3');

    expect(hashSpy).toHaveBeenCalledTimes(1);
    expect(verifySpy).toHaveBeenCalledTimes(3);
  });

  it('resets dummyHashInitPromise on initial failure without leaking internal error details and retries cleanly on next request', async () => {
    let attempts = 0;
    const hashSpy = vi.fn(async () => {
      attempts += 1;
      if (attempts === 1) {
        throw new Error('NATIVE_ARGON2_MEMORY_ALLOC_FAILED_INTERNAL_DETAIL');
      }
      return '$argon2id$v=19$m=4096,t=2,p=1$c2FsdA$aGFzaA';
    });
    const verifySpy = vi.fn(async () => false);

    const hasher = new Argon2idPasswordHasher({
      memoryCost: 4096,
      timeCost: 2,
      parallelism: 1,
      hashFn: hashSpy,
      verifyFn: verifySpy
    });

    // First attempt fails safely without exposing internal error string
    let caughtError: unknown = null;
    try {
      await hasher.verifyDummy('first-attempt');
    } catch (error) {
      caughtError = error;
    }

    expect(caughtError).toBeInstanceOf(AuthError);
    const authErr = caughtError as AuthError;
    expect(authErr.statusCode).toBe(503);
    expect(authErr.code).toBe('AUTH_TEMPORARILY_UNAVAILABLE');
    expect(authErr.message).not.toContain('NATIVE_ARGON2_MEMORY_ALLOC_FAILED_INTERNAL_DETAIL');
    expect(verifySpy).toHaveBeenCalledTimes(0);

    // Second attempt retries initialization cleanly and succeeds, then caches for third call
    await expect(hasher.verifyDummy('second-attempt')).resolves.toBeUndefined();
    await expect(hasher.verifyDummy('third-attempt')).resolves.toBeUndefined();
    expect(hashSpy).toHaveBeenCalledTimes(2);
    expect(verifySpy).toHaveBeenCalledTimes(2);
  });

  it('shares a single dummy hash initialization across concurrent requests without spawning duplicates', async () => {
    let releaseInit!: () => void;
    const initGate = new Promise<void>((resolve) => {
      releaseInit = resolve;
    });

    const hashSpy = vi.fn(async () => {
      await initGate;
      return '$argon2id$v=19$m=4096,t=2,p=1$c2FsdA$aGFzaA';
    });
    const verifySpy = vi.fn(async () => false);

    const hasher = new Argon2idPasswordHasher({
      memoryCost: 4096,
      timeCost: 2,
      parallelism: 1,
      maxConcurrency: 2,
      maxQueueSize: 10,
      hashFn: hashSpy,
      verifyFn: verifySpy
    });

    const p1 = hasher.verifyDummy('concurrent-1');
    const p2 = hasher.verifyDummy('concurrent-2');
    const p3 = hasher.verifyDummy('concurrent-3');
    const p4 = hasher.verifyDummy('concurrent-4');

    releaseInit();
    await Promise.all([p1, p2, p3, p4]);

    // Only ONE dummy hash creation ran even though 4 concurrent callers requested it simultaneously
    expect(hashSpy).toHaveBeenCalledTimes(1);
    expect(verifySpy).toHaveBeenCalledTimes(4);
    expect(hasher.getConcurrencyStats()).toEqual({ active: 0, queued: 0, maxConcurrency: 2 });
  });

  it('bounds concurrent Argon2id operations, enforces queue limits, and recovers if dummy init was rejected by overload', async () => {
    const tightHasher = new Argon2idPasswordHasher({
      memoryCost: 16384,
      timeCost: 3,
      parallelism: 1,
      maxConcurrency: 1,
      maxQueueSize: 1
    });

    const results = await Promise.allSettled([
      tightHasher.hash('BurstPassword#1001'),
      tightHasher.hash('BurstPassword#1002'),
      tightHasher.hash('BurstPassword#1003'),
      tightHasher.hash('BurstPassword#1004')
    ]);

    const fulfilled = results.filter((r) => r.status === 'fulfilled');
    const rejected = results.filter((r) => r.status === 'rejected');

    expect(fulfilled.length).toBe(2);
    expect(rejected.length).toBe(2);
    for (const item of rejected) {
      expect(item.reason).toBeInstanceOf(AuthError);
      const err = item.reason as AuthError;
      expect(err.statusCode).toBe(503);
      expect(err.code).toBe('AUTH_OVERLOADED');
      expect(err.retryAfterSeconds).toBeGreaterThan(0);
    }

    // Also verify dummy init failing under overload resets properly and succeeds once slots free up
    let releaseBusy!: () => void;
    const busyGate = new Promise<void>((resolve) => {
      releaseBusy = resolve;
    });
    let firstCall = true;
    const overloadHasher = new Argon2idPasswordHasher({
      memoryCost: 4096,
      timeCost: 2,
      parallelism: 1,
      maxConcurrency: 1,
      maxQueueSize: 0,
      hashFn: async () => {
        if (firstCall) {
          firstCall = false;
          await busyGate;
        }
        return '$argon2id$v=19$m=4096,t=2,p=1$c2FsdA$aGFzaA';
      },
      verifyFn: async () => false
    });

    const occupyingHash = overloadHasher.hash('OccupiesOnlySlot#2026');
    await expect(overloadHasher.verifyDummy('blocked-during-saturation')).rejects.toMatchObject({
      statusCode: 503,
      code: 'AUTH_OVERLOADED'
    });

    releaseBusy();
    await occupyingHash;

    // After saturation clears, dummy init succeeds cleanly!
    await expect(overloadHasher.verifyDummy('succeeds-after-recovery')).resolves.toBeUndefined();
    expect(overloadHasher.getConcurrencyStats()).toEqual({
      active: 0,
      queued: 0,
      maxConcurrency: 1
    });
  });
});
