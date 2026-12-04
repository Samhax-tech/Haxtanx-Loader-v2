import { describe, expect, it } from 'vitest';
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

  it('bounds concurrent Argon2id operations and rejects excess bursts with 503 AUTH_OVERLOADED (Fix 1)', async () => {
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

    // maxConcurrency (1) + maxQueueSize (1) = 2 admitted; remaining 2 fail fast with 503 AUTH_OVERLOADED
    expect(fulfilled.length).toBe(2);
    expect(rejected.length).toBe(2);
    for (const item of rejected) {
      expect(item.reason).toBeInstanceOf(AuthError);
      const err = item.reason as AuthError;
      expect(err.statusCode).toBe(503);
      expect(err.code).toBe('AUTH_OVERLOADED');
      expect(err.retryAfterSeconds).toBeGreaterThan(0);
    }
    expect(tightHasher.getConcurrencyStats()).toEqual({
      active: 0,
      queued: 0,
      maxConcurrency: 1
    });
  });
});
