import { describe, expect, it } from 'vitest';
import { decodeProtectedHeader } from 'jose';
import { TokenService } from '../auth/tokens.js';

const ACCESS_SECRET_V1 = 'K8mN2pQ9rS4tV7wX1yZ5aB3cD6eF0gH2jL4mN8pQ';
const ACCESS_SECRET_V2 = 'R7sT1uV5wX9yZ3aB6cD0eF4gH8jK2mN6pQ1rS5tV';
const HASH_SECRET_V1 = 'Z9yX6wV3uT0sR7qP4oN1mL8kJ5iH2gF9eD6cB3aA';
const HASH_SECRET_V2 = 'M4nB7vC0xZ3lK6jH9gF2dS5aP8oI1uY4tR7eW0qA';

describe('TokenService separate secrets, key rotation, grace AEAD, and dead-code removal (Fixes 3, 5, 9)', () => {
  it('uses distinct cryptographic secrets for JWT signing vs opaque token HMAC and removes unused timingSafeEqualHash', async () => {
    const serviceA = new TokenService({
      accessTokenSecret: ACCESS_SECRET_V1,
      accessTokenKid: 'v1',
      tokenHashSecret: HASH_SECRET_V1,
      accessTokenTtlSeconds: 900
    });

    const serviceB = new TokenService({
      accessTokenSecret: ACCESS_SECRET_V2, // Different JWT secret
      accessTokenKid: 'v2',
      tokenHashSecret: HASH_SECRET_V1, // Same token hash secret
      accessTokenTtlSeconds: 900
    });

    const rawToken = serviceA.generateOpaqueToken();
    // Changing ACCESS_TOKEN_SECRET must NOT invalidate refresh/verification token hashes
    expect(serviceA.hashOpaqueToken(rawToken, 'refresh')).toBe(
      serviceB.hashOpaqueToken(rawToken, 'refresh')
    );
    expect(serviceA.hashOpaqueToken(rawToken, 'email_verification')).toBe(
      serviceB.hashOpaqueToken(rawToken, 'email_verification')
    );
    // Domain separation between refresh and email_verification
    expect(serviceA.hashOpaqueToken(rawToken, 'refresh')).not.toBe(
      serviceA.hashOpaqueToken(rawToken, 'email_verification')
    );

    const jwtV1 = await serviceA.issueAccessToken({
      userId: 'user-1',
      sessionId: 'sess-1',
      roles: ['customer'],
      emailVerified: false
    });
    expect(decodeProtectedHeader(jwtV1).kid).toBe('v1');
    await expect(serviceB.verifyAccessToken(jwtV1)).rejects.toThrow(/Invalid or expired access token/);

    // Fix 9: unused timingSafeEqualHash helper removed
    expect('timingSafeEqualHash' in serviceA).toBe(false);
  });

  it('supports zero-downtime rotation for both JWT access tokens and opaque HMAC hashes', async () => {
    const v1Service = new TokenService({
      accessTokenSecret: ACCESS_SECRET_V1,
      accessTokenKid: 'v1',
      tokenHashSecret: HASH_SECRET_V1,
      accessTokenTtlSeconds: 900
    });

    const v2RotatingService = new TokenService({
      accessTokenSecret: ACCESS_SECRET_V2,
      accessTokenSecretPrevious: ACCESS_SECRET_V1,
      accessTokenKid: 'v2',
      tokenHashSecret: HASH_SECRET_V2,
      tokenHashSecretPrevious: HASH_SECRET_V1,
      accessTokenTtlSeconds: 900
    });

    const jwtV1 = await v1Service.issueAccessToken({
      userId: 'user-1',
      sessionId: 'sess-1',
      roles: ['customer'],
      emailVerified: true
    });
    const verifiedV1 = await v2RotatingService.verifyAccessToken(jwtV1);
    expect(verifiedV1.sub).toBe('user-1');

    const jwtV2 = await v2RotatingService.issueAccessToken({
      userId: 'user-1',
      sessionId: 'sess-2',
      roles: ['customer'],
      emailVerified: true
    });
    expect(decodeProtectedHeader(jwtV2).kid).toBe('v2');
    const verifiedV2 = await v2RotatingService.verifyAccessToken(jwtV2);
    expect(verifiedV2.sid).toBe('sess-2');

    const rawRefresh = v1Service.generateOpaqueToken();
    const v1Hash = v1Service.hashOpaqueToken(rawRefresh, 'refresh');
    const v2Candidates = v2RotatingService.hashOpaqueTokenCandidates(rawRefresh, 'refresh');
    expect(v2Candidates).toHaveLength(2);
    expect(v2Candidates[0]).not.toBe(v1Hash);
    expect(v2Candidates[1]).toBe(v1Hash);
  });

  it('encrypts refresh grace payloads with AES-256-GCM, rejects tampering/wrong AAD, and decrypts across key rotation', () => {
    const v1Service = new TokenService({
      accessTokenSecret: ACCESS_SECRET_V1,
      tokenHashSecret: HASH_SECRET_V1,
      accessTokenTtlSeconds: 900
    });
    const v2Service = new TokenService({
      accessTokenSecret: ACCESS_SECRET_V2,
      tokenHashSecret: HASH_SECRET_V2,
      tokenHashSecretPrevious: HASH_SECRET_V1,
      accessTokenTtlSeconds: 900
    });

    const cipherV1 = v1Service.createRefreshGraceCipher();
    const cipherV2 = v2Service.createRefreshGraceCipher();

    const entry = {
      rawRefreshToken: 'super-secret-successor-refresh-token-value',
      successorSessionId: 'sess-2',
      userId: 'user-1',
      familyId: 'family-abc',
      expiresAtIso: '2026-12-18T00:00:00.000Z'
    };

    const ciphertext = cipherV1.encrypt(entry, 'prev-token-hash-hex');
    expect(ciphertext).not.toContain(entry.rawRefreshToken);

    // Decrypt with rotated key ring succeeds
    expect(cipherV2.decrypt(ciphertext, 'prev-token-hash-hex', 'family-abc')).toEqual(entry);

    // Wrong familyId AAD fails authentication
    expect(cipherV2.decrypt(ciphertext, 'prev-token-hash-hex', 'wrong-family')).toBeNull();

    // Tampered ciphertext fails authentication
    const tampered = `${ciphertext.slice(0, -2)}AA`;
    expect(cipherV2.decrypt(tampered, 'prev-token-hash-hex', 'family-abc')).toBeNull();
  });
});
