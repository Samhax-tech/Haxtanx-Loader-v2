import crypto from 'node:crypto';
import { SignJWT, jwtVerify } from 'jose';
import { AuthError } from './errors.js';
import { AesGcmRefreshGraceCipher, type RefreshGraceCipher } from './refreshGraceStore.js';

const JWT_ISSUER = 'haxtanx-api';
const JWT_AUDIENCE = 'haxtanx-clients';
const JWT_ALG = 'HS256';
const TOKEN_HKDF_SALT = 'haxtanx-v2-token-salt';

export interface AccessTokenClaims {
  sub: string;
  sid: string;
  roles: string[];
  emailVerified: boolean;
  jti: string;
  iat: number;
  exp: number;
}

export interface IssueAccessTokenInput {
  userId: string;
  sessionId: string;
  roles: string[];
  emailVerified: boolean;
}

export type OpaqueTokenPurpose = 'refresh' | 'email_verification';

export interface TokenServiceOptions {
  accessTokenSecret: string;
  accessTokenSecretPrevious?: string;
  accessTokenKid?: string;
  tokenHashSecret: string;
  tokenHashSecretPrevious?: string;
  accessTokenTtlSeconds: number;
}

function deriveKey(secret: string, info: string): Buffer {
  return Buffer.from(crypto.hkdfSync('sha256', secret, TOKEN_HKDF_SALT, info, 32));
}

export class TokenService {
  private readonly jwtSecretKey: Uint8Array;
  private readonly previousJwtSecretKey?: Uint8Array;
  private readonly accessTokenKid: string;
  private readonly accessTokenTtlSeconds: number;
  private readonly refreshHashKey: Buffer;
  private readonly previousRefreshHashKey?: Buffer;
  private readonly verificationHashKey: Buffer;
  private readonly previousVerificationHashKey?: Buffer;
  private readonly graceEncryptionKey: Buffer;
  private readonly previousGraceEncryptionKey?: Buffer;

  constructor(options: TokenServiceOptions) {
    this.jwtSecretKey = new TextEncoder().encode(options.accessTokenSecret);
    this.previousJwtSecretKey = options.accessTokenSecretPrevious
      ? new TextEncoder().encode(options.accessTokenSecretPrevious)
      : undefined;
    this.accessTokenKid = options.accessTokenKid ?? 'v1';
    this.accessTokenTtlSeconds = options.accessTokenTtlSeconds;

    // Separate cryptographic key hierarchy derived strictly from TOKEN_HASH_SECRET
    // (never ACCESS_TOKEN_SECRET) with domain-separated HKDF-SHA-256 info strings.
    this.refreshHashKey = deriveKey(options.tokenHashSecret, 'refresh-token-hmac');
    this.verificationHashKey = deriveKey(options.tokenHashSecret, 'email-verification-hmac');
    this.graceEncryptionKey = deriveKey(options.tokenHashSecret, 'refresh-grace-cache-aead');

    if (options.tokenHashSecretPrevious) {
      this.previousRefreshHashKey = deriveKey(
        options.tokenHashSecretPrevious,
        'refresh-token-hmac'
      );
      this.previousVerificationHashKey = deriveKey(
        options.tokenHashSecretPrevious,
        'email-verification-hmac'
      );
      this.previousGraceEncryptionKey = deriveKey(
        options.tokenHashSecretPrevious,
        'refresh-grace-cache-aead'
      );
    }
  }

  public getAccessTokenTtlSeconds(): number {
    return this.accessTokenTtlSeconds;
  }

  public createRefreshGraceCipher(): RefreshGraceCipher {
    return new AesGcmRefreshGraceCipher({
      primaryKey: this.graceEncryptionKey,
      previousKey: this.previousGraceEncryptionKey
    });
  }

  public async issueAccessToken(input: IssueAccessTokenInput): Promise<string> {
    return new SignJWT({
      sid: input.sessionId,
      roles: input.roles,
      emailVerified: input.emailVerified
    })
      .setProtectedHeader({ alg: JWT_ALG, typ: 'JWT', kid: this.accessTokenKid })
      .setIssuer(JWT_ISSUER)
      .setAudience(JWT_AUDIENCE)
      .setSubject(input.userId)
      .setJti(crypto.randomUUID())
      .setIssuedAt()
      .setExpirationTime(`${this.accessTokenTtlSeconds}s`)
      .sign(this.jwtSecretKey);
  }

  private async verifyWithKey(token: string, key: Uint8Array): Promise<AccessTokenClaims> {
    const { payload } = await jwtVerify(token, key, {
      algorithms: [JWT_ALG],
      issuer: JWT_ISSUER,
      audience: JWT_AUDIENCE
    });

    const sub = payload.sub;
    const sid = payload.sid;
    const roles = payload.roles;
    const emailVerified = payload.emailVerified;
    const jti = payload.jti;
    const iat = payload.iat;
    const exp = payload.exp;

    if (
      typeof sub !== 'string' ||
      typeof sid !== 'string' ||
      !Array.isArray(roles) ||
      !roles.every((r) => typeof r === 'string') ||
      typeof emailVerified !== 'boolean' ||
      typeof jti !== 'string' ||
      typeof iat !== 'number' ||
      typeof exp !== 'number'
    ) {
      throw new AuthError(401, 'INVALID_ACCESS_TOKEN', 'Invalid access token');
    }

    return { sub, sid, roles, emailVerified, jti, iat, exp };
  }

  public async verifyAccessToken(token: string): Promise<AccessTokenClaims> {
    try {
      return await this.verifyWithKey(token, this.jwtSecretKey);
    } catch (primaryError) {
      if (primaryError instanceof AuthError) {
        throw primaryError;
      }

      if (this.previousJwtSecretKey) {
        try {
          return await this.verifyWithKey(token, this.previousJwtSecretKey);
        } catch (fallbackError) {
          if (fallbackError instanceof AuthError) {
            throw fallbackError;
          }
        }
      }

      throw new AuthError(401, 'INVALID_ACCESS_TOKEN', 'Invalid or expired access token');
    }
  }

  public generateOpaqueToken(): string {
    return crypto.randomBytes(32).toString('base64url');
  }

  /**
   * Computes a keyed HMAC-SHA-256 digest of a 256-bit CSPRNG opaque token using
   * the active TOKEN_HASH_SECRET key. Stored and looked up via PostgreSQL unique
   * B-tree index (never storing raw opaque tokens in the database).
   */
  public hashOpaqueToken(rawToken: string, purpose: OpaqueTokenPurpose): string {
    const key = purpose === 'refresh' ? this.refreshHashKey : this.verificationHashKey;
    return crypto.createHmac('sha256', key).update(rawToken, 'utf8').digest('hex');
  }

  /**
   * Returns all valid keyed HMAC-SHA-256 candidate digests (current key first,
   * followed by previous key if configured during a zero-downtime key rotation window).
   */
  public hashOpaqueTokenCandidates(rawToken: string, purpose: OpaqueTokenPurpose): string[] {
    const primary = this.hashOpaqueToken(rawToken, purpose);
    const previousKey =
      purpose === 'refresh' ? this.previousRefreshHashKey : this.previousVerificationHashKey;

    if (!previousKey) {
      return [primary];
    }

    const previous = crypto.createHmac('sha256', previousKey).update(rawToken, 'utf8').digest('hex');
    return previous === primary ? [primary] : [primary, previous];
  }
}
