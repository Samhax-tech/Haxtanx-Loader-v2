import type { NextFunction, Request, Response } from 'express';
import type { ApiConfig } from '@haxtanx/config';
import type { AuthenticatedUser } from '@haxtanx/shared';
import { AuthError } from './errors.js';
import type { AuthService } from './service.js';
import type { AccessTokenClaims, TokenService } from './tokens.js';

export interface RequestAuthContext {
  user: AuthenticatedUser;
  claims: AccessTokenClaims;
}

export function extractBearerToken(req: Request): string | undefined {
  const header = req.header('authorization');
  if (!header) return undefined;
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  return match?.[1]?.trim();
}

function extractRequestOrigin(req: Request): string | null {
  const originHeader = req.header('origin');
  if (originHeader && originHeader.trim().length > 0) {
    return originHeader.trim();
  }

  const refererHeader = req.header('referer');
  if (refererHeader && refererHeader.trim().length > 0) {
    try {
      return new URL(refererHeader).origin;
    } catch {
      return null;
    }
  }

  return null;
}

/**
 * Enforces strict Origin/Referer validation against AUTH_ALLOWED_ORIGINS for
 * cookie-authenticated state-changing endpoints so CSRF is blocked even when
 * browsers submit cookies automatically across origins.
 */
export function requireTrustedOrigin(
  config: Pick<ApiConfig, 'AUTH_ALLOWED_ORIGINS' | 'AUTH_COOKIE_NAME'>,
  options: { requireOriginAlways?: boolean } = {}
) {
  const allowedSet = new Set(config.AUTH_ALLOWED_ORIGINS);

  return (req: Request, _res: Response, next: NextFunction): void => {
    const cookies = req.cookies as Record<string, unknown> | undefined;
    const hasRefreshCookie =
      typeof cookies?.[config.AUTH_COOKIE_NAME] === 'string' &&
      (cookies[config.AUTH_COOKIE_NAME] as string).length > 0;

    const origin = extractRequestOrigin(req);
    const secFetchSite = req.header('sec-fetch-site')?.trim().toLowerCase();

    if (origin !== null) {
      if (!allowedSet.has(origin)) {
        next(new AuthError(403, 'CSRF_ORIGIN_REJECTED', 'Request origin is not permitted'));
        return;
      }
      next();
      return;
    }

    if (secFetchSite === 'cross-site') {
      next(new AuthError(403, 'CSRF_ORIGIN_REJECTED', 'Cross-site request rejected'));
      return;
    }

    if (options.requireOriginAlways || hasRefreshCookie) {
      next(
        new AuthError(
          403,
          'CSRF_ORIGIN_REQUIRED',
          'A trusted Origin or Referer header is required for cookie-authenticated requests'
        )
      );
      return;
    }

    next();
  };
}

/**
 * Enforces an explicit, allowlisted `Origin` header (no silent fallback when missing)
 * for origin-bound credential endpoints such as `POST /api/v2/auth/ws-ticket`.
 * Captures the verified origin on `res.locals.trustedOrigin`.
 */
export function requireStrictTrustedOrigin(config: Pick<ApiConfig, 'AUTH_ALLOWED_ORIGINS'>) {
  const allowedSet = new Set(config.AUTH_ALLOWED_ORIGINS);

  return (req: Request, res: Response, next: NextFunction): void => {
    const rawOrigin = req.header('origin');
    const origin = typeof rawOrigin === 'string' ? rawOrigin.trim() : '';

    if (origin.length === 0) {
      const secFetchSite = req.header('sec-fetch-site')?.trim().toLowerCase();
      if (secFetchSite === 'cross-site') {
        next(new AuthError(403, 'CSRF_ORIGIN_REJECTED', 'Cross-site request rejected'));
        return;
      }
      next(
        new AuthError(
          403,
          'CSRF_ORIGIN_REQUIRED',
          'A trusted Origin header is required for this endpoint'
        )
      );
      return;
    }

    if (!allowedSet.has(origin)) {
      next(new AuthError(403, 'CSRF_ORIGIN_REJECTED', 'Request origin is not permitted'));
      return;
    }

    res.locals.trustedOrigin = origin;
    next();
  };
}

export function requireAuth(deps: { tokenService: TokenService; authService: AuthService }) {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    try {
      const token = extractBearerToken(req);
      if (!token) {
        throw new AuthError(401, 'ACCESS_TOKEN_MISSING', 'Authorization Bearer token is required');
      }

      const claims = await deps.tokenService.verifyAccessToken(token);
      const user = await deps.authService.getCurrentUser({
        userId: claims.sub,
        sessionId: claims.sid
      });

      res.locals.auth = { user, claims } satisfies RequestAuthContext;
      next();
    } catch (error) {
      next(error);
    }
  };
}
