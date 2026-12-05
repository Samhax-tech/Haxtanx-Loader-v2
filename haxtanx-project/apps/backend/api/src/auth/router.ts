import { Router, type NextFunction, type Request, type Response } from 'express';
import { z } from 'zod';
import type { ApiConfig } from '@haxtanx/config';
import type { ApiResponse, AuthTokenPayload, AuthenticatedUser } from '@haxtanx/shared';
import { clearRefreshTokenCookie, setRefreshTokenCookie } from './cookies.js';
import { AuthError, isAuthError } from './errors.js';
import {
  extractBearerToken,
  requireAuth,
  requireTrustedOrigin,
  type RequestAuthContext
} from './middleware.js';
import type { AuthRateLimiters } from './rateLimiter.js';
import type {
  AuthService,
  RegisterResult,
  ResendVerificationResult,
  VerifyEmailResult
} from './service.js';
import type { AccessTokenClaims, TokenService } from './tokens.js';

export interface AuthRouterDependencies {
  config: ApiConfig;
  authService: AuthService;
  tokenService: TokenService;
  rateLimiters: AuthRateLimiters;
}

const registerBodySchema = z.object({
  name: z.string(),
  email: z.string().nullish(),
  phoneNumber: z.string().nullish(),
  username: z.string(),
  password: z.string(),
  confirmPassword: z.string()
});

const loginBodySchema = z.object({
  identifier: z.string(),
  password: z.string()
});

const verifyEmailBodySchema = z.object({
  token: z.string()
});

const resendVerificationBodySchema = z.object({
  email: z.string()
});

function getClientIp(req: Request): string | undefined {
  return req.ip || req.socket.remoteAddress || undefined;
}

function getRefreshCookie(req: Request, cookieName: string): string | undefined {
  const cookies = req.cookies as Record<string, unknown> | undefined;
  const value = cookies?.[cookieName];
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

export function createAuthRouter(deps: AuthRouterDependencies): Router {
  const router = Router();
  const { config, authService, tokenService, rateLimiters } = deps;

  router.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Pragma', 'no-cache');
    next();
  });

  router.post(
    '/register',
    requireTrustedOrigin(config),
    rateLimiters.register,
    async (req: Request, res: Response<ApiResponse<RegisterResult>>, next: NextFunction) => {
      try {
        const parsed = registerBodySchema.safeParse(req.body);
        if (!parsed.success) {
          throw new AuthError(
            400,
            'INVALID_REQUEST_BODY',
            'Name, username, password, confirmPassword, and at least one of email or phoneNumber are required'
          );
        }

        const result = await authService.register({
          name: parsed.data.name,
          email: parsed.data.email,
          phoneNumber: parsed.data.phoneNumber,
          username: parsed.data.username,
          password: parsed.data.password,
          confirmPassword: parsed.data.confirmPassword,
          ipAddress: getClientIp(req)
        });

        res.status(202).json({
          success: true,
          data: result
        });
      } catch (error) {
        next(error);
      }
    }
  );

  router.post(
    '/login',
    requireTrustedOrigin(config),
    rateLimiters.login,
    async (req: Request, res: Response<ApiResponse<AuthTokenPayload>>, next: NextFunction) => {
      try {
        const parsed = loginBodySchema.safeParse(req.body);
        if (!parsed.success) {
          throw new AuthError(400, 'INVALID_REQUEST_BODY', 'Identifier and password are required');
        }

        const result = await authService.login({
          identifier: parsed.data.identifier,
          password: parsed.data.password,
          userAgent: req.header('user-agent') ?? undefined,
          ipAddress: getClientIp(req)
        });

        setRefreshTokenCookie(res, result.rawRefreshToken, config);

        res.status(200).json({
          success: true,
          data: {
            accessToken: result.accessToken,
            tokenType: result.tokenType,
            expiresInSeconds: result.expiresInSeconds,
            user: result.user
          }
        });
      } catch (error) {
        next(error);
      }
    }
  );

  router.post(
    '/refresh',
    requireTrustedOrigin(config, { requireOriginAlways: true }),
    rateLimiters.refresh,
    async (req: Request, res: Response<ApiResponse<AuthTokenPayload>>, next: NextFunction) => {
      try {
        const rawRefreshToken = getRefreshCookie(req, config.AUTH_COOKIE_NAME);
        const result = await authService.refresh({
          rawRefreshToken,
          userAgent: req.header('user-agent') ?? undefined,
          ipAddress: getClientIp(req)
        });

        setRefreshTokenCookie(res, result.rawRefreshToken, config);

        res.status(200).json({
          success: true,
          data: {
            accessToken: result.accessToken,
            tokenType: result.tokenType,
            expiresInSeconds: result.expiresInSeconds,
            user: result.user
          }
        });
      } catch (error) {
        if (isAuthError(error) && (error.statusCode === 401 || error.statusCode === 403)) {
          clearRefreshTokenCookie(res, config);
        }
        next(error);
      }
    }
  );

  router.post(
    '/logout',
    requireTrustedOrigin(config),
    rateLimiters.logout,
    async (req: Request, res: Response<ApiResponse<{ loggedOut: true }>>, next: NextFunction) => {
      try {
        const rawRefreshToken = getRefreshCookie(req, config.AUTH_COOKIE_NAME);
        const bearerToken = extractBearerToken(req);
        let accessClaims: AccessTokenClaims | undefined;

        if (bearerToken) {
          try {
            accessClaims = await tokenService.verifyAccessToken(bearerToken);
          } catch {
            // Logout should succeed even if the short-lived access token already expired.
          }
        }

        await authService.logout({
          rawRefreshToken,
          accessClaims,
          ipAddress: getClientIp(req)
        });

        clearRefreshTokenCookie(res, config);

        res.status(200).json({
          success: true,
          data: { loggedOut: true }
        });
      } catch (error) {
        next(error);
      }
    }
  );

  router.post(
    '/verify-email',
    requireTrustedOrigin(config),
    rateLimiters.verifyEmail,
    async (req: Request, res: Response<ApiResponse<VerifyEmailResult>>, next: NextFunction) => {
      try {
        const parsed = verifyEmailBodySchema.safeParse(req.body);
        if (!parsed.success) {
          throw new AuthError(400, 'INVALID_REQUEST_BODY', 'Verification token is required');
        }

        const result = await authService.verifyEmail({
          token: parsed.data.token,
          ipAddress: getClientIp(req)
        });

        res.status(200).json({
          success: true,
          data: result
        });
      } catch (error) {
        next(error);
      }
    }
  );

  router.post(
    '/resend-verification',
    requireTrustedOrigin(config),
    rateLimiters.resendVerification,
    async (
      req: Request,
      res: Response<ApiResponse<ResendVerificationResult>>,
      next: NextFunction
    ) => {
      try {
        const parsed = resendVerificationBodySchema.safeParse(req.body);
        if (!parsed.success) {
          throw new AuthError(400, 'INVALID_REQUEST_BODY', 'Email address is required');
        }

        const result = await authService.resendVerification({
          email: parsed.data.email,
          ipAddress: getClientIp(req)
        });

        res.status(202).json({
          success: true,
          data: result
        });
      } catch (error) {
        next(error);
      }
    }
  );

  router.get(
    '/me',
    rateLimiters.me,
    requireAuth({ tokenService, authService }),
    (_req: Request, res: Response<ApiResponse<{ user: AuthenticatedUser }>>) => {
      const auth = res.locals.auth as RequestAuthContext;
      res.status(200).json({
        success: true,
        data: { user: auth.user }
      });
    }
  );

  return router;
}
