import type { CookieOptions, Response } from 'express';
import type { ApiConfig } from '@haxtanx/config';

export const AUTH_COOKIE_PATH = '/api/v2/auth';

export function buildRefreshCookieOptions(
  config: Pick<
    ApiConfig,
    'AUTH_COOKIE_SECURE' | 'AUTH_COOKIE_SAME_SITE' | 'AUTH_COOKIE_DOMAIN' | 'REFRESH_TOKEN_TTL_SECONDS'
  >
): CookieOptions {
  const options: CookieOptions = {
    httpOnly: true,
    secure: config.AUTH_COOKIE_SECURE,
    sameSite: config.AUTH_COOKIE_SAME_SITE,
    path: AUTH_COOKIE_PATH,
    maxAge: config.REFRESH_TOKEN_TTL_SECONDS * 1000
  };

  if (config.AUTH_COOKIE_DOMAIN) {
    options.domain = config.AUTH_COOKIE_DOMAIN;
  }

  return options;
}

export function setRefreshTokenCookie(
  res: Response,
  rawRefreshToken: string,
  config: Pick<
    ApiConfig,
    | 'AUTH_COOKIE_NAME'
    | 'AUTH_COOKIE_SECURE'
    | 'AUTH_COOKIE_SAME_SITE'
    | 'AUTH_COOKIE_DOMAIN'
    | 'REFRESH_TOKEN_TTL_SECONDS'
  >
): void {
  res.cookie(config.AUTH_COOKIE_NAME, rawRefreshToken, buildRefreshCookieOptions(config));
}

export function clearRefreshTokenCookie(
  res: Response,
  config: Pick<
    ApiConfig,
    'AUTH_COOKIE_NAME' | 'AUTH_COOKIE_SECURE' | 'AUTH_COOKIE_SAME_SITE' | 'AUTH_COOKIE_DOMAIN'
  >
): void {
  const options: CookieOptions = {
    httpOnly: true,
    secure: config.AUTH_COOKIE_SECURE,
    sameSite: config.AUTH_COOKIE_SAME_SITE,
    path: AUTH_COOKIE_PATH
  };

  if (config.AUTH_COOKIE_DOMAIN) {
    options.domain = config.AUTH_COOKIE_DOMAIN;
  }

  res.clearCookie(config.AUTH_COOKIE_NAME, options);
}
