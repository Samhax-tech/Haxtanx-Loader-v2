import {
  SUBSCRIPTION_PLANS,
  type ApiResponse,
  type AuthenticatedUser,
  type AuthTokenPayload,
  type BotResource,
  type HealthCheckResponse,
  type PaginatedResponse,
  type PaymentRecord,
  type PlanCode,
  type ReferralSummary,
  type SubscriptionPlanSpec,
  type SubscriptionRecord,
  type TrialEligibilityState
} from '@haxtanx/shared';

export const API_BASE_URL = (
  import.meta.env.VITE_API_BASE_URL || 'http://localhost:4000'
).replace(/\/+$/, '');

export const PANEL_APP_URL = (
  import.meta.env.VITE_PANEL_URL || 'http://localhost:5174'
).replace(/\/+$/, '');

export const BILLING_APP_URL = (
  import.meta.env.VITE_BILLING_URL || 'http://localhost:5173'
).replace(/\/+$/, '');

export class ApiRequestError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly retryAfterSeconds?: number;
  public readonly isDeferredBackend: boolean;

  constructor(options: {
    status: number;
    code: string;
    message: string;
    retryAfterSeconds?: number;
    isDeferredBackend?: boolean;
  }) {
    super(options.message);
    this.name = 'ApiRequestError';
    this.status = options.status;
    this.code = options.code;
    this.retryAfterSeconds = options.retryAfterSeconds;
    this.isDeferredBackend = Boolean(options.isDeferredBackend);
  }
}

let inMemoryAccessToken: string | null = null;
let refreshInFlight: Promise<AuthTokenPayload | null> | null = null;

export function setBillingAccessToken(token: string | null): void {
  inMemoryAccessToken = token;
}

export function getBillingAccessToken(): string | null {
  return inMemoryAccessToken;
}

function isAuthEndpoint(path: string): boolean {
  return path.startsWith('/api/v2/auth');
}

function createRequestId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `req_${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;
}

async function parseErrorResponse(res: Response, path: string): Promise<ApiRequestError> {
  const retryHeader = res.headers.get('Retry-After');
  const retryAfterSeconds = retryHeader ? Number.parseInt(retryHeader, 10) : undefined;

  let code = `HTTP_${res.status}`;
  let message = res.statusText || 'Request failed';

  try {
    const json = (await res.json()) as ApiResponse<unknown>;
    if (json?.error) {
      code = json.error.code || code;
      message = json.error.message || message;
    }
  } catch {
    // Non-JSON response body
  }

  const isDeferredBackend =
    res.status === 501 ||
    (res.status === 404 &&
      code === 'NOT_FOUND' &&
      (path.startsWith('/api/v2/billing') || path.startsWith('/api/v2/referrals')));

  return new ApiRequestError({
    status: res.status,
    code,
    message,
    retryAfterSeconds: Number.isFinite(retryAfterSeconds) ? retryAfterSeconds : undefined,
    isDeferredBackend
  });
}

export async function refreshBillingSession(): Promise<AuthTokenPayload | null> {
  if (refreshInFlight) {
    return refreshInFlight;
  }

  refreshInFlight = (async () => {
    try {
      const response = await fetch(`${API_BASE_URL}/api/v2/auth/refresh`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          'X-Request-Id': createRequestId()
        }
      });

      if (!response.ok) {
        inMemoryAccessToken = null;
        return null;
      }

      const body = (await response.json()) as ApiResponse<AuthTokenPayload>;
      if (!body.success || !body.data?.accessToken) {
        inMemoryAccessToken = null;
        return null;
      }

      inMemoryAccessToken = body.data.accessToken;
      return body.data;
    } catch {
      inMemoryAccessToken = null;
      return null;
    } finally {
      refreshInFlight = null;
    }
  })();

  return refreshInFlight;
}

export async function billingApiRequest<T>(
  path: string,
  options?: {
    method?: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE';
    body?: unknown;
    headers?: Record<string, string>;
    retryOnUnauthorized?: boolean;
  }
): Promise<T> {
  const method = options?.method ?? 'GET';
  const retryOnUnauthorized = options?.retryOnUnauthorized ?? true;

  const executeFetch = async (): Promise<Response> => {
    const headers: Record<string, string> = {
      'X-Request-Id': createRequestId(),
      ...(options?.headers ?? {})
    };
    if (options?.body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    if (inMemoryAccessToken) {
      headers.Authorization = `Bearer ${inMemoryAccessToken}`;
    }

    return fetch(`${API_BASE_URL}${path}`, {
      method,
      credentials: isAuthEndpoint(path) ? 'include' : 'omit',
      headers,
      body: options?.body !== undefined ? JSON.stringify(options.body) : undefined
    });
  };

  let response: Response;
  try {
    response = await executeFetch();
  } catch {
    throw new ApiRequestError({
      status: 0,
      code: 'NETWORK_ERROR',
      message: 'Unable to reach Haxtanx API. Check your network connection or API service.'
    });
  }

  if (response.status === 401 && retryOnUnauthorized && !path.startsWith('/api/v2/auth/refresh')) {
    const refreshed = await refreshBillingSession();
    if (refreshed?.accessToken) {
      response = await executeFetch();
    }
  }

  if (!response.ok) {
    throw await parseErrorResponse(response, path);
  }

  const payload = (await response.json()) as ApiResponse<T>;
  if (!payload.success || payload.data === undefined) {
    throw new ApiRequestError({
      status: response.status,
      code: payload.error?.code || 'INVALID_RESPONSE',
      message: payload.error?.message || 'Unexpected API response envelope'
    });
  }

  return payload.data;
}

export async function getApiHealth(): Promise<HealthCheckResponse> {
  const res = await fetch(`${API_BASE_URL}/health`, { credentials: 'omit' });
  if (!res.ok) {
    throw new ApiRequestError({
      status: res.status,
      code: 'HEALTH_UNAVAILABLE',
      message: `API health check returned HTTP ${res.status}`
    });
  }
  return (await res.json()) as HealthCheckResponse;
}

export async function fetchCurrentUser(): Promise<{ user: AuthenticatedUser }> {
  return billingApiRequest<{ user: AuthenticatedUser }>('/api/v2/auth/me');
}

export async function logoutBillingSession(): Promise<void> {
  try {
    await billingApiRequest<{ loggedOut: boolean }>('/api/v2/auth/logout', {
      method: 'POST',
      retryOnUnauthorized: false
    });
  } finally {
    inMemoryAccessToken = null;
  }
}

export async function listMyBotsSummary(): Promise<PaginatedResponse<BotResource>> {
  return billingApiRequest<PaginatedResponse<BotResource>>('/api/v2/bots?page=1&pageSize=20');
}

export interface PlansFetchResult {
  plans: readonly SubscriptionPlanSpec[];
  source: 'backend' | 'catalog_fallback';
}

export async function fetchSubscriptionPlans(): Promise<PlansFetchResult> {
  try {
    const data = await billingApiRequest<{ plans: SubscriptionPlanSpec[] }>('/api/v2/billing/plans', {
      retryOnUnauthorized: false
    });
    return { plans: data.plans, source: 'backend' };
  } catch (err) {
    if (err instanceof ApiRequestError && err.isDeferredBackend) {
      return { plans: SUBSCRIPTION_PLANS, source: 'catalog_fallback' };
    }
    throw err;
  }
}

export async function createBillingCheckout(input: {
  planCode: PlanCode;
  method: 'upi_gateway' | 'manual_utr';
  idempotencyKey: string;
}): Promise<{ payment: PaymentRecord }> {
  return billingApiRequest<{ payment: PaymentRecord }>('/api/v2/billing/checkout', {
    method: 'POST',
    headers: {
      'Idempotency-Key': input.idempotencyKey
    },
    body: {
      planCode: input.planCode,
      method: input.method
    }
  });
}

export async function submitManualUtr(input: {
  paymentId: string;
  utrNumber: string;
}): Promise<{ payment: PaymentRecord }> {
  return billingApiRequest<{ payment: PaymentRecord }>(
    `/api/v2/billing/payments/${encodeURIComponent(input.paymentId)}/utr`,
    {
      method: 'POST',
      body: {
        utrNumber: input.utrNumber
      }
    }
  );
}

export async function fetchPaymentStatus(paymentId: string): Promise<{ payment: PaymentRecord }> {
  return billingApiRequest<{ payment: PaymentRecord }>(
    `/api/v2/billing/payments/${encodeURIComponent(paymentId)}`
  );
}

export async function fetchSubscriptionHistory(): Promise<{
  currentSubscription: SubscriptionRecord | null;
  subscriptions: SubscriptionRecord[];
  payments: PaymentRecord[];
  trial: TrialEligibilityState | null;
}> {
  return billingApiRequest<{
    currentSubscription: SubscriptionRecord | null;
    subscriptions: SubscriptionRecord[];
    payments: PaymentRecord[];
    trial: TrialEligibilityState | null;
  }>('/api/v2/billing/subscriptions');
}

export async function fetchReferralSummary(): Promise<ReferralSummary> {
  return billingApiRequest<ReferralSummary>('/api/v2/referrals/summary');
}
