import type {
  AdminTrialRecord,
  ApiResponse,
  AuditLogRecord,
  AuthenticatedUser,
  AuthTokenPayload,
  BotResource,
  BotRuntimeConfigDto,
  BotSessionStateDto,
  BotStatus,
  BotTemplateDto,
  EmailDeliveryResult,
  PaginatedResponse,
  PaymentRecord,
  PlatformSettingsDto,
  ReferralEntryRecord,
  SubscriptionRecord,
  TrialEligibilityState,
  UserAccountStatus
} from '@haxtanx/shared';

export const API_BASE_URL = (
  import.meta.env.VITE_API_BASE_URL || 'http://localhost:4000'
).replace(/\/+$/, '');

export const WS_BASE_URL = (
  import.meta.env.VITE_WS_BASE_URL || 'ws://localhost:4000'
).replace(/\/+$/, '');

export const BILLING_APP_URL = (
  import.meta.env.VITE_BILLING_URL || 'http://localhost:5173'
).replace(/\/+$/, '');

export const PANEL_APP_URL = (
  import.meta.env.VITE_PANEL_URL || 'http://localhost:5174'
).replace(/\/+$/, '');

export class PanelApiError extends Error {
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
    this.name = 'PanelApiError';
    this.status = options.status;
    this.code = options.code;
    this.retryAfterSeconds = options.retryAfterSeconds;
    this.isDeferredBackend = Boolean(options.isDeferredBackend);
  }
}

let inMemoryAccessToken: string | null = null;
let refreshInFlight: Promise<AuthTokenPayload | null> | null = null;

export function setPanelAccessToken(token: string | null): void {
  inMemoryAccessToken = token;
}

export function getPanelAccessToken(): string | null {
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

function isStageDeferredEndpoint(path: string, status: number, code: string): boolean {
  if (status === 501) return true;
  if (status === 404 && code === 'NOT_FOUND') {
    return (
      path.startsWith('/api/v2/billing') ||
      path.startsWith('/api/v2/referrals') ||
      path.startsWith('/api/v2/admin/payments') ||
      path.startsWith('/api/v2/admin/subscriptions') ||
      path.startsWith('/api/v2/admin/trials') ||
      path.startsWith('/api/v2/admin/referrals') ||
      path.startsWith('/api/v2/admin/settings') ||
      /\/api\/v2\/bots\/[^/]+\/(templates|session|config)/.test(path)
    );
  }
  return false;
}

async function parseErrorResponse(res: Response, path: string): Promise<PanelApiError> {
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
    // Non-JSON payload
  }

  return new PanelApiError({
    status: res.status,
    code,
    message,
    retryAfterSeconds: Number.isFinite(retryAfterSeconds) ? retryAfterSeconds : undefined,
    isDeferredBackend: isStageDeferredEndpoint(path, res.status, code)
  });
}

export async function refreshPanelSession(): Promise<AuthTokenPayload | null> {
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

export async function panelApiRequest<T>(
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
    throw new PanelApiError({
      status: 0,
      code: 'NETWORK_ERROR',
      message: 'Unable to reach Haxtanx API. Confirm the API service is online.'
    });
  }

  if (response.status === 401 && retryOnUnauthorized && !path.startsWith('/api/v2/auth/')) {
    const refreshed = await refreshPanelSession();
    if (refreshed?.accessToken) {
      response = await executeFetch();
    }
  }

  if (!response.ok) {
    throw await parseErrorResponse(response, path);
  }

  const payload = (await response.json()) as ApiResponse<T>;
  if (!payload.success || payload.data === undefined) {
    throw new PanelApiError({
      status: response.status,
      code: payload.error?.code || 'INVALID_RESPONSE',
      message: payload.error?.message || 'Unexpected API response'
    });
  }

  return payload.data;
}

// --- Auth APIs ---

export interface RegisterResponse {
  user: AuthenticatedUser;
  emailVerification: EmailDeliveryResult;
}

export async function registerAccount(input: {
  name: string;
  username: string;
  email: string | null;
  phoneNumber: string | null;
  password: string;
  confirmPassword: string;
}): Promise<RegisterResponse> {
  return panelApiRequest<RegisterResponse>('/api/v2/auth/register', {
    method: 'POST',
    body: input,
    retryOnUnauthorized: false
  });
}

export async function loginAccount(input: {
  identifier: string;
  password: string;
}): Promise<AuthTokenPayload> {
  const result = await panelApiRequest<AuthTokenPayload>('/api/v2/auth/login', {
    method: 'POST',
    body: input,
    retryOnUnauthorized: false
  });
  inMemoryAccessToken = result.accessToken;
  return result;
}

export async function fetchMe(): Promise<{ user: AuthenticatedUser }> {
  return panelApiRequest<{ user: AuthenticatedUser }>('/api/v2/auth/me');
}

export async function logoutAccount(): Promise<void> {
  try {
    await panelApiRequest<{ loggedOut: boolean }>('/api/v2/auth/logout', {
      method: 'POST',
      retryOnUnauthorized: false
    });
  } finally {
    inMemoryAccessToken = null;
  }
}

export async function verifyEmailToken(
  token: string
): Promise<{ verified: boolean; user: AuthenticatedUser }> {
  return panelApiRequest<{ verified: boolean; user: AuthenticatedUser }>(
    '/api/v2/auth/verify-email',
    {
      method: 'POST',
      body: { token },
      retryOnUnauthorized: false
    }
  );
}

export async function resendVerificationEmail(email: string): Promise<{
  accepted: boolean;
  emailVerification: EmailDeliveryResult;
}> {
  return panelApiRequest('/api/v2/auth/resend-verification', {
    method: 'POST',
    body: { email },
    retryOnUnauthorized: false
  });
}

export async function issueWsTicket(): Promise<{
  ticket: string;
  expiresInSeconds: number;
  expiresAt: string;
}> {
  return panelApiRequest('/api/v2/auth/ws-ticket', {
    method: 'POST'
  });
}

// --- Bots APIs ---

export async function listMyBots(params?: {
  page?: number;
  pageSize?: number;
  status?: BotStatus;
}): Promise<PaginatedResponse<BotResource>> {
  const search = new URLSearchParams();
  if (params?.page) search.set('page', String(params.page));
  if (params?.pageSize) search.set('pageSize', String(params.pageSize));
  if (params?.status) search.set('status', params.status);
  const qs = search.toString();
  return panelApiRequest<PaginatedResponse<BotResource>>(`/api/v2/bots${qs ? `?${qs}` : ''}`);
}

export async function createBot(name: string): Promise<{ bot: BotResource }> {
  return panelApiRequest<{ bot: BotResource }>('/api/v2/bots', {
    method: 'POST',
    body: { name }
  });
}

export async function getBotById(botId: string): Promise<{ bot: BotResource }> {
  return panelApiRequest<{ bot: BotResource }>(`/api/v2/bots/${encodeURIComponent(botId)}`);
}

export async function updateBotName(botId: string, name: string): Promise<{ bot: BotResource }> {
  return panelApiRequest<{ bot: BotResource }>(`/api/v2/bots/${encodeURIComponent(botId)}`, {
    method: 'PATCH',
    body: { name }
  });
}

export async function deleteBot(botId: string): Promise<{ deleted: true; botId: string }> {
  return panelApiRequest<{ deleted: true; botId: string }>(
    `/api/v2/bots/${encodeURIComponent(botId)}`,
    { method: 'DELETE' }
  );
}

export type LifecycleAction = 'deactivate' | 'archive' | 'suspend' | 'start' | 'restart' | 'connect';

export async function executeBotLifecycle(
  botId: string,
  action: LifecycleAction,
  reason?: string
): Promise<{ bot: BotResource }> {
  return panelApiRequest<{ bot: BotResource }>(
    `/api/v2/bots/${encodeURIComponent(botId)}/lifecycle`,
    {
      method: 'POST',
      body: reason ? { action, reason } : { action }
    }
  );
}

export async function fetchBotSession(botId: string): Promise<{ session: BotSessionStateDto }> {
  return panelApiRequest<{ session: BotSessionStateDto }>(
    `/api/v2/bots/${encodeURIComponent(botId)}/session`
  );
}

export async function requestBotPairing(
  botId: string,
  input: { mode: 'qr' | 'pairing_code'; phoneNumber?: string }
): Promise<{ session: BotSessionStateDto }> {
  return panelApiRequest<{ session: BotSessionStateDto }>(
    `/api/v2/bots/${encodeURIComponent(botId)}/session/pair`,
    {
      method: 'POST',
      body: input
    }
  );
}

export async function fetchBotConfig(botId: string): Promise<{ config: BotRuntimeConfigDto }> {
  return panelApiRequest<{ config: BotRuntimeConfigDto }>(
    `/api/v2/bots/${encodeURIComponent(botId)}/config`
  );
}

export async function saveBotConfig(
  botId: string,
  config: Omit<BotRuntimeConfigDto, 'botId' | 'updatedAt'>
): Promise<{ config: BotRuntimeConfigDto }> {
  return panelApiRequest<{ config: BotRuntimeConfigDto }>(
    `/api/v2/bots/${encodeURIComponent(botId)}/config`,
    {
      method: 'PUT',
      body: config
    }
  );
}

export async function fetchBotTemplates(botId: string): Promise<{ templates: BotTemplateDto[] }> {
  return panelApiRequest<{ templates: BotTemplateDto[] }>(
    `/api/v2/bots/${encodeURIComponent(botId)}/templates`
  );
}

export async function saveBotTemplates(
  botId: string,
  templates: BotTemplateDto[]
): Promise<{ templates: BotTemplateDto[] }> {
  return panelApiRequest<{ templates: BotTemplateDto[] }>(
    `/api/v2/bots/${encodeURIComponent(botId)}/templates`,
    {
      method: 'PUT',
      body: { templates }
    }
  );
}

export interface BotLogItem {
  id?: string;
  level?: string;
  message: string;
  timestamp: string;
}

export async function fetchBotLogs(botId: string): Promise<{
  botId: string;
  status: string;
  items: BotLogItem[];
  runtimeTelemetryDeferred: boolean;
}> {
  return panelApiRequest(`/api/v2/bots/${encodeURIComponent(botId)}/logs`);
}

export async function fetchBotAnalytics(botId: string): Promise<{
  botId: string;
  status: string;
  metrics: {
    messagesProcessed: number;
    commandsExecuted: number;
    uptimeSeconds: number;
  };
  runtimeTelemetryDeferred: boolean;
}> {
  return panelApiRequest(`/api/v2/bots/${encodeURIComponent(botId)}/analytics`);
}

// --- Trial & Billing Customer Read Helpers ---

export async function fetchCustomerBillingSummary(): Promise<{
  currentSubscription: SubscriptionRecord | null;
  trial: TrialEligibilityState | null;
}> {
  return panelApiRequest('/api/v2/billing/subscriptions');
}

export async function submitTrialAppeal(note: string): Promise<{ trial: TrialEligibilityState }> {
  return panelApiRequest('/api/v2/billing/trial/appeal', {
    method: 'POST',
    body: { note }
  });
}

// --- Admin APIs (Strict Full Owner RBAC Enforced Server-Side) ---

export interface AdminStatusDto {
  module: string;
  phase: string;
  rbacEnforced: true;
  mainOwnerWhatsAppIdentity: {
    configured: boolean;
    verificationStatus: 'unverified_metadata_only';
  };
}

export async function fetchAdminStatus(): Promise<AdminStatusDto> {
  return panelApiRequest<AdminStatusDto>('/api/v2/admin/status');
}

export async function fetchAdminUsers(params?: {
  page?: number;
  pageSize?: number;
  status?: string;
  role?: string;
}): Promise<PaginatedResponse<AuthenticatedUser>> {
  const search = new URLSearchParams();
  if (params?.page) search.set('page', String(params.page));
  if (params?.pageSize) search.set('pageSize', String(params.pageSize));
  if (params?.status) search.set('status', params.status);
  if (params?.role) search.set('role', params.role);
  const qs = search.toString();
  return panelApiRequest<PaginatedResponse<AuthenticatedUser>>(
    `/api/v2/admin/users${qs ? `?${qs}` : ''}`
  );
}

export async function updateAdminUserStatus(
  userId: string,
  accountStatus: UserAccountStatus,
  reason?: string
): Promise<{ user: AuthenticatedUser }> {
  return panelApiRequest<{ user: AuthenticatedUser }>(
    `/api/v2/admin/users/${encodeURIComponent(userId)}/status`,
    {
      method: 'PATCH',
      body: reason ? { accountStatus, reason } : { accountStatus }
    }
  );
}

export async function grantFullOwnerRole(
  userId: string,
  reason?: string
): Promise<{ user: AuthenticatedUser; alreadyAssigned: boolean }> {
  return panelApiRequest('/api/v2/admin/roles/full-owner/grant', {
    method: 'POST',
    body: reason ? { userId, reason } : { userId }
  });
}

export async function revokeFullOwnerRole(
  userId: string,
  reason?: string
): Promise<{ user: AuthenticatedUser }> {
  return panelApiRequest('/api/v2/admin/roles/full-owner/revoke', {
    method: 'POST',
    body: reason ? { userId, reason } : { userId }
  });
}

export async function fetchAdminBots(params?: {
  page?: number;
  pageSize?: number;
  ownerUserId?: string;
  status?: string;
}): Promise<PaginatedResponse<BotResource>> {
  const search = new URLSearchParams();
  if (params?.page) search.set('page', String(params.page));
  if (params?.pageSize) search.set('pageSize', String(params.pageSize));
  if (params?.ownerUserId) search.set('ownerUserId', params.ownerUserId);
  if (params?.status) search.set('status', params.status);
  const qs = search.toString();
  return panelApiRequest<PaginatedResponse<BotResource>>(
    `/api/v2/admin/bots${qs ? `?${qs}` : ''}`
  );
}

export async function updateAdminBotStatus(
  botId: string,
  status: BotStatus,
  reason?: string
): Promise<{ bot: BotResource }> {
  return panelApiRequest<{ bot: BotResource }>(
    `/api/v2/admin/bots/${encodeURIComponent(botId)}/status`,
    {
      method: 'PATCH',
      body: reason ? { status, reason } : { status }
    }
  );
}

export async function transferAdminBotOwnership(
  botId: string,
  newOwnerUserId: string,
  reason?: string
): Promise<{ bot: BotResource }> {
  return panelApiRequest<{ bot: BotResource }>(
    `/api/v2/admin/bots/${encodeURIComponent(botId)}/transfer-ownership`,
    {
      method: 'POST',
      body: reason ? { newOwnerUserId, reason } : { newOwnerUserId }
    }
  );
}

export async function fetchAdminAuditLogs(params?: {
  page?: number;
  pageSize?: number;
  action?: string;
  actorUserId?: string;
  targetType?: string;
}): Promise<PaginatedResponse<AuditLogRecord>> {
  const search = new URLSearchParams();
  if (params?.page) search.set('page', String(params.page));
  if (params?.pageSize) search.set('pageSize', String(params.pageSize));
  if (params?.action) search.set('action', params.action);
  if (params?.actorUserId) search.set('actorUserId', params.actorUserId);
  if (params?.targetType) search.set('targetType', params.targetType);
  const qs = search.toString();
  return panelApiRequest<PaginatedResponse<AuditLogRecord>>(
    `/api/v2/admin/audit-logs${qs ? `?${qs}` : ''}`
  );
}

export async function fetchAdminPayments(): Promise<PaginatedResponse<PaymentRecord>> {
  return panelApiRequest('/api/v2/admin/payments');
}

export async function reviewAdminPayment(
  paymentId: string,
  decision: 'approve' | 'reject',
  reason?: string
): Promise<{ payment: PaymentRecord }> {
  return panelApiRequest(
    `/api/v2/admin/payments/${encodeURIComponent(paymentId)}/${decision}`,
    {
      method: 'POST',
      body: reason ? { reason } : {}
    }
  );
}

export async function fetchAdminSubscriptions(): Promise<PaginatedResponse<SubscriptionRecord>> {
  return panelApiRequest('/api/v2/admin/subscriptions');
}

export async function fetchAdminTrials(): Promise<PaginatedResponse<AdminTrialRecord>> {
  return panelApiRequest('/api/v2/admin/trials');
}

export async function reviewAdminTrial(
  trialId: string,
  decision: 'approve' | 'deny',
  reason?: string
): Promise<{ trial: AdminTrialRecord }> {
  return panelApiRequest(
    `/api/v2/admin/trials/${encodeURIComponent(trialId)}/${decision}`,
    {
      method: 'POST',
      body: reason ? { reason } : {}
    }
  );
}

export async function fetchAdminReferrals(): Promise<PaginatedResponse<ReferralEntryRecord>> {
  return panelApiRequest('/api/v2/admin/referrals');
}

export async function fetchAdminPlatformSettings(): Promise<{ settings: PlatformSettingsDto }> {
  return panelApiRequest('/api/v2/admin/settings');
}
