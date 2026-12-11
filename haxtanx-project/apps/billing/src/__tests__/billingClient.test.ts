import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  ApiRequestError,
  billingApiRequest,
  createBillingCheckout,
  fetchSubscriptionPlans,
  getBillingAccessToken,
  setBillingAccessToken,
  submitManualUtr
} from '../lib/api';
import { matchPaymentRoute } from '../lib/router';
import { resolveInitialTheme } from '../lib/theme';

describe('apps/billing client, routing, and theme behavior', () => {
  beforeEach(() => {
    setBillingAccessToken(null);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('defaults theme to dark when localStorage is unavailable or unset', () => {
    expect(resolveInitialTheme()).toBe('dark');
  });

  it('matches dynamic /payments/:paymentId routes strictly', () => {
    expect(matchPaymentRoute('/payments/pay_abc123')).toBe('pay_abc123');
    expect(matchPaymentRoute('/payments/order-99/extra')).toBeNull();
    expect(matchPaymentRoute('/pricing')).toBeNull();
  });

  it('uses credentials include on /api/v2/auth/* and omit on non-auth routes', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ success: true, data: { items: [], meta: { page: 1, pageSize: 20, total: 0, totalPages: 1 } } }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' }
      })
    );
    vi.stubGlobal('fetch', fetchMock);
    setBillingAccessToken('jwt.token.value');

    await billingApiRequest('/api/v2/bots');
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [, init] = fetchMock.mock.calls[0]!;
    expect(init?.credentials).toBe('omit');
    expect((init?.headers as Record<string, string>)?.Authorization).toBe('Bearer jwt.token.value');
  });

  it('silently refreshes in-memory JWT once on 401 and retries protected call', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ success: false, error: { code: 'UNAUTHORIZED', message: 'Expired' } }),
          { status: 401, headers: { 'Content-Type': 'application/json' } }
        )
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            success: true,
            data: { accessToken: 'fresh.jwt.token', tokenType: 'Bearer', expiresInSeconds: 900 }
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        )
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ success: true, data: { user: { id: 'u1' } } }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        )
      );
    vi.stubGlobal('fetch', fetchMock);

    const res = await billingApiRequest<{ user: { id: string } }>('/api/v2/bots');
    expect(res.user.id).toBe('u1');
    expect(getBillingAccessToken()).toBe('fresh.jwt.token');
    expect(fetchMock).toHaveBeenCalledTimes(3);
    expect(fetchMock.mock.calls[1]?.[1]?.credentials).toBe('include');
  });

  it('classifies unmounted Stage 2 checkout endpoint as deferred without fabricating success', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({ success: false, error: { code: 'NOT_FOUND', message: 'Route not found' } }),
        { status: 404, headers: { 'Content-Type': 'application/json' } }
      )
    );
    vi.stubGlobal('fetch', fetchMock);
    setBillingAccessToken('jwt.token.value');

    await expect(
      createBillingCheckout({
        planCode: 'plan_15d',
        method: 'manual_utr',
        idempotencyKey: 'idem-uuid-123'
      })
    ).rejects.toMatchObject({
      name: 'ApiRequestError',
      status: 404,
      isDeferredBackend: true
    });

    const [, init] = fetchMock.mock.calls[0]!;
    expect((init?.headers as Record<string, string>)['Idempotency-Key']).toBe('idem-uuid-123');
    expect(JSON.parse(String(init?.body))).toEqual({
      planCode: 'plan_15d',
      method: 'manual_utr'
    });
  });

  it('falls back cleanly to canonical shared plan catalog when /api/v2/billing/plans returns 404', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({ success: false, error: { code: 'NOT_FOUND', message: 'Route not found' } }),
        { status: 404, headers: { 'Content-Type': 'application/json' } }
      )
    );
    vi.stubGlobal('fetch', fetchMock);

    const plansRes = await fetchSubscriptionPlans();
    expect(plansRes.source).toBe('catalog_fallback');
    expect(plansRes.plans.find((p) => p.code === 'plan_3d')?.priceInr).toBe(64);
    expect(plansRes.plans.find((p) => p.code === 'plan_30d')?.priceInr).toBe(272);
  });

  it('propagates 409 UTR_ALREADY_USED error honestly on UTR replay', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          success: false,
          error: { code: 'UTR_ALREADY_USED', message: 'Duplicate UTR reference' }
        }),
        { status: 409, headers: { 'Content-Type': 'application/json' } }
      )
    );
    vi.stubGlobal('fetch', fetchMock);
    setBillingAccessToken('jwt.token.value');

    await expect(
      submitManualUtr({ paymentId: 'pay_1', utrNumber: '412345678901' })
    ).rejects.toBeInstanceOf(ApiRequestError);
  });
});
