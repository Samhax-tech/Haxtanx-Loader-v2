import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { isFullOwner } from '@haxtanx/shared';
import {
  executeBotLifecycle,
  fetchBotSession,
  getPanelAccessToken,
  issueWsTicket,
  loginAccount,
  logoutAccount,
  PanelApiError,
  setPanelAccessToken
} from '../lib/api';
import { matchBotDetailRoute } from '../lib/router';
import { resolveInitialTheme } from '../lib/theme';

describe('apps/bot-panel client, RBAC, routing, and security invariants', () => {
  beforeEach(() => {
    setPanelAccessToken(null);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('defaults theme to dark and enforces clean bot detail route matching', () => {
    expect(resolveInitialTheme()).toBe('dark');
    expect(matchBotDetailRoute('/dashboard/bots/123e4567-e89b-12d3-a456-426614174000')).toBe(
      '123e4567-e89b-12d3-a456-426614174000'
    );
    expect(matchBotDetailRoute('/dashboard/settings')).toBeNull();
  });

  it('enforces strict Full Owner check for admin route gating', () => {
    expect(isFullOwner(['customer'])).toBe(false);
    expect(isFullOwner(['customer', 'full_owner'])).toBe(true);
    expect(isFullOwner([])).toBe(false);
  });

  it('stores JWT strictly in memory on login and clears on logout', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            success: true,
            data: {
              accessToken: 'panel.jwt.token',
              tokenType: 'Bearer',
              expiresInSeconds: 900,
              user: { id: 'u-1', roles: ['customer'] }
            }
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        )
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            success: true,
            data: { loggedOut: true }
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        )
      );
    vi.stubGlobal('fetch', fetchMock);

    const loginRes = await loginAccount({ identifier: 'alpha_user', password: 'Password1234' });
    expect(loginRes.user.id).toBe('u-1');
    expect(getPanelAccessToken()).toBe('panel.jwt.token');
    expect(fetchMock.mock.calls[0]?.[1]?.credentials).toBe('include');

    await logoutAccount();
    expect(getPanelAccessToken()).toBeNull();
    expect(fetchMock.mock.calls[1]?.[1]?.credentials).toBe('include');
  });

  it('surfaces 501 RUNTIME_DEFERRED and WHATSAPP_SESSION_DEFERRED without faking bot states', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            success: false,
            error: {
              code: 'RUNTIME_DEFERRED',
              message: 'WhatsApp bot runtime lifecycle execution is deferred beyond Phase 2B'
            }
          }),
          { status: 501, headers: { 'Content-Type': 'application/json' } }
        )
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            success: false,
            error: {
              code: 'WHATSAPP_SESSION_DEFERRED',
              message: 'WhatsApp Baileys session management is deferred beyond Phase 2B'
            }
          }),
          { status: 501, headers: { 'Content-Type': 'application/json' } }
        )
      );
    vi.stubGlobal('fetch', fetchMock);
    setPanelAccessToken('panel.jwt.token');

    await expect(executeBotLifecycle('bot-1', 'connect')).rejects.toMatchObject({
      name: 'PanelApiError',
      status: 501,
      code: 'RUNTIME_DEFERRED',
      isDeferredBackend: true
    });

    await expect(fetchBotSession('bot-1')).rejects.toBeInstanceOf(PanelApiError);
  });

  it('requests single-use WebSocket ticket cleanly via POST /api/v2/auth/ws-ticket', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          success: true,
          data: {
            ticket: 'wst_abc123',
            expiresInSeconds: 30,
            expiresAt: '2026-12-11T05:30:00.000Z'
          }
        }),
        { status: 201, headers: { 'Content-Type': 'application/json' } }
      )
    );
    vi.stubGlobal('fetch', fetchMock);
    setPanelAccessToken('panel.jwt.token');

    const ticket = await issueWsTicket();
    expect(ticket.ticket).toBe('wst_abc123');
    expect(fetchMock.mock.calls[0]?.[0]).toContain('/api/v2/auth/ws-ticket');
    expect(fetchMock.mock.calls[0]?.[1]?.credentials).toBe('include');
  });
});
