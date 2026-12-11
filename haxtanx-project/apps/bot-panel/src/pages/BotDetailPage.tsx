import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  BOT_NAME_MAX_LENGTH,
  BOT_NAME_MIN_LENGTH,
  type BotResource,
  type BotRuntimeConfigDto,
  type BotSessionStateDto,
  type BotTemplateDto
} from '@haxtanx/shared';
import { AlertIcon, RefreshIcon } from '../components/Icons';
import { BotStatusBadge, WsStatusBadge } from '../components/StatusBadges';
import {
  deleteBot,
  executeBotLifecycle,
  fetchBotAnalytics,
  fetchBotConfig,
  fetchBotLogs,
  fetchBotSession,
  fetchBotTemplates,
  getBotById,
  PanelApiError,
  requestBotPairing,
  saveBotConfig,
  saveBotTemplates,
  updateBotName,
  type BotLogItem,
  type LifecycleAction
} from '../lib/api';
import { Link, useRouter } from '../lib/router';
import { useBotWebSocket, type WsSubscriptionRequest } from '../lib/ws';

const DEFAULT_TEMPLATE_SLOTS: BotTemplateDto[] = [
  { slotKey: 'reply1', title: 'Reply 1', content: '', delaySeconds: 0, enabled: true },
  { slotKey: 'reply2', title: 'Reply 2', content: '', delaySeconds: 0, enabled: false },
  { slotKey: 'reply3', title: 'Reply 3', content: '', delaySeconds: 0, enabled: false },
  { slotKey: 'reply4', title: 'Reply 4', content: '', delaySeconds: 0, enabled: false },
  { slotKey: 'reply5', title: 'Reply 5', content: '', delaySeconds: 0, enabled: false }
];

export function BotDetailPage({ botId }: { botId: string }) {
  const { navigate } = useRouter();
  const [bot, setBot] = useState<BotResource | null>(null);
  const [loading, setLoading] = useState(true);
  const [notFoundError, setNotFoundError] = useState<string | null>(null);
  const [actionBanner, setActionBanner] = useState<{
    tone: 'emerald' | 'amber' | 'rose';
    message: string;
  } | null>(null);

  const [activeTab, setActiveTab] = useState<'session' | 'config' | 'logs'>('session');
  const [renameInput, setRenameInput] = useState('');
  const [savingName, setSavingName] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);

  // Session / Pairing state
  const [sessionState, setSessionState] = useState<BotSessionStateDto | null>(null);
  const [sessionDeferred, setSessionDeferred] = useState(false);
  const [pairingPhone, setPairingPhone] = useState('');

  // Config & Templates state
  const [configDeferred, setConfigDeferred] = useState(false);
  const [configForm, setConfigForm] = useState<Omit<BotRuntimeConfigDto, 'botId' | 'updatedAt'>>({
    prefix: '.',
    autoReplyEnabled: true,
    autoReplyDelayMs: 1200,
    allowDmCommands: true,
    ownerDisplayName: '',
    footerSignature: 'Powered by Haxtanx V2',
    allowedGroupJids: []
  });
  const [templates, setTemplates] = useState<BotTemplateDto[]>(DEFAULT_TEMPLATE_SLOTS);
  const [selectedTemplateSlot, setSelectedTemplateSlot] =
    useState<BotTemplateDto['slotKey']>('reply1');

  // Logs & Analytics state
  const [logs, setLogs] = useState<BotLogItem[]>([]);
  const [telemetryDeferred, setTelemetryDeferred] = useState(false);
  const [metrics, setMetrics] = useState({
    messagesProcessed: 0,
    commandsExecuted: 0,
    uptimeSeconds: 0
  });

  const loadBotDetails = useCallback(async () => {
    setLoading(true);
    setNotFoundError(null);
    try {
      const res = await getBotById(botId);
      setBot(res.bot);
      setRenameInput(res.bot.name);
    } catch (err) {
      setBot(null);
      setNotFoundError(err instanceof PanelApiError ? err.message : 'Bot not found.');
      setLoading(false);
      return;
    }

    const [sessionRes, configRes, templatesRes, logsRes, analyticsRes] =
      await Promise.allSettled([
        fetchBotSession(botId),
        fetchBotConfig(botId),
        fetchBotTemplates(botId),
        fetchBotLogs(botId),
        fetchBotAnalytics(botId)
      ]);

    if (sessionRes.status === 'fulfilled') {
      setSessionState(sessionRes.value.session);
      setSessionDeferred(false);
    } else if (
      sessionRes.reason instanceof PanelApiError &&
      sessionRes.reason.isDeferredBackend
    ) {
      setSessionDeferred(true);
    }

    if (configRes.status === 'fulfilled') {
      const cfg = configRes.value.config;
      setConfigForm({
        prefix: cfg.prefix,
        autoReplyEnabled: cfg.autoReplyEnabled,
        autoReplyDelayMs: cfg.autoReplyDelayMs,
        allowDmCommands: cfg.allowDmCommands,
        ownerDisplayName: cfg.ownerDisplayName,
        footerSignature: cfg.footerSignature,
        allowedGroupJids: cfg.allowedGroupJids
      });
      setConfigDeferred(false);
    } else if (
      configRes.reason instanceof PanelApiError &&
      configRes.reason.isDeferredBackend
    ) {
      setConfigDeferred(true);
    }

    if (templatesRes.status === 'fulfilled' && templatesRes.value.templates.length > 0) {
      setTemplates(templatesRes.value.templates);
    }

    if (logsRes.status === 'fulfilled') {
      setLogs(logsRes.value.items);
      setTelemetryDeferred(logsRes.value.runtimeTelemetryDeferred);
    }

    if (analyticsRes.status === 'fulfilled') {
      setMetrics(analyticsRes.value.metrics);
    }

    setLoading(false);
  }, [botId]);

  useEffect(() => {
    void loadBotDetails();
  }, [loadBotDetails]);

  const wsSubs = useMemo<WsSubscriptionRequest[]>(
    () => (bot ? [{ channel: 'bot', botId: bot.id }] : []),
    [bot]
  );

  const ws = useBotWebSocket({
    enabled: Boolean(bot),
    subscriptions: wsSubs
  });

  const handleRename = async (event: FormEvent) => {
    event.preventDefault();
    if (!bot) return;
    const trimmed = renameInput.trim();
    if (trimmed.length < BOT_NAME_MIN_LENGTH || trimmed.length > BOT_NAME_MAX_LENGTH) {
      setActionBanner({
        tone: 'rose',
        message: `Bot name must be ${BOT_NAME_MIN_LENGTH}..${BOT_NAME_MAX_LENGTH} characters.`
      });
      return;
    }

    setSavingName(true);
    setActionBanner(null);
    try {
      const res = await updateBotName(bot.id, trimmed);
      setBot(res.bot);
      setActionBanner({ tone: 'emerald', message: 'Bot name updated.' });
    } catch (err) {
      setActionBanner({
        tone: 'rose',
        message: err instanceof PanelApiError ? err.message : 'Rename failed.'
      });
    } finally {
      setSavingName(false);
    }
  };

  const handleLifecycle = async (action: LifecycleAction) => {
    if (!bot) return;
    setActionBanner(null);
    try {
      const res = await executeBotLifecycle(bot.id, action);
      setBot(res.bot);
      setActionBanner({
        tone: 'emerald',
        message: `Bot lifecycle action "${action}" applied (${res.bot.status}).`
      });
    } catch (err) {
      if (err instanceof PanelApiError && err.status === 501) {
        setActionBanner({
          tone: 'amber',
          message: `${err.code}: ${err.message}`
        });
      } else {
        setActionBanner({
          tone: 'rose',
          message: err instanceof PanelApiError ? err.message : 'Lifecycle action failed.'
        });
      }
    }
  };

  const handlePairing = async (mode: 'qr' | 'pairing_code') => {
    if (!bot) return;
    setActionBanner(null);
    try {
      const res = await requestBotPairing(bot.id, {
        mode,
        phoneNumber: mode === 'pairing_code' ? pairingPhone.trim() : undefined
      });
      setSessionState(res.session);
      setSessionDeferred(false);
      setActionBanner({
        tone: 'emerald',
        message:
          mode === 'qr'
            ? 'QR pairing initialized on worker.'
            : '8-digit pairing code requested from worker.'
      });
    } catch (err) {
      setActionBanner({
        tone: err instanceof PanelApiError && err.isDeferredBackend ? 'amber' : 'rose',
        message:
          err instanceof PanelApiError
            ? `${err.code}: ${err.message}`
            : 'Pairing request failed.'
      });
    }
  };

  const handleSaveConfigAndTemplates = async (event: FormEvent) => {
    event.preventDefault();
    if (!bot) return;
    setActionBanner(null);
    try {
      await saveBotConfig(bot.id, configForm);
      await saveBotTemplates(bot.id, templates);
      setActionBanner({ tone: 'emerald', message: 'Bot configuration and templates saved.' });
    } catch (err) {
      setActionBanner({
        tone: err instanceof PanelApiError && err.isDeferredBackend ? 'amber' : 'rose',
        message:
          err instanceof PanelApiError
            ? `${err.code}: ${err.message}`
            : 'Failed to save configuration.'
      });
    }
  };

  const handleDelete = async () => {
    if (!bot) return;
    try {
      await deleteBot(bot.id);
      navigate('/dashboard', { replace: true });
    } catch (err) {
      setActionBanner({
        tone: 'rose',
        message: err instanceof PanelApiError ? err.message : 'Unable to delete bot.'
      });
    }
  };

  if (loading) {
    return (
      <div className="mx-auto max-w-5xl py-16 text-center text-sm hx-text-secondary">
        Loading bot console...
      </div>
    );
  }

  if (notFoundError || !bot) {
    return (
      <div className="mx-auto max-w-xl py-16 text-center space-y-4">
        <p className="font-mono text-xs uppercase text-rose-500">404 · Uniform Tenant Isolation</p>
        <h1 className="font-display text-2xl font-bold hx-text-primary">Bot not found</h1>
        <p className="text-xs hx-text-secondary">
          {notFoundError || 'The requested bot either does not exist or belongs to another tenant.'}
        </p>
        <Link
          to="/dashboard"
          className="inline-flex items-center px-4 py-2 rounded-lg bg-emerald-600 dark:bg-emerald-500 text-white dark:text-zinc-950 text-xs font-semibold"
        >
          Back to Dashboard
        </Link>
      </div>
    );
  }

  const activeTemplate =
    templates.find((t) => t.slotKey === selectedTemplateSlot) ?? templates[0]!;

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2.5 text-xs font-mono hx-text-muted">
            <Link to="/dashboard" className="hover:hx-text-primary">
              Dashboard
            </Link>
            <span>/</span>
            <span>{bot.id}</span>
          </div>
          <div className="flex items-center gap-3">
            <h1 className="font-display text-2xl sm:text-3xl font-extrabold hx-text-primary">
              {bot.name}
            </h1>
            <BotStatusBadge status={bot.status} />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <WsStatusBadge status={ws.status} />
          <button
            type="button"
            onClick={() => void loadBotDetails()}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border hx-border hx-surface text-xs font-semibold hx-text-primary cursor-pointer"
          >
            <RefreshIcon className="h-3.5 w-3.5" />
            Sync
          </button>
        </div>
      </div>

      {actionBanner && (
        <div
          role="status"
          className={`rounded-xl border p-4 flex items-start gap-2.5 text-xs ${
            actionBanner.tone === 'emerald'
              ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-500 dark:text-emerald-400'
              : actionBanner.tone === 'amber'
                ? 'border-amber-500/40 bg-amber-500/10 text-amber-600 dark:text-amber-400'
                : 'border-rose-500/40 bg-rose-500/10 text-rose-500 dark:text-rose-400'
          }`}
        >
          <AlertIcon className="h-4 w-4 shrink-0 mt-0.5" />
          <span>{actionBanner.message}</span>
        </div>
      )}

      {/* Lifecycle & Rename Controls */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <form
          onSubmit={handleRename}
          className="lg:col-span-5 rounded-xl border hx-border hx-surface p-5 flex items-end gap-2.5"
        >
          <div className="flex-1 space-y-1">
            <label htmlFor="bot-rename" className="text-xs font-medium hx-text-primary">
              Bot Display Name
            </label>
            <input
              id="bot-rename"
              type="text"
              value={renameInput}
              onChange={(e) => setRenameInput(e.target.value)}
              className="w-full rounded-lg border hx-border hx-elevated px-3 py-2 text-xs hx-text-primary"
            />
          </div>
          <button
            type="submit"
            disabled={savingName}
            className="px-4 py-2 rounded-lg border hx-border hx-elevated text-xs font-semibold hx-text-primary hover:border-emerald-500/50 cursor-pointer"
          >
            {savingName ? 'Saving...' : 'Rename'}
          </button>
        </form>

        <div className="lg:col-span-7 rounded-xl border hx-border hx-surface p-5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void handleLifecycle('connect')}
              className="px-3.5 py-2 rounded-lg bg-emerald-600 dark:bg-emerald-500 text-white dark:text-zinc-950 text-xs font-semibold cursor-pointer"
            >
              Connect
            </button>
            <button
              type="button"
              onClick={() => void handleLifecycle('restart')}
              className="px-3.5 py-2 rounded-lg border hx-border hx-elevated text-xs font-semibold hx-text-primary cursor-pointer"
            >
              Restart
            </button>
            <button
              type="button"
              onClick={() => void handleLifecycle('deactivate')}
              className="px-3.5 py-2 rounded-lg border hx-border hx-elevated text-xs font-semibold hx-text-secondary cursor-pointer"
            >
              Deactivate
            </button>
            <button
              type="button"
              onClick={() => void handleLifecycle('archive')}
              className="px-3.5 py-2 rounded-lg border hx-border hx-elevated text-xs font-semibold hx-text-secondary cursor-pointer"
            >
              Archive
            </button>
          </div>

          <button
            type="button"
            onClick={() => setConfirmDelete(true)}
            className="px-3.5 py-2 rounded-lg border border-rose-500/40 text-xs font-semibold text-rose-500 hover:bg-rose-500/10 cursor-pointer"
          >
            Delete Bot
          </button>
        </div>
      </section>

      {confirmDelete && (
        <div className="rounded-xl border border-rose-500/50 bg-rose-500/10 p-4 flex flex-wrap items-center justify-between gap-3 text-xs">
          <span className="hx-text-primary font-medium">
            Permanently delete <strong>{bot.name}</strong>? All active WebSocket subscriptions for
            this bot will be revoked.
          </span>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => setConfirmDelete(false)}
              className="px-3 py-1.5 rounded border hx-border hx-surface hx-text-primary cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={() => void handleDelete()}
              className="px-3 py-1.5 rounded bg-rose-600 text-white font-semibold cursor-pointer"
            >
              Confirm Delete
            </button>
          </div>
        </div>
      )}

      {/* Workspace Tabs */}
      <div className="flex items-center gap-2 border-b hx-border pb-3">
        {(
          [
            ['session', 'WhatsApp Pairing & Session'],
            ['config', 'Config & 5-Slot Templates'],
            ['logs', 'Live Logs & Analytics']
          ] as const
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            onClick={() => setActiveTab(key)}
            className={`px-4 py-2 rounded-lg text-xs sm:text-sm font-semibold cursor-pointer transition-colors ${
              activeTab === key
                ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                : 'hx-text-secondary hover:hx-text-primary'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* Tab 1: Session & Pairing */}
      {activeTab === 'session' && (
        <section className="rounded-xl border hx-border hx-surface p-6 space-y-6">
          {sessionDeferred && (
            <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-4 text-xs hx-text-secondary leading-relaxed">
              <strong className="hx-text-primary">Stage 3 Baileys Worker Pending (501):</strong>{' '}
              <code>GET /api/v2/bots/{bot.id}/session</code> currently returns{' '}
              <code>WHATSAPP_SESSION_DEFERRED</code>. Pairing buttons below issue real backend
              requests and will never fabricate fake QR payloads or connected states.
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="rounded-lg border hx-border hx-elevated p-5 space-y-4">
              <h2 className="font-display text-base font-bold hx-text-primary">
                QR Code Device Pairing
              </h2>
              <p className="text-xs hx-text-secondary">
                Request a server-generated Baileys QR payload and stream updates over{' '}
                <code>/ws/v2</code>.
              </p>
              {sessionState?.qrPayload ? (
                <div className="rounded-lg border hx-border hx-surface p-4 space-y-2">
                  <p className="text-[11px] font-mono text-emerald-500">Live QR Payload Ready</p>
                  <pre className="text-[11px] font-mono break-all whitespace-pre-wrap hx-text-primary">
                    {sessionState.qrPayload}
                  </pre>
                </div>
              ) : (
                <div className="rounded-lg border border-dashed hx-border p-6 text-center text-xs hx-text-muted">
                  No active QR payload emitted by worker.
                </div>
              )}
              <button
                type="button"
                onClick={() => void handlePairing('qr')}
                className="px-4 py-2 rounded-lg bg-emerald-600 dark:bg-emerald-500 text-white dark:text-zinc-950 text-xs font-semibold cursor-pointer"
              >
                Request QR Session
              </button>
            </div>

            <div className="rounded-lg border hx-border hx-elevated p-5 space-y-4">
              <h2 className="font-display text-base font-bold hx-text-primary">
                8-Digit Phone Pairing Code
              </h2>
              <p className="text-xs hx-text-secondary">
                Link WhatsApp Web without scanning a camera QR by requesting an 8-character code
                for your target device number.
              </p>
              <input
                type="tel"
                value={pairingPhone}
                onChange={(e) => setPairingPhone(e.target.value)}
                placeholder="+919876543210"
                className="w-full rounded-lg border hx-border hx-surface px-3.5 py-2 text-xs font-mono hx-text-primary"
              />
              {sessionState?.pairingCode && (
                <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-4 text-center">
                  <p className="text-[11px] font-mono hx-text-muted">Pairing Code</p>
                  <p className="font-mono text-2xl font-bold tracking-[0.2em] text-emerald-500 mt-1">
                    {sessionState.pairingCode}
                  </p>
                </div>
              )}
              <button
                type="button"
                onClick={() => void handlePairing('pairing_code')}
                className="px-4 py-2 rounded-lg border hx-border hx-surface text-xs font-semibold hx-text-primary hover:border-emerald-500/50 cursor-pointer"
              >
                Generate 8-Digit Code
              </button>
            </div>
          </div>
        </section>
      )}

      {/* Tab 2: Config & 5-Slot Templates */}
      {activeTab === 'config' && (
        <form
          onSubmit={handleSaveConfigAndTemplates}
          className="rounded-xl border hx-border hx-surface p-6 space-y-6"
        >
          {configDeferred && (
            <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-4 text-xs hx-text-secondary leading-relaxed">
              <strong className="hx-text-primary">Stage 3 Config Storage Pending (501):</strong>{' '}
              <code>GET /api/v2/bots/{bot.id}/config</code> returns{' '}
              <code>BOT_CONFIG_DEFERRED</code>. You can prepare command prefix and 5-slot
              templates below; saving executes a real <code>PUT</code> against the API.
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
            <div className="space-y-1">
              <label htmlFor="cfg-prefix" className="text-xs font-medium hx-text-primary">
                Command Prefix
              </label>
              <input
                id="cfg-prefix"
                type="text"
                maxLength={4}
                value={configForm.prefix}
                onChange={(e) => setConfigForm((f) => ({ ...f, prefix: e.target.value }))}
                className="w-full rounded-lg border hx-border hx-elevated px-3 py-2 text-xs font-mono hx-text-primary"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="cfg-delay" className="text-xs font-medium hx-text-primary">
                Auto-Reply Delay (ms)
              </label>
              <input
                id="cfg-delay"
                type="number"
                min={0}
                max={30000}
                value={configForm.autoReplyDelayMs}
                onChange={(e) =>
                  setConfigForm((f) => ({
                    ...f,
                    autoReplyDelayMs: Number.parseInt(e.target.value || '0', 10)
                  }))
                }
                className="w-full rounded-lg border hx-border hx-elevated px-3 py-2 text-xs font-mono hx-text-primary"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="cfg-footer" className="text-xs font-medium hx-text-primary">
                Footer Signature
              </label>
              <input
                id="cfg-footer"
                type="text"
                value={configForm.footerSignature}
                onChange={(e) => setConfigForm((f) => ({ ...f, footerSignature: e.target.value }))}
                className="w-full rounded-lg border hx-border hx-elevated px-3 py-2 text-xs hx-text-primary"
              />
            </div>
          </div>

          <div className="flex flex-wrap gap-6 text-xs hx-text-primary">
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={configForm.autoReplyEnabled}
                onChange={(e) =>
                  setConfigForm((f) => ({ ...f, autoReplyEnabled: e.target.checked }))
                }
              />
              <span>Enable DM Auto-Reply Engine</span>
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={configForm.allowDmCommands}
                onChange={(e) =>
                  setConfigForm((f) => ({ ...f, allowDmCommands: e.target.checked }))
                }
              />
              <span>Allow Direct-Message Commands</span>
            </label>
          </div>

          <div className="border-t hx-border pt-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="font-display text-sm font-bold hx-text-primary">
                5-Slot Reply Templates (reply1 – reply5)
              </h3>
              <div className="flex flex-wrap gap-1.5">
                {templates.map((slot) => (
                  <button
                    key={slot.slotKey}
                    type="button"
                    onClick={() => setSelectedTemplateSlot(slot.slotKey)}
                    className={`px-3 py-1 rounded text-xs font-mono cursor-pointer ${
                      selectedTemplateSlot === slot.slotKey
                        ? 'bg-emerald-500/15 text-emerald-500 border border-emerald-500/40'
                        : 'border hx-border hx-elevated hx-text-secondary'
                    }`}
                  >
                    {slot.slotKey}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
              <div className="sm:col-span-2 space-y-1">
                <label htmlFor="tpl-content" className="text-xs font-medium hx-text-primary">
                  Message Body ({activeTemplate.slotKey})
                </label>
                <textarea
                  id="tpl-content"
                  rows={4}
                  value={activeTemplate.content}
                  onChange={(e) =>
                    setTemplates((prev) =>
                      prev.map((item) =>
                        item.slotKey === activeTemplate.slotKey
                          ? { ...item, content: e.target.value }
                          : item
                      )
                    )
                  }
                  placeholder="Enter template payload for loop or auto-responder commands..."
                  className="w-full rounded-lg border hx-border hx-elevated p-3 text-xs font-mono hx-text-primary"
                />
              </div>
              <div className="space-y-3">
                <div className="space-y-1">
                  <label htmlFor="tpl-delay" className="text-xs font-medium hx-text-primary">
                    Delay (seconds)
                  </label>
                  <input
                    id="tpl-delay"
                    type="number"
                    min={0}
                    max={3600}
                    value={activeTemplate.delaySeconds}
                    onChange={(e) =>
                      setTemplates((prev) =>
                        prev.map((item) =>
                          item.slotKey === activeTemplate.slotKey
                            ? {
                                ...item,
                                delaySeconds: Number.parseInt(e.target.value || '0', 10)
                              }
                            : item
                        )
                      )
                    }
                    className="w-full rounded-lg border hx-border hx-elevated px-3 py-2 text-xs font-mono hx-text-primary"
                  />
                </div>
                <label className="inline-flex items-center gap-2 text-xs hx-text-primary cursor-pointer">
                  <input
                    type="checkbox"
                    checked={activeTemplate.enabled}
                    onChange={(e) =>
                      setTemplates((prev) =>
                        prev.map((item) =>
                          item.slotKey === activeTemplate.slotKey
                            ? { ...item, enabled: e.target.checked }
                            : item
                        )
                      )
                    }
                  />
                  <span>Slot Enabled</span>
                </label>
              </div>
            </div>
          </div>

          <div className="flex justify-end">
            <button
              type="submit"
              className="px-5 py-2.5 rounded-lg bg-emerald-600 dark:bg-emerald-500 text-white dark:text-zinc-950 text-xs font-semibold cursor-pointer"
            >
              Save Config & Templates
            </button>
          </div>
        </form>
      )}

      {/* Tab 3: Live Logs & Analytics */}
      {activeTab === 'logs' && (
        <section className="space-y-5">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div className="rounded-xl border hx-border hx-surface p-5">
              <p className="text-xs font-mono uppercase hx-text-muted">Messages Processed</p>
              <p className="font-mono text-2xl font-bold hx-tabular hx-text-primary mt-1">
                {metrics.messagesProcessed}
              </p>
            </div>
            <div className="rounded-xl border hx-border hx-surface p-5">
              <p className="text-xs font-mono uppercase hx-text-muted">Commands Executed</p>
              <p className="font-mono text-2xl font-bold hx-tabular hx-text-primary mt-1">
                {metrics.commandsExecuted}
              </p>
            </div>
            <div className="rounded-xl border hx-border hx-surface p-5">
              <p className="text-xs font-mono uppercase hx-text-muted">Worker Uptime (s)</p>
              <p className="font-mono text-2xl font-bold hx-tabular hx-text-primary mt-1">
                {metrics.uptimeSeconds}
              </p>
            </div>
          </div>

          {telemetryDeferred && (
            <p className="text-xs font-mono hx-text-muted">
              Note: Historical worker counters currently report baseline zeros until Stage 3
              Baileys worker telemetry begins emitting. Real-time `/ws/v2` control events appear
              live below.
            </p>
          )}

          <div className="rounded-xl border hx-border hx-surface p-5 space-y-3">
            <h3 className="font-display text-sm font-bold hx-text-primary">
              Event & Telemetry Stream
            </h3>
            {ws.events.length === 0 && logs.length === 0 ? (
              <p className="text-xs hx-text-muted">
                No runtime logs or WebSocket events recorded during this session.
              </p>
            ) : (
              <ul className="space-y-1.5 font-mono text-xs max-h-72 overflow-y-auto">
                {ws.events.map((evt) => (
                  <li
                    key={evt.id}
                    className="rounded border hx-border hx-elevated px-3 py-2 flex items-center justify-between gap-2"
                  >
                    <span className="text-emerald-500">{evt.eventType}</span>
                    <span className="hx-text-secondary truncate flex-1">
                      {JSON.stringify(evt.data)}
                    </span>
                    <span className="hx-text-muted">
                      {new Date(evt.timestamp).toLocaleTimeString()}
                    </span>
                  </li>
                ))}
                {logs.map((item, idx) => (
                  <li
                    key={item.id ?? idx}
                    className="rounded border hx-border hx-elevated px-3 py-2 flex items-center justify-between gap-2"
                  >
                    <span className="hx-text-muted">{item.level ?? 'info'}</span>
                    <span className="hx-text-primary flex-1">{item.message}</span>
                    <span className="hx-text-muted">{item.timestamp}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </section>
      )}
    </div>
  );
}
