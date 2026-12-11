import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  BOT_NAME_MAX_LENGTH,
  BOT_NAME_MIN_LENGTH,
  buildCrossAppUrl,
  type BotResource,
  type BotStatus,
  type SubscriptionRecord,
  type TrialEligibilityState
} from '@haxtanx/shared';
import {
  AlertIcon,
  BotIcon,
  ExternalLinkIcon,
  PlusIcon,
  RefreshIcon
} from '../components/Icons';
import { BotStatusBadge, WsStatusBadge } from '../components/StatusBadges';
import {
  BILLING_APP_URL,
  createBot,
  fetchCustomerBillingSummary,
  listMyBots,
  PanelApiError,
  submitTrialAppeal
} from '../lib/api';
import { useAuth } from '../lib/auth';
import { Link } from '../lib/router';
import { useBotWebSocket, type WsSubscriptionRequest } from '../lib/ws';

export function DashboardPage() {
  const { user } = useAuth();
  const [bots, setBots] = useState<BotResource[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [subscription, setSubscription] = useState<SubscriptionRecord | null>(null);
  const [trial, setTrial] = useState<TrialEligibilityState | null>(null);
  const [billingDeferred, setBillingDeferred] = useState(false);

  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<BotStatus | 'all'>('all');

  const [showCreateModal, setShowCreateModal] = useState(false);
  const [newBotName, setNewBotName] = useState('');
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);

  const [appealNote, setAppealNote] = useState('');
  const [appealing, setAppealing] = useState(false);
  const [appealMessage, setAppealMessage] = useState<string | null>(null);

  const loadWorkspace = useCallback(async () => {
    setLoading(true);
    setError(null);

    const [botsRes, billingRes] = await Promise.allSettled([
      listMyBots({ page: 1, pageSize: 50 }),
      fetchCustomerBillingSummary()
    ]);

    if (botsRes.status === 'fulfilled') {
      setBots(botsRes.value.items);
    } else {
      const reason = botsRes.reason;
      setError(reason instanceof PanelApiError ? reason.message : 'Unable to load bots.');
    }

    if (billingRes.status === 'fulfilled') {
      setSubscription(billingRes.value.currentSubscription);
      setTrial(billingRes.value.trial);
      setBillingDeferred(false);
    } else if (
      billingRes.reason instanceof PanelApiError &&
      billingRes.reason.isDeferredBackend
    ) {
      setBillingDeferred(true);
    }

    setLoading(false);
  }, []);

  useEffect(() => {
    void loadWorkspace();
  }, [loadWorkspace]);

  const wsSubscriptions = useMemo<WsSubscriptionRequest[]>(
    () => bots.slice(0, 10).map((bot) => ({ channel: 'bot', botId: bot.id })),
    [bots]
  );

  const ws = useBotWebSocket({
    enabled: bots.length > 0,
    subscriptions: wsSubscriptions
  });

  const filteredBots = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return bots.filter((bot) => {
      if (statusFilter !== 'all' && bot.status !== statusFilter) return false;
      if (q && !bot.name.toLowerCase().includes(q) && !bot.id.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [bots, searchQuery, statusFilter]);

  const handleCreateBot = async (event: FormEvent) => {
    event.preventDefault();
    setCreateError(null);
    const trimmed = newBotName.trim();
    if (trimmed.length < BOT_NAME_MIN_LENGTH || trimmed.length > BOT_NAME_MAX_LENGTH) {
      setCreateError(
        `Bot name must be between ${BOT_NAME_MIN_LENGTH} and ${BOT_NAME_MAX_LENGTH} characters.`
      );
      return;
    }

    setCreating(true);
    try {
      const res = await createBot(trimmed);
      setBots((prev) => [res.bot, ...prev]);
      setNewBotName('');
      setShowCreateModal(false);
    } catch (err) {
      setCreateError(err instanceof PanelApiError ? err.message : 'Failed to create bot.');
    } finally {
      setCreating(false);
    }
  };

  const handleSubmitAppeal = async (event: FormEvent) => {
    event.preventDefault();
    if (!appealNote.trim()) return;
    setAppealing(true);
    setAppealMessage(null);
    try {
      const res = await submitTrialAppeal(appealNote.trim());
      setTrial(res.trial);
      setAppealMessage('Trial appeal submitted for Full Owner review.');
      setAppealNote('');
    } catch (err) {
      setAppealMessage(err instanceof PanelApiError ? err.message : 'Unable to submit appeal.');
    } finally {
      setAppealing(false);
    }
  };

  const billingPricingUrl = buildCrossAppUrl(BILLING_APP_URL, '/pricing');
  const billingRenewalsUrl = buildCrossAppUrl(BILLING_APP_URL, '/renewals');
  const billingReferralsUrl = buildCrossAppUrl(BILLING_APP_URL, '/referrals');

  return (
    <div className="mx-auto max-w-7xl space-y-8">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="text-xs font-mono uppercase tracking-[0.14em] text-emerald-600 dark:text-emerald-400">
            Customer Dashboard
          </p>
          <h1 className="font-display text-2xl sm:text-3xl font-extrabold tracking-tight hx-text-primary mt-1">
            Welcome back, {user?.name || user?.username || 'Operator'}
          </h1>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {bots.length > 0 && <WsStatusBadge status={ws.status} />}
          <button
            type="button"
            onClick={() => void loadWorkspace()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border hx-border hx-surface text-xs font-semibold hx-text-primary cursor-pointer"
          >
            <RefreshIcon className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <button
            type="button"
            onClick={() => {
              setCreateError(null);
              setShowCreateModal(true);
            }}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 dark:bg-emerald-500 dark:hover:bg-emerald-400 text-white dark:text-zinc-950 text-xs font-semibold cursor-pointer"
          >
            <PlusIcon className="h-3.5 w-3.5" />
            Create Bot
          </button>
        </div>
      </header>

      {/* Account, Plan & Quota Overview */}
      <section className="grid grid-cols-1 md:grid-cols-3 gap-5">
        <div className="rounded-xl border hx-border hx-surface p-5 space-y-3">
          <p className="text-xs font-mono uppercase hx-text-muted">Account Identity</p>
          <div className="space-y-1">
            <p className="font-display text-lg font-bold hx-text-primary truncate">
              @{user?.username || 'account'}
            </p>
            <p className="text-xs font-mono hx-text-secondary truncate">
              {user?.email || user?.phoneNumber}
            </p>
          </div>
          <div className="pt-2 border-t hx-border flex items-center justify-between text-xs">
            <span className="hx-text-muted">
              Email: {user?.emailVerified ? 'Verified' : 'Unverified'}
            </span>
            <Link
              to="/dashboard/settings"
              className="text-emerald-600 dark:text-emerald-400 font-medium hover:underline"
            >
              Settings
            </Link>
          </div>
        </div>

        <div className="rounded-xl border hx-border hx-surface p-5 space-y-3">
          <p className="text-xs font-mono uppercase hx-text-muted">Subscription & Trial</p>
          {subscription ? (
            <div className="space-y-1">
              <p className="font-display text-lg font-bold hx-text-primary">
                {subscription.planName}
              </p>
              <p className="text-xs font-mono text-emerald-500">
                Active · {subscription.maxBots} max bots
              </p>
              <p className="text-[11px] font-mono hx-text-muted">
                Expires {new Date(subscription.expiresAt).toLocaleString()}
              </p>
            </div>
          ) : (
            <div className="space-y-1">
              <p className="font-display text-base font-bold hx-text-primary">
                {billingDeferred
                  ? 'Billing & Trial Entitlements Pending Stage 2'
                  : trial?.status === 'soft_gated'
                    ? '12h Trial Soft-Gated (Shared IP)'
                    : 'No Active Paid Plan'}
              </p>
              <p className="text-xs hx-text-secondary">
                {billingDeferred
                  ? 'Stage 2 backend APIs will surface live subscription expiry and trial eligibility here.'
                  : 'Upgrade starting at ₹64 or appeal soft-gating below.'}
              </p>
            </div>
          )}
          <div className="pt-2 border-t hx-border flex items-center justify-between text-xs">
            <a
              href={billingPricingUrl}
              className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-semibold hover:underline"
            >
              View INR Plans
              <ExternalLinkIcon className="h-3 w-3" />
            </a>
            <a href={billingRenewalsUrl} className="hx-text-muted hover:hx-text-primary">
              Renewals
            </a>
          </div>
        </div>

        <div className="rounded-xl border hx-border hx-surface p-5 space-y-3">
          <p className="text-xs font-mono uppercase hx-text-muted">Bot Fleet & Referrals</p>
          <div className="flex items-baseline gap-2">
            <span className="font-mono text-3xl font-extrabold hx-tabular hx-text-primary">
              {bots.length}
            </span>
            <span className="text-xs font-mono hx-text-muted">
              {subscription ? `/ ${subscription.maxBots} allowed bots` : 'tenant bots'}
            </span>
          </div>
          <div className="pt-2 border-t hx-border flex items-center justify-between text-xs">
            <span className="hx-text-secondary">
              {bots.filter((b) => b.status === 'active').length} active
            </span>
            <a
              href={billingReferralsUrl}
              className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-medium hover:underline"
            >
              +24h Referrals
              <ExternalLinkIcon className="h-3 w-3" />
            </a>
          </div>
        </div>
      </section>

      {/* Soft-Gated Trial Appeal Form (Only when backend reports soft_gated + canAppeal) */}
      {trial?.status === 'soft_gated' && trial.canAppeal && (
        <section className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-5 space-y-3">
          <div className="space-y-1">
            <h2 className="font-display text-base font-bold hx-text-primary">
              Shared-IP Trial Soft-Gate Notice
            </h2>
            <p className="text-xs hx-text-secondary leading-relaxed">
              This network matched an existing trial fingerprint. You can unlock immediately by
              purchasing any paid plan (₹64+) or request a Full Owner trial review below.
            </p>
          </div>
          <form onSubmit={handleSubmitAppeal} className="flex flex-col sm:flex-row gap-2.5">
            <input
              type="text"
              value={appealNote}
              onChange={(e) => setAppealNote(e.target.value)}
              placeholder="Explain why you need a manual 12h trial unlock (e.g. mobile carrier NAT)..."
              className="flex-1 rounded-lg border hx-border hx-surface px-3.5 py-2 text-xs hx-text-primary"
            />
            <button
              type="submit"
              disabled={appealing}
              className="px-4 py-2 rounded-lg bg-emerald-600 dark:bg-emerald-500 text-white dark:text-zinc-950 text-xs font-semibold cursor-pointer"
            >
              {appealing ? 'Submitting...' : 'Submit Appeal'}
            </button>
          </form>
          {appealMessage && <p className="text-xs hx-text-primary">{appealMessage}</p>}
        </section>
      )}

      {error && (
        <div
          role="alert"
          className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 flex items-center gap-3 text-xs text-rose-500 dark:text-rose-400"
        >
          <AlertIcon className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Bot Fleet List */}
      <section className="rounded-xl border hx-border hx-surface overflow-hidden">
        <div className="p-5 border-b hx-border flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-lg font-bold hx-text-primary">Your WhatsApp Bots</h2>
            <p className="text-xs hx-text-muted">
              Select a bot to configure QR/8-digit pairing, command templates, and live operations.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter bots..."
              aria-label="Filter bots"
              className="rounded-lg border hx-border hx-elevated px-3 py-1.5 text-xs hx-text-primary focus:outline-none focus:border-emerald-500"
            />
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value as BotStatus | 'all')}
              aria-label="Filter by bot status"
              className="rounded-lg border hx-border hx-elevated px-3 py-1.5 text-xs hx-text-primary focus:outline-none focus:border-emerald-500"
            >
              <option value="all">All Statuses</option>
              <option value="inactive">Inactive</option>
              <option value="provisioning">Provisioning</option>
              <option value="active">Active</option>
              <option value="suspended">Suspended</option>
              <option value="archived">Archived</option>
            </select>
          </div>
        </div>

        {loading ? (
          <div className="p-12 text-center text-sm hx-text-secondary">Loading bot fleet...</div>
        ) : filteredBots.length === 0 ? (
          <div className="p-12 text-center space-y-3">
            <BotIcon className="h-9 w-9 mx-auto hx-text-muted" />
            <p className="font-display text-base font-semibold hx-text-primary">
              {bots.length === 0 ? 'No bots created yet' : 'No bots match your filters'}
            </p>
            <p className="text-xs hx-text-secondary max-w-md mx-auto">
              Create your first tenant-isolated WhatsApp bot to manage pairing, templates, and
              telemetry.
            </p>
            {bots.length === 0 && (
              <button
                type="button"
                onClick={() => setShowCreateModal(true)}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-600 dark:bg-emerald-500 text-white dark:text-zinc-950 text-xs font-semibold cursor-pointer"
              >
                <PlusIcon className="h-3.5 w-3.5" />
                Create First Bot
              </button>
            )}
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 p-5">
            {filteredBots.map((bot) => (
              <Link
                key={bot.id}
                to={`/dashboard/bots/${bot.id}`}
                className="rounded-xl border hx-border hx-elevated p-5 space-y-3 hover:border-emerald-500/50 transition-colors block"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <h3 className="font-display font-bold text-base hx-text-primary truncate">
                      {bot.name}
                    </h3>
                    <p className="font-mono text-[11px] hx-text-muted truncate mt-0.5">{bot.id}</p>
                  </div>
                  <BotStatusBadge status={bot.status} />
                </div>
                <div className="flex items-center justify-between pt-2 border-t hx-border text-xs">
                  <span className="font-mono hx-text-muted">
                    Updated {new Date(bot.updatedAt).toLocaleDateString()}
                  </span>
                  <span className="font-semibold text-emerald-600 dark:text-emerald-400">
                    Manage →
                  </span>
                </div>
              </Link>
            ))}
          </div>
        )}
      </section>

      {/* Live WebSocket Event Feed */}
      <section className="rounded-xl border hx-border hx-surface p-5 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="font-display text-sm font-bold hx-text-primary">
            Real-Time WebSocket Events (/ws/v2)
          </h2>
          {ws.statusReason && (
            <span className="text-[11px] font-mono hx-text-muted">{ws.statusReason}</span>
          )}
        </div>
        {ws.events.length === 0 ? (
          <p className="text-xs hx-text-muted">
            Waiting for authenticated bot lifecycle or pairing events over <code>/ws/v2</code>.
          </p>
        ) : (
          <ul className="space-y-1.5 max-h-48 overflow-y-auto text-xs font-mono">
            {ws.events.map((evt) => (
              <li
                key={evt.id}
                className="flex items-center justify-between gap-3 rounded border hx-border hx-elevated px-3 py-2"
              >
                <span className="text-emerald-500">{evt.eventType}</span>
                <span className="hx-text-secondary truncate flex-1">
                  {evt.botId ? `bot:${evt.botId.slice(0, 8)}` : evt.channel}
                </span>
                <span className="hx-text-muted">
                  {new Date(evt.timestamp).toLocaleTimeString()}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>

      {/* Create Bot Modal */}
      {showCreateModal && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="create-bot-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4"
        >
          <div className="w-full max-w-md rounded-xl border hx-border hx-surface p-6 space-y-5">
            <div className="space-y-1">
              <h2 id="create-bot-title" className="font-display text-lg font-bold hx-text-primary">
                Create New WhatsApp Bot
              </h2>
              <p className="text-xs hx-text-secondary">
                Bots are strictly scoped to your account and initialized in <code>inactive</code>{' '}
                status until paired.
              </p>
            </div>

            {createError && (
              <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-400">
                {createError}
              </div>
            )}

            <form onSubmit={handleCreateBot} className="space-y-4">
              <div className="space-y-1">
                <label htmlFor="new-bot-name" className="text-xs font-medium hx-text-primary">
                  Bot Display Name
                </label>
                <input
                  id="new-bot-name"
                  type="text"
                  required
                  minLength={BOT_NAME_MIN_LENGTH}
                  maxLength={BOT_NAME_MAX_LENGTH}
                  value={newBotName}
                  onChange={(e) => setNewBotName(e.target.value)}
                  placeholder="e.g. Support Desk Primary"
                  className="w-full rounded-lg border hx-border hx-elevated px-3.5 py-2.5 text-sm hx-text-primary focus:outline-none focus:border-emerald-500"
                />
              </div>

              <div className="flex items-center justify-end gap-2.5">
                <button
                  type="button"
                  onClick={() => setShowCreateModal(false)}
                  className="px-4 py-2 rounded-lg border hx-border text-xs font-semibold hx-text-secondary cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={creating}
                  className="px-4 py-2 rounded-lg bg-emerald-600 dark:bg-emerald-500 text-white dark:text-zinc-950 text-xs font-semibold cursor-pointer"
                >
                  {creating ? 'Creating...' : 'Create Bot'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
