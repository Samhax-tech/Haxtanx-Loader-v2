import { useCallback, useEffect, useState } from 'react';
import {
  formatInr,
  PAID_SUBSCRIPTION_PLANS,
  type BotResource,
  type SubscriptionRecord
} from '@haxtanx/shared';
import { AuthGateCard } from '../components/AuthGateCard';
import { AlertIcon, ArrowRightIcon, RefreshIcon } from '../components/Icons';
import { SubscriptionStatusBadge } from '../components/StatusPill';
import {
  ApiRequestError,
  fetchSubscriptionHistory,
  listMyBotsSummary
} from '../lib/api';
import { useAuth } from '../lib/auth';
import { Link } from '../lib/router';

function formatRemainingWindow(expiresAtIso: string): string {
  const diffMs = new Date(expiresAtIso).getTime() - Date.now();
  if (!Number.isFinite(diffMs) || diffMs <= 0) {
    return 'Expired';
  }
  const totalHours = Math.floor(diffMs / 3600000);
  const days = Math.floor(totalHours / 24);
  const hours = totalHours % 24;
  return days > 0 ? `${days}d ${hours}h remaining` : `${hours}h remaining`;
}

export function RenewalsPage() {
  const { status } = useAuth();
  const [currentSub, setCurrentSub] = useState<SubscriptionRecord | null>(null);
  const [bots, setBots] = useState<BotResource[]>([]);
  const [loading, setLoading] = useState(true);
  const [deferredBilling, setDeferredBilling] = useState(false);

  const loadRenewalContext = useCallback(async () => {
    setLoading(true);
    setDeferredBilling(false);

    const [botsResult, subResult] = await Promise.allSettled([
      listMyBotsSummary(),
      fetchSubscriptionHistory()
    ]);

    if (botsResult.status === 'fulfilled') {
      setBots(botsResult.value.items);
    }

    if (subResult.status === 'fulfilled') {
      setCurrentSub(subResult.value.currentSubscription);
    } else if (
      subResult.reason instanceof ApiRequestError &&
      subResult.reason.isDeferredBackend
    ) {
      setDeferredBilling(true);
    }

    setLoading(false);
  }, []);

  useEffect(() => {
    if (status === 'authenticated') {
      void loadRenewalContext();
    }
  }, [status, loadRenewalContext]);

  if (status === 'loading') {
    return (
      <div className="mx-auto max-w-6xl px-4 py-20 text-center text-sm hx-text-secondary">
        Checking subscription context...
      </div>
    );
  }

  if (status === 'unauthenticated') {
    return (
      <AuthGateCard
        title="Sign in to manage renewals & bot capacity"
        description="View your active expiry timer, compare live bot usage against plan limits, and renew or upgrade seamlessly."
      />
    );
  }

  return (
    <div className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8 py-12 sm:py-16 space-y-10">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="text-xs font-mono uppercase tracking-[0.14em] text-emerald-600 dark:text-emerald-400">
            Capacity & Continuity
          </p>
          <h1 className="font-display text-3xl font-extrabold tracking-tight hx-text-primary mt-1">
            Expiry & Renewal Management
          </h1>
        </div>
        <button
          type="button"
          onClick={() => void loadRenewalContext()}
          disabled={loading}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg border hx-border hx-surface text-xs font-semibold hx-text-primary cursor-pointer"
        >
          <RefreshIcon className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          Sync Account
        </button>
      </header>

      {deferredBilling && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-5 flex items-start gap-3">
          <AlertIcon className="h-5 w-5 text-amber-500 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <p className="text-sm font-semibold hx-text-primary">
              Stage 2 Subscription Entitlements API Pending
            </p>
            <p className="text-xs hx-text-secondary leading-relaxed">
              Your live bot count ({bots.length} bots) is fetched directly from{' '}
              <code>/api/v2/bots</code>. Subscription expiry timestamps require Stage 2 billing
              tables to be provisioned.
            </p>
          </div>
        </div>
      )}

      <section className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="rounded-xl border hx-border hx-surface p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="font-display text-base font-bold hx-text-primary">
              Current Subscription
            </h2>
            {currentSub && <SubscriptionStatusBadge status={currentSub.status} />}
          </div>
          {currentSub ? (
            <div className="space-y-3">
              <p className="font-display text-2xl font-bold hx-text-primary">
                {currentSub.planName}
              </p>
              <p className="font-mono text-sm text-emerald-600 dark:text-emerald-400">
                {formatRemainingWindow(currentSub.expiresAt)}
              </p>
              <p className="text-xs font-mono hx-text-muted">
                Expires {new Date(currentSub.expiresAt).toLocaleString()}
              </p>
            </div>
          ) : (
            <div className="space-y-2">
              <p className="text-sm font-medium hx-text-primary">
                {deferredBilling
                  ? 'Subscription status awaiting Stage 2 API'
                  : 'No active paid or trial subscription'}
              </p>
              <p className="text-xs hx-text-secondary">
                Choose a paid tier below to activate 2 to 5 concurrent bot slots.
              </p>
            </div>
          )}
        </div>

        <div className="rounded-xl border hx-border hx-surface p-6 space-y-4">
          <h2 className="font-display text-base font-bold hx-text-primary">
            Live Bot Fleet Usage
          </h2>
          <div className="flex items-baseline gap-2">
            <span className="font-mono text-3xl font-extrabold hx-tabular hx-text-primary">
              {bots.length}
            </span>
            <span className="text-sm font-mono hx-text-muted">
              / {currentSub ? `${currentSub.maxBots} licensed slots` : 'bots provisioned on account'}
            </span>
          </div>
          <p className="text-xs hx-text-secondary">
            When downgrading or renewing to a smaller tier, ensure active bots fit within the
            selected tier&apos;s concurrent slot cap.
          </p>
        </div>
      </section>

      <section className="space-y-4">
        <h2 className="font-display text-xl font-bold hx-text-primary">
          Renew or Upgrade Immediately
        </h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {PAID_SUBSCRIPTION_PLANS.map((plan) => {
            const fitsExistingBots = bots.length <= plan.maxBots;
            return (
              <div
                key={plan.code}
                className="rounded-xl border hx-border hx-surface p-5 flex flex-col justify-between space-y-4"
              >
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between">
                    <h3 className="font-display font-bold hx-text-primary">{plan.name}</h3>
                    <span className="font-mono font-bold hx-tabular text-emerald-600 dark:text-emerald-400">
                      {formatInr(plan.priceInr)}
                    </span>
                  </div>
                  <p className="text-xs font-mono hx-text-muted">
                    {plan.durationLabel} · {plan.maxBots} bots
                  </p>
                  {!fitsExistingBots && (
                    <p className="text-[11px] text-amber-500 pt-1">
                      Exceeds cap: you currently own {bots.length} bots.
                    </p>
                  )}
                </div>
                <Link
                  to={`/checkout?plan=${plan.code}`}
                  className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-lg border hx-border hx-elevated text-xs font-semibold hx-text-primary hover:border-emerald-500/50"
                >
                  Renew with {plan.name}
                  <ArrowRightIcon className="h-3.5 w-3.5" />
                </Link>
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}
