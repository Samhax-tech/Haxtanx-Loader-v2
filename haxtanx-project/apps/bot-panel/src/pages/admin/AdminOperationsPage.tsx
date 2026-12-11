import { useCallback, useEffect, useState } from 'react';
import {
  formatInr,
  type AdminTrialRecord,
  type PaymentRecord,
  type PlatformSettingsDto,
  type ReferralEntryRecord,
  type SubscriptionRecord
} from '@haxtanx/shared';
import { AlertIcon, RefreshIcon } from '../../components/Icons';
import {
  fetchAdminPayments,
  fetchAdminPlatformSettings,
  fetchAdminReferrals,
  fetchAdminSubscriptions,
  fetchAdminTrials,
  PanelApiError,
  reviewAdminPayment,
  reviewAdminTrial
} from '../../lib/api';

type AdminOpsSection = 'payments' | 'subscriptions' | 'trials' | 'referrals' | 'settings';

export function AdminOperationsPage({ section }: { section: AdminOpsSection }) {
  const [loading, setLoading] = useState(true);
  const [deferredMessage, setDeferredMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [payments, setPayments] = useState<PaymentRecord[]>([]);
  const [subscriptions, setSubscriptions] = useState<SubscriptionRecord[]>([]);
  const [trials, setTrials] = useState<AdminTrialRecord[]>([]);
  const [referrals, setReferrals] = useState<ReferralEntryRecord[]>([]);
  const [settings, setSettings] = useState<PlatformSettingsDto | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setDeferredMessage(null);
    setError(null);
    try {
      if (section === 'payments') {
        const res = await fetchAdminPayments();
        setPayments(res.items);
      } else if (section === 'subscriptions') {
        const res = await fetchAdminSubscriptions();
        setSubscriptions(res.items);
      } else if (section === 'trials') {
        const res = await fetchAdminTrials();
        setTrials(res.items);
      } else if (section === 'referrals') {
        const res = await fetchAdminReferrals();
        setReferrals(res.items);
      } else {
        const res = await fetchAdminPlatformSettings();
        setSettings(res.settings);
      }
    } catch (err) {
      if (err instanceof PanelApiError && err.isDeferredBackend) {
        setDeferredMessage(
          `Admin endpoint /api/v2/admin/${section} requires Stage 2 Billing/Trial/Settings APIs to be provisioned. Zero fake records or local approvals are fabricated.`
        );
      } else {
        setError(err instanceof PanelApiError ? err.message : `Unable to load ${section}.`);
      }
    } finally {
      setLoading(false);
    }
  }, [section]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handlePaymentDecision = async (paymentId: string, decision: 'approve' | 'reject') => {
    setError(null);
    try {
      const res = await reviewAdminPayment(paymentId, decision);
      setPayments((prev) => prev.map((p) => (p.id === paymentId ? res.payment : p)));
    } catch (err) {
      setError(err instanceof PanelApiError ? err.message : 'Payment review action failed.');
    }
  };

  const handleTrialDecision = async (trialId: string, decision: 'approve' | 'deny') => {
    setError(null);
    try {
      const res = await reviewAdminTrial(trialId, decision);
      setTrials((prev) => prev.map((t) => (t.id === trialId ? res.trial : t)));
    } catch (err) {
      setError(err instanceof PanelApiError ? err.message : 'Trial review action failed.');
    }
  };

  const titles: Record<AdminOpsSection, { eyebrow: string; title: string }> = {
    payments: {
      eyebrow: 'Hybrid UPI Verification Queue',
      title: 'Payments & Manual UTR Review'
    },
    subscriptions: {
      eyebrow: 'Entitlements Control',
      title: 'Subscription Management'
    },
    trials: {
      eyebrow: 'Shared-IP Fairness Queue',
      title: 'Trial Abuse & Appeal Review'
    },
    referrals: {
      eyebrow: '+24h Growth Ledger',
      title: 'Referral Administration'
    },
    settings: {
      eyebrow: 'Gateway & Policy Config',
      title: 'Platform Billing Settings'
    }
  };

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="text-xs font-mono uppercase tracking-[0.14em] text-emerald-600 dark:text-emerald-400">
            {titles[section].eyebrow}
          </p>
          <h1 className="font-display text-2xl sm:text-3xl font-extrabold hx-text-primary mt-1">
            {titles[section].title}
          </h1>
        </div>
        <button
          type="button"
          onClick={() => void loadData()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border hx-border hx-surface text-xs font-semibold hx-text-primary cursor-pointer"
        >
          <RefreshIcon className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </header>

      {deferredMessage && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-5 flex items-start gap-3">
          <AlertIcon className="h-5 w-5 text-amber-500 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <p className="text-sm font-semibold hx-text-primary">Stage 2 Admin Endpoint Pending</p>
            <p className="text-xs hx-text-secondary leading-relaxed">{deferredMessage}</p>
          </div>
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-xs text-rose-400">
          {error}
        </div>
      )}

      {!deferredMessage && !loading && section === 'payments' && (
        <div className="rounded-xl border hx-border hx-surface overflow-hidden">
          {payments.length === 0 ? (
            <div className="p-10 text-center text-xs hx-text-secondary">
              No payment orders in queue.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b hx-border hx-elevated font-mono uppercase hx-text-muted">
                    <th className="py-3 px-4">Order</th>
                    <th className="py-3 px-4">Plan</th>
                    <th className="py-3 px-4">Amount</th>
                    <th className="py-3 px-4">UTR</th>
                    <th className="py-3 px-4">Status</th>
                    <th className="py-3 px-4 text-right">Review</th>
                  </tr>
                </thead>
                <tbody className="divide-y hx-border">
                  {payments.map((p) => (
                    <tr key={p.id}>
                      <td className="py-3 px-4 font-mono hx-text-secondary">{p.id.slice(0, 12)}</td>
                      <td className="py-3 px-4 hx-text-primary">{p.planName}</td>
                      <td className="py-3 px-4 font-mono font-bold hx-text-primary">
                        {formatInr(p.amountInr)}
                      </td>
                      <td className="py-3 px-4 font-mono hx-text-primary">{p.utrNumber ?? '—'}</td>
                      <td className="py-3 px-4 font-mono capitalize hx-text-secondary">
                        {p.status}
                      </td>
                      <td className="py-3 px-4 text-right">
                        {p.status === 'pending_review' && (
                          <div className="inline-flex gap-1.5">
                            <button
                              type="button"
                              onClick={() => void handlePaymentDecision(p.id, 'approve')}
                              className="px-2.5 py-1 rounded bg-emerald-600 text-white font-semibold cursor-pointer"
                            >
                              Approve
                            </button>
                            <button
                              type="button"
                              onClick={() => void handlePaymentDecision(p.id, 'reject')}
                              className="px-2.5 py-1 rounded border border-rose-500/40 text-rose-500 cursor-pointer"
                            >
                              Reject
                            </button>
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {!deferredMessage && !loading && section === 'trials' && (
        <div className="rounded-xl border hx-border hx-surface overflow-hidden">
          {trials.length === 0 ? (
            <div className="p-10 text-center text-xs hx-text-secondary">
              No trial appeals pending review.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b hx-border hx-elevated font-mono uppercase hx-text-muted">
                    <th className="py-3 px-4">User</th>
                    <th className="py-3 px-4">Status</th>
                    <th className="py-3 px-4">Appeal Note</th>
                    <th className="py-3 px-4 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y hx-border">
                  {trials.map((t) => (
                    <tr key={t.id}>
                      <td className="py-3 px-4 font-mono hx-text-primary">
                        @{t.username || t.userId.slice(0, 8)}
                      </td>
                      <td className="py-3 px-4 font-mono hx-text-secondary">{t.status}</td>
                      <td className="py-3 px-4 hx-text-secondary">{t.appealNote ?? '—'}</td>
                      <td className="py-3 px-4 text-right">
                        <div className="inline-flex gap-1.5">
                          <button
                            type="button"
                            onClick={() => void handleTrialDecision(t.id, 'approve')}
                            className="px-2.5 py-1 rounded bg-emerald-600 text-white font-semibold cursor-pointer"
                          >
                            Approve Trial
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleTrialDecision(t.id, 'deny')}
                            className="px-2.5 py-1 rounded border border-rose-500/40 text-rose-500 cursor-pointer"
                          >
                            Deny
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {!deferredMessage && !loading && section === 'subscriptions' && (
        <div className="rounded-xl border hx-border hx-surface p-6 text-xs hx-text-secondary">
          Loaded {subscriptions.length} subscription records.
        </div>
      )}

      {!deferredMessage && !loading && section === 'referrals' && (
        <div className="rounded-xl border hx-border hx-surface p-6 text-xs hx-text-secondary">
          Loaded {referrals.length} referral records.
        </div>
      )}

      {!deferredMessage && !loading && section === 'settings' && settings && (
        <div className="rounded-xl border hx-border hx-surface p-6 grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
          <div>
            <p className="font-mono uppercase hx-text-muted">UPI Gateway Provider</p>
            <p className="font-mono font-bold hx-text-primary mt-1">
              {settings.upiGatewayProvider}
            </p>
          </div>
          <div>
            <p className="font-mono uppercase hx-text-muted">Merchant VPA</p>
            <p className="font-mono hx-text-primary mt-1">{settings.merchantUpiVpa ?? 'Unset'}</p>
          </div>
        </div>
      )}
    </div>
  );
}
