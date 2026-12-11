import { useCallback, useEffect, useState } from 'react';
import {
  formatInr,
  type PaymentRecord,
  type SubscriptionRecord
} from '@haxtanx/shared';
import { AuthGateCard } from '../components/AuthGateCard';
import { AlertIcon, RefreshIcon } from '../components/Icons';
import { PaymentStatusBadge, SubscriptionStatusBadge } from '../components/StatusPill';
import { ApiRequestError, fetchSubscriptionHistory } from '../lib/api';
import { useAuth } from '../lib/auth';
import { Link } from '../lib/router';

export function HistoryPage() {
  const { status } = useAuth();
  const [subscriptions, setSubscriptions] = useState<SubscriptionRecord[]>([]);
  const [payments, setPayments] = useState<PaymentRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [deferredMessage, setDeferredMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<'payments' | 'subscriptions'>('payments');

  const loadHistory = useCallback(async () => {
    setLoading(true);
    setDeferredMessage(null);
    setErrorMessage(null);
    try {
      const data = await fetchSubscriptionHistory();
      setSubscriptions(data.subscriptions);
      setPayments(data.payments);
    } catch (err) {
      if (err instanceof ApiRequestError) {
        if (err.isDeferredBackend) {
          setDeferredMessage(
            'Subscription and payment ledger endpoints (/api/v2/billing/subscriptions) require Stage 2 Billing API provisioning.'
          );
        } else {
          setErrorMessage(`${err.code}: ${err.message}`);
        }
      } else {
        setErrorMessage('Failed to load billing history.');
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (status === 'authenticated') {
      void loadHistory();
    }
  }, [status, loadHistory]);

  if (status === 'loading') {
    return (
      <div className="mx-auto max-w-6xl px-4 py-20 text-center text-sm hx-text-secondary">
        Loading billing session...
      </div>
    );
  }

  if (status === 'unauthenticated') {
    return (
      <AuthGateCard
        title="Sign in to view billing & subscription history"
        description="Inspect past UPI payments, UTR submissions, trial windows, and subscription invoices for your account."
      />
    );
  }

  return (
    <div className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8 py-12 sm:py-16 space-y-8">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="text-xs font-mono uppercase tracking-[0.14em] text-emerald-600 dark:text-emerald-400">
            Account Ledger
          </p>
          <h1 className="font-display text-3xl font-extrabold tracking-tight hx-text-primary mt-1">
            Subscription & Payment History
          </h1>
        </div>
        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={() => void loadHistory()}
            disabled={loading}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg border hx-border hx-surface text-xs font-semibold hx-text-primary cursor-pointer"
          >
            <RefreshIcon className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <Link
            to="/pricing"
            className="inline-flex items-center px-4 py-2 rounded-lg bg-emerald-600 dark:bg-emerald-500 text-white dark:text-zinc-950 text-xs font-semibold"
          >
            Buy Plan
          </Link>
        </div>
      </header>

      {deferredMessage && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-5 flex items-start gap-3">
          <AlertIcon className="h-5 w-5 text-amber-500 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <p className="text-sm font-semibold hx-text-primary">Stage 2 Billing API Pending</p>
            <p className="text-xs hx-text-secondary leading-relaxed">{deferredMessage}</p>
          </div>
        </div>
      )}

      {errorMessage && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-5 text-xs text-rose-400">
          {errorMessage}
        </div>
      )}

      <div className="flex items-center gap-2 border-b hx-border pb-3">
        <button
          type="button"
          onClick={() => setActiveTab('payments')}
          className={`px-4 py-2 rounded-lg text-sm font-semibold cursor-pointer transition-colors ${
            activeTab === 'payments'
              ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
              : 'hx-text-secondary hover:hx-text-primary'
          }`}
        >
          Payments ({payments.length})
        </button>
        <button
          type="button"
          onClick={() => setActiveTab('subscriptions')}
          className={`px-4 py-2 rounded-lg text-sm font-semibold cursor-pointer transition-colors ${
            activeTab === 'subscriptions'
              ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
              : 'hx-text-secondary hover:hx-text-primary'
          }`}
        >
          Subscriptions ({subscriptions.length})
        </button>
      </div>

      {activeTab === 'payments' ? (
        <div className="rounded-xl border hx-border hx-surface overflow-hidden">
          {loading ? (
            <div className="p-10 text-center text-sm hx-text-secondary">
              Loading payment records...
            </div>
          ) : payments.length === 0 ? (
            <div className="p-12 text-center space-y-3">
              <p className="font-display text-base font-semibold hx-text-primary">
                No payments recorded yet
              </p>
              <p className="text-xs hx-text-secondary max-w-md mx-auto">
                Once you initiate a UPI gateway or manual UTR purchase on Checkout, every
                transaction and verification receipt will appear here.
              </p>
              <Link
                to="/checkout?plan=plan_15d"
                className="inline-flex items-center px-4 py-2 rounded-lg bg-emerald-600 dark:bg-emerald-500 text-white dark:text-zinc-950 text-xs font-semibold"
              >
                Start Checkout
              </Link>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b hx-border hx-elevated text-xs font-mono uppercase hx-text-muted">
                    <th className="py-3 px-4">Order</th>
                    <th className="py-3 px-4">Plan</th>
                    <th className="py-3 px-4">Method</th>
                    <th className="py-3 px-4">UTR</th>
                    <th className="py-3 px-4">Amount</th>
                    <th className="py-3 px-4">Status</th>
                    <th className="py-3 px-4 text-right">Receipt</th>
                  </tr>
                </thead>
                <tbody className="divide-y hx-border">
                  {payments.map((payment) => (
                    <tr key={payment.id}>
                      <td className="py-3.5 px-4 font-mono text-xs hx-text-secondary">
                        {payment.id.slice(0, 12)}
                      </td>
                      <td className="py-3.5 px-4 font-medium hx-text-primary">
                        {payment.planName}
                      </td>
                      <td className="py-3.5 px-4 text-xs font-mono hx-text-secondary">
                        {payment.method}
                      </td>
                      <td className="py-3.5 px-4 font-mono text-xs hx-text-primary">
                        {payment.utrNumber ?? '—'}
                      </td>
                      <td className="py-3.5 px-4 font-mono font-bold hx-tabular hx-text-primary">
                        {formatInr(payment.amountInr)}
                      </td>
                      <td className="py-3.5 px-4">
                        <PaymentStatusBadge status={payment.status} />
                      </td>
                      <td className="py-3.5 px-4 text-right">
                        <Link
                          to={`/payments/${payment.id}`}
                          className="text-xs font-semibold text-emerald-600 dark:text-emerald-400 hover:underline"
                        >
                          Inspect
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : (
        <div className="rounded-xl border hx-border hx-surface overflow-hidden">
          {loading ? (
            <div className="p-10 text-center text-sm hx-text-secondary">
              Loading subscriptions...
            </div>
          ) : subscriptions.length === 0 ? (
            <div className="p-12 text-center space-y-3">
              <p className="font-display text-base font-semibold hx-text-primary">
                No subscription periods recorded
              </p>
              <p className="text-xs hx-text-secondary max-w-md mx-auto">
                Active 12-hour trials, paid plans, and +24h referral extensions will appear in this
                ledger.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b hx-border hx-elevated text-xs font-mono uppercase hx-text-muted">
                    <th className="py-3 px-4">Plan</th>
                    <th className="py-3 px-4">Source</th>
                    <th className="py-3 px-4">Bot Limit</th>
                    <th className="py-3 px-4">Starts</th>
                    <th className="py-3 px-4">Expires</th>
                    <th className="py-3 px-4">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y hx-border">
                  {subscriptions.map((sub) => (
                    <tr key={sub.id}>
                      <td className="py-3.5 px-4 font-medium hx-text-primary">{sub.planName}</td>
                      <td className="py-3.5 px-4 font-mono text-xs hx-text-secondary capitalize">
                        {sub.source}
                      </td>
                      <td className="py-3.5 px-4 font-mono hx-tabular hx-text-primary">
                        {sub.maxBots} bots
                      </td>
                      <td className="py-3.5 px-4 font-mono text-xs hx-text-secondary">
                        {new Date(sub.startsAt).toLocaleString()}
                      </td>
                      <td className="py-3.5 px-4 font-mono text-xs hx-text-secondary">
                        {new Date(sub.expiresAt).toLocaleString()}
                      </td>
                      <td className="py-3.5 px-4">
                        <SubscriptionStatusBadge status={sub.status} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
