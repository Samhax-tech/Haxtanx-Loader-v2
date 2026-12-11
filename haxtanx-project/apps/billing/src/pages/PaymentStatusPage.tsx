import { useCallback, useEffect, useState } from 'react';
import { buildCrossAppUrl, formatInr, type PaymentRecord } from '@haxtanx/shared';
import { AuthGateCard } from '../components/AuthGateCard';
import { AlertIcon, ArrowRightIcon, RefreshIcon } from '../components/Icons';
import { PaymentStatusBadge } from '../components/StatusPill';
import { ApiRequestError, fetchPaymentStatus, PANEL_APP_URL } from '../lib/api';
import { useAuth } from '../lib/auth';
import { Link } from '../lib/router';

export function PaymentStatusPage({ paymentId }: { paymentId: string }) {
  const { status } = useAuth();
  const [payment, setPayment] = useState<PaymentRecord | null>(null);
  const [loading, setLoading] = useState(true);
  const [errorState, setErrorState] = useState<{ message: string; deferred?: boolean } | null>(
    null
  );

  const loadPayment = useCallback(async () => {
    setLoading(true);
    setErrorState(null);
    try {
      const res = await fetchPaymentStatus(paymentId);
      setPayment(res.payment);
    } catch (err) {
      setPayment(null);
      if (err instanceof ApiRequestError) {
        setErrorState({
          message: err.isDeferredBackend
            ? 'Payment verification endpoint (/api/v2/billing/payments/:id) requires Stage 2 Billing API provisioning.'
            : `${err.code}: ${err.message}`,
          deferred: err.isDeferredBackend
        });
      } else {
        setErrorState({ message: 'Unable to fetch payment status.' });
      }
    } finally {
      setLoading(false);
    }
  }, [paymentId]);

  useEffect(() => {
    if (status === 'authenticated') {
      void loadPayment();
    }
  }, [status, loadPayment]);

  if (status === 'loading') {
    return (
      <div className="mx-auto max-w-3xl px-4 py-20 text-center text-sm hx-text-secondary">
        Checking session state...
      </div>
    );
  }

  if (status === 'unauthenticated') {
    return (
      <AuthGateCard
        title="Sign in to view payment status"
        description="Payment receipts and UTR review statuses are tenant-scoped to the authenticated account owner."
      />
    );
  }

  const panelUrl = buildCrossAppUrl(PANEL_APP_URL, '/dashboard');

  return (
    <div className="mx-auto max-w-3xl px-4 sm:px-6 py-14 space-y-8">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="text-xs font-mono uppercase tracking-[0.14em] text-emerald-600 dark:text-emerald-400">
            Payment Status Tracker
          </p>
          <h1 className="font-display text-2xl sm:text-3xl font-bold hx-text-primary mt-1">
            Order {paymentId}
          </h1>
        </div>
        <button
          type="button"
          onClick={() => void loadPayment()}
          disabled={loading}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg border hx-border hx-surface text-xs font-semibold hx-text-primary hover:border-emerald-500/50 cursor-pointer"
        >
          <RefreshIcon className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh Status
        </button>
      </header>

      {errorState && (
        <div
          role="alert"
          className={`rounded-xl border p-6 flex items-start gap-3 ${
            errorState.deferred
              ? 'border-amber-500/40 bg-amber-500/10'
              : 'border-rose-500/40 bg-rose-500/10'
          }`}
        >
          <AlertIcon
            className={`h-5 w-5 shrink-0 mt-0.5 ${
              errorState.deferred ? 'text-amber-500' : 'text-rose-500'
            }`}
          />
          <div className="space-y-2">
            <p className="text-sm font-semibold hx-text-primary">
              {errorState.deferred ? 'Stage 2 Billing API Pending' : 'Payment Lookup Failed'}
            </p>
            <p className="text-xs hx-text-secondary leading-relaxed">{errorState.message}</p>
          </div>
        </div>
      )}

      {payment && (
        <section className="rounded-xl border hx-border hx-surface p-6 space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-4 border-b hx-border pb-4">
            <div>
              <p className="font-display text-lg font-bold hx-text-primary">{payment.planName}</p>
              <p className="text-xs font-mono hx-text-muted mt-0.5">
                Method: {payment.method === 'upi_gateway' ? 'UPI Gateway' : 'Manual UTR'}
              </p>
            </div>
            <PaymentStatusBadge status={payment.status} />
          </div>

          <dl className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-sm">
            <div className="rounded-lg border hx-border hx-elevated p-4">
              <dt className="text-xs font-mono uppercase hx-text-muted">Amount</dt>
              <dd className="font-mono text-xl font-bold hx-tabular hx-text-primary mt-1">
                {formatInr(payment.amountInr)}
              </dd>
            </div>
            <div className="rounded-lg border hx-border hx-elevated p-4">
              <dt className="text-xs font-mono uppercase hx-text-muted">UTR Reference</dt>
              <dd className="font-mono text-base font-semibold hx-text-primary mt-1">
                {payment.utrNumber ?? 'Not submitted'}
              </dd>
            </div>
          </dl>

          {payment.rejectionReason && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-4 text-xs text-rose-400">
              Rejection reason: {payment.rejectionReason}
            </div>
          )}

          <div className="flex flex-wrap items-center gap-3 pt-2">
            <a
              href={panelUrl}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-emerald-600 dark:bg-emerald-500 text-white dark:text-zinc-950 text-sm font-semibold"
            >
              Open Bot Panel Dashboard
              <ArrowRightIcon className="h-4 w-4" />
            </a>
            <Link
              to="/history"
              className="inline-flex items-center px-4 py-2.5 rounded-lg border hx-border hx-surface text-sm font-medium hx-text-primary"
            >
              View Payment History
            </Link>
          </div>
        </section>
      )}
    </div>
  );
}
