import { useMemo, useState, type FormEvent } from 'react';
import {
  formatInr,
  getPlanByCode,
  isValidUtr,
  normalizeUtr,
  PAID_SUBSCRIPTION_PLANS,
  type PaymentRecord,
  type PlanCode
} from '@haxtanx/shared';
import { AuthGateCard } from '../components/AuthGateCard';
import { AlertIcon, ArrowRightIcon, CheckIcon, CopyIcon, ShieldCheckIcon } from '../components/Icons';
import { PaymentStatusBadge } from '../components/StatusPill';
import { ApiRequestError, createBillingCheckout, submitManualUtr } from '../lib/api';
import { useAuth } from '../lib/auth';
import { Link, useRouter } from '../lib/router';

function createIdempotencyKey(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `idk_${Date.now()}_${Math.random().toString(36).slice(2, 12)}`;
}

export function CheckoutPage() {
  const { status } = useAuth();
  const { query, navigate } = useRouter();
  const initialPlanParam = query.get('plan');
  const initialPlan = getPlanByCode(initialPlanParam);

  const [selectedPlanCode, setSelectedPlanCode] = useState<PlanCode>(
    initialPlan && initialPlan.isPaid ? initialPlan.code : 'plan_15d'
  );
  const [paymentMethod, setPaymentMethod] = useState<'upi_gateway' | 'manual_utr'>('upi_gateway');
  const [order, setOrder] = useState<PaymentRecord | null>(null);
  const [utrInput, setUtrInput] = useState('');
  const [submittingCheckout, setSubmittingCheckout] = useState(false);
  const [submittingUtr, setSubmittingUtr] = useState(false);
  const [errorBanner, setErrorBanner] = useState<{
    title: string;
    detail: string;
    deferred?: boolean;
  } | null>(null);
  const [copiedVpa, setCopiedVpa] = useState(false);

  const selectedPlan = useMemo(
    () => getPlanByCode(selectedPlanCode) ?? PAID_SUBSCRIPTION_PLANS[2]!,
    [selectedPlanCode]
  );

  if (status === 'loading') {
    return (
      <div className="mx-auto max-w-4xl px-4 py-20 text-center text-sm hx-text-secondary">
        Verifying your Haxtanx session...
      </div>
    );
  }

  if (status === 'unauthenticated') {
    return (
      <AuthGateCard
        title="Sign in to start UPI checkout"
        description={`You selected the ${selectedPlan.name} plan (${formatInr(
          selectedPlan.priceInr
        )} · ${selectedPlan.durationLabel}). Authenticate on Bot Panel to lock this order to your account.`}
        planCode={selectedPlan.code}
      />
    );
  }

  const handleCreateOrder = async () => {
    setSubmittingCheckout(true);
    setErrorBanner(null);

    try {
      const result = await createBillingCheckout({
        planCode: selectedPlan.code,
        method: paymentMethod,
        idempotencyKey: createIdempotencyKey()
      });
      setOrder(result.payment);
    } catch (err) {
      if (err instanceof ApiRequestError) {
        if (err.isDeferredBackend) {
          setErrorBanner({
            title: 'Stage 2 Billing API Required',
            detail:
              'The checkout endpoint (/api/v2/billing/checkout) is not yet provisioned on this backend instance. Per V2 security policy, Billing never fabricates payment orders or subscription activations on the client.',
            deferred: true
          });
        } else {
          setErrorBanner({
            title: `Checkout failed (${err.code})`,
            detail: err.message
          });
        }
      } else {
        setErrorBanner({
          title: 'Unexpected checkout error',
          detail: err instanceof Error ? err.message : 'Unable to initiate checkout.'
        });
      }
    } finally {
      setSubmittingCheckout(false);
    }
  };

  const handleUtrSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (!order) return;

    const normalized = normalizeUtr(utrInput);
    if (!isValidUtr(normalized)) {
      setErrorBanner({
        title: 'Invalid 12-Digit UTR Format',
        detail: 'Enter the exact 12-digit numeric UPI Transaction Reference (UTR) from your UPI app.'
      });
      return;
    }

    setSubmittingUtr(true);
    setErrorBanner(null);
    try {
      const updated = await submitManualUtr({
        paymentId: order.id,
        utrNumber: normalized
      });
      setOrder(updated.payment);
      navigate(`/payments/${updated.payment.id}`);
    } catch (err) {
      if (err instanceof ApiRequestError) {
        setErrorBanner({
          title: err.isDeferredBackend
            ? 'Stage 2 Billing API Required'
            : `UTR submission rejected (${err.code})`,
          detail: err.message,
          deferred: err.isDeferredBackend
        });
      } else {
        setErrorBanner({
          title: 'UTR submission error',
          detail: 'Failed to submit UTR for review.'
        });
      }
    } finally {
      setSubmittingUtr(false);
    }
  };

  const copyVpa = async (vpa: string) => {
    try {
      await navigator.clipboard.writeText(vpa);
      setCopiedVpa(true);
      setTimeout(() => setCopiedVpa(false), 1800);
    } catch {
      // Clipboard blocked in restricted context
    }
  };

  return (
    <div className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8 py-12 sm:py-16 space-y-10">
      <header className="space-y-2">
        <p className="text-xs font-mono uppercase tracking-[0.14em] text-emerald-600 dark:text-emerald-400">
          Server-Priced INR Checkout
        </p>
        <h1 className="font-display text-3xl font-extrabold tracking-tight hx-text-primary">
          Complete Your Subscription Payment
        </h1>
        <p className="text-sm hx-text-secondary max-w-2xl">
          Pricing and entitlements are verified on the server. Primary UPI gateway checkout uses
          signed webhook confirmation, with a manual 12-digit UTR fallback for Full Owner review.
        </p>
      </header>

      {errorBanner && (
        <div
          role="alert"
          className={`rounded-xl border p-5 flex items-start gap-3.5 ${
            errorBanner.deferred
              ? 'border-amber-500/40 bg-amber-500/10'
              : 'border-rose-500/40 bg-rose-500/10'
          }`}
        >
          <AlertIcon
            className={`h-5 w-5 shrink-0 mt-0.5 ${
              errorBanner.deferred ? 'text-amber-500' : 'text-rose-500'
            }`}
          />
          <div className="space-y-1">
            <h2 className="font-display text-sm font-bold hx-text-primary">{errorBanner.title}</h2>
            <p className="text-xs hx-text-secondary leading-relaxed">{errorBanner.detail}</p>
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8">
        {/* Left column: Plan & Method Selection */}
        <div className="lg:col-span-7 space-y-6">
          <section className="rounded-xl border hx-border hx-surface p-6 space-y-4">
            <h2 className="font-display text-base font-bold hx-text-primary">
              1. Confirm Plan Tier
            </h2>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {PAID_SUBSCRIPTION_PLANS.map((plan) => {
                const active = plan.code === selectedPlan.code;
                return (
                  <button
                    key={plan.code}
                    type="button"
                    disabled={Boolean(order)}
                    onClick={() => setSelectedPlanCode(plan.code)}
                    className={`text-left rounded-lg border p-4 transition-colors cursor-pointer disabled:opacity-65 disabled:cursor-not-allowed ${
                      active
                        ? 'border-emerald-500 bg-emerald-500/10'
                        : 'hx-border hx-elevated hover:border-emerald-500/40'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-display font-semibold text-sm hx-text-primary">
                        {plan.name}
                      </span>
                      <span className="font-mono text-sm font-bold hx-tabular hx-text-primary">
                        {formatInr(plan.priceInr)}
                      </span>
                    </div>
                    <p className="text-xs font-mono hx-text-muted mt-1">
                      {plan.durationLabel} · {plan.maxBots} bots
                    </p>
                  </button>
                );
              })}
            </div>
          </section>

          <section className="rounded-xl border hx-border hx-surface p-6 space-y-4">
            <h2 className="font-display text-base font-bold hx-text-primary">
              2. Select UPI Verification Mode
            </h2>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <button
                type="button"
                disabled={Boolean(order)}
                onClick={() => setPaymentMethod('upi_gateway')}
                className={`text-left rounded-lg border p-4 cursor-pointer disabled:opacity-65 ${
                  paymentMethod === 'upi_gateway'
                    ? 'border-emerald-500 bg-emerald-500/10'
                    : 'hx-border hx-elevated'
                }`}
              >
                <p className="font-display text-sm font-semibold hx-text-primary">
                  UPI Gateway (Primary)
                </p>
                <p className="text-xs hx-text-secondary mt-1 leading-relaxed">
                  Automatic gateway confirmation via HMAC-verified server webhooks.
                </p>
              </button>

              <button
                type="button"
                disabled={Boolean(order)}
                onClick={() => setPaymentMethod('manual_utr')}
                className={`text-left rounded-lg border p-4 cursor-pointer disabled:opacity-65 ${
                  paymentMethod === 'manual_utr'
                    ? 'border-emerald-500 bg-emerald-500/10'
                    : 'hx-border hx-elevated'
                }`}
              >
                <p className="font-display text-sm font-semibold hx-text-primary">
                  Manual UPI + UTR (Fallback)
                </p>
                <p className="text-xs hx-text-secondary mt-1 leading-relaxed">
                  Transfer exact INR via any UPI app and submit your 12-digit UTR for review.
                </p>
              </button>
            </div>

            {!order ? (
              <div className="pt-2">
                <button
                  type="button"
                  disabled={submittingCheckout}
                  onClick={() => void handleCreateOrder()}
                  className="w-full sm:w-auto inline-flex items-center justify-center gap-2 px-6 py-3 rounded-lg bg-emerald-600 hover:bg-emerald-500 dark:bg-emerald-500 dark:hover:bg-emerald-400 disabled:opacity-60 text-white dark:text-zinc-950 text-sm font-semibold cursor-pointer transition-colors"
                >
                  {submittingCheckout
                    ? 'Creating Server Order...'
                    : `Create Payment Order (${formatInr(selectedPlan.priceInr)})`}
                  <ArrowRightIcon className="h-4 w-4" />
                </button>
              </div>
            ) : (
              <div className="rounded-lg border hx-border hx-elevated p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <p className="text-xs font-mono hx-text-muted">Order Reference</p>
                    <p className="font-mono text-sm font-semibold hx-text-primary">{order.id}</p>
                  </div>
                  <PaymentStatusBadge status={order.status} />
                </div>

                {order.upiIntentUri && (
                  <div className="space-y-2 pt-2 border-t hx-border">
                    <p className="text-xs font-medium hx-text-primary">
                      Gateway UPI Intent Ready
                    </p>
                    <a
                      href={order.upiIntentUri}
                      className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-emerald-600 dark:bg-emerald-500 text-white dark:text-zinc-950 text-xs font-semibold"
                    >
                      Launch UPI Payment App
                    </a>
                  </div>
                )}

                {order.merchantVpa && (
                  <div className="space-y-2 pt-2 border-t hx-border">
                    <p className="text-xs font-medium hx-text-primary">
                      Pay Exact Amount ({formatInr(order.amountInr)}) to Merchant VPA
                    </p>
                    <div className="flex items-center justify-between gap-2 rounded-lg border hx-border hx-surface px-3 py-2">
                      <span className="font-mono text-xs hx-text-primary">{order.merchantVpa}</span>
                      <button
                        type="button"
                        onClick={() => void copyVpa(order.merchantVpa!)}
                        className="inline-flex items-center gap-1 text-xs font-medium text-emerald-500 cursor-pointer"
                      >
                        <CopyIcon className="h-3.5 w-3.5" />
                        {copiedVpa ? 'Copied' : 'Copy'}
                      </button>
                    </div>
                  </div>
                )}

                {order.method === 'manual_utr' && order.status === 'created' && (
                  <form onSubmit={handleUtrSubmit} className="space-y-3 pt-2 border-t hx-border">
                    <label
                      htmlFor="utr-input"
                      className="block text-xs font-medium hx-text-primary"
                    >
                      Submit 12-Digit UTR Number
                    </label>
                    <div className="flex flex-col sm:flex-row gap-2.5">
                      <input
                        id="utr-input"
                        type="text"
                        inputMode="numeric"
                        maxLength={14}
                        value={utrInput}
                        onChange={(e) => setUtrInput(e.target.value)}
                        placeholder="e.g. 412345678901"
                        className="flex-1 rounded-lg border hx-border hx-surface px-3.5 py-2.5 text-sm font-mono hx-text-primary focus:outline-none focus:border-emerald-500"
                      />
                      <button
                        type="submit"
                        disabled={submittingUtr}
                        className="px-5 py-2.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 dark:bg-emerald-500 dark:hover:bg-emerald-400 text-white dark:text-zinc-950 text-sm font-semibold cursor-pointer"
                      >
                        {submittingUtr ? 'Submitting...' : 'Submit UTR'}
                      </button>
                    </div>
                  </form>
                )}

                <div className="pt-2">
                  <Link
                    to={`/payments/${order.id}`}
                    className="text-xs font-semibold text-emerald-600 dark:text-emerald-400 hover:underline"
                  >
                    Open Live Payment Status Tracker →
                  </Link>
                </div>
              </div>
            )}
          </section>
        </div>

        {/* Right Column: Order Summary */}
        <aside className="lg:col-span-5">
          <div className="rounded-xl border hx-border hx-surface p-6 space-y-5 sticky top-24">
            <div className="flex items-center justify-between border-b hx-border pb-4">
              <h2 className="font-display text-lg font-bold hx-text-primary">Order Summary</h2>
              <ShieldCheckIcon className="h-5 w-5 text-emerald-500" />
            </div>

            <dl className="space-y-3 text-sm">
              <div className="flex items-center justify-between">
                <dt className="hx-text-secondary">Selected Tier</dt>
                <dd className="font-display font-semibold hx-text-primary">{selectedPlan.name}</dd>
              </div>
              <div className="flex items-center justify-between">
                <dt className="hx-text-secondary">Billing Window</dt>
                <dd className="font-mono hx-text-primary">{selectedPlan.durationLabel}</dd>
              </div>
              <div className="flex items-center justify-between">
                <dt className="hx-text-secondary">Bot Quota</dt>
                <dd className="font-mono hx-text-primary">{selectedPlan.maxBots} concurrent bots</dd>
              </div>
              <div className="flex items-center justify-between">
                <dt className="hx-text-secondary">Verification</dt>
                <dd className="font-mono text-xs hx-text-secondary">
                  {paymentMethod === 'upi_gateway' ? 'UPI Gateway' : 'Manual UTR Review'}
                </dd>
              </div>
              <div className="border-t hx-border pt-3 flex items-baseline justify-between">
                <dt className="font-semibold hx-text-primary">Total Payable</dt>
                <dd className="font-mono text-2xl font-extrabold hx-tabular text-emerald-600 dark:text-emerald-400">
                  {formatInr(selectedPlan.priceInr)}
                </dd>
              </div>
            </dl>

            <ul className="space-y-2 border-t hx-border pt-4 text-xs hx-text-secondary">
              {selectedPlan.features.map((feat) => (
                <li key={feat} className="flex items-start gap-2">
                  <CheckIcon className="h-4 w-4 shrink-0 text-emerald-500 mt-0.5" />
                  <span>{feat}</span>
                </li>
              ))}
            </ul>
          </div>
        </aside>
      </div>
    </div>
  );
}
