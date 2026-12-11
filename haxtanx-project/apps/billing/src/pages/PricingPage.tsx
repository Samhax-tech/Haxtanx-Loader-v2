import { useEffect, useState } from 'react';
import {
  buildCrossAppUrl,
  formatInr,
  SUBSCRIPTION_PLANS,
  type SubscriptionPlanSpec
} from '@haxtanx/shared';
import { fetchSubscriptionPlans, PANEL_APP_URL } from '../lib/api';
import { Link } from '../lib/router';
import { ArrowRightIcon, CheckIcon, ShieldCheckIcon } from '../components/Icons';

export function PricingPage() {
  const [plans, setPlans] = useState<readonly SubscriptionPlanSpec[]>(SUBSCRIPTION_PLANS);
  const [source, setSource] = useState<'backend' | 'catalog_fallback'>('catalog_fallback');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    void fetchSubscriptionPlans()
      .then((res) => {
        if (cancelled) return;
        setPlans(res.plans);
        setSource(res.source);
      })
      .catch(() => {
        // Keep canonical catalog display cleanly if API is unreachable on static preview.
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const paidPlans = plans.filter((p) => p.isPaid);
  const trialPlan = plans.find((p) => !p.isPaid);
  const registerUrl = buildCrossAppUrl(PANEL_APP_URL, '/register');

  return (
    <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 py-14 sm:py-20 space-y-14">
      <header className="max-w-3xl space-y-4">
        <p className="text-xs font-mono uppercase tracking-[0.14em] text-emerald-600 dark:text-emerald-400">
          Transparent Server-Authoritative Pricing
        </p>
        <h1 className="font-display text-3xl sm:text-4xl font-extrabold tracking-tight hx-text-primary">
          Scale from 1 trial bot to 5 concurrent WhatsApp bots.
        </h1>
        <p className="text-base hx-text-secondary leading-relaxed">
          All amounts are locked server-side in INR. Paid subscriptions unlock bot creation and
          runtime capacity immediately upon webhook confirmation or Full Owner UTR approval.
        </p>
        {!loading && source === 'catalog_fallback' && (
          <p className="text-xs font-mono hx-text-muted">
            Showing canonical V2 catalog pricing · Server checkout endpoint requires Stage 2 Billing
            API provisioning.
          </p>
        )}
      </header>

      {/* Paid Plan Cards */}
      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
        {paidPlans.map((plan) => (
          <div
            key={plan.code}
            className={`rounded-xl border p-6 flex flex-col justify-between space-y-6 ${
              plan.popular
                ? 'border-emerald-500/60 hx-surface ring-1 ring-emerald-500/20'
                : 'hx-border hx-surface'
            }`}
          >
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="font-display text-xl font-bold hx-text-primary">{plan.name}</h2>
                {plan.popular && (
                  <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
                    Best Value
                  </span>
                )}
              </div>

              <div>
                <div className="flex items-baseline gap-1.5">
                  <span className="font-mono text-3xl font-extrabold hx-tabular hx-text-primary">
                    {formatInr(plan.priceInr)}
                  </span>
                  <span className="text-xs font-mono hx-text-muted">/ {plan.durationLabel}</span>
                </div>
                <p className="text-xs font-mono text-emerald-600 dark:text-emerald-400 mt-1">
                  Max {plan.maxBots} concurrent bots
                </p>
              </div>

              <p className="text-xs hx-text-secondary leading-relaxed">{plan.tagline}</p>

              <ul className="space-y-2.5 border-t hx-border pt-4">
                {plan.features.map((feat) => (
                  <li key={feat} className="flex items-start gap-2 text-xs hx-text-secondary">
                    <CheckIcon className="h-4 w-4 shrink-0 text-emerald-500 mt-0.5" />
                    <span>{feat}</span>
                  </li>
                ))}
              </ul>
            </div>

            <Link
              to={`/checkout?plan=${plan.code}`}
              className={`w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg text-sm font-semibold transition-colors ${
                plan.popular
                  ? 'bg-emerald-600 hover:bg-emerald-500 dark:bg-emerald-500 dark:hover:bg-emerald-400 text-white dark:text-zinc-950'
                  : 'border hx-border hx-elevated hx-text-primary hover:border-emerald-500/50'
              }`}
            >
              Checkout {formatInr(plan.priceInr)}
              <ArrowRightIcon className="h-4 w-4" />
            </Link>
          </div>
        ))}
      </section>

      {/* Full Comparison Table */}
      <section className="rounded-xl border hx-border hx-surface overflow-hidden">
        <div className="p-6 border-b hx-border">
          <h2 className="font-display text-lg font-bold hx-text-primary">
            Plan Capacity & Policy Matrix
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b hx-border hx-elevated text-xs font-mono uppercase hx-text-muted">
                <th className="py-3.5 px-5">Plan Tier</th>
                <th className="py-3.5 px-5">Duration</th>
                <th className="py-3.5 px-5">Max Concurrent Bots</th>
                <th className="py-3.5 px-5">INR Price</th>
                <th className="py-3.5 px-5">Referral Extension</th>
                <th className="py-3.5 px-5 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y hx-border">
              {plans.map((plan) => (
                <tr key={plan.code} className="hover:bg-black/[0.02] dark:hover:bg-white/[0.02]">
                  <td className="py-4 px-5 font-display font-semibold hx-text-primary">
                    {plan.name}
                  </td>
                  <td className="py-4 px-5 font-mono hx-text-secondary">{plan.durationLabel}</td>
                  <td className="py-4 px-5 font-mono hx-tabular hx-text-primary">
                    {plan.maxBots} {plan.maxBots === 1 ? 'bot' : 'bots'}
                  </td>
                  <td className="py-4 px-5 font-mono font-bold hx-tabular hx-text-primary">
                    {formatInr(plan.priceInr)}
                  </td>
                  <td className="py-4 px-5 text-xs hx-text-secondary">
                    {plan.isPaid ? '+24h per qualified invitee' : 'Qualifies upon paid upgrade'}
                  </td>
                  <td className="py-4 px-5 text-right">
                    {plan.isPaid ? (
                      <Link
                        to={`/checkout?plan=${plan.code}`}
                        className="text-xs font-semibold text-emerald-600 dark:text-emerald-400 hover:underline"
                      >
                        Proceed to Checkout
                      </Link>
                    ) : (
                      <a
                        href={registerUrl}
                        className="text-xs font-semibold text-emerald-600 dark:text-emerald-400 hover:underline"
                      >
                        Register for Trial
                      </a>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Trial Fairness & Referral Policies */}
      <section className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="rounded-xl border hx-border hx-surface p-6 space-y-3">
          <div className="flex items-center gap-2.5 text-emerald-600 dark:text-emerald-400">
            <ShieldCheckIcon className="h-5 w-5" />
            <h3 className="font-display text-base font-bold hx-text-primary">
              12-Hour Free Trial & Shared-IP Fairness
            </h3>
          </div>
          <p className="text-sm hx-text-secondary leading-relaxed">
            {trialPlan
              ? `Every eligible new account receives ${trialPlan.durationLabel} with ${trialPlan.maxBots} WhatsApp bot slot at ₹0.`
              : 'Eligible accounts receive a 12-hour evaluation window with 1 bot slot.'}{' '}
            Because mobile carriers share IPv4 ranges across many legitimate users, repeat IP
            matches never block account signup. Soft-gated trial accounts can unlock immediately via
            any ₹64+ purchase or Full Owner appeal review.
          </p>
        </div>

        <div className="rounded-xl border hx-border hx-surface p-6 space-y-3">
          <h3 className="font-display text-base font-bold hx-text-primary">
            +24h Referral Bonus Policy
          </h3>
          <p className="text-sm hx-text-secondary leading-relaxed">
            Share your referral code before your friend creates their Bot Panel account. After their
            first qualified ₹64+ subscription succeeds, the backend grants a single atomic +24 hour
            time extension on your active subscription—protected against self-referrals and refunds.
          </p>
          <Link
            to="/referrals"
            className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-600 dark:text-emerald-400 hover:underline"
          >
            Open Referral Dashboard
            <ArrowRightIcon className="h-3.5 w-3.5" />
          </Link>
        </div>
      </section>
    </div>
  );
}
