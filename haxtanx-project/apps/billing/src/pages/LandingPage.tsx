import { useState } from 'react';
import {
  buildCrossAppUrl,
  formatInr,
  PAID_SUBSCRIPTION_PLANS,
  SUBSCRIPTION_PLANS
} from '@haxtanx/shared';
import { PANEL_APP_URL } from '../lib/api';
import { Link } from '../lib/router';
import {
  ArrowRightIcon,
  CheckIcon,
  ChevronDownIcon,
  ShieldCheckIcon
} from '../components/Icons';

const FEATURES = [
  {
    eyebrow: '01 · Session Isolation',
    title: 'Multi-tenant WhatsApp sessions built on encrypted PostgreSQL credentials',
    body: 'Every bot runs inside a strict owner boundary with isolated Baileys Signal keys, per-bot command templates, and distributed worker leases that prevent 440 session collisions.'
  },
  {
    eyebrow: '02 · Instant Pairing',
    title: 'Connect via scannable QR or 8-digit pairing code',
    body: 'Stream live QR payloads or 8-character pairing codes directly over authenticated WebSocket tickets with zero query-string token leakage.'
  },
  {
    eyebrow: '03 · Automated Loop Resilience',
    title: '25+ V1 command workflows with crash-safe recovery',
    body: 'Configure prefixes, 5-slot reply templates, DM auto-responses, and multi-target message loops that resume deterministically after restarts.'
  },
  {
    eyebrow: '04 · Hybrid UPI Checkout',
    title: 'Server-priced INR plans with Gateway + Manual UTR fallback',
    body: 'Pay via UPI gateway intent or submit your 12-digit UTR number for review. Every transaction uses strict idempotency keys and replay protection.'
  }
] as const;

const WORKFLOW_STEPS = [
  {
    step: '01',
    title: 'Create Account & Verify Email',
    detail:
      'Register once inside Bot Panel using your name, username, and email or WhatsApp phone number. Apply an optional referral code at signup.'
  },
  {
    step: '02',
    title: 'Activate 12-Hour Trial or Paid Tier',
    detail:
      'Start with 1 bot on the 12-hour evaluation trial or upgrade immediately to Starter (2 bots), Basic (3 bots), Pro (4 bots), or Premium (5 bots).'
  },
  {
    step: '03',
    title: 'Pair Device & Operate Live Fleet',
    detail:
      'Create bots inside your customer dashboard, scan QR or enter the 8-digit pairing code, tune templates, and monitor WebSocket activity.'
  }
] as const;

const FAQS = [
  {
    q: 'How are paid plans priced and how many bots does each tier unlock?',
    a: 'All pricing is server-authoritative in INR: Starter (3 days, 2 bots) is ₹64, Basic (7 days, 3 bots) is ₹101, Pro (15 days, 4 bots) is ₹171, and Premium (30 days, 5 bots) is ₹272. A 12-hour free trial unlocks 1 bot slot.'
  },
  {
    q: 'How does hybrid UPI verification work during checkout?',
    a: 'Checkout prioritizes automated UPI gateway confirmation whenever gateway merchant credentials are configured. If the gateway is unavailable or disabled, you can pay the verified merchant UPI VPA and submit your 12-digit UTR number for Full Owner review.'
  },
  {
    q: 'What happens if multiple users share a mobile or CGNAT IP during the 12-hour free trial?',
    a: 'Account registration is never blocked on shared IPs. If a network fingerprint triggers trial abuse soft-gating, you can still purchase any paid tier (₹64+) immediately or submit a trial appeal for Full Owner approval.'
  },
  {
    q: 'How do +24h referral rewards credit my account?',
    a: 'Share your referral link from the Referrals tab. When an invited customer registers and completes their first qualified ₹64+ purchase, your active subscription automatically extends by 24 hours (subject to refund clawback protections).'
  }
] as const;

export function LandingPage() {
  const [openFaq, setOpenFaq] = useState<number | null>(0);
  const registerUrl = buildCrossAppUrl(PANEL_APP_URL, '/register');
  const loginUrl = buildCrossAppUrl(PANEL_APP_URL, '/login');
  const trialPlan = SUBSCRIPTION_PLANS[0]!;

  return (
    <div className="divide-y hx-border">
      {/* Hero Section */}
      <section className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 py-16 sm:py-24">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-12 items-center">
          <div className="lg:col-span-7 space-y-7">
            <p className="text-xs font-mono uppercase tracking-[0.16em] text-emerald-600 dark:text-emerald-400">
              Haxtanx V2 · Multi-Tenant WhatsApp Infrastructure
            </p>

            <h1 className="font-display text-4xl sm:text-5xl lg:text-[3.35rem] font-extrabold tracking-tight leading-[1.08] hx-text-primary">
              Isolated WhatsApp bot fleets with real-time control and INR billing.
            </h1>

            <p className="text-base sm:text-lg hx-text-secondary max-w-2xl leading-relaxed">
              Deploy up to 5 concurrent WhatsApp automation bots per account with encrypted session
              storage, 5-slot reply templates, WebSocket live operations, and transparent UPI plans
              starting at <span className="font-mono font-semibold hx-text-primary">₹64</span>.
            </p>

            <div className="flex flex-wrap items-center gap-3.5 pt-1">
              <a
                href={registerUrl}
                className="inline-flex items-center gap-2 px-6 py-3 rounded-lg bg-emerald-600 hover:bg-emerald-500 dark:bg-emerald-500 dark:hover:bg-emerald-400 text-white dark:text-zinc-950 text-sm font-semibold transition-colors"
              >
                Start 12-Hour Free Trial
                <ArrowRightIcon className="h-4 w-4" />
              </a>
              <Link
                to="/pricing"
                className="inline-flex items-center px-6 py-3 rounded-lg border hx-border hx-surface text-sm font-medium hx-text-primary hover:border-emerald-500/50 transition-colors"
              >
                Compare Paid Plans
              </Link>
              <a
                href={loginUrl}
                className="inline-flex items-center px-4 py-3 text-sm font-medium hx-text-secondary hover:hx-text-primary transition-colors"
              >
                Sign in to Bot Panel
              </a>
            </div>

            <div className="pt-2 flex flex-wrap items-center gap-x-6 gap-y-2 text-xs font-mono hx-text-muted">
              <span>12h Trial · 1 Bot · ₹0</span>
              <span>Starter · 2 Bots · ₹64</span>
              <span>Pro · 4 Bots · ₹171</span>
              <span>Premium · 5 Bots · ₹272</span>
            </div>
          </div>

          {/* Architectural Fleet Matrix Preview */}
          <div className="lg:col-span-5">
            <div className="rounded-xl border hx-border hx-surface p-6 space-y-5">
              <div className="flex items-center justify-between border-b hx-border pb-4">
                <div>
                  <p className="text-xs font-mono uppercase tracking-wider hx-text-muted">
                    Tier Capacity Blueprint
                  </p>
                  <p className="font-display text-lg font-bold hx-text-primary mt-0.5">
                    Server-Enforced Quotas
                  </p>
                </div>
                <ShieldCheckIcon className="h-5 w-5 text-emerald-500" />
              </div>

              <div className="space-y-3">
                {PAID_SUBSCRIPTION_PLANS.map((plan) => (
                  <div
                    key={plan.code}
                    className={`flex items-center justify-between rounded-lg border px-4 py-3 ${
                      plan.popular
                        ? 'border-emerald-500/50 bg-emerald-500/5'
                        : 'hx-border hx-elevated'
                    }`}
                  >
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-display font-semibold text-sm hx-text-primary">
                          {plan.name}
                        </span>
                        {plan.popular && (
                          <span className="text-[10px] font-mono uppercase tracking-wider text-emerald-600 dark:text-emerald-400">
                            Popular
                          </span>
                        )}
                      </div>
                      <p className="text-xs font-mono hx-text-muted mt-0.5">
                        {plan.durationLabel} · {plan.maxBots} bots max
                      </p>
                    </div>
                    <div className="text-right">
                      <p className="font-mono text-base font-bold hx-tabular hx-text-primary">
                        {formatInr(plan.priceInr)}
                      </p>
                      <Link
                        to={`/checkout?plan=${plan.code}`}
                        className="text-xs font-medium text-emerald-600 dark:text-emerald-400 hover:underline"
                      >
                        Select
                      </Link>
                    </div>
                  </div>
                ))}
              </div>

              <div className="border-t hx-border pt-4 flex items-center justify-between text-xs hx-text-secondary">
                <span>12h Trial: {trialPlan.maxBots} bot included</span>
                <span className="font-mono text-emerald-600 dark:text-emerald-400">
                  +24h per qualified referral
                </span>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Capabilities Asymmetric Grid */}
      <section className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 py-16 sm:py-20 space-y-10">
        <div className="max-w-2xl space-y-3">
          <p className="text-xs font-mono uppercase tracking-[0.14em] text-emerald-600 dark:text-emerald-400">
            Platform Architecture
          </p>
          <h2 className="font-display text-3xl font-bold tracking-tight hx-text-primary">
            Engineered for multi-tenant reliability from login to WhatsApp pairing.
          </h2>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          {FEATURES.map((item) => (
            <article key={item.eyebrow} className="rounded-xl border hx-border hx-surface p-7 space-y-3">
              <p className="text-xs font-mono uppercase tracking-wider hx-text-muted">
                {item.eyebrow}
              </p>
              <h3 className="font-display text-xl font-bold hx-text-primary leading-snug">
                {item.title}
              </h3>
              <p className="text-sm hx-text-secondary leading-relaxed">{item.body}</p>
            </article>
          ))}
        </div>
      </section>

      {/* How It Works */}
      <section className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 py-16 sm:py-20 space-y-10">
        <div className="max-w-2xl space-y-3">
          <p className="text-xs font-mono uppercase tracking-[0.14em] text-emerald-600 dark:text-emerald-400">
            How It Works
          </p>
          <h2 className="font-display text-3xl font-bold tracking-tight hx-text-primary">
            From signup to an active WhatsApp bot in three clear steps.
          </h2>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          {WORKFLOW_STEPS.map((item) => (
            <div key={item.step} className="rounded-xl border hx-border hx-surface p-6 space-y-3">
              <span className="font-mono text-sm font-bold text-emerald-600 dark:text-emerald-400">
                STEP {item.step}
              </span>
              <h3 className="font-display text-lg font-bold hx-text-primary">{item.title}</h3>
              <p className="text-sm hx-text-secondary leading-relaxed">{item.detail}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Pricing Summary */}
      <section className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 py-16 sm:py-20 space-y-10">
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
          <div className="space-y-3 max-w-2xl">
            <p className="text-xs font-mono uppercase tracking-[0.14em] text-emerald-600 dark:text-emerald-400">
              Subscription Plans
            </p>
            <h2 className="font-display text-3xl font-bold tracking-tight hx-text-primary">
              Simple, fixed INR pricing with zero hidden per-message fees.
            </h2>
          </div>
          <Link
            to="/pricing"
            className="inline-flex items-center gap-1.5 text-sm font-semibold text-emerald-600 dark:text-emerald-400 hover:underline"
          >
            Full comparison matrix
            <ArrowRightIcon className="h-4 w-4" />
          </Link>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
          {PAID_SUBSCRIPTION_PLANS.map((plan) => (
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
                  <h3 className="font-display text-lg font-bold hx-text-primary">{plan.name}</h3>
                  {plan.popular && (
                    <span className="px-2 py-0.5 rounded text-[11px] font-mono font-medium bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
                      Recommended
                    </span>
                  )}
                </div>

                <div>
                  <div className="flex items-baseline gap-1.5">
                    <span className="font-display text-3xl font-extrabold font-mono hx-tabular hx-text-primary">
                      {formatInr(plan.priceInr)}
                    </span>
                    <span className="text-xs font-mono hx-text-muted">
                      / {plan.durationLabel}
                    </span>
                  </div>
                  <p className="text-xs font-mono text-emerald-600 dark:text-emerald-400 mt-1">
                    Up to {plan.maxBots} WhatsApp bots
                  </p>
                </div>

                <p className="text-xs hx-text-secondary leading-relaxed">{plan.tagline}</p>

                <ul className="space-y-2.5 pt-2 border-t hx-border">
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
                className={`w-full inline-flex items-center justify-center px-4 py-2.5 rounded-lg text-sm font-semibold transition-colors ${
                  plan.popular
                    ? 'bg-emerald-600 hover:bg-emerald-500 dark:bg-emerald-500 dark:hover:bg-emerald-400 text-white dark:text-zinc-950'
                    : 'border hx-border hx-elevated hx-text-primary hover:border-emerald-500/50'
                }`}
              >
                Choose {plan.name}
              </Link>
            </div>
          ))}
        </div>

        <div className="rounded-xl border hx-border hx-surface p-6 flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="space-y-1">
            <p className="text-sm font-display font-bold hx-text-primary">
              12-Hour Free Trial · 1 Bot Slot · Shared-IP Fair Access
            </p>
            <p className="text-xs hx-text-secondary max-w-2xl">
              Try Haxtanx V2 for 12 hours before paying. Accounts on carrier-grade shared IPs are
              soft-gated rather than rejected and unlock cleanly upon any ₹64+ purchase or Full
              Owner trial review.
            </p>
          </div>
          <a
            href={registerUrl}
            className="shrink-0 inline-flex items-center gap-2 px-4 py-2.5 rounded-lg border border-emerald-500/40 text-emerald-600 dark:text-emerald-400 text-sm font-semibold hover:bg-emerald-500/10 transition-colors"
          >
            Claim 12h Trial
            <ArrowRightIcon className="h-4 w-4" />
          </a>
        </div>
      </section>

      {/* FAQ Section */}
      <section className="mx-auto max-w-4xl px-4 sm:px-6 lg:px-8 py-16 sm:py-20 space-y-8">
        <div className="space-y-2 text-center">
          <p className="text-xs font-mono uppercase tracking-[0.14em] text-emerald-600 dark:text-emerald-400">
            Frequently Asked Questions
          </p>
          <h2 className="font-display text-3xl font-bold tracking-tight hx-text-primary">
            Billing, Trials & Security Details
          </h2>
        </div>

        <div className="divide-y hx-border rounded-xl border hx-border hx-surface">
          {FAQS.map((item, idx) => {
            const isOpen = openFaq === idx;
            return (
              <div key={item.q} className="p-5 sm:p-6">
                <button
                  type="button"
                  onClick={() => setOpenFaq(isOpen ? null : idx)}
                  aria-expanded={isOpen}
                  className="w-full flex items-center justify-between gap-4 text-left cursor-pointer"
                >
                  <span className="font-display text-sm sm:text-base font-semibold hx-text-primary">
                    {item.q}
                  </span>
                  <ChevronDownIcon
                    className={`h-4 w-4 shrink-0 hx-text-muted transition-transform ${
                      isOpen ? 'rotate-180' : ''
                    }`}
                  />
                </button>
                {isOpen && (
                  <p className="mt-3 text-sm hx-text-secondary leading-relaxed">{item.a}</p>
                )}
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}
