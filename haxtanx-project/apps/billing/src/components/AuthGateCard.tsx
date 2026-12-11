import { buildCrossAppUrl } from '@haxtanx/shared';
import { PANEL_APP_URL } from '../lib/api';
import { ArrowRightIcon, ShieldCheckIcon } from './Icons';

export function AuthGateCard({
  title,
  description,
  planCode,
  referralCode
}: {
  title: string;
  description: string;
  planCode?: string | null;
  referralCode?: string | null;
}) {
  const loginUrl = buildCrossAppUrl(PANEL_APP_URL, '/login', {
    plan: planCode ?? undefined,
    ref: referralCode ?? undefined
  });
  const registerUrl = buildCrossAppUrl(PANEL_APP_URL, '/register', {
    plan: planCode ?? undefined,
    ref: referralCode ?? undefined
  });

  return (
    <section className="mx-auto max-w-2xl px-4 py-16 sm:py-24">
      <div className="rounded-xl border hx-border hx-surface p-8 space-y-6">
        <div className="flex items-start gap-4">
          <div className="h-11 w-11 shrink-0 rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-500 flex items-center justify-center">
            <ShieldCheckIcon className="h-5 w-5" />
          </div>
          <div className="space-y-2">
            <p className="text-xs font-mono uppercase tracking-[0.14em] text-emerald-500">
              Authenticated Billing Session Required
            </p>
            <h1 className="font-display text-2xl font-bold hx-text-primary">{title}</h1>
            <p className="text-sm hx-text-secondary leading-relaxed">{description}</p>
          </div>
        </div>

        <div className="rounded-lg border hx-border hx-elevated p-4 text-xs hx-text-secondary space-y-1">
          <p className="font-medium hx-text-primary">Why sign in on Bot Panel?</p>
          <p>
            Haxtanx V2 isolates account authentication inside Bot Panel and syncs your secure
            HttpOnly refresh cookie directly with the API across subdomains.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <a
            href={loginUrl}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 dark:bg-emerald-500 dark:hover:bg-emerald-400 text-white dark:text-zinc-950 text-sm font-semibold transition-colors"
          >
            Sign In via Bot Panel
            <ArrowRightIcon className="h-4 w-4" />
          </a>
          <a
            href={registerUrl}
            className="inline-flex items-center px-5 py-2.5 rounded-lg border hx-border hx-surface text-sm font-medium hx-text-primary hover:border-emerald-500/50 transition-colors"
          >
            Create Account
          </a>
        </div>
      </div>
    </section>
  );
}
