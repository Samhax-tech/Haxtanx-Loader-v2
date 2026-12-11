import type { ReactNode } from 'react';
import { buildCrossAppUrl } from '@haxtanx/shared';
import { BILLING_APP_URL } from '../lib/api';
import { Link } from '../lib/router';
import { useTheme } from '../lib/theme';
import { ExternalLinkIcon, MoonIcon, SunIcon } from './Icons';

export function AuthFrame({
  eyebrow,
  title,
  subtitle,
  children
}: {
  eyebrow: string;
  title: string;
  subtitle: string;
  children: ReactNode;
}) {
  const { theme, toggleTheme } = useTheme();
  const billingPricingUrl = buildCrossAppUrl(BILLING_APP_URL, '/pricing');
  const billingHomeUrl = buildCrossAppUrl(BILLING_APP_URL, '/');

  return (
    <div className="min-h-screen flex flex-col hx-canvas transition-colors duration-200">
      <header className="h-16 border-b hx-border px-4 sm:px-8 flex items-center justify-between">
        <a href={billingHomeUrl} className="inline-flex items-center gap-2.5">
          <span className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-emerald-500/40 bg-emerald-500/12 text-emerald-500 font-display font-bold text-sm">
            HX
          </span>
          <span className="font-display font-bold text-base hx-text-primary">
            Haxtanx <span className="text-emerald-500">Bot Panel</span>
          </span>
        </a>

        <div className="flex items-center gap-2.5">
          <a
            href={billingPricingUrl}
            className="hidden sm:inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border hx-border hx-surface text-xs font-medium hx-text-secondary hover:hx-text-primary"
          >
            Plans & Pricing
            <ExternalLinkIcon className="h-3.5 w-3.5" />
          </a>
          <Link
            to="/login"
            className="px-3 py-1.5 rounded-lg text-xs font-medium hx-text-secondary hover:hx-text-primary"
          >
            Login
          </Link>
          <Link
            to="/register"
            className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-emerald-600 dark:bg-emerald-500 text-white dark:text-zinc-950"
          >
            Create Account
          </Link>
          <button
            type="button"
            onClick={toggleTheme}
            aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
            className="inline-flex h-9 w-9 items-center justify-center rounded-lg border hx-border hx-surface hx-text-secondary hover:hx-text-primary cursor-pointer"
          >
            {theme === 'dark' ? <SunIcon className="h-4 w-4" /> : <MoonIcon className="h-4 w-4" />}
          </button>
        </div>
      </header>

      <main className="flex-1 flex items-center justify-center p-4 sm:p-8">
        <div className="w-full max-w-md rounded-xl border hx-border hx-surface p-6 sm:p-8 space-y-6">
          <div className="space-y-2 border-b hx-border pb-5">
            <p className="text-xs font-mono uppercase tracking-[0.14em] text-emerald-600 dark:text-emerald-400">
              {eyebrow}
            </p>
            <h1 className="font-display text-2xl font-bold tracking-tight hx-text-primary">
              {title}
            </h1>
            <p className="text-xs hx-text-secondary leading-relaxed">{subtitle}</p>
          </div>
          {children}
        </div>
      </main>
    </div>
  );
}
