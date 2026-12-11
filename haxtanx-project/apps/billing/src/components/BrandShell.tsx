import { useState, type ReactNode } from 'react';
import { buildCrossAppUrl } from '@haxtanx/shared';
import { PANEL_APP_URL } from '../lib/api';
import { useAuth } from '../lib/auth';
import { Link, useRouter } from '../lib/router';
import { useTheme } from '../lib/theme';
import {
  CloseIcon,
  ExternalLinkIcon,
  MenuIcon,
  MoonIcon,
  SunIcon
} from './Icons';

export function BrandMark() {
  return (
    <span className="inline-flex items-center gap-2.5">
      <span
        aria-hidden="true"
        className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-emerald-500/40 bg-emerald-500/12 text-emerald-500 font-display font-bold text-sm"
      >
        HX
      </span>
      <span className="font-display font-bold tracking-tight text-base hx-text-primary">
        Haxtanx <span className="text-emerald-500 font-semibold">V2</span>
      </span>
    </span>
  );
}

const NAV_ITEMS = [
  { to: '/', label: 'Overview' },
  { to: '/pricing', label: 'Pricing' },
  { to: '/renewals', label: 'Renewals' },
  { to: '/history', label: 'History' },
  { to: '/referrals', label: 'Referrals' }
] as const;

export function BrandShell({ children }: { children: ReactNode }) {
  const { pathname } = useRouter();
  const { theme, toggleTheme } = useTheme();
  const { status, user, logout } = useAuth();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const panelDashboardUrl = buildCrossAppUrl(PANEL_APP_URL, '/dashboard');
  const panelLoginUrl = buildCrossAppUrl(PANEL_APP_URL, '/login');
  const panelRegisterUrl = buildCrossAppUrl(PANEL_APP_URL, '/register');

  return (
    <div className="min-h-screen flex flex-col hx-canvas transition-colors duration-200">
      <header className="sticky top-0 z-40 border-b hx-border bg-[var(--hx-canvas)]/90 backdrop-blur-md">
        <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-8">
            <Link to="/" aria-label="Haxtanx V2 home">
              <BrandMark />
            </Link>

            <nav aria-label="Billing primary navigation" className="hidden md:flex items-center gap-1">
              {NAV_ITEMS.map((item) => {
                const active =
                  item.to === '/' ? pathname === '/' : pathname.startsWith(item.to);
                return (
                  <Link
                    key={item.to}
                    to={item.to}
                    className={`px-3 py-1.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap ${
                      active
                        ? 'text-emerald-600 dark:text-emerald-400 bg-emerald-500/10'
                        : 'hx-text-secondary hover:hx-text-primary hover:bg-black/5 dark:hover:bg-white/5'
                    }`}
                  >
                    {item.label}
                  </Link>
                );
              })}
            </nav>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={toggleTheme}
              aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
              className="inline-flex h-9 w-9 items-center justify-center rounded-lg border hx-border hx-surface hx-text-secondary hover:hx-text-primary cursor-pointer transition-colors"
            >
              {theme === 'dark' ? (
                <SunIcon className="h-4 w-4" />
              ) : (
                <MoonIcon className="h-4 w-4" />
              )}
            </button>

            <a
              href={status === 'authenticated' ? panelDashboardUrl : panelLoginUrl}
              className="hidden sm:inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border hx-border hx-surface text-sm font-medium hx-text-primary hover:border-emerald-500/50 transition-colors whitespace-nowrap"
            >
              {status === 'authenticated' ? 'Bot Panel' : 'Sign In'}
              <ExternalLinkIcon className="h-3.5 w-3.5 hx-text-muted" />
            </a>

            {status === 'authenticated' && user ? (
              <div className="hidden sm:flex items-center gap-2">
                <span className="text-xs font-mono hx-text-secondary max-w-[140px] truncate">
                  {user.username || user.email || 'Account'}
                </span>
                <button
                  type="button"
                  onClick={() => void logout()}
                  className="px-3 py-2 rounded-lg text-xs font-medium hx-text-secondary hover:hx-text-primary hover:bg-black/5 dark:hover:bg-white/5 cursor-pointer"
                >
                  Log out
                </button>
              </div>
            ) : (
              <a
                href={panelRegisterUrl}
                className="hidden sm:inline-flex items-center px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 dark:bg-emerald-500 dark:hover:bg-emerald-400 text-white dark:text-zinc-950 text-sm font-semibold transition-colors whitespace-nowrap"
              >
                Start Free Trial
              </a>
            )}

            <button
              type="button"
              onClick={() => setMobileMenuOpen((open) => !open)}
              aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
              aria-expanded={mobileMenuOpen}
              className="md:hidden inline-flex h-9 w-9 items-center justify-center rounded-lg border hx-border hx-surface hx-text-primary cursor-pointer"
            >
              {mobileMenuOpen ? <CloseIcon className="h-4 w-4" /> : <MenuIcon className="h-4 w-4" />}
            </button>
          </div>
        </div>

        {mobileMenuOpen && (
          <div className="md:hidden border-t hx-border hx-surface px-4 py-4 space-y-3">
            <nav aria-label="Mobile navigation" className="grid grid-cols-1 gap-1">
              {NAV_ITEMS.map((item) => {
                const active =
                  item.to === '/' ? pathname === '/' : pathname.startsWith(item.to);
                return (
                  <Link
                    key={item.to}
                    to={item.to}
                    onClick={() => setMobileMenuOpen(false)}
                    className={`px-3 py-2 rounded-lg text-sm font-medium ${
                      active
                        ? 'text-emerald-600 dark:text-emerald-400 bg-emerald-500/10'
                        : 'hx-text-secondary'
                    }`}
                  >
                    {item.label}
                  </Link>
                );
              })}
            </nav>
            <div className="pt-3 border-t hx-border flex flex-col gap-2">
              <a
                href={status === 'authenticated' ? panelDashboardUrl : panelLoginUrl}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2.5 rounded-lg border hx-border text-sm font-medium hx-text-primary"
              >
                {status === 'authenticated' ? 'Open Bot Panel' : 'Sign In to Bot Panel'}
              </a>
              {status === 'authenticated' ? (
                <button
                  type="button"
                  onClick={() => {
                    setMobileMenuOpen(false);
                    void logout();
                  }}
                  className="px-4 py-2 rounded-lg text-sm font-medium hx-text-secondary border hx-border"
                >
                  Sign Out
                </button>
              ) : (
                <a
                  href={panelRegisterUrl}
                  className="inline-flex items-center justify-center px-4 py-2.5 rounded-lg bg-emerald-600 dark:bg-emerald-500 text-white dark:text-zinc-950 text-sm font-semibold"
                >
                  Start 12-Hour Free Trial
                </a>
              )}
            </div>
          </div>
        )}
      </header>

      <main className="flex-1">{children}</main>

      <footer className="border-t hx-border hx-surface/40">
        <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 py-10 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-6">
          <div className="space-y-2">
            <BrandMark />
            <p className="text-xs hx-text-muted max-w-md">
              Multi-tenant WhatsApp automation with server-authoritative INR subscriptions,
              isolated Baileys sessions, and audit-logged control.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-6 text-xs hx-text-secondary">
            <Link to="/pricing" className="hover:hx-text-primary">
              Plans & Pricing
            </Link>
            <Link to="/checkout?plan=plan_15d" className="hover:hx-text-primary">
              Checkout
            </Link>
            <Link to="/referrals" className="hover:hx-text-primary">
              +24h Referrals
            </Link>
            <a href={panelLoginUrl} className="hover:hx-text-primary">
              Bot Panel Login
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}
