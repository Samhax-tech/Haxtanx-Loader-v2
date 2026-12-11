import { useState, type ReactNode } from 'react';
import { buildCrossAppUrl } from '@haxtanx/shared';
import { BILLING_APP_URL } from '../lib/api';
import { useAuth } from '../lib/auth';
import { Link, useRouter } from '../lib/router';
import { useTheme } from '../lib/theme';
import {
  AuditIcon,
  BotIcon,
  CloseIcon,
  DashboardIcon,
  ExternalLinkIcon,
  MenuIcon,
  MoonIcon,
  SettingsIcon,
  ShieldIcon,
  SunIcon,
  UsersIcon
} from './Icons';

const CUSTOMER_NAV = [
  { to: '/dashboard', label: 'Bot Overview', exact: true },
  { to: '/dashboard/settings', label: 'Account & Security', exact: true }
] as const;

const ADMIN_NAV = [
  { to: '/admin', label: 'Platform Overview', exact: true },
  { to: '/admin/users', label: 'Users & Roles', exact: false },
  { to: '/admin/bots', label: 'Global Bots', exact: false },
  { to: '/admin/payments', label: 'Payments & UTR', exact: false },
  { to: '/admin/subscriptions', label: 'Subscriptions', exact: false },
  { to: '/admin/trials', label: 'Trial Appeals', exact: false },
  { to: '/admin/referrals', label: 'Referrals', exact: false },
  { to: '/admin/settings', label: 'Platform Settings', exact: false },
  { to: '/admin/audit-logs', label: 'Audit Logs', exact: false },
  { to: '/admin/security', label: 'RBAC & Security', exact: false }
] as const;

export function PanelShell({ children }: { children: ReactNode }) {
  const { pathname, navigate } = useRouter();
  const { theme, toggleTheme } = useTheme();
  const { user, isOwner, logout } = useAuth();
  const [drawerOpen, setDrawerOpen] = useState(false);

  const billingHomeUrl = buildCrossAppUrl(BILLING_APP_URL, '/pricing');
  const billingRenewalsUrl = buildCrossAppUrl(BILLING_APP_URL, '/renewals');
  const billingReferralsUrl = buildCrossAppUrl(BILLING_APP_URL, '/referrals');

  const handleLogout = async () => {
    await logout();
    navigate('/login', { replace: true });
  };

  const renderSidebarNav = () => (
    <div className="flex flex-col h-full justify-between py-5 px-3">
      <div className="space-y-6">
        <div className="px-2 flex items-center justify-between">
          <Link to="/dashboard" className="inline-flex items-center gap-2.5">
            <span className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-emerald-500/40 bg-emerald-500/12 text-emerald-500 font-display font-bold text-sm">
              HX
            </span>
            <span className="font-display font-bold text-sm tracking-tight hx-text-primary">
              Haxtanx <span className="text-emerald-500">Panel</span>
            </span>
          </Link>
        </div>

        <div className="space-y-1">
          <p className="px-2.5 text-[11px] font-mono uppercase tracking-[0.14em] hx-text-muted">
            Workspace
          </p>
          {CUSTOMER_NAV.map((item) => {
            const active = item.exact
              ? pathname === item.to
              : pathname.startsWith(item.to);
            return (
              <Link
                key={item.to}
                to={item.to}
                onClick={() => setDrawerOpen(false)}
                className={`flex items-center gap-2.5 px-3 py-2 rounded-lg text-sm font-medium transition-colors ${
                  active
                    ? 'bg-emerald-500/12 text-emerald-600 dark:text-emerald-400'
                    : 'hx-text-secondary hover:hx-text-primary hover:bg-black/5 dark:hover:bg-white/5'
                }`}
              >
                {item.to === '/dashboard' ? (
                  <DashboardIcon className="h-4 w-4 shrink-0" />
                ) : (
                  <SettingsIcon className="h-4 w-4 shrink-0" />
                )}
                <span>{item.label}</span>
              </Link>
            );
          })}
        </div>

        <div className="space-y-1">
          <p className="px-2.5 text-[11px] font-mono uppercase tracking-[0.14em] hx-text-muted">
            Billing Portal
          </p>
          <a
            href={billingRenewalsUrl}
            className="flex items-center justify-between px-3 py-2 rounded-lg text-sm font-medium hx-text-secondary hover:hx-text-primary hover:bg-black/5 dark:hover:bg-white/5"
          >
            <span>Renewals & Usage</span>
            <ExternalLinkIcon className="h-3.5 w-3.5 hx-text-muted" />
          </a>
          <a
            href={billingReferralsUrl}
            className="flex items-center justify-between px-3 py-2 rounded-lg text-sm font-medium hx-text-secondary hover:hx-text-primary hover:bg-black/5 dark:hover:bg-white/5"
          >
            <span>Referrals (+24h)</span>
            <ExternalLinkIcon className="h-3.5 w-3.5 hx-text-muted" />
          </a>
          <a
            href={billingHomeUrl}
            className="flex items-center justify-between px-3 py-2 rounded-lg text-sm font-medium hx-text-secondary hover:hx-text-primary hover:bg-black/5 dark:hover:bg-white/5"
          >
            <span>Plans & Pricing</span>
            <ExternalLinkIcon className="h-3.5 w-3.5 hx-text-muted" />
          </a>
        </div>

        {isOwner && (
          <div className="space-y-1 pt-2 border-t hx-border">
            <p className="px-2.5 text-[11px] font-mono uppercase tracking-[0.14em] text-emerald-600 dark:text-emerald-400">
              Full Owner Admin
            </p>
            {ADMIN_NAV.map((item) => {
              const active = item.exact
                ? pathname === item.to
                : pathname.startsWith(item.to);
              return (
                <Link
                  key={item.to}
                  to={item.to}
                  onClick={() => setDrawerOpen(false)}
                  className={`flex items-center gap-2.5 px-3 py-1.5 rounded-lg text-[13px] font-medium transition-colors ${
                    active
                      ? 'bg-emerald-500/12 text-emerald-600 dark:text-emerald-400'
                      : 'hx-text-secondary hover:hx-text-primary hover:bg-black/5 dark:hover:bg-white/5'
                  }`}
                >
                  {item.to === '/admin/users' ? (
                    <UsersIcon className="h-3.5 w-3.5 shrink-0" />
                  ) : item.to === '/admin/bots' ? (
                    <BotIcon className="h-3.5 w-3.5 shrink-0" />
                  ) : item.to === '/admin/audit-logs' ? (
                    <AuditIcon className="h-3.5 w-3.5 shrink-0" />
                  ) : (
                    <ShieldIcon className="h-3.5 w-3.5 shrink-0" />
                  )}
                  <span>{item.label}</span>
                </Link>
              );
            })}
          </div>
        )}
      </div>

      <div className="border-t hx-border pt-4 px-2 space-y-3">
        <div className="text-xs">
          <p className="font-semibold hx-text-primary truncate">
            {user?.name || user?.username || 'Authenticated User'}
          </p>
          <p className="font-mono text-[11px] hx-text-muted truncate">
            {user?.roles.join(' · ')}
          </p>
        </div>
        <button
          type="button"
          onClick={() => void handleLogout()}
          className="w-full px-3 py-2 rounded-lg border hx-border hx-elevated text-xs font-semibold hx-text-primary hover:border-rose-500/50 cursor-pointer transition-colors"
        >
          Sign Out
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex hx-canvas transition-colors duration-200">
      {/* Desktop 256px Fixed Sidebar */}
      <aside className="hidden lg:block w-64 shrink-0 border-r hx-border hx-surface">
        <div className="sticky top-0 h-screen overflow-y-auto">{renderSidebarNav()}</div>
      </aside>

      {/* Mobile Drawer */}
      {drawerOpen && (
        <div className="lg:hidden fixed inset-0 z-50 flex">
          <div
            className="fixed inset-0 bg-black/60"
            onClick={() => setDrawerOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative z-10 w-72 max-w-[85vw] h-full border-r hx-border hx-surface overflow-y-auto">
            <div className="flex justify-end p-2">
              <button
                type="button"
                onClick={() => setDrawerOpen(false)}
                aria-label="Close sidebar"
                className="p-2 rounded-lg hx-text-secondary"
              >
                <CloseIcon className="h-4 w-4" />
              </button>
            </div>
            {renderSidebarNav()}
          </aside>
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="sticky top-0 z-30 h-14 border-b hx-border bg-[var(--hx-canvas)]/90 backdrop-blur-md px-4 sm:px-6 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setDrawerOpen(true)}
              aria-label="Open navigation drawer"
              className="lg:hidden inline-flex h-9 w-9 items-center justify-center rounded-lg border hx-border hx-surface hx-text-primary cursor-pointer"
            >
              <MenuIcon className="h-4 w-4" />
            </button>
            <p className="text-xs font-mono hx-text-muted truncate">
              {pathname.startsWith('/admin')
                ? 'Haxtanx V2 · Full Owner Control Plane'
                : 'Haxtanx V2 · Customer Workspace'}
            </p>
          </div>

          <div className="flex items-center gap-2.5">
            {isOwner && (
              <Link
                to={pathname.startsWith('/admin') ? '/dashboard' : '/admin'}
                className="px-3 py-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 text-xs font-mono font-semibold text-emerald-600 dark:text-emerald-400"
              >
                {pathname.startsWith('/admin') ? 'Customer View' : 'Full Owner Admin'}
              </Link>
            )}
            <button
              type="button"
              onClick={toggleTheme}
              aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
              className="inline-flex h-9 w-9 items-center justify-center rounded-lg border hx-border hx-surface hx-text-secondary hover:hx-text-primary cursor-pointer"
            >
              {theme === 'dark' ? (
                <SunIcon className="h-4 w-4" />
              ) : (
                <MoonIcon className="h-4 w-4" />
              )}
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8">{children}</main>
      </div>
    </div>
  );
}
