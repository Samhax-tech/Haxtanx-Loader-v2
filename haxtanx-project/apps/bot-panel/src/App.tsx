import { PanelShell } from './components/PanelShell';
import { AuthProvider, useAuth } from './lib/auth';
import { Link, matchBotDetailRoute, RouterProvider, useRouter } from './lib/router';
import { ThemeProvider } from './lib/theme';
import { AdminAuditLogsPage, AdminSecurityPage } from './pages/admin/AdminAuditSecurityPage';
import { AdminBotsPage } from './pages/admin/AdminBotsPage';
import { AdminOperationsPage } from './pages/admin/AdminOperationsPage';
import { AdminOverviewPage } from './pages/admin/AdminOverviewPage';
import { AdminUsersPage } from './pages/admin/AdminUsersPage';
import { BotDetailPage } from './pages/BotDetailPage';
import { DashboardPage } from './pages/DashboardPage';
import { LoginPage } from './pages/LoginPage';
import { RegisterPage } from './pages/RegisterPage';
import { SettingsPage } from './pages/SettingsPage';
import { VerifyEmailPage } from './pages/VerifyEmailPage';

function ForbiddenAdminScreen() {
  return (
    <div className="mx-auto max-w-xl py-20 text-center space-y-4">
      <p className="font-mono text-xs uppercase tracking-[0.16em] text-rose-500">
        403 · RBAC Enforcement
      </p>
      <h1 className="font-display text-2xl font-bold hx-text-primary">
        Full Owner Privileges Required
      </h1>
      <p className="text-xs hx-text-secondary leading-relaxed">
        Your authenticated session holds standard customer permissions only. Administrative
        endpoints are locked on the server via <code>full_owner</code> RBAC checks.
      </p>
      <Link
        to="/dashboard"
        className="inline-flex items-center px-5 py-2.5 rounded-lg bg-emerald-600 dark:bg-emerald-500 text-white dark:text-zinc-950 text-xs font-semibold"
      >
        Return to Customer Dashboard
      </Link>
    </div>
  );
}

function BotPanelRoutes() {
  const { pathname } = useRouter();
  const { status, isOwner } = useAuth();
  const normalized = pathname.length > 1 ? pathname.replace(/\/+$/, '') : '/';

  if (normalized === '/verify-email') {
    return <VerifyEmailPage />;
  }

  if (status === 'loading') {
    return (
      <div className="min-h-screen hx-canvas flex items-center justify-center p-6 text-sm font-mono hx-text-secondary">
        Verifying Haxtanx V2 session...
      </div>
    );
  }

  // Public auth screens when unauthenticated; redirect authenticated users away from auth forms.
  if (normalized === '/login' || (normalized === '/' && status === 'unauthenticated')) {
    return status === 'authenticated' ? (
      <PanelShell>
        <DashboardPage />
      </PanelShell>
    ) : (
      <LoginPage />
    );
  }

  if (normalized === '/register') {
    return status === 'authenticated' ? (
      <PanelShell>
        <DashboardPage />
      </PanelShell>
    ) : (
      <RegisterPage />
    );
  }

  // Everything else requires authentication.
  if (status !== 'authenticated') {
    return <LoginPage />;
  }

  const botId = matchBotDetailRoute(normalized);

  if (normalized.startsWith('/admin')) {
    if (!isOwner) {
      return (
        <PanelShell>
          <ForbiddenAdminScreen />
        </PanelShell>
      );
    }

    let adminPage = <AdminOverviewPage />;
    if (normalized === '/admin/users') adminPage = <AdminUsersPage />;
    else if (normalized === '/admin/bots') adminPage = <AdminBotsPage />;
    else if (normalized === '/admin/payments')
      adminPage = <AdminOperationsPage section="payments" />;
    else if (normalized === '/admin/subscriptions')
      adminPage = <AdminOperationsPage section="subscriptions" />;
    else if (normalized === '/admin/trials') adminPage = <AdminOperationsPage section="trials" />;
    else if (normalized === '/admin/referrals')
      adminPage = <AdminOperationsPage section="referrals" />;
    else if (normalized === '/admin/settings')
      adminPage = <AdminOperationsPage section="settings" />;
    else if (normalized === '/admin/audit-logs') adminPage = <AdminAuditLogsPage />;
    else if (normalized === '/admin/security') adminPage = <AdminSecurityPage />;

    return <PanelShell>{adminPage}</PanelShell>;
  }

  if (normalized === '/' || normalized === '/dashboard') {
    return (
      <PanelShell>
        <DashboardPage />
      </PanelShell>
    );
  }

  if (botId) {
    return (
      <PanelShell>
        <BotDetailPage botId={botId} />
      </PanelShell>
    );
  }

  if (normalized === '/dashboard/settings') {
    return (
      <PanelShell>
        <SettingsPage />
      </PanelShell>
    );
  }

  return (
    <PanelShell>
      <div className="mx-auto max-w-xl py-20 text-center space-y-4">
        <p className="font-mono text-xs uppercase text-emerald-500">404</p>
        <h1 className="font-display text-2xl font-bold hx-text-primary">Panel Route Not Found</h1>
        <Link
          to="/dashboard"
          className="inline-flex items-center px-5 py-2.5 rounded-lg bg-emerald-600 dark:bg-emerald-500 text-white dark:text-zinc-950 text-xs font-semibold"
        >
          Go to Dashboard
        </Link>
      </div>
    </PanelShell>
  );
}

export function App() {
  return (
    <ThemeProvider>
      <AuthProvider>
        <RouterProvider>
          <BotPanelRoutes />
        </RouterProvider>
      </AuthProvider>
    </ThemeProvider>
  );
}
