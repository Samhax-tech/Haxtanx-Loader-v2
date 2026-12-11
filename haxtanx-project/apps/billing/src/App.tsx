import { buildCrossAppUrl } from '@haxtanx/shared';
import { BrandShell } from './components/BrandShell';
import { PANEL_APP_URL } from './lib/api';
import { AuthProvider } from './lib/auth';
import { Link, matchPaymentRoute, RouterProvider, useRouter } from './lib/router';
import { ThemeProvider } from './lib/theme';
import { CheckoutPage } from './pages/CheckoutPage';
import { HistoryPage } from './pages/HistoryPage';
import { LandingPage } from './pages/LandingPage';
import { PaymentStatusPage } from './pages/PaymentStatusPage';
import { PricingPage } from './pages/PricingPage';
import { ReferralsPage } from './pages/ReferralsPage';
import { RenewalsPage } from './pages/RenewalsPage';

function BillingRoutes() {
  const { pathname, query } = useRouter();
  const normalized = pathname.length > 1 ? pathname.replace(/\/+$/, '') : '/';
  const paymentId = matchPaymentRoute(normalized);

  if (normalized === '/') {
    return <LandingPage />;
  }
  if (normalized === '/pricing') {
    return <PricingPage />;
  }
  if (normalized === '/checkout') {
    return <CheckoutPage />;
  }
  if (paymentId) {
    return <PaymentStatusPage paymentId={paymentId} />;
  }
  if (normalized === '/history') {
    return <HistoryPage />;
  }
  if (normalized === '/renewals') {
    return <RenewalsPage />;
  }
  if (normalized === '/referrals') {
    return <ReferralsPage />;
  }
  if (normalized === '/verify-email') {
    const token = query.get('token') ?? undefined;
    const panelVerifyUrl = buildCrossAppUrl(PANEL_APP_URL, '/verify-email', { token });
    return (
      <section className="mx-auto max-w-xl px-4 py-20 text-center space-y-5">
        <p className="text-xs font-mono uppercase tracking-[0.14em] text-emerald-500">
          Bot Panel Verification
        </p>
        <h1 className="font-display text-2xl font-bold hx-text-primary">
          Email Verification Runs in Bot Panel
        </h1>
        <p className="text-sm hx-text-secondary">
          Continue to Bot Panel to submit your verification token and sign into your account.
        </p>
        <a
          href={panelVerifyUrl}
          className="inline-flex items-center px-5 py-2.5 rounded-lg bg-emerald-600 dark:bg-emerald-500 text-white dark:text-zinc-950 text-sm font-semibold"
        >
          Verify Email in Bot Panel
        </a>
      </section>
    );
  }

  return (
    <section className="mx-auto max-w-xl px-4 py-24 text-center space-y-4">
      <p className="font-mono text-xs uppercase tracking-[0.16em] text-emerald-500">404</p>
      <h1 className="font-display text-3xl font-bold hx-text-primary">Page not found</h1>
      <p className="text-sm hx-text-secondary">
        The billing route you requested does not exist.
      </p>
      <Link
        to="/"
        className="inline-flex items-center px-5 py-2.5 rounded-lg bg-emerald-600 dark:bg-emerald-500 text-white dark:text-zinc-950 text-sm font-semibold"
      >
        Return to Billing Home
      </Link>
    </section>
  );
}

export function App() {
  return (
    <ThemeProvider>
      <AuthProvider>
        <RouterProvider>
          <BrandShell>
            <BillingRoutes />
          </BrandShell>
        </RouterProvider>
      </AuthProvider>
    </ThemeProvider>
  );
}
