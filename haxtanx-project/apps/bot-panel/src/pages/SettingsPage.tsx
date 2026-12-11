import { useState, type FormEvent } from 'react';
import { buildCrossAppUrl } from '@haxtanx/shared';
import { BILLING_APP_URL, PanelApiError, resendVerificationEmail } from '../lib/api';
import { useAuth } from '../lib/auth';
import { useRouter } from '../lib/router';
import { useTheme } from '../lib/theme';

export function SettingsPage() {
  const { user, logout } = useAuth();
  const { theme, setTheme } = useTheme();
  const { navigate } = useRouter();
  const [resendMessage, setResendMessage] = useState<string | null>(null);
  const [resending, setResending] = useState(false);

  const handleResend = async (event: FormEvent) => {
    event.preventDefault();
    if (!user?.email) return;
    setResending(true);
    setResendMessage(null);
    try {
      const res = await resendVerificationEmail(user.email);
      setResendMessage(res.emailVerification.message);
    } catch (err) {
      setResendMessage(
        err instanceof PanelApiError ? err.message : 'Unable to resend verification.'
      );
    } finally {
      setResending(false);
    }
  };

  const handleLogout = async () => {
    await logout();
    navigate('/login', { replace: true });
  };

  return (
    <div className="mx-auto max-w-4xl space-y-8">
      <header>
        <p className="text-xs font-mono uppercase tracking-[0.14em] text-emerald-600 dark:text-emerald-400">
          Account & Preferences
        </p>
        <h1 className="font-display text-2xl sm:text-3xl font-extrabold hx-text-primary mt-1">
          Settings & Security
        </h1>
      </header>

      <section className="rounded-xl border hx-border hx-surface p-6 space-y-4">
        <h2 className="font-display text-base font-bold hx-text-primary">Identity Profile</h2>
        <dl className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
          <div className="rounded-lg border hx-border hx-elevated p-4">
            <dt className="font-mono uppercase hx-text-muted">Full Name</dt>
            <dd className="hx-text-primary font-semibold mt-1">{user?.name ?? '—'}</dd>
          </div>
          <div className="rounded-lg border hx-border hx-elevated p-4">
            <dt className="font-mono uppercase hx-text-muted">Username</dt>
            <dd className="font-mono hx-text-primary mt-1">@{user?.username ?? '—'}</dd>
          </div>
          <div className="rounded-lg border hx-border hx-elevated p-4">
            <dt className="font-mono uppercase hx-text-muted">Email</dt>
            <dd className="font-mono hx-text-primary mt-1">
              {user?.email ?? 'Not set'}{' '}
              {user?.email ? `(${user.emailVerified ? 'Verified' : 'Unverified'})` : ''}
            </dd>
          </div>
          <div className="rounded-lg border hx-border hx-elevated p-4">
            <dt className="font-mono uppercase hx-text-muted">Phone Number</dt>
            <dd className="font-mono hx-text-primary mt-1">{user?.phoneNumber ?? 'Not set'}</dd>
          </div>
        </dl>

        {user?.email && !user.emailVerified && (
          <form onSubmit={handleResend} className="pt-2 flex flex-wrap items-center gap-3">
            <button
              type="submit"
              disabled={resending}
              className="px-4 py-2 rounded-lg bg-emerald-600 dark:bg-emerald-500 text-white dark:text-zinc-950 text-xs font-semibold cursor-pointer"
            >
              {resending ? 'Sending...' : 'Resend Verification Email'}
            </button>
            {resendMessage && <span className="text-xs hx-text-secondary">{resendMessage}</span>}
          </form>
        )}
      </section>

      <section className="rounded-xl border hx-border hx-surface p-6 space-y-4">
        <h2 className="font-display text-base font-bold hx-text-primary">Appearance</h2>
        <div className="flex gap-3">
          {(['dark', 'light'] as const).map((mode) => (
            <button
              key={mode}
              type="button"
              onClick={() => setTheme(mode)}
              className={`px-4 py-2 rounded-lg border text-xs font-semibold capitalize cursor-pointer ${
                theme === mode
                  ? 'border-emerald-500 bg-emerald-500/10 text-emerald-500'
                  : 'hx-border hx-elevated hx-text-secondary'
              }`}
            >
              {mode} Theme
            </button>
          ))}
        </div>
      </section>

      <section className="rounded-xl border hx-border hx-surface p-6 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <h2 className="font-display text-base font-bold hx-text-primary">
            Billing & Active Session
          </h2>
          <p className="text-xs hx-text-secondary">
            Authentication uses host-only HttpOnly refresh cookies and in-memory JWTs.
          </p>
        </div>
        <div className="flex flex-wrap gap-2.5">
          <a
            href={buildCrossAppUrl(BILLING_APP_URL, '/history')}
            className="px-4 py-2 rounded-lg border hx-border hx-elevated text-xs font-semibold hx-text-primary"
          >
            Open Billing History
          </a>
          <button
            type="button"
            onClick={() => void handleLogout()}
            className="px-4 py-2 rounded-lg border border-rose-500/40 text-xs font-semibold text-rose-500 cursor-pointer"
          >
            Revoke Session & Logout
          </button>
        </div>
      </section>
    </div>
  );
}
