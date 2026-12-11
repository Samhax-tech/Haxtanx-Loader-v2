import { useMemo, useState, type FormEvent } from 'react';
import { buildCrossAppUrl, parseLoginIdentifier } from '@haxtanx/shared';
import { AuthFrame } from '../components/AuthFrame';
import { AlertIcon } from '../components/Icons';
import { BILLING_APP_URL, PanelApiError } from '../lib/api';
import { useAuth } from '../lib/auth';
import { Link, useRouter } from '../lib/router';

export function LoginPage() {
  const { login } = useAuth();
  const { query, navigate } = useRouter();
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showForgotInfo, setShowForgotInfo] = useState(false);

  const planCode = query.get('plan');
  const parsedIdentifier = useMemo(() => parseLoginIdentifier(identifier), [identifier]);

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);

    if (!parsedIdentifier) {
      setError('Enter a valid email address, international phone number (+country code), or username.');
      return;
    }
    if (!password) {
      setError('Password is required.');
      return;
    }

    setSubmitting(true);
    try {
      await login(identifier.trim(), password);
      if (planCode) {
        window.location.assign(buildCrossAppUrl(BILLING_APP_URL, '/checkout', { plan: planCode }));
        return;
      }
      navigate('/dashboard', { replace: true });
    } catch (err) {
      if (err instanceof PanelApiError) {
        if (err.status === 429 && err.retryAfterSeconds) {
          setError(`${err.message} Retry in ${err.retryAfterSeconds}s.`);
        } else {
          setError(err.message);
        }
      } else {
        setError('Unable to complete sign-in. Please verify API connectivity.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthFrame
      eyebrow="Bot Panel Authentication"
      title="Sign in to Haxtanx V2"
      subtitle="Authenticate using your email, international phone number, or username and password."
    >
      {error && (
        <div
          role="alert"
          className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3.5 flex items-start gap-2.5 text-xs text-rose-500 dark:text-rose-400"
        >
          <AlertIcon className="h-4 w-4 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}

      <form onSubmit={handleSubmit} className="space-y-4">
        <div className="space-y-1.5">
          <div className="flex items-center justify-between">
            <label htmlFor="login-identifier" className="text-xs font-medium hx-text-primary">
              Email, Phone, or Username
            </label>
            {identifier.trim().length > 0 && (
              <span className="text-[11px] font-mono hx-text-muted">
                {parsedIdentifier ? `Detected: ${parsedIdentifier.type}` : 'Invalid format'}
              </span>
            )}
          </div>
          <input
            id="login-identifier"
            name="identifier"
            type="text"
            autoComplete="username"
            required
            value={identifier}
            onChange={(e) => setIdentifier(e.target.value)}
            placeholder="operator@domain.com, +919876543210, or username"
            className="w-full rounded-lg border hx-border hx-elevated px-3.5 py-2.5 text-sm hx-text-primary focus:outline-none focus:border-emerald-500"
          />
        </div>

        <div className="space-y-1.5">
          <div className="flex items-center justify-between">
            <label htmlFor="login-password" className="text-xs font-medium hx-text-primary">
              Password
            </label>
            <button
              type="button"
              onClick={() => setShowPassword((v) => !v)}
              className="text-[11px] font-mono hx-text-muted hover:hx-text-primary cursor-pointer"
            >
              {showPassword ? 'Hide' : 'Show'}
            </button>
          </div>
          <input
            id="login-password"
            name="password"
            type={showPassword ? 'text' : 'password'}
            autoComplete="current-password"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="Enter your password"
            className="w-full rounded-lg border hx-border hx-elevated px-3.5 py-2.5 text-sm hx-text-primary focus:outline-none focus:border-emerald-500"
          />
        </div>

        <button
          type="submit"
          disabled={submitting}
          className="w-full py-2.5 px-4 rounded-lg bg-emerald-600 hover:bg-emerald-500 dark:bg-emerald-500 dark:hover:bg-emerald-400 disabled:opacity-60 text-white dark:text-zinc-950 text-sm font-semibold cursor-pointer transition-colors"
        >
          {submitting ? 'Signing In...' : 'Sign In'}
        </button>
      </form>

      <div className="pt-2 border-t hx-border space-y-3 text-xs">
        <div className="flex items-center justify-between">
          <button
            type="button"
            onClick={() => setShowForgotInfo((v) => !v)}
            className="hx-text-muted hover:hx-text-primary underline cursor-pointer"
          >
            Forgot password?
          </button>
          <Link
            to="/verify-email"
            className="text-emerald-600 dark:text-emerald-400 hover:underline font-medium"
          >
            Verify Email Token
          </Link>
        </div>

        {showForgotInfo && (
          <div className="rounded-lg border hx-border hx-elevated p-3 text-[11px] hx-text-secondary leading-relaxed">
            Self-service password recovery is currently unavailable/deferred in this backend
            release (<code>/api/v2/auth</code> does not yet expose a reset endpoint). Contact a Full
            Owner administrator if your account requires access recovery.
          </div>
        )}

        <p className="hx-text-secondary">
          Need an account?{' '}
          <Link
            to="/register"
            className="font-semibold text-emerald-600 dark:text-emerald-400 hover:underline"
          >
            Create Account
          </Link>
        </p>
      </div>
    </AuthFrame>
  );
}
