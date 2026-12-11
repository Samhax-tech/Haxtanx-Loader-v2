import { useEffect, useState, type FormEvent } from 'react';
import { AuthFrame } from '../components/AuthFrame';
import { AlertIcon } from '../components/Icons';
import { PanelApiError, resendVerificationEmail, verifyEmailToken } from '../lib/api';
import { Link, useRouter } from '../lib/router';

export function VerifyEmailPage() {
  const { query } = useRouter();
  const [token, setToken] = useState(() => query.get('token') ?? '');
  const [resendEmail, setResendEmail] = useState('');
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [resending, setResending] = useState(false);

  const submitVerify = async (rawToken: string) => {
    const clean = rawToken.trim();
    if (!clean) {
      setError('Paste the verification token from your email.');
      return;
    }
    setVerifying(true);
    setError(null);
    setStatusMessage(null);
    try {
      const res = await verifyEmailToken(clean);
      setStatusMessage(
        `Verified email for ${res.user.username || res.user.email || 'your account'}. You may now sign in.`
      );
    } catch (err) {
      setError(err instanceof PanelApiError ? err.message : 'Verification failed.');
    } finally {
      setVerifying(false);
    }
  };

  useEffect(() => {
    const queryToken = query.get('token');
    if (queryToken && queryToken.trim().length > 0) {
      void submitVerify(queryToken);
    }
    // Run once on initial query token mount
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleVerifyForm = (event: FormEvent) => {
    event.preventDefault();
    void submitVerify(token);
  };

  const handleResend = async (event: FormEvent) => {
    event.preventDefault();
    if (!resendEmail.trim()) return;
    setResending(true);
    setError(null);
    try {
      const res = await resendVerificationEmail(resendEmail.trim());
      setStatusMessage(res.emailVerification.message);
    } catch (err) {
      setError(err instanceof PanelApiError ? err.message : 'Unable to resend email.');
    } finally {
      setResending(false);
    }
  };

  return (
    <AuthFrame
      eyebrow="Email Verification"
      title="Confirm Your Email"
      subtitle="Validate your single-use email token or request a fresh verification delivery."
    >
      {statusMessage && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-3.5 text-xs hx-text-primary leading-relaxed">
          {statusMessage}
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3.5 flex items-start gap-2.5 text-xs text-rose-500 dark:text-rose-400"
        >
          <AlertIcon className="h-4 w-4 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}

      <form onSubmit={handleVerifyForm} className="space-y-3">
        <div className="space-y-1">
          <label htmlFor="verify-token" className="text-xs font-medium hx-text-primary">
            Verification Token
          </label>
          <input
            id="verify-token"
            type="text"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            placeholder="Paste verification token"
            className="w-full rounded-lg border hx-border hx-elevated px-3.5 py-2 text-sm font-mono hx-text-primary focus:outline-none focus:border-emerald-500"
          />
        </div>
        <button
          type="submit"
          disabled={verifying}
          className="w-full py-2.5 px-4 rounded-lg bg-emerald-600 dark:bg-emerald-500 text-white dark:text-zinc-950 text-sm font-semibold cursor-pointer"
        >
          {verifying ? 'Verifying...' : 'Verify Email'}
        </button>
      </form>

      <form onSubmit={handleResend} className="space-y-2.5 border-t hx-border pt-4">
        <label htmlFor="resend-email" className="block text-xs font-medium hx-text-primary">
          Resend Verification Email
        </label>
        <div className="flex gap-2">
          <input
            id="resend-email"
            type="email"
            value={resendEmail}
            onChange={(e) => setResendEmail(e.target.value)}
            placeholder="operator@domain.com"
            className="flex-1 rounded-lg border hx-border hx-elevated px-3 py-2 text-xs hx-text-primary focus:outline-none focus:border-emerald-500"
          />
          <button
            type="submit"
            disabled={resending}
            className="px-4 py-2 rounded-lg border hx-border hx-elevated text-xs font-semibold hx-text-primary cursor-pointer"
          >
            {resending ? 'Sending...' : 'Resend'}
          </button>
        </div>
      </form>

      <p className="text-xs hx-text-secondary border-t hx-border pt-3">
        Ready to continue?{' '}
        <Link to="/login" className="font-semibold text-emerald-600 dark:text-emerald-400">
          Return to Login
        </Link>
      </p>
    </AuthFrame>
  );
}
