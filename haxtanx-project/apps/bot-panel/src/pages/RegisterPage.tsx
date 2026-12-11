import { useState, type FormEvent } from 'react';
import {
  emailSchema,
  fullNameSchema,
  isValidReferralCode,
  normalizeReferralCode,
  passwordSchema,
  phoneNumberSchema,
  usernameSchema
} from '@haxtanx/shared';
import { AuthFrame } from '../components/AuthFrame';
import { AlertIcon } from '../components/Icons';
import { PanelApiError, registerAccount, type RegisterResponse } from '../lib/api';
import { Link, useRouter } from '../lib/router';

export function RegisterPage() {
  const { query } = useRouter();
  const [name, setName] = useState('');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [phoneNumber, setPhoneNumber] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [referralCode, setReferralCode] = useState(() => query.get('ref') ?? '');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [registered, setRegistered] = useState<RegisterResponse | null>(null);

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);

    const nameRes = fullNameSchema.safeParse(name);
    if (!nameRes.success) {
      setError(nameRes.error.issues[0]?.message ?? 'Invalid full name');
      return;
    }

    const userRes = usernameSchema.safeParse(username);
    if (!userRes.success) {
      setError(userRes.error.issues[0]?.message ?? 'Invalid username');
      return;
    }

    const cleanEmail = email.trim();
    const cleanPhone = phoneNumber.trim();
    if (!cleanEmail && !cleanPhone) {
      setError('Provide at least an email address or an international phone number.');
      return;
    }

    let validatedEmail: string | null = null;
    if (cleanEmail) {
      const emailRes = emailSchema.safeParse(cleanEmail);
      if (!emailRes.success) {
        setError(emailRes.error.issues[0]?.message ?? 'Invalid email address');
        return;
      }
      validatedEmail = emailRes.data;
    }

    let validatedPhone: string | null = null;
    if (cleanPhone) {
      const phoneRes = phoneNumberSchema.safeParse(cleanPhone);
      if (!phoneRes.success) {
        setError(phoneRes.error.issues[0]?.message ?? 'Invalid phone number');
        return;
      }
      validatedPhone = phoneRes.data;
    }

    const passRes = passwordSchema.safeParse(password);
    if (!passRes.success) {
      setError(passRes.error.issues[0]?.message ?? 'Invalid password');
      return;
    }

    if (password !== confirmPassword) {
      setError('Password and confirmation do not match.');
      return;
    }

    if (referralCode.trim().length > 0 && !isValidReferralCode(referralCode)) {
      setError('Referral code must be 4-24 letters, digits, dashes, or underscores.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await registerAccount({
        name: nameRes.data,
        username: userRes.data,
        email: validatedEmail,
        phoneNumber: validatedPhone,
        password,
        confirmPassword
      });
      setRegistered(res);
    } catch (err) {
      if (err instanceof PanelApiError) {
        setError(err.message);
      } else {
        setError('Unable to create account. Verify API connectivity.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  if (registered) {
    return (
      <AuthFrame
        eyebrow="Registration Accepted (202)"
        title="Account Created"
        subtitle="Your account has been registered securely with customer RBAC defaults."
      >
        <div className="space-y-4">
          <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-4 text-xs space-y-1.5">
            <p className="font-semibold hx-text-primary">
              Username: <span className="font-mono">{registered.user.username}</span>
            </p>
            <p className="hx-text-secondary leading-relaxed">
              Email verification status:{' '}
              <span className="font-mono">{registered.emailVerification.status}</span> —{' '}
              {registered.emailVerification.message}
            </p>
            {referralCode.trim().length > 0 && (
              <p className="hx-text-secondary">
                Entered referral code{' '}
                <span className="font-mono">{normalizeReferralCode(referralCode)}</span>: note that
                backend referral attribution persistence arrives with Stage 2 Billing APIs.
              </p>
            )}
          </div>

          <div className="flex flex-wrap gap-3">
            <Link
              to="/login"
              className="flex-1 text-center py-2.5 px-4 rounded-lg bg-emerald-600 dark:bg-emerald-500 text-white dark:text-zinc-950 text-sm font-semibold"
            >
              Proceed to Login
            </Link>
            <Link
              to="/verify-email"
              className="py-2.5 px-4 rounded-lg border hx-border hx-elevated text-sm font-medium hx-text-primary"
            >
              Verify Email
            </Link>
          </div>
        </div>
      </AuthFrame>
    );
  }

  return (
    <AuthFrame
      eyebrow="Create Account"
      title="Join Haxtanx V2"
      subtitle="Register with your name, username, and at least one email or phone number. Passwords require 10+ characters."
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

      <form onSubmit={handleSubmit} className="space-y-3.5">
        <div className="space-y-1">
          <label htmlFor="reg-name" className="text-xs font-medium hx-text-primary">
            Full Name
          </label>
          <input
            id="reg-name"
            type="text"
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Alex Rivera"
            className="w-full rounded-lg border hx-border hx-elevated px-3.5 py-2 text-sm hx-text-primary focus:outline-none focus:border-emerald-500"
          />
        </div>

        <div className="space-y-1">
          <label htmlFor="reg-username" className="text-xs font-medium hx-text-primary">
            Username
          </label>
          <input
            id="reg-username"
            type="text"
            required
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            placeholder="alex_ops"
            className="w-full rounded-lg border hx-border hx-elevated px-3.5 py-2 text-sm font-mono hx-text-primary focus:outline-none focus:border-emerald-500"
          />
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div className="space-y-1">
            <label htmlFor="reg-email" className="text-xs font-medium hx-text-primary">
              Email (or Phone)
            </label>
            <input
              id="reg-email"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="alex@domain.com"
              className="w-full rounded-lg border hx-border hx-elevated px-3 py-2 text-sm hx-text-primary focus:outline-none focus:border-emerald-500"
            />
          </div>
          <div className="space-y-1">
            <label htmlFor="reg-phone" className="text-xs font-medium hx-text-primary">
              Phone (E.164)
            </label>
            <input
              id="reg-phone"
              type="tel"
              value={phoneNumber}
              onChange={(e) => setPhoneNumber(e.target.value)}
              placeholder="+919876543210"
              className="w-full rounded-lg border hx-border hx-elevated px-3 py-2 text-sm font-mono hx-text-primary focus:outline-none focus:border-emerald-500"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div className="space-y-1">
            <label htmlFor="reg-pass" className="text-xs font-medium hx-text-primary">
              Password (10+ chars)
            </label>
            <input
              id="reg-pass"
              type="password"
              required
              minLength={10}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full rounded-lg border hx-border hx-elevated px-3 py-2 text-sm hx-text-primary focus:outline-none focus:border-emerald-500"
            />
          </div>
          <div className="space-y-1">
            <label htmlFor="reg-confirm" className="text-xs font-medium hx-text-primary">
              Confirm Password
            </label>
            <input
              id="reg-confirm"
              type="password"
              required
              minLength={10}
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              className="w-full rounded-lg border hx-border hx-elevated px-3 py-2 text-sm hx-text-primary focus:outline-none focus:border-emerald-500"
            />
          </div>
        </div>

        <div className="space-y-1">
          <label htmlFor="reg-referral" className="text-xs font-medium hx-text-primary">
            Referral Code <span className="hx-text-muted">(Optional)</span>
          </label>
          <input
            id="reg-referral"
            type="text"
            value={referralCode}
            onChange={(e) => setReferralCode(e.target.value)}
            placeholder="HAX24_FRIEND"
            className="w-full rounded-lg border hx-border hx-elevated px-3.5 py-2 text-sm font-mono uppercase hx-text-primary focus:outline-none focus:border-emerald-500"
          />
        </div>

        <button
          type="submit"
          disabled={submitting}
          className="w-full py-2.5 px-4 rounded-lg bg-emerald-600 hover:bg-emerald-500 dark:bg-emerald-500 dark:hover:bg-emerald-400 disabled:opacity-60 text-white dark:text-zinc-950 text-sm font-semibold cursor-pointer transition-colors"
        >
          {submitting ? 'Creating Account...' : 'Create Account'}
        </button>
      </form>

      <p className="text-xs hx-text-secondary border-t hx-border pt-3">
        Already registered?{' '}
        <Link
          to="/login"
          className="font-semibold text-emerald-600 dark:text-emerald-400 hover:underline"
        >
          Sign in
        </Link>
      </p>
    </AuthFrame>
  );
}
