import { describe, expect, it } from 'vitest';
import {
  buildCrossAppUrl,
  formatInr,
  getPlanByCode,
  isSafeInternalPath,
  isValidReferralCode,
  isValidUtr,
  normalizeReferralCode,
  normalizeUtr,
  PAID_SUBSCRIPTION_PLANS,
  parseLoginIdentifier,
  SUBSCRIPTION_PLANS
} from '../index.js';

describe('@haxtanx/shared V2 catalog and validators', () => {
  it('defines canonical 5-tier pricing catalog matching V2 specs', () => {
    expect(SUBSCRIPTION_PLANS).toHaveLength(5);
    expect(PAID_SUBSCRIPTION_PLANS).toHaveLength(4);

    expect(getPlanByCode('trial_12h')).toMatchObject({
      durationHours: 12,
      maxBots: 1,
      priceInr: 0,
      isPaid: false
    });
    expect(getPlanByCode('plan_3d')).toMatchObject({
      name: 'Starter',
      durationHours: 72,
      maxBots: 2,
      priceInr: 64,
      amountPaise: 6400
    });
    expect(getPlanByCode('plan_7d')).toMatchObject({
      name: 'Basic',
      durationHours: 168,
      maxBots: 3,
      priceInr: 101,
      amountPaise: 10100
    });
    expect(getPlanByCode('plan_15d')).toMatchObject({
      name: 'Pro',
      durationHours: 360,
      maxBots: 4,
      priceInr: 171,
      amountPaise: 17100,
      popular: true
    });
    expect(getPlanByCode('plan_30d')).toMatchObject({
      name: 'Premium',
      durationHours: 720,
      maxBots: 5,
      priceInr: 272,
      amountPaise: 27200
    });
    expect(getPlanByCode('unknown')).toBeNull();
    expect(formatInr(171)).toBe('₹171');
  });

  it('validates 12-digit numeric UTR numbers strictly', () => {
    expect(isValidUtr('412345678901')).toBe(true);
    expect(normalizeUtr(' 4123 4567 8901 ')).toBe('412345678901');
    expect(isValidUtr('41234567890')).toBe(false);
    expect(isValidUtr('41234567890A')).toBe(false);
    expect(isValidUtr('')).toBe(false);
  });

  it('normalizes and validates referral codes safely', () => {
    expect(normalizeReferralCode('  hax24_team ')).toBe('HAX24_TEAM');
    expect(isValidReferralCode('hax24_team')).toBe(true);
    expect(isValidReferralCode('ab')).toBe(false);
    expect(isValidReferralCode('bad<script>')).toBe(false);
  });

  it('blocks unsafe URLs in buildCrossAppUrl and isSafeInternalPath', () => {
    expect(
      buildCrossAppUrl('https://panel.haxtanx.com', '/login', {
        plan: 'plan_15d',
        ref: 'HAX100'
      })
    ).toBe('https://panel.haxtanx.com/login?plan=plan_15d&ref=HAX100');

    expect(buildCrossAppUrl('javascript:alert(1)', '/login')).toBe('/');
    expect(isSafeInternalPath('/dashboard/bots/123')).toBe(true);
    expect(isSafeInternalPath('//evil.example.com')).toBe(false);
    expect(isSafeInternalPath('https://evil.example.com')).toBe(false);
  });

  it('classifies email, phone, and username identifiers accurately', () => {
    expect(parseLoginIdentifier('User@Example.com')).toEqual({
      type: 'email',
      value: 'user@example.com'
    });
    expect(parseLoginIdentifier('+91 98765-43210')).toEqual({
      type: 'phone',
      value: '+919876543210'
    });
    expect(parseLoginIdentifier('Alpha_Operator')).toEqual({
      type: 'username',
      value: 'alpha_operator'
    });
  });
});
