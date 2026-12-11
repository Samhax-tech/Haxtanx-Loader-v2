export type PlanCode = 'trial_12h' | 'plan_3d' | 'plan_7d' | 'plan_15d' | 'plan_30d';

export interface SubscriptionPlanSpec {
  code: PlanCode;
  name: string;
  tagline: string;
  durationHours: number;
  durationLabel: string;
  maxBots: number;
  priceInr: number;
  amountPaise: number;
  isPaid: boolean;
  popular?: boolean;
  features: readonly string[];
}

export const SUBSCRIPTION_PLANS: readonly SubscriptionPlanSpec[] = Object.freeze([
  {
    code: 'trial_12h',
    name: '12-Hour Trial',
    tagline: 'Evaluate full WhatsApp bot automation risk-free.',
    durationHours: 12,
    durationLabel: '12 Hours',
    maxBots: 1,
    priceInr: 0,
    amountPaise: 0,
    isPaid: false,
    features: [
      '1 isolated WhatsApp bot instance',
      'Full 25+ command suite & custom templates',
      'Live WebSocket status & activity logs',
      'Auto-upgrades immediately on any paid plan'
    ]
  },
  {
    code: 'plan_3d',
    name: 'Starter',
    tagline: 'Short-sprint automation for solo operators.',
    durationHours: 72,
    durationLabel: '3 Days',
    maxBots: 2,
    priceInr: 64,
    amountPaise: 6400,
    isPaid: true,
    features: [
      'Up to 2 concurrent WhatsApp bots',
      'QR & 8-digit pairing code connection',
      'Loop recovery & 5-slot reply templates',
      'Real-time bot event stream'
    ]
  },
  {
    code: 'plan_7d',
    name: 'Basic',
    tagline: 'Weekly operational coverage for active teams.',
    durationHours: 168,
    durationLabel: '7 Days',
    maxBots: 3,
    priceInr: 101,
    amountPaise: 10100,
    isPaid: true,
    features: [
      'Up to 3 concurrent WhatsApp bots',
      'Dedicated tenant isolation & RBAC audit trail',
      'Custom command prefixes & DM auto-reply',
      'Priority UPI gateway & UTR activation'
    ]
  },
  {
    code: 'plan_15d',
    name: 'Pro',
    tagline: 'Most popular tier for sustained multi-session workflows.',
    durationHours: 360,
    durationLabel: '15 Days',
    maxBots: 4,
    priceInr: 171,
    amountPaise: 17100,
    isPaid: true,
    popular: true,
    features: [
      'Up to 4 concurrent WhatsApp bots',
      'Full command loop & media caption automation',
      'Eligible for +24h referral reward extensions',
      'Automated lease recovery & reconnect resilience'
    ]
  },
  {
    code: 'plan_30d',
    name: 'Premium',
    tagline: 'Full-month high-capacity fleet management.',
    durationHours: 720,
    durationLabel: '30 Days',
    maxBots: 5,
    priceInr: 272,
    amountPaise: 27200,
    isPaid: true,
    features: [
      'Up to 5 concurrent WhatsApp bots',
      'Maximum fleet throughput & telemetry retention',
      'Stackable referral time extensions (+24h each)',
      'Instant renewal & capacity continuity'
    ]
  }
]);

export const PAID_SUBSCRIPTION_PLANS: readonly SubscriptionPlanSpec[] = Object.freeze(
  SUBSCRIPTION_PLANS.filter((plan) => plan.isPaid)
);

export function getPlanByCode(code: string | null | undefined): SubscriptionPlanSpec | null {
  if (!code) return null;
  return SUBSCRIPTION_PLANS.find((plan) => plan.code === code) ?? null;
}

export function formatInr(amountInr: number): string {
  return `₹${amountInr.toLocaleString('en-IN')}`;
}

export const UTR_REGEX = /^\d{12}$/;

export function isValidUtr(raw: string): boolean {
  return UTR_REGEX.test(raw.trim());
}

export function normalizeUtr(raw: string): string {
  return raw.replace(/\s+/g, '').trim();
}

export const REFERRAL_CODE_REGEX = /^[A-Z0-9_-]{4,24}$/;

export function normalizeReferralCode(raw: string): string {
  return raw.trim().toUpperCase();
}

export function isValidReferralCode(raw: string): boolean {
  return REFERRAL_CODE_REGEX.test(normalizeReferralCode(raw));
}

export const BOT_NAME_MIN_LENGTH = 2;
export const BOT_NAME_MAX_LENGTH = 100;

export function buildCrossAppUrl(
  baseUrl: string,
  path: string,
  query?: Record<string, string | undefined | null>
): string {
  try {
    const parsed = new URL(baseUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return '/';
    }
    const cleanPath = path.startsWith('/') ? path : `/${path}`;
    const target = new URL(cleanPath, parsed.origin);
    if (query) {
      for (const [key, value] of Object.entries(query)) {
        if (typeof value === 'string' && value.trim().length > 0) {
          target.searchParams.set(key, value.trim());
        }
      }
    }
    return target.toString();
  } catch {
    return '/';
  }
}

export function isSafeInternalPath(path: string | null | undefined): boolean {
  if (typeof path !== 'string') return false;
  const trimmed = path.trim();
  return trimmed.startsWith('/') && !trimmed.startsWith('//') && !trimmed.includes('://');
}

export type ThemeMode = 'dark' | 'light';

export type PaymentStatus =
  | 'created'
  | 'pending_review'
  | 'succeeded'
  | 'failed'
  | 'rejected'
  | 'expired'
  | 'refunded';

export type SubscriptionStatus = 'active' | 'expired' | 'cancelled' | 'superseded';

export type TrialEligibilityStatus =
  | 'eligible'
  | 'active'
  | 'consumed'
  | 'soft_gated'
  | 'appeal_pending'
  | 'approved_override'
  | 'denied';

export interface SubscriptionRecord {
  id: string;
  userId: string;
  planCode: PlanCode;
  planName: string;
  status: SubscriptionStatus;
  maxBots: number;
  startsAt: string;
  expiresAt: string;
  source: 'trial' | 'payment' | 'referral' | 'admin';
  createdAt: string;
}

export interface PaymentRecord {
  id: string;
  userId: string;
  planCode: PlanCode;
  planName: string;
  amountInr: number;
  amountPaise: number;
  status: PaymentStatus;
  method: 'upi_gateway' | 'manual_utr';
  utrNumber: string | null;
  providerName: string | null;
  upiIntentUri?: string | null;
  merchantVpa?: string | null;
  merchantName?: string | null;
  rejectionReason?: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface TrialEligibilityState {
  status: TrialEligibilityStatus;
  reason?: string | null;
  softGateTriggeredBySharedIp?: boolean;
  canClaimTrial: boolean;
  canAppeal: boolean;
  appealNote?: string | null;
  activeTrialExpiresAt?: string | null;
}

export interface ReferralEntryRecord {
  id: string;
  referredUserDisplay: string;
  status: 'pending' | 'qualified' | 'rewarded' | 'clawed_back';
  rewardHours: number;
  createdAt: string;
  rewardedAt: string | null;
}

export interface ReferralSummary {
  referralCode: string;
  rewardHoursPerQualifiedReferral: number;
  totalReferred: number;
  qualifiedCount: number;
  totalBonusHoursGranted: number;
  entries: ReferralEntryRecord[];
}

export interface BotRuntimeConfigDto {
  botId: string;
  prefix: string;
  autoReplyEnabled: boolean;
  autoReplyDelayMs: number;
  allowDmCommands: boolean;
  ownerDisplayName: string;
  footerSignature: string;
  allowedGroupJids: string[];
  updatedAt: string;
}

export interface BotTemplateDto {
  slotKey: 'reply1' | 'reply2' | 'reply3' | 'reply4' | 'reply5';
  title: string;
  content: string;
  delaySeconds: number;
  enabled: boolean;
  updatedAt?: string;
}

export interface BotSessionStateDto {
  botId: string;
  connectionState: 'disconnected' | 'connecting' | 'qr_ready' | 'pairing_code_ready' | 'connected' | 'logged_out';
  phoneNumberMasked: string | null;
  qrPayload: string | null;
  pairingCode: string | null;
  lastConnectedAt: string | null;
  lastDisconnectReason: string | null;
}

export interface AdminTrialRecord {
  id: string;
  userId: string;
  username: string | null;
  email: string | null;
  status: TrialEligibilityStatus;
  ipSubnetHash: string | null;
  appealNote: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface PlatformSettingsDto {
  upiGatewayProvider: 'none' | 'razorpay' | 'cashfree' | 'phonepe';
  upiGatewayConfigured: boolean;
  manualUtrEnabled: boolean;
  merchantUpiVpa: string | null;
  merchantDisplayName: string | null;
  referralRewardHours: number;
  trialDurationHours: number;
  sharedIpSoftGateEnabled: boolean;
}
