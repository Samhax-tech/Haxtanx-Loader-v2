import type { EmailProviderType } from '@haxtanx/config';
import type { Logger } from '@haxtanx/logger';
import type { EmailDeliveryResult } from '@haxtanx/shared';

export interface SendVerificationEmailInput {
  userId: string;
  recipientEmail: string;
  verificationToken: string;
  expiresAt: Date;
}

export interface EmailDeliveryService {
  /**
   * Returns the canonical public delivery status payload for this configured adapter
   * so non-enumerating endpoints (/register, /resend-verification) return identical
   * responses whether an account is newly created, duplicate, verified, or nonexistent.
   */
  getPublicDeliveryResult(): EmailDeliveryResult;
  sendVerificationEmail(input: SendVerificationEmailInput): Promise<EmailDeliveryResult>;
}

/**
 * Safe default email delivery adapter used when no real transactional email provider
 * is configured. Never claims an email was sent and never logs raw verification tokens.
 */
export class UnconfiguredEmailDeliveryService implements EmailDeliveryService {
  private readonly provider: EmailProviderType;
  private readonly logger: Logger;

  constructor(options: { provider: EmailProviderType; logger: Logger }) {
    this.provider = options.provider;
    this.logger = options.logger;
  }

  public getPublicDeliveryResult(): EmailDeliveryResult {
    return {
      status: 'unavailable',
      provider: this.provider,
      message:
        this.provider === 'none'
          ? 'Email delivery is not configured yet. No verification email was sent.'
          : `Email provider "${this.provider}" transport is not configured yet. No verification email was sent.`
    };
  }

  public async sendVerificationEmail(
    input: SendVerificationEmailInput
  ): Promise<EmailDeliveryResult> {
    const emailDomain = input.recipientEmail.split('@')[1] ?? 'unknown';

    this.logger.warn(
      {
        userId: input.userId,
        recipientDomain: emailDomain,
        provider: this.provider,
        expiresAt: input.expiresAt.toISOString()
      },
      'Email verification delivery skipped because no email provider transport is configured'
    );

    return this.getPublicDeliveryResult();
  }
}

export function createEmailDeliveryService(options: {
  provider: EmailProviderType;
  logger: Logger;
}): EmailDeliveryService {
  return new UnconfiguredEmailDeliveryService({
    provider: options.provider,
    logger: options.logger
  });
}
