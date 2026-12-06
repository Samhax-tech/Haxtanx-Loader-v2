export type AppEnvironment = 'development' | 'test' | 'staging' | 'production';

export type LogLevel = 'fatal' | 'error' | 'warn' | 'info' | 'debug' | 'trace' | 'silent';

export type ServiceStatus = 'ok' | 'degraded' | 'down';

export interface DependencyHealth {
  status: 'up' | 'down';
  latencyMs?: number;
  message?: string;
}

export interface HealthCheckResponse {
  status: ServiceStatus;
  service: string;
  version: string;
  environment: AppEnvironment;
  uptimeSeconds: number;
  timestamp: string;
  dependencies?: Record<string, DependencyHealth>;
}

export interface ApiResponse<T> {
  success: boolean;
  data?: T;
  error?: {
    code: string;
    message: string;
  };
}

export interface PaginationMeta {
  page: number;
  pageSize: number;
  total: number;
  totalPages: number;
}

export interface PaginatedResponse<T> {
  items: T[];
  meta: PaginationMeta;
}

export interface QueueHealthJobPayload {
  probeId: string;
  requestedAt: string;
}

export type UserAccountStatus = 'active' | 'suspended' | 'disabled';

export type BotStatus = 'inactive' | 'provisioning' | 'active' | 'suspended' | 'archived';

export const SYSTEM_ROLES = {
  CUSTOMER: 'customer',
  FULL_OWNER: 'full_owner'
} as const;

export type SystemRoleCode = (typeof SYSTEM_ROLES)[keyof typeof SYSTEM_ROLES];

export type RoleCode = SystemRoleCode | (string & {});

export type LoginIdentifierType = 'email' | 'phone' | 'username';

export interface AuthenticatedUser {
  id: string;
  name: string | null;
  username: string | null;
  email: string | null;
  phoneNumber: string | null;
  emailVerified: boolean;
  emailVerifiedAt: string | null;
  phoneVerified: boolean;
  phoneVerifiedAt: string | null;
  accountStatus: UserAccountStatus;
  roles: string[];
  createdAt: string;
  updatedAt: string;
  lastLoginAt: string | null;
}

export type EmailDeliveryStatus = 'sent' | 'unavailable' | 'not_applicable';

export interface EmailDeliveryResult {
  status: EmailDeliveryStatus;
  provider: string;
  message: string;
}

export interface AuthTokenPayload {
  accessToken: string;
  tokenType: 'Bearer';
  expiresInSeconds: number;
  user: AuthenticatedUser;
}

export interface BotResource {
  id: string;
  ownerUserId: string;
  name: string;
  status: BotStatus;
  createdAt: string;
  updatedAt: string;
}

export interface AuditLogRecord {
  id: string;
  actorUserId: string | null;
  action: string;
  targetType: string;
  targetId: string | null;
  metadata: Record<string, unknown>;
  ipAddress: string | null;
  createdAt: string;
}


