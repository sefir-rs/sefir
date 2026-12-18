export type PageKey =
  | "overview"
  | "users"
  | "sessions"
  | "refresh-families"
  | "api-keys"
  | "audit";

export interface Me {
  subject: string;
  method: string;
  roles: string[];
  hasSession: boolean;
}

export interface LoginResponse {
  subject?: string;
  csrfToken?: string;
  refreshToken?: string;
  mfaRequired?: boolean;
  challenge?: string;
  expiresIn?: number;
}

export interface AdminSummary {
  users: number;
  mfaEnrolledUsers: number;
  activeSessions: number;
  totalSessions: number;
  refreshFamilies: number;
  activeRefreshTokens: number;
  revokedRefreshTokens: number;
  apiKeys: number;
  auditEvents: number;
  todos: number;
}

export interface AdminUser {
  username: string;
  subject: string;
  roles: string[];
  mfaEnrolled: boolean;
}

export interface CreateUserInput {
  username: string;
  password: string;
  roles: string[];
}

export interface UpdateUserInput {
  roles: string[];
  password?: string;
}

export interface AdminSession {
  id: string;
  subject: string;
  roles: string[];
  scopes: string[];
  createdAt: number;
  lastSeenAt: number;
  idleExpiresAt: number;
  absoluteExpiresAt: number;
  active: boolean;
}

export interface AdminRefreshFamily {
  familyId: string;
  subject: string;
  roles: string[];
  scopes: string[];
  tokenCount: number;
  activeTokens: number;
  revoked: boolean;
  createdAt: number;
  expiresAt: number;
}

export interface AdminApiKey {
  id: string;
  subject: string;
  roles: string[];
  scopes: string[];
  createdAt: number;
  expiresAt: number | null;
  active: boolean;
}

export interface CreatedApiKey {
  key: string;
  record: AdminApiKey;
}

export interface AdminActionResponse {
  ok: boolean;
  id: string;
}

export interface ReauthResponse {
  reauthenticated?: boolean;
  expiresIn?: number;
  expiresAt?: number;
  mfaRequired?: boolean;
  challenge?: string;
}

export interface AuditEvent {
  action: string;
  outcome: "success" | "failure" | "denied" | string;
  at: number;
  subject?: string;
  method?: string;
  reason?: string;
  target?: string;
}

export interface CreateApiKeyInput {
  subject: string;
  roles: string[];
  scopes: string[];
  expiresInDays: number | null;
}

export interface AuditFilters {
  action?: string;
  outcome?: string;
  subject?: string;
  limit?: number;
}
