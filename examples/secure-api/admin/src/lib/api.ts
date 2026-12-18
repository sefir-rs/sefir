import type {
  AdminActionResponse,
  AdminApiKey,
  AdminRefreshFamily,
  AdminSession,
  AdminSummary,
  AdminUser,
  AuditEvent,
  AuditFilters,
  CreateApiKeyInput,
  CreateUserInput,
  CreatedApiKey,
  LoginResponse,
  Me,
  ReauthResponse,
  UpdateUserInput,
} from "../types";
import { getActiveLocale, translate } from "./i18n";

const CSRF_STORAGE_KEY = "sefir.admin.csrf";

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

let csrfToken: string | null = readStoredCsrf();

function readStoredCsrf(): string | null {
  try {
    return window.sessionStorage.getItem(CSRF_STORAGE_KEY);
  } catch {
    return null;
  }
}

function storeCsrf(token: string | null) {
  csrfToken = token;
  try {
    if (token) {
      window.sessionStorage.setItem(CSRF_STORAGE_KEY, token);
    } else {
      window.sessionStorage.removeItem(CSRF_STORAGE_KEY);
    }
  } catch {
    // sessionStorage can be unavailable in hardened browser modes.
  }
}

export function clearCsrfToken() {
  storeCsrf(null);
}

function notifyUnauthorized() {
  storeCsrf(null);
  window.dispatchEvent(new CustomEvent("sefir:unauthorized"));
}

async function parseError(response: Response): Promise<ApiError> {
  let code = "request_failed";
  let detail = translate(getActiveLocale(), "Request failed with status {status}.", {
    status: response.status,
  });
  try {
    const body = (await response.json()) as {
      code?: string;
      detail?: string;
      title?: string;
    };
    if (typeof body.code === "string") {
      code = body.code;
    }
    if (typeof body.detail === "string" && body.detail.trim().length > 0) {
      detail = body.detail;
    } else if (typeof body.title === "string") {
      detail = body.title;
    }
  } catch {
    // Non-JSON error response (for example a proxy error page).
  }
  return new ApiError(response.status, code, detail);
}

interface RequestOptions {
  method?: string;
  body?: unknown;
  authScoped?: boolean;
}

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { method = "GET", body, authScoped = true } = options;
  const headers = new Headers({ accept: "application/json" });
  if (body !== undefined) {
    headers.set("content-type", "application/json");
  }
  if (method !== "GET" && method !== "HEAD" && csrfToken) {
    headers.set("X-CSRF-Token", csrfToken);
  }
  let response: Response;
  try {
    response = await fetch(path, {
      method,
      headers,
      credentials: "same-origin",
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(
      0,
      "network_error",
      translate(
        getActiveLocale(),
        "Could not reach the API server. Check that the Sefir example is running.",
      ),
    );
  }

  if (!response.ok) {
    const error = await parseError(response);
    if (
      authScoped &&
      (error.status === 401 ||
        (error.status === 403 && error.code === "csrf_failed"))
    ) {
      notifyUnauthorized();
    }
    throw error;
  }

  if (response.status === 204) {
    return undefined as T;
  }
  return (await response.json()) as T;
}

export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    return error.message;
  }
  if (error instanceof Error) {
    return error.message;
  }
  return translate(getActiveLocale(), "Something went wrong.");
}

export function hasStoredSession(): boolean {
  return csrfToken !== null;
}

export async function login(username: string, password: string): Promise<LoginResponse> {
  const response = await request<LoginResponse>("/auth/login", {
    method: "POST",
    body: { username, password },
    authScoped: false,
  });
  if (!response.mfaRequired && response.csrfToken) {
    storeCsrf(response.csrfToken);
  }
  return response;
}

export async function verifyMfa(challenge: string, code: string): Promise<LoginResponse> {
  const response = await request<LoginResponse>("/auth/mfa/verify", {
    method: "POST",
    body: { challenge, code },
    authScoped: false,
  });
  if (response.csrfToken) {
    storeCsrf(response.csrfToken);
  }
  return response;
}

export async function fetchMe(): Promise<Me> {
  return request<Me>("/me", { authScoped: false });
}

export async function logout(): Promise<void> {
  try {
    await request<unknown>("/auth/logout", {
      method: "POST",
      authScoped: false,
    });
  } finally {
    clearCsrfToken();
  }
}

export async function reauthenticate(password: string): Promise<ReauthResponse> {
  return request<ReauthResponse>("/auth/reauthenticate", {
    method: "POST",
    body: { password },
    authScoped: false,
  });
}

export async function verifyReauthMfa(
  challenge: string,
  code: string,
): Promise<ReauthResponse> {
  return request<ReauthResponse>("/auth/reauthenticate/mfa", {
    method: "POST",
    body: { challenge, code },
    authScoped: false,
  });
}

export async function fetchSummary(): Promise<AdminSummary> {
  return request<AdminSummary>("/admin/summary");
}

export async function fetchUsers(): Promise<AdminUser[]> {
  return request<AdminUser[]>("/admin/users");
}

export async function createUser(input: CreateUserInput): Promise<AdminUser> {
  return request<AdminUser>("/admin/users", {
    method: "POST",
    body: input,
  });
}

export async function updateUser(
  username: string,
  input: UpdateUserInput,
): Promise<AdminUser> {
  return request<AdminUser>(`/admin/users/${encodeURIComponent(username)}`, {
    method: "PATCH",
    body: input,
  });
}

export async function deleteUser(username: string): Promise<AdminActionResponse> {
  return request<AdminActionResponse>(`/admin/users/${encodeURIComponent(username)}`, {
    method: "DELETE",
  });
}

export async function fetchSessions(): Promise<AdminSession[]> {
  return request<AdminSession[]>("/admin/sessions");
}

export async function revokeSession(id: string): Promise<AdminActionResponse> {
  return request<AdminActionResponse>(`/admin/sessions/${encodeURIComponent(id)}`, {
    method: "DELETE",
  });
}

export async function fetchRefreshFamilies(): Promise<AdminRefreshFamily[]> {
  return request<AdminRefreshFamily[]>("/admin/refresh-families");
}

export async function revokeRefreshFamily(familyId: string): Promise<AdminActionResponse> {
  return request<AdminActionResponse>(
    `/admin/refresh-families/${encodeURIComponent(familyId)}/revoke`,
    { method: "POST" },
  );
}

export async function fetchAudit(filters: AuditFilters): Promise<AuditEvent[]> {
  const params = new URLSearchParams();
  if (filters.action) {
    params.set("action", filters.action);
  }
  if (filters.outcome) {
    params.set("outcome", filters.outcome);
  }
  if (filters.subject?.trim()) {
    params.set("subject", filters.subject.trim());
  }
  if (filters.limit) {
    params.set("limit", String(filters.limit));
  }
  const query = params.toString();
  return request<AuditEvent[]>(`/admin/audit${query ? `?${query}` : ""}`);
}

export async function fetchApiKeys(): Promise<AdminApiKey[]> {
  return request<AdminApiKey[]>("/admin/api-keys");
}

export async function createApiKey(input: CreateApiKeyInput): Promise<CreatedApiKey> {
  return request<CreatedApiKey>("/admin/api-keys", {
    method: "POST",
    body: {
      subject: input.subject,
      roles: input.roles,
      scopes: input.scopes,
      expiresInDays: input.expiresInDays ?? undefined,
    },
  });
}

export async function revokeApiKey(id: string): Promise<AdminActionResponse> {
  return request<AdminActionResponse>(`/admin/api-keys/${encodeURIComponent(id)}`, {
    method: "DELETE",
  });
}
