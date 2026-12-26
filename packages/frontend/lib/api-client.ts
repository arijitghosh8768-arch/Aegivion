export class APIError extends Error {
  constructor(public status: number, message: string) {
    super(message);
    this.name = "APIError";
  }
}

export function getApiBaseUrl(): string {
  const configured = process.env.NEXT_PUBLIC_API_URL?.trim();
  if (configured) {
    return configured;
  }

  const appEnv = (process.env.NEXT_PUBLIC_APP_ENV || process.env.VERCEL_ENV || "").toLowerCase();
  if (appEnv === "staging" || appEnv === "preview") {
    throw new Error(
      "Configuration error: NEXT_PUBLIC_API_URL must be explicitly set for staging/preview deployments."
    );
  }

  if (process.env.NODE_ENV === "production") {
    return "https://aegivion.onrender.com";
  }

  return "http://localhost:8000";
}

let refreshPromise: Promise<string | null> | null = null;

async function refreshAccessToken(): Promise<string | null> {
  if (typeof window === "undefined") return null;
  const refreshToken = localStorage.getItem("aegivion_refresh_token");
  if (!refreshToken) return null;

  const baseUrl = getApiBaseUrl();
  try {
    const res = await fetch(`${baseUrl}/api/v1/auth/refresh`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refresh_token: refreshToken }),
    });

    if (!res.ok) {
      localStorage.removeItem("aegivion_token");
      localStorage.removeItem("aegivion_refresh_token");
      return null;
    }

    const data = await res.json();
    const newToken = data.token || data.access_token;
    if (newToken) {
      localStorage.setItem("aegivion_token", newToken);
      if (data.refresh_token) {
        localStorage.setItem("aegivion_refresh_token", data.refresh_token);
      }
      return newToken;
    }
  } catch (err) {
    localStorage.removeItem("aegivion_token");
    localStorage.removeItem("aegivion_refresh_token");
  }
  return null;
}

export async function fetchApi<T>(
  endpoint: string,
  options: RequestInit = {}
): Promise<T> {
  const baseUrl = getApiBaseUrl();
  const url = `${baseUrl}/api${endpoint}`;

  // Use a JWT token if it exists in local storage
  const token = typeof window !== "undefined" ? localStorage.getItem("aegivion_token") : null;

  const headers = new Headers(options.headers);
  headers.set("Content-Type", "application/json");
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  let response = await fetch(url, {
    ...options,
    headers,
  });

  // Handle 401 with Token Refresh Interceptor (except for auth endpoints)
  if (response.status === 401 && !endpoint.includes("/auth/login") && !endpoint.includes("/auth/refresh") && typeof window !== "undefined") {
    if (!refreshPromise) {
      refreshPromise = refreshAccessToken().finally(() => {
        refreshPromise = null;
      });
    }

    const newToken = await refreshPromise;
    if (newToken) {
      headers.set("Authorization", `Bearer ${newToken}`);
      response = await fetch(url, {
        ...options,
        headers,
      });
    } else {
      localStorage.removeItem("aegivion_token");
      localStorage.removeItem("aegivion_refresh_token");
      window.location.href = "/login";
    }
  }

  if (!response.ok) {
    let message = "An error occurred while fetching the data.";
    try {
      const errorData = await response.json();
      message = (typeof errorData.detail === "string" ? errorData.detail : errorData.message) || message;
    } catch (e) {
      // JSON parsing failed
    }

    // Auto logout on 401 if refresh failed or not attempted
    if (response.status === 401 && typeof window !== "undefined" && !endpoint.includes("/auth/login")) {
      localStorage.removeItem("aegivion_token");
      localStorage.removeItem("aegivion_refresh_token");
      window.location.href = "/login";
    }

    throw new APIError(response.status, message);
  }

  // Handle empty responses (like 204 No Content)
  if (response.status === 204) {
    return {} as T;
  }

  return response.json();
}

export async function fetchBlob(
  endpoint: string,
  options: RequestInit = {}
): Promise<{ blob: Blob; filename: string | null; contentType: string | null }> {
  const baseUrl = getApiBaseUrl();
  const url = `${baseUrl}/api${endpoint}`;

  const token = typeof window !== "undefined" ? localStorage.getItem("aegivion_token") : null;
  const headers = new Headers(options.headers);
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  let response = await fetch(url, {
    ...options,
    headers,
  });

  if (
    response.status === 401 &&
    !endpoint.includes("/auth/login") &&
    !endpoint.includes("/auth/refresh") &&
    typeof window !== "undefined"
  ) {
    if (!refreshPromise) {
      refreshPromise = refreshAccessToken().finally(() => {
        refreshPromise = null;
      });
    }

    const newToken = await refreshPromise;
    if (newToken) {
      headers.set("Authorization", `Bearer ${newToken}`);
      response = await fetch(url, {
        ...options,
        headers,
      });
    } else {
      localStorage.removeItem("aegivion_token");
      localStorage.removeItem("aegivion_refresh_token");
      window.location.href = "/login";
    }
  }

  if (!response.ok) {
    let message = "An error occurred while downloading the file.";
    try {
      const errorData = await response.json();
      message =
        (typeof errorData.detail === "string" ? errorData.detail : errorData.message) || message;
    } catch {
      // Non-JSON error response
    }
    throw new APIError(response.status, message);
  }

  const disposition = response.headers.get("content-disposition") || "";
  const match = disposition.match(/filename="?([^";]+)"?/i);
  const filename = match ? match[1] : null;

  return {
    blob: await response.blob(),
    filename,
    contentType: response.headers.get("content-type"),
  };
}

export interface RemediationPlanAction {
  id: string;
  action_type: string;
  status: string;
  parameters: Record<string, unknown>;
  aws_request_id?: string;
}

export interface RemediationActionResponse {
  success?: boolean;
  status?: string;
  message?: string;
  data?: RemediationPlanItem;
  [key: string]: unknown;
}

export interface RemediationPlanItem {
  id: string;
  organization_id: string;
  finding_id?: string;
  resource_id: string;
  status: "PENDING_APPROVAL" | "APPROVED" | "EXECUTING" | "EXECUTED" | "VERIFIED" | "FAILED" | "FAILED_VERIFICATION" | "ROLLED_BACK" | "EXPIRED" | "REJECTED";
  expires_at?: string;
  created_at?: string;
  action_type: string;
  actions: RemediationPlanAction[];
}

export async function getRemediationPlans(): Promise<{ success: boolean; data: RemediationPlanItem[] }> {
  return fetchApi("/v1/remediation/plans");
}

export async function approveRemediationPlan(planId: string): Promise<RemediationActionResponse> {
  return fetchApi(`/v1/remediation/plans/${planId}/approve`, {
    method: "POST",
  });
}

export async function rejectRemediationPlan(planId: string, reason = "Rejected by operator"): Promise<RemediationActionResponse> {
  return fetchApi(`/v1/remediation/plans/${planId}/reject`, {
    method: "POST",
    body: JSON.stringify({ reason }),
  });
}

export async function executeRemediationPlan(planId: string): Promise<RemediationActionResponse> {
  return fetchApi(`/v1/remediation/plans/${planId}/execute`, {
    method: "POST",
  });
}

export async function rollbackRemediationPlan(planId: string, reason = "Rolled back by operator"): Promise<RemediationActionResponse> {
  return fetchApi(`/v1/remediation/plans/${planId}/rollback`, {
    method: "POST",
    body: JSON.stringify({ reason }),
  });
}
