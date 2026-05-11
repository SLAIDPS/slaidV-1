import { Alert, Agent, Rule, SystemMetrics, AlertFilters, LogEntry, PaginatedResponse, AuthUser } from "./types";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "https://localhost:8443";

async function request<T>(
  endpoint: string,
  options: RequestInit = {}
): Promise<T> {
  const token = typeof window !== "undefined" ? localStorage.getItem("slaid_token") : null;

  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(options.headers as Record<string, string>),
  };

  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }

  const res = await fetch(`${API_BASE}${endpoint}`, {
    ...options,
    headers,
  });

  if (!res.ok) {
    const error = await res.json().catch(() => ({ detail: "Request failed" }));
    throw new Error(error.detail || `HTTP ${res.status}`);
  }

  return res.json();
}

export const api = {
  auth: {
    login: async (username: string, password: string): Promise<AuthUser> => {
      const res: any = await request("/api/v1/auth/login", {
        method: "POST",
        body: JSON.stringify({ identifier: username, password }),
      });
      const backendUser = res.user || res;
      const token = res.access_token || res.token || backendUser.token || "";
      return {
        username: backendUser.username || username,
        role: backendUser.role || "viewer",
        token,
      };
    },
    me: () => request<AuthUser>("/api/v1/auth/me"),
  },

  alerts: {
    list: (filters?: AlertFilters) => {
      const params = new URLSearchParams();
      if (filters) {
        Object.entries(filters).forEach(([key, val]) => {
          if (val !== undefined && val !== "") params.set(key, String(val));
        });
      }
      return request<PaginatedResponse<Alert>>(`/api/v1/alerts?${params}`);
    },
    get: (id: string) => request<Alert>(`/api/v1/alerts/${id}`),
    update: (id: string, data: Partial<Alert>) =>
      request<Alert>(`/api/v1/alerts/${id}`, {
        method: "PATCH",
        body: JSON.stringify(data),
      }),
    stats: () => request<{ total: number; by_severity: Record<string, number> }>("/api/v1/alerts/stats"),
  },

  agents: {
    list: () => request<Agent[]>("/api/v1/agents"),
    get: (id: string) => request<Agent>(`/api/v1/agents/${id}`),
  },

  rules: {
    list: () => request<Rule[]>("/api/v1/rules"),
    get: (id: string) => request<Rule>(`/api/v1/rules/${id}`),
    create: (data: Partial<Rule>) =>
      request<Rule>("/api/v1/rules", {
        method: "POST",
        body: JSON.stringify(data),
      }),
    update: (id: string, data: Partial<Rule>) =>
      request<Rule>(`/api/v1/rules/${id}`, {
        method: "PUT",
        body: JSON.stringify(data),
      }),
    delete: (id: string) =>
      request<void>(`/api/v1/rules/${id}`, { method: "DELETE" }),
    toggle: (id: string, enabled: boolean) =>
      request<Rule>(`/api/v1/rules/${id}/toggle`, {
        method: "PATCH",
        body: JSON.stringify({ enabled }),
      }),
  },

  users: {
    list: () => request<any[]>("/api/v1/users"),
    create: (data: { username: string; password: string; role: string }) =>
      request<any>("/api/v1/users", { method: "POST", body: JSON.stringify(data) }),
    update: (id: string, data: { role?: string; is_active?: boolean }) =>
      request<any>(`/api/v1/users/${id}`, { method: "PUT", body: JSON.stringify(data) }),
    delete: (id: string) =>
      request<any>(`/api/v1/users/${id}`, { method: "DELETE" }),
    resetPassword: (id: string, password: string) =>
      request<any>(`/api/v1/users/${id}/password`, { method: "PUT", body: JSON.stringify({ password }) }),
  },

  metrics: {
    system: () => request<SystemMetrics>("/api/v1/metrics/system"),
    realtime: () => request<SystemMetrics>("/api/v1/metrics/realtime"),
  },

  logs: {
    list: (params?: { source?: string; level?: string; limit?: number }) => {
      const search = new URLSearchParams();
      if (params) {
        Object.entries(params).forEach(([k, v]) => {
          if (v) search.set(k, String(v));
        });
      }
      return request<LogEntry[]>(`/api/v1/logs?${search}`);
    },
  },
};