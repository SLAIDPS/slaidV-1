export interface Alert {
  id: string;
  timestamp: string;
  source_agent: string;
  event_type: string;
  severity: "low" | "medium" | "high" | "critical";
  threat_score: number;
  rule_ids: string[];
  ml_anomaly_score: number | null;
  description: string;
  raw_event: Record<string, unknown>;
  status: "new" | "investigating" | "resolved" | "false_positive";
  notes?: string | null;
}

export interface Agent {
  id: string;
  hostname: string;
  ip_address: string;
  os: string;
  status: "online" | "offline" | "warning";
  last_seen: string;
  events_processed: number;
  alerts_generated: number;
  version: string;
}

export interface Rule {
  id: string;
  name: string;
  description: string;
  category: string;
  severity: "low" | "medium" | "high" | "critical";
  enabled: boolean;
  condition: string;
  created_at: string;
  updated_at: string;
}

export interface SystemMetrics {
  total_events: number;
  events_per_second: number;
  active_agents: number;
  total_agents: number;
  ml_model_accuracy: number;
  rule_matches: number;
  ml_anomalies: number;
  cpu_usage: number;
  memory_usage: number;
}

export interface AlertFilters {
  severity?: string;
  source_agent?: string;
  status?: string;
  date_from?: string;
  date_to?: string;
  search?: string;
  page?: number;
  limit?: number;
}

export interface LogEntry {
  timestamp: string;
  level: "DEBUG" | "INFO" | "WARNING" | "ERROR";
  source: string;
  message: string;
  metadata?: Record<string, unknown>;
}

export interface PaginatedResponse<T> {
  data: T[];
  total: number;
  page: number;
  limit: number;
  total_pages: number;
}

export interface WebSocketMessage {
  type: "alert" | "metrics" | "agent_status" | "log";
  data: unknown;
}

export interface AuthUser {
  username: string;
  role: "admin" | "security_user" | "analyst" | "viewer";
  token: string;
}

export interface ThreatScoreData {
  score: number;
  label: string;
  color: string;
  components: {
    ml_score: number;
    rule_score: number;
    anomaly_score: number;
  };
}