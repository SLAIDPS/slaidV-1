"use client";

import { useState, useEffect, useCallback } from "react";
import { SystemMetrics } from "@/lib/types";
import { mockMetrics } from "@/lib/mock-data";

interface UseMetricsReturn {
  metrics: SystemMetrics | null;
  updateMetrics: (data: Partial<SystemMetrics>) => void;
  refreshMetrics: () => Promise<void>;
  loading: boolean;
}

export function useMetrics(): UseMetricsReturn {
  const [metrics, setMetrics] = useState<SystemMetrics | null>(null);
  const [loading, setLoading] = useState(false);

  const refreshMetrics = useCallback(async () => {
    setLoading(true);
    try {
      const response = await fetch(
        `${typeof window !== "undefined" ? window.__NEXT_DATA__?.runtimeConfig?.NEXT_PUBLIC_API_URL || process.env.NEXT_PUBLIC_API_URL || "http://localhost:8443" : "http://localhost:8443"}/api/v1/stats`,
        {
          headers: {
            Authorization: `Bearer ${typeof window !== "undefined" ? localStorage.getItem("slaid_token") || "" : ""}`,
          },
        }
      );
      if (response.ok) {
        const data = await response.json();
        setMetrics({
          total_events: data.total_logs || 0,
          events_per_second: Math.round(
            (data.total_logs || 0) / Math.max(data.uptime_seconds || 1, 1)
          ),
          active_agents: data.active_agents || 0,
          total_agents: data.total_agents || 0,
          ml_model_accuracy: data.ml_accuracy || 0,
          rule_matches: data.rule_matches || 0,
          ml_anomalies: data.ml_anomalies || 0,
          cpu_usage: data.cpu_usage || 0,
          memory_usage: data.memory_usage || 0,
        });
      }
    } catch {
      setMetrics(mockMetrics);
    } finally {
      setLoading(false);
    }
  }, []);

  const updateMetrics = useCallback((data: Partial<SystemMetrics>) => {
    setMetrics((prev) =>
      prev ? { ...prev, ...data } : { ...mockMetrics, ...data }
    );
  }, []);

  useEffect(() => {
    refreshMetrics();
    const interval = setInterval(refreshMetrics, 15000);
    return () => clearInterval(interval);
  }, [refreshMetrics]);

  return { metrics, updateMetrics, refreshMetrics, loading };
}