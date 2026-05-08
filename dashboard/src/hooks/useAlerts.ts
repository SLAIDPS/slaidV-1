"use client";

import { useState, useCallback, useRef } from "react";
import { Alert } from "@/lib/types";

interface UseAlertsOptions {
  limit?: number;
}

interface UseAlertsReturn {
  alerts: Alert[];
  addAlert: (alert: Alert) => void;
  clearAlerts: () => void;
  removeAlert: (id: string) => void;
}

export function useAlerts({ limit = 50 }: UseAlertsOptions = {}): UseAlertsReturn {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const counterRef = useRef(0);

  const addAlert = useCallback(
    (alert: Alert) => {
      counterRef.current += 1;
      const enriched: Alert = {
        ...alert,
        id: alert.id || `local-${counterRef.current}`,
        timestamp: alert.timestamp || new Date().toISOString(),
      };
      setAlerts((prev) => [enriched, ...prev].slice(0, limit));
    },
    [limit]
  );

  const clearAlerts = useCallback(() => {
    setAlerts([]);
  }, []);

  const removeAlert = useCallback((id: string) => {
    setAlerts((prev) => prev.filter((a) => a.id !== id));
  }, []);

  return { alerts, addAlert, clearAlerts, removeAlert };
}