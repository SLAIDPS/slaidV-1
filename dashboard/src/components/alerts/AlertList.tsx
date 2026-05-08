"use client";

import { AlertTriangle, ChevronRight } from "lucide-react";
import { Alert } from "@/lib/types";

interface AlertListProps {
  alerts: Alert[] | undefined;
  onSelect: (alert: Alert) => void;
  selectedId?: string;
}

export function AlertList({ alerts, onSelect, selectedId }: AlertListProps) {
  const safeAlerts = alerts || [];

  if (safeAlerts.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center py-16 text-dark-muted">
        <AlertTriangle className="w-8 h-8 mb-2 opacity-30" />
        <p className="text-sm">No alerts to display</p>
      </div>
    );
  }

  return (
    <div className="divide-y divide-dark-border/30">
      {safeAlerts.map((alert) => {
        const isSelected = alert.id === selectedId;
        return (
          <div
            key={alert.id}
            onClick={() => onSelect(alert)}
            className={`flex items-center gap-3 px-4 py-3 cursor-pointer transition-all duration-150 ${
              isSelected
                ? "bg-primary-500/10 border-l-2 border-primary-500"
                : "hover:bg-dark-surface/50 border-l-2 border-transparent"
            }`}
          >
            <div
              className={`w-2.5 h-2.5 rounded-full shrink-0 ${
                alert.severity === "critical"
                  ? "bg-red-500"
                  : alert.severity === "high"
                  ? "bg-orange-500"
                  : alert.severity === "medium"
                  ? "bg-yellow-500"
                  : "bg-blue-500"
              }`}
            />
            <div className="flex-1 min-w-0">
              <div className="flex items-center gap-2">
                <span
                  className={`text-[10px] font-medium px-1.5 py-0.5 rounded ${
                    alert.severity === "critical"
                      ? "text-red-400 bg-red-400/10"
                      : alert.severity === "high"
                      ? "text-orange-400 bg-orange-400/10"
                      : alert.severity === "medium"
                      ? "text-yellow-400 bg-yellow-400/10"
                      : "text-blue-400 bg-blue-400/10"
                  }`}
                >
                  {alert.severity}
                </span>
                <span className="text-[10px] text-dark-muted font-mono">
                  {alert.rule_ids || alert.id}
                </span>
              </div>
              <p className="text-xs text-dark-text mt-1 truncate">
                {alert.description}
              </p>
              <div className="flex items-center gap-3 mt-1 text-[10px] text-dark-muted">
                <span>{alert.source_agent || "unknown"}</span>
                <span>&middot;</span>
                <span>{alert.timestamp ? new Date(alert.timestamp).toLocaleString() : "—"}</span>
              </div>
            </div>
            <ChevronRight className="w-4 h-4 text-dark-muted shrink-0" />
          </div>
        );
      })}
    </div>
  );
}