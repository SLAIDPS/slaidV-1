"use client";

import { Alert } from "@/lib/types";
import { getSeverityColor, formatDate, getThreatColor } from "@/lib/utils";

interface Props {
  alert: Alert;
  onSelect?: (alert: Alert) => void;
}

export function AlertCard({ alert, onSelect }: Props) {
  return (
    <button
      onClick={() => onSelect?.(alert)}
      className="w-full text-left p-4 card hover:border-primary-500/30 transition-all duration-200 group"
    >
      <div className="flex items-start gap-3">
        <div
          className={`mt-1 w-2.5 h-2.5 rounded-full flex-shrink-0 ${
            alert.severity === "critical"
              ? "bg-red-400 animate-pulse"
              : alert.severity === "high"
              ? "bg-orange-400"
              : alert.severity === "medium"
              ? "bg-yellow-400"
              : "bg-green-400"
          }`}
        />
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2 mb-1 flex-wrap">
            <span className={`badge text-[10px] ${getSeverityColor(alert.severity)}`}>
              {alert.severity}
            </span>
            <span className="text-[10px] text-dark-muted font-mono">
              {alert.source_agent}
            </span>
            <span className="text-[10px] text-dark-muted ml-auto">
              {formatDate(alert.timestamp)}
            </span>
          </div>
          <p className="text-sm text-dark-text line-clamp-2 group-hover:text-primary-300 transition">
            {alert.description}
          </p>
          <div className="flex items-center gap-3 mt-2">
            <div className="flex items-center gap-1.5">
              <span className="text-[10px] text-dark-muted">Threat:</span>
              <div className="w-16 h-1.5 bg-dark-border rounded-full overflow-hidden">
                <div
                  className="h-full rounded-full"
                  style={{
                    width: `${Math.min(100, alert.threat_score)}%`,
                    backgroundColor: getThreatColor(alert.threat_score),
                  }}
                />
              </div>
              <span
                className="text-[10px] font-bold font-mono"
                style={{ color: getThreatColor(alert.threat_score) }}
              >
                {Math.round(alert.threat_score)}
              </span>
            </div>
            <span className="text-[10px] text-dark-muted">
              ML: {alert.ml_anomaly_score?.toFixed(3) ?? "N/A"}
            </span>
            <span className="text-[10px] text-dark-muted">
              {alert.rule_ids.length} rule(s)
            </span>
          </div>
        </div>
      </div>
    </button>
  );
}