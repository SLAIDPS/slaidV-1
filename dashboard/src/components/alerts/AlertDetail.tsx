"use client";

import { useState } from "react";
import { Alert } from "@/lib/types";
import { getSeverityColor, formatNumber } from "@/lib/utils";
import {
  X,
  AlertTriangle,
  Server,
  Clock,
  Shield,
  Brain,
  Activity,
  CheckCircle,
  XCircle,
  Eye,
} from "lucide-react";

interface AlertDetailProps {
  alert: Alert;
  onClose: () => void;
  onUpdate: (id: string, data: Partial<Alert>) => void;
}

export function AlertDetail({ alert, onClose, onUpdate }: AlertDetailProps) {
  const [notes, setNotes] = useState("");
  const [expanded, setExpanded] = useState(false);

  const handleStatusChange = (status: Alert["status"]) => {
    onUpdate(alert.id, { status, notes: notes || undefined });
    setNotes("");
  };

  return (
    <div className="card">
      <div className="flex items-center justify-between mb-4">
        <h3 className="text-sm font-semibold text-white flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-amber-400" />
          Alert Details
        </h3>
        <button
          onClick={onClose}
          className="p-1 rounded hover:bg-dark-border text-dark-muted"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <div className="space-y-3">
        <div>
          <span className="text-xs text-dark-muted uppercase tracking-wide">
            Event Type
          </span>
          <p className="text-sm text-white mt-0.5">{alert.event_type}</p>
        </div>

        <div>
          <span className="text-xs text-dark-muted uppercase tracking-wide">
            Description
          </span>
          <p className="text-sm text-dark-text mt-0.5">{alert.description}</p>
        </div>

        <div className="grid grid-cols-2 gap-3">
          <div>
            <span className="text-xs text-dark-muted uppercase tracking-wide">
              Severity
            </span>
            <p className="mt-0.5">
              <span
                className={`text-xs px-2 py-0.5 rounded-full font-medium ${getSeverityColor(
                  alert.severity
                )}`}
              >
                {alert.severity.toUpperCase()}
              </span>
            </p>
          </div>
          <div>
            <span className="text-xs text-dark-muted uppercase tracking-wide">
              Status
            </span>
            <p className="text-sm text-white mt-0.5 capitalize">{alert.status}</p>
          </div>
          <div>
            <span className="text-xs text-dark-muted uppercase tracking-wide">
              Source Agent
            </span>
            <p className="text-sm text-white mt-0.5 flex items-center gap-1">
              <Server className="w-3 h-3" />
              {alert.source_agent}
            </p>
          </div>
          <div>
            <span className="text-xs text-dark-muted uppercase tracking-wide">
              Timestamp
            </span>
            <p className="text-sm text-white mt-0.5 flex items-center gap-1">
              <Clock className="w-3 h-3" />
              {new Date(alert.timestamp).toLocaleString()}
            </p>
          </div>
        </div>

        {alert.threat_score > 0 && (
          <div>
            <span className="text-xs text-dark-muted uppercase tracking-wide">
              Threat Score
            </span>
            <div className="mt-1 flex items-center gap-2">
              <div className="flex-1 h-2 bg-dark-bg rounded-full overflow-hidden">
                <div
                  className={`h-full rounded-full transition-all ${
                    alert.threat_score >= 80
                      ? "bg-red-500"
                      : alert.threat_score >= 60
                      ? "bg-orange-500"
                      : alert.threat_score >= 30
                      ? "bg-amber-500"
                      : "bg-green-500"
                  }`}
                  style={{ width: `${alert.threat_score}%` }}
                />
              </div>
              <span className="text-sm font-mono text-white">
                {formatNumber(alert.threat_score)}/100
              </span>
            </div>
          </div>
        )}

        {alert.rule_ids.length > 0 && (
          <div>
            <span className="text-xs text-dark-muted uppercase tracking-wide">
              Matched Rules
            </span>
            <div className="flex flex-wrap gap-1 mt-1">
              {alert.rule_ids.map((rule) => (
                <span
                  key={rule}
                  className="text-xs px-2 py-0.5 bg-purple-400/10 text-purple-400 rounded"
                >
                  {rule}
                </span>
              ))}
            </div>
          </div>
        )}

        {alert.ml_anomaly_score !== null && (
          <div>
            <span className="text-xs text-dark-muted uppercase tracking-wide">
              ML Anomaly Score
            </span>
            <p className="text-sm text-white mt-0.5 flex items-center gap-1">
              <Brain className="w-3 h-3 text-amber-400" />
              {(alert.ml_anomaly_score * 100).toFixed(2)}%
            </p>
          </div>
        )}

        <div>
          <button
            onClick={() => setExpanded(!expanded)}
            className="text-xs text-dark-muted hover:text-white transition-colors flex items-center gap-1"
          >
            <Activity className="w-3 h-3" />
            {expanded ? "Hide" : "Show"} Raw Event Data
          </button>
          {expanded && alert.raw_event && (
            <pre className="mt-2 p-3 bg-dark-bg rounded text-xs text-dark-muted overflow-auto max-h-48 font-mono">
              {JSON.stringify(alert.raw_event, null, 2)}
            </pre>
          )}
        </div>
      </div>

      <div className="mt-4 pt-4 border-t border-dark-border space-y-2">
        <span className="text-xs text-dark-muted uppercase tracking-wide">
          Actions
        </span>
        <div className="flex flex-wrap gap-2 mt-1">
          <button
            onClick={() => handleStatusChange("investigating")}
            className="flex items-center gap-1 text-xs px-3 py-1.5 bg-amber-400/10 text-amber-400 rounded hover:bg-amber-400/20 transition-colors"
          >
            <Eye className="w-3 h-3" />
            Investigate
          </button>
          <button
            onClick={() => handleStatusChange("resolved")}
            className="flex items-center gap-1 text-xs px-3 py-1.5 bg-green-400/10 text-green-400 rounded hover:bg-green-400/20 transition-colors"
          >
            <CheckCircle className="w-3 h-3" />
            Resolve
          </button>
          <button
            onClick={() => handleStatusChange("false_positive")}
            className="flex items-center gap-1 text-xs px-3 py-1.5 bg-dark-border text-dark-muted rounded hover:bg-dark-border/80 transition-colors"
          >
            <XCircle className="w-3 h-3" />
            False Positive
          </button>
        </div>
      </div>
    </div>
  );
}