"use client";

import { useState, useEffect } from "react";
import { LogEntry } from "@/lib/types";
import { formatDate, cn } from "@/lib/utils";
import { Activity, Search, RefreshCw } from "lucide-react";
import { mockLogs } from "@/lib/mock-data";

const levelColors: Record<string, string> = {
  DEBUG: "text-gray-400",
  INFO: "text-blue-400",
  WARNING: "text-amber-400",
  ERROR: "text-red-400",
};

export function LogViewer() {
  const [logs, setLogs] = useState<LogEntry[]>(mockLogs);
  const [loading, setLoading] = useState(false);
  const [filter, setFilter] = useState("");
  const [levelFilter, setLevelFilter] = useState("");

  const fetchLogs = async () => {
    setLoading(true);
    try {
      const { api } = await import("@/lib/api");
      const data = await api.logs.list({ limit: 200 });
      setLogs(data);
    } catch {
      setLogs(mockLogs);
    } finally {
      setLoading(false);
    }
  };

  const filtered = logs.filter((l) => {
    const matchesLevel = levelFilter ? l.level === levelFilter : true;
    const matchesText = filter
      ? l.message.toLowerCase().includes(filter.toLowerCase()) ||
        l.source.toLowerCase().includes(filter.toLowerCase())
      : true;
    return matchesLevel && matchesText;
  });

  return (
    <div>
      <div className="flex items-center justify-between mb-4">
        <h2 className="text-lg font-semibold text-white flex items-center gap-2">
          <Activity className="w-5 h-5 text-primary-400" />
          System Logs
        </h2>
        <button
          onClick={fetchLogs}
          className="btn-secondary text-xs flex items-center gap-1.5"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      <div className="flex gap-3 mb-4">
        <div className="relative flex-1">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-dark-muted" />
          <input
            type="text"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            className="input-field pl-10 text-xs font-mono"
            placeholder="Filter logs..."
          />
        </div>
        <select
          value={levelFilter}
          onChange={(e) => setLevelFilter(e.target.value)}
          className="select-field text-xs w-32"
        >
          <option value="">All Levels</option>
          <option value="DEBUG">DEBUG</option>
          <option value="INFO">INFO</option>
          <option value="WARNING">WARNING</option>
          <option value="ERROR">ERROR</option>
        </select>
      </div>

      <div className="card p-0 overflow-hidden">
        <div className="max-h-[520px] overflow-y-auto font-mono text-xs">
          {filtered.length === 0 ? (
            <div className="p-8 text-center text-dark-muted">
              No log entries found
            </div>
          ) : (
            filtered.map((log, i) => (
              <div
                key={i}
                className={cn(
                  "flex gap-3 px-4 py-2 border-b border-dark-border/30",
                  log.level === "ERROR" && "bg-red-500/5",
                  "hover:bg-dark-surface/30"
                )}
              >
                <span className="text-dark-muted w-20 flex-shrink-0 pt-0.5">
                  {formatDate(log.timestamp)}
                </span>
                <span
                  className={cn(
                    "w-16 flex-shrink-0 font-semibold pt-0.5",
                    levelColors[log.level] || "text-gray-400"
                  )}
                >
                  {log.level}
                </span>
                <span className="text-primary-400 w-32 flex-shrink-0 pt-0.5 truncate">
                  {log.source}
                </span>
                <span className="text-dark-text flex-1 pt-0.5 break-all">
                  {log.message}
                </span>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}