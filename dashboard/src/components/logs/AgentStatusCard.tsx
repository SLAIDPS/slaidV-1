"use client";

import { Agent } from "@/lib/types";
import { getStatusColor } from "@/lib/utils";
import { Monitor, Cpu, Activity, AlertTriangle } from "lucide-react";

interface Props {
  agent: Agent;
}

export function AgentStatusCard({ agent }: Props) {
  return (
    <div className="card hover:border-primary-500/30 transition-all duration-200">
      <div className="flex items-start justify-between mb-4">
        <div className="flex items-center gap-3">
          <div
            className={`w-12 h-12 rounded-xl flex items-center justify-center ${
              agent.status === "online"
                ? "bg-green-400/10 border border-green-400/20"
                : agent.status === "warning"
                ? "bg-amber-400/10 border border-amber-400/20"
                : "bg-red-400/10 border border-red-400/20"
            }`}
          >
            <Monitor className={`w-6 h-6 ${getStatusColor(agent.status)}`} />
          </div>
          <div>
            <h4 className="text-sm font-bold text-white">{agent.hostname}</h4>
            <p className="text-[10px] text-dark-muted font-mono">{agent.ip_address}</p>
          </div>
        </div>
        <span
          className={`badge text-[10px] ${
            agent.status === "online"
              ? "text-green-400 bg-green-400/10 border-green-400/20"
              : agent.status === "warning"
              ? "text-amber-400 bg-amber-400/10 border-amber-400/20"
              : "text-red-400 bg-red-400/10 border-red-400/20"
          }`}
        >
          {agent.status}
        </span>
      </div>

      <div className="grid grid-cols-2 gap-2 text-xs">
        <div className="bg-dark-surface/50 rounded-lg p-3">
          <div className="flex items-center gap-1.5 mb-1">
            <Activity className="w-3 h-3 text-blue-400" />
            <span className="text-dark-muted text-[10px]">Events</span>
          </div>
          <p className="text-dark-text font-mono font-bold">{agent.events_processed.toLocaleString()}</p>
        </div>
        <div className="bg-dark-surface/50 rounded-lg p-3">
          <div className="flex items-center gap-1.5 mb-1">
            <AlertTriangle className="w-3 h-3 text-red-400" />
            <span className="text-dark-muted text-[10px]">Alerts</span>
          </div>
          <p className="text-dark-text font-mono font-bold">{agent.alerts_generated}</p>
        </div>
      </div>

      <div className="mt-3 pt-3 border-t border-dark-border flex items-center justify-between">
        <span className="text-[10px] text-dark-muted font-mono">{agent.os}</span>
        <span className="text-[10px] text-dark-muted">v{agent.version}</span>
      </div>
    </div>
  );
}