"use client";

import { Agent } from "@/lib/types";
import { getStatusColor, formatDate } from "@/lib/utils";
import { Wifi, WifiOff } from "lucide-react";

interface Props {
  agent: Agent;
}

export function AgentStatusItem({ agent }: Props) {
  return (
    <div className="flex items-center gap-3 p-3 bg-dark-surface/50 rounded-lg hover:bg-dark-surface transition cursor-pointer">
      <div
        className={`w-9 h-9 rounded-lg flex items-center justify-center ${
          agent.status === "online"
            ? "bg-green-400/10 border border-green-400/20"
            : agent.status === "warning"
            ? "bg-amber-400/10 border border-amber-400/20"
            : "bg-red-400/10 border border-red-400/20"
        }`}
      >
        {agent.status === "online" ? (
          <Wifi className={`w-4 h-4 ${getStatusColor(agent.status)}`} />
        ) : (
          <WifiOff className={`w-4 h-4 ${getStatusColor(agent.status)}`} />
        )}
      </div>
      <div className="flex-1 min-w-0">
        <div className="flex items-center gap-2">
          <p className="text-sm font-medium text-white truncate">{agent.hostname}</p>
          <span className="text-[10px] text-dark-muted font-mono">{agent.ip_address}</span>
        </div>
        <div className="flex items-center gap-3 mt-0.5">
          <span className="text-[10px] text-dark-muted">{agent.os}</span>
          <span className="text-[10px] text-dark-muted">Events: {agent.events_processed.toLocaleString()}</span>
        </div>
      </div>
      <div className="text-right flex-shrink-0">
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
        <p className="text-[10px] text-dark-muted mt-1">{formatDate(agent.last_seen)}</p>
      </div>
    </div>
  );
}