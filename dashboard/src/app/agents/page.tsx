"use client";

import { useState, useEffect } from "react";
import { useRouter } from "next/navigation";
import { Layout } from "@/components/layout/Layout";
import { useAuth } from "@/hooks/useAuth";
import { mockAgents } from "@/lib/mock-data";
import { Monitor, Wifi, WifiOff, Server, Cpu, HardDrive, Clock, RefreshCw } from "lucide-react";
import { formatDate } from "@/lib/utils";
import { RoleGuard } from "@/components/RoleGuard";

interface Agent {
  id: string;
  hostname: string;
  ip: string;
  os: string;
  status: string;
  last_heartbeat: string;
  version: string;
  events_processed: number;
  rules_loaded: number;
  uptime: string;
}

export default function AgentsPage() {
  const router = useRouter();
  const { isAuthenticated, loading } = useAuth();
  const [agents, setAgents] = useState<Agent[]>(mockAgents as unknown as Agent[]);
  const [selectedAgent, setSelectedAgent] = useState<Agent | null>(null);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<string>("all");

  useEffect(() => {
    if (!loading && !isAuthenticated) router.replace("/login");
  }, [isAuthenticated, loading, router]);

  const filtered = agents.filter((agent) => {
    const matchesSearch =
      agent.hostname.toLowerCase().includes(search.toLowerCase()) ||
      agent.ip.includes(search) ||
      agent.id.toLowerCase().includes(search.toLowerCase());
    const matchesStatus = statusFilter === "all" || agent.status === statusFilter;
    return matchesSearch && matchesStatus;
  });

  const onlineCount = agents.filter((a) => a.status === "online").length;
  const offlineCount = agents.filter((a) => a.status === "offline").length;
  const warningCount = agents.filter((a) => a.status === "warning").length;

  if (loading || !isAuthenticated) return null;

  return (
    <Layout>
      <RoleGuard allowedRoles={["admin"]}>
      <div className="flex items-center justify-between mb-6">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <Monitor className="w-5 h-5 text-blue-400" />
            Agents
          </h1>
          <p className="text-sm text-dark-muted mt-0.5">
            {agents.length} registered agents &middot; {onlineCount} online
          </p>
        </div>
        <div className="flex items-center gap-2">
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="input-field text-xs w-32"
          >
            <option value="all">All Status</option>
            <option value="online">Online</option>
            <option value="offline">Offline</option>
            <option value="warning">Warning</option>
          </select>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 mb-6">
        <div className="card p-4 flex items-center gap-3">
          <div className="w-10 h-10 rounded-lg bg-green-500/10 flex items-center justify-center">
            <Wifi className="w-5 h-5 text-green-400" />
          </div>
          <div>
            <p className="text-2xl font-bold text-white">{onlineCount}</p>
            <p className="text-xs text-dark-muted">Online</p>
          </div>
        </div>
        <div className="card p-4 flex items-center gap-3">
          <div className="w-10 h-10 rounded-lg bg-red-500/10 flex items-center justify-center">
            <WifiOff className="w-5 h-5 text-red-400" />
          </div>
          <div>
            <p className="text-2xl font-bold text-white">{offlineCount}</p>
            <p className="text-xs text-dark-muted">Offline</p>
          </div>
        </div>
        <div className="card p-4 flex items-center gap-3">
          <div className="w-10 h-10 rounded-lg bg-yellow-500/10 flex items-center justify-center">
            <RefreshCw className="w-5 h-5 text-yellow-400" />
          </div>
          <div>
            <p className="text-2xl font-bold text-white">{warningCount}</p>
            <p className="text-xs text-dark-muted">Warning</p>
          </div>
        </div>
      </div>

      <div className="mb-4">
        <input
          type="text"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          className="input-field w-full"
          placeholder="Search agents by hostname, IP, or ID..."
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 space-y-3">
          {filtered.length === 0 ? (
            <div className="card flex flex-col items-center justify-center py-16 text-dark-muted">
              <Monitor className="w-8 h-8 mb-2 opacity-30" />
              <p className="text-sm">No agents found</p>
            </div>
          ) : (
            filtered.map((agent) => (
              <div
                key={agent.id}
                onClick={() => setSelectedAgent(agent)}
                className={`card p-4 cursor-pointer transition-all duration-150 ${
                  selectedAgent?.id === agent.id
                    ? "border-primary-500/50 bg-primary-500/5"
                    : "hover:border-dark-border"
                }`}
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    <div className={`w-3 h-3 rounded-full ${
                      agent.status === "online" ? "bg-green-500" :
                      agent.status === "warning" ? "bg-yellow-500 animate-pulse" :
                      "bg-red-500"
                    }`} />
                    <div>
                      <div className="flex items-center gap-2">
                        <h3 className="text-sm font-semibold text-white">{agent.hostname}</h3>
                        <span className="text-[10px] font-mono text-dark-muted bg-dark-surface px-1.5 py-0.5 rounded">
                          {agent.id}
                        </span>
                      </div>
                      <div className="flex items-center gap-3 mt-1 text-xs text-dark-muted">
                        <span className="font-mono">{agent.ip}</span>
                        <span>{agent.os}</span>
                        <span>v{agent.version}</span>
                      </div>
                    </div>
                  </div>
                  <div className="text-right">
                    <span className={`badge text-[10px] ${
                      agent.status === "online" ? "text-green-400 bg-green-400/10 border-green-400/20" :
                      agent.status === "warning" ? "text-yellow-400 bg-yellow-400/10 border-yellow-400/20" :
                      "text-red-400 bg-red-400/10 border-red-400/20"
                    }`}>
                      {agent.status}
                    </span>
                    <p className="text-[10px] text-dark-muted mt-1">
                      Last seen: {formatDate(agent.last_heartbeat)}
                    </p>
                  </div>
                </div>
              </div>
            ))
          )}
        </div>

        <div>
          {selectedAgent ? (
            <div className="card p-5">
              <div className="flex items-center gap-3 mb-4 pb-4 border-b border-dark-border">
                <div className="w-10 h-10 rounded-lg bg-primary-500/10 flex items-center justify-center">
                  <Server className="w-5 h-5 text-primary-400" />
                </div>
                <div>
                  <h3 className="text-sm font-bold text-white">{selectedAgent.hostname}</h3>
                  <p className="text-[10px] font-mono text-dark-muted">{selectedAgent.id}</p>
                </div>
              </div>

              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs text-dark-muted flex items-center gap-1.5">
                    <Wifi className="w-3.5 h-3.5" /> Status
                  </span>
                  <span className={`badge text-[10px] ${
                    selectedAgent.status === "online" ? "text-green-400 bg-green-400/10 border-green-400/20" :
                    selectedAgent.status === "warning" ? "text-yellow-400 bg-yellow-400/10 border-yellow-400/20" :
                    "text-red-400 bg-red-400/10 border-red-400/20"
                  }`}>
                    {selectedAgent.status}
                  </span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-xs text-dark-muted flex items-center gap-1.5">
                    <Server className="w-3.5 h-3.5" /> IP Address
                  </span>
                  <span className="text-xs font-mono text-white">{selectedAgent.ip}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-xs text-dark-muted flex items-center gap-1.5">
                    <Cpu className="w-3.5 h-3.5" /> OS
                  </span>
                  <span className="text-xs text-white">{selectedAgent.os}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-xs text-dark-muted flex items-center gap-1.5">
                    <HardDrive className="w-3.5 h-3.5" /> Version
                  </span>
                  <span className="text-xs font-mono text-white">v{selectedAgent.version}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-xs text-dark-muted flex items-center gap-1.5">
                    <Clock className="w-3.5 h-3.5" /> Uptime
                  </span>
                  <span className="text-xs text-white">{selectedAgent.uptime}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-xs text-dark-muted flex items-center gap-1.5">
                    <RefreshCw className="w-3.5 h-3.5" /> Last Heartbeat
                  </span>
                  <span className="text-xs text-white">{formatDate(selectedAgent.last_heartbeat)}</span>
                </div>

                <div className="pt-3 border-t border-dark-border space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="text-xs text-dark-muted">Events Processed</span>
                    <span className="text-sm font-bold text-white">{selectedAgent.events_processed?.toLocaleString()}</span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-xs text-dark-muted">Rules Loaded</span>
                    <span className="text-sm font-bold text-white">{selectedAgent.rules_loaded}</span>
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <div className="card flex flex-col items-center justify-center py-16 text-dark-muted">
              <Monitor className="w-8 h-8 mb-2 opacity-30" />
              <p className="text-sm">Select an agent to view details</p>
            </div>
          )}
        </div>
      </div>
      </RoleGuard>
    </Layout>
  );
}