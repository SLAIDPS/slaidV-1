"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";
import { Sidebar } from "@/components/settings/Sidebar";
import { Header } from "@/components/settings/Header";
import { useAuth } from "@/hooks/useAuth";
import { useMetrics } from "@/hooks/useMetrics";
import { useWebSocket } from "@/hooks/useWebSocket";
import { useAlerts } from "@/hooks/useAlerts";
import { StatCard } from "@/components/settings/StatCard";
import { ThreatScoreBar } from "@/components/settings/ThreatScoreBar";
import { AlertCard } from "@/components/settings/AlertCard";
import { TrafficChart } from "@/components/settings/TrafficChart";
import { AgentStatusCard } from "@/components/logs/AgentStatusCard";
import { ToastContainer } from "@/components/settings/Toast";
import { mockMetrics, mockAlerts, mockAgents } from "@/lib/mock-data";
import { formatNumber } from "@/lib/utils";
import { Activity, Monitor, Shield, AlertTriangle, Zap, Brain } from "lucide-react";
import { Alert } from "@/lib/types";

export default function DashboardPage() {
  const router = useRouter();
  const { user, isAuthenticated, loading } = useAuth();
  const { metrics, updateMetrics } = useMetrics();
  const { connected, subscribe } = useWebSocket();
  const { alerts, addAlert } = useAlerts({ limit: 10 });

  const m = metrics || mockMetrics;

  // ALL hooks/effects BEFORE any return
  useEffect(() => {
    if (!loading && !isAuthenticated) {
      router.replace("/login");
    }
  }, [isAuthenticated, loading, router]);

  useEffect(() => {
    const unsub = subscribe("alert", (msg) => {
      addAlert(msg.data as Alert);
    });
    return unsub;
  }, [subscribe, addAlert]);

  // Single guard return AFTER all hooks
  if (loading || !isAuthenticated) return null;

  return (
    <div className="min-h-screen bg-dark-bg text-dark-text">
      <Sidebar />
      <div className="ml-64">
        <Header />
        <main className="p-6">
          <ToastContainer />

          <div className="flex items-center justify-between mb-6">
            <div>
              <h1 className="text-xl font-bold text-white">Security Overview</h1>
              <p className="text-sm text-dark-muted mt-0.5">
                Real-time threat monitoring
                <span
                  className={`ml-2 inline-flex items-center gap-1 text-xs ${
                    connected ? "text-green-400" : "text-red-400"
                  }`}
                >
                  <span
                    className={`w-1.5 h-1.5 rounded-full ${
                      connected ? "bg-green-400" : "bg-red-400"
                    }`}
                  />
                  {connected ? "Live" : "Disconnected"}
                </span>
              </p>
            </div>
          </div>

          <div className="mb-6">
            <ThreatScoreBar score={15 + Math.random() * 20} />
          </div>

          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
            <StatCard label="Total Events" value={formatNumber(m.total_events)} icon={Activity} color="text-blue-400" bg="bg-blue-400/10" border="border-blue-400/20" />
            <StatCard label="Active Agents" value={`${m.active_agents}/${m.total_agents}`} icon={Monitor} color="text-green-400" bg="bg-green-400/10" border="border-green-400/20" />
            <StatCard label="Rule Matches" value={formatNumber(m.rule_matches)} icon={Shield} color="text-purple-400" bg="bg-purple-400/10" border="border-purple-400/20" />
            <StatCard label="ML Anomalies" value={formatNumber(m.ml_anomalies)} icon={Brain} color="text-amber-400" bg="bg-amber-400/10" border="border-amber-400/20" />
            <StatCard label="Events/sec" value={formatNumber(m.events_per_second)} icon={Zap} color="text-cyan-400" bg="bg-cyan-400/10" border="border-cyan-400/20" />
            <StatCard label="Critical Alerts" value={formatNumber(Math.round(m.ml_anomalies * 0.3))} icon={AlertTriangle} color="text-red-400" bg="bg-red-400/10" border="border-red-400/20" />
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mt-6">
            <TrafficChart />
            <div className="card">
              <div className="card-header">
                <h3 className="card-title flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 text-amber-400" />
                  Recent Alerts
                </h3>
              </div>
              <div className="space-y-2 max-h-[320px] overflow-y-auto">
                {(alerts.length > 0 ? alerts : mockAlerts).slice(0, 6).map((alert) => (
                  <AlertCard key={alert.id} alert={alert} />
                ))}
              </div>
            </div>
          </div>

          <div className="mt-6">
            <h3 className="text-sm font-semibold text-dark-text mb-4">Connected Agents</h3>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {mockAgents.map((agent) => (
                <AgentStatusCard key={agent.id} agent={agent} />
              ))}
            </div>
          </div>
        </main>
      </div>
    </div>
  );
}