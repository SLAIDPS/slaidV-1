"use client";

import { useState, useEffect } from "react";
import { useRouter } from "next/navigation";
import { Sidebar } from "@/components/settings/Sidebar";
import { Header } from "@/components/settings/Header";
import { useAuth } from "@/hooks/useAuth";
import { mockBlockedIPs } from "@/lib/mock-data";
import { Ban, Plus, Trash2, Search, Shield } from "lucide-react";
import { formatDate, cn } from "@/lib/utils";

interface BlockedIP {
  id: string;
  ip: string;
  reason: string;
  blocked_at: string;
  expires_at: string | null;
  blocked_by: string;
  hits: number;
  severity: "low" | "medium" | "high" | "critical";
}

export default function BlockedIPsPage() {
  const router = useRouter();
  const { isAuthenticated } = useAuth();
  const [ips, setIps] = useState<BlockedIP[]>(mockBlockedIPs);
  const [search, setSearch] = useState("");
  const [showAdd, setShowAdd] = useState(false);
  const [newIp, setNewIp] = useState("");
  const [newReason, setNewReason] = useState("");

  useEffect(() => {
    if (!isAuthenticated) router.replace("/login");
  }, [isAuthenticated, router]);

  const filtered = ips.filter(
    (ip) =>
      ip.ip.includes(search) ||
      ip.reason.toLowerCase().includes(search.toLowerCase())
  );

  const handleAdd = () => {
    if (!newIp.trim()) return;
    const entry: BlockedIP = {
      id: `ip-${Date.now()}`,
      ip: newIp.trim(),
      reason: newReason.trim() || "Manual block",
      blocked_at: new Date().toISOString(),
      expires_at: null,
      blocked_by: "admin",
      hits: 0,
      severity: "high",
    };
    setIps([entry, ...ips]);
    setNewIp("");
    setNewReason("");
    setShowAdd(false);
  };

  const handleRemove = (id: string) => {
    setIps(ips.filter((ip) => ip.id !== id));
  };

  if (!isAuthenticated) return null;

  return (
    <div className="min-h-screen bg-dark-bg text-dark-text">
      <Sidebar />
      <div className="ml-64">
        <Header />
        <main className="p-6">
          <div className="flex items-center justify-between mb-6">
            <div>
              <h1 className="text-xl font-bold text-white flex items-center gap-2">
                <Ban className="w-5 h-5 text-red-400" />
                Blocked IPs
              </h1>
              <p className="text-sm text-dark-muted mt-0.5">
                {ips.length} IP addresses blocked
              </p>
            </div>
            <button
              onClick={() => setShowAdd(!showAdd)}
              className="btn-primary text-xs flex items-center gap-1.5"
            >
              <Plus className="w-3.5 h-3.5" /> Block IP
            </button>
          </div>

          {/* Add Form */}
          {showAdd && (
            <div className="card mb-4 border-primary-500/30">
              <div className="flex items-center gap-2 mb-3">
                <Shield className="w-4 h-4 text-primary-400" />
                <h3 className="text-sm font-semibold text-dark-text">Block New IP</h3>
              </div>
              <div className="flex gap-3">
                <input
                  type="text"
                  value={newIp}
                  onChange={(e) => setNewIp(e.target.value)}
                  className="input-field flex-1"
                  placeholder="Enter IP address (e.g. 192.168.1.100)"
                />
                <input
                  type="text"
                  value={newReason}
                  onChange={(e) => setNewReason(e.target.value)}
                  className="input-field flex-1"
                  placeholder="Reason for blocking"
                />
                <button onClick={handleAdd} className="btn-primary text-xs">
                  Block
                </button>
              </div>
            </div>
          )}

          {/* Search */}
          <div className="relative mb-4">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-dark-muted" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="input-field pl-10"
              placeholder="Search by IP or reason..."
            />
          </div>

          {/* IP List */}
          <div className="card p-0 overflow-hidden">
            <table className="w-full">
              <thead>
                <tr className="border-b border-dark-border">
                  <th className="table-header">IP Address</th>
                  <th className="table-header">Reason</th>
                  <th className="table-header">Severity</th>
                  <th className="table-header">Hits</th>
                  <th className="table-header">Blocked At</th>
                  <th className="table-header">Expires</th>
                  <th className="table-header text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((ip) => (
                  <tr key={ip.id} className="border-b border-dark-border/30 hover:bg-dark-surface/30 transition">
                    <td className="table-cell font-mono text-sm text-red-400">{ip.ip}</td>
                    <td className="table-cell text-xs">{ip.reason}</td>
                    <td className="table-cell">
                      <span className={`badge text-[10px] ${
                        ip.severity === "critical"
                          ? "text-red-400 bg-red-400/10 border-red-400/20"
                          : ip.severity === "high"
                          ? "text-orange-400 bg-orange-400/10 border-orange-400/20"
                          : ip.severity === "medium"
                          ? "text-yellow-400 bg-yellow-400/10 border-yellow-400/20"
                          : "text-green-400 bg-green-400/10 border-green-400/20"
                      }`}>
                        {ip.severity}
                      </span>
                    </td>
                    <td className="table-cell font-mono text-sm">{ip.hits}</td>
                    <td className="table-cell text-xs text-dark-muted">{formatDate(ip.blocked_at)}</td>
                    <td className="table-cell text-xs text-dark-muted">{ip.expires_at ? formatDate(ip.expires_at) : "Never"}</td>
                    <td className="table-cell text-right">
                      <button
                        onClick={() => handleRemove(ip.id)}
                        className="p-1.5 rounded hover:bg-red-500/10 text-dark-muted hover:text-red-400 transition"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </main>
      </div>
    </div>
  );
}