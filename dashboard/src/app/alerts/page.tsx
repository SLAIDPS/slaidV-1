"use client";

import { useState, useEffect } from "react";
import { useRouter } from "next/navigation";
import { Layout } from "@/components/layout/Layout";
import { useAuth } from "@/hooks/useAuth";
import { useAlerts } from "@/hooks/useAlerts";
import { AlertList } from "@/components/alerts/AlertList";
import { AlertDetail } from "@/components/alerts/AlertDetail";
import { AlertFiltersComponent } from "@/components/alerts/AlertFilters";
import { Alert, AlertFilters } from "@/lib/types";
import { api } from "@/lib/api";
import { mockAlerts } from "@/lib/mock-data";
import { AlertTriangle } from "lucide-react";

export default function AlertsPage() {
  const router = useRouter();
  const { isAuthenticated } = useAuth();
  const [selectedAlert, setSelectedAlert] = useState<Alert | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>(mockAlerts);
  const [loading, setLoading] = useState(false);
  const [filters, setFilters] = useState<AlertFilters>({ page: 1, limit: 25 });
  const [total, setTotal] = useState(mockAlerts.length);

  useEffect(() => {
    if (!isAuthenticated) router.replace("/login");
  }, [isAuthenticated, router]);

  const fetchAlerts = async () => {
    setLoading(true);
    try {
      const res = await api.alerts.list(filters);
      setAlerts(res.data);
      setTotal(res.total);
    } catch {
      const f = filters;
      let filtered = [...mockAlerts];
      if (f.severity) filtered = filtered.filter((a) => a.severity === f.severity);
      if (f.status) filtered = filtered.filter((a) => a.status === f.status);
      if (f.source_agent) filtered = filtered.filter((a) => a.source_agent.includes(f.source_agent || ""));
      if (f.search) filtered = filtered.filter((a) => a.description.toLowerCase().includes(f.search?.toLowerCase() || ""));
      setAlerts(filtered);
      setTotal(filtered.length);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAlerts();
  }, [filters]);

  const handleUpdate = async (id: string, data: Partial<Alert>) => {
    try {
      const updated = await api.alerts.update(id, data);
      setAlerts((prev) => prev.map((a) => (a.id === id ? updated : a)));
      if (selectedAlert?.id === id) setSelectedAlert(updated);
    } catch {
      setAlerts((prev) => prev.map((a) => (a.id === id ? { ...a, ...data } : a)));
      if (selectedAlert?.id === id) setSelectedAlert({ ...selectedAlert, ...data });
    }
  };

  if (!isAuthenticated) return null;

  return (
    <Layout>
      <div className="flex items-center justify-between mb-6">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <AlertTriangle className="w-5 h-5 text-amber-400" />
            Alerts
          </h1>
          <p className="text-sm text-dark-muted mt-0.5">
            {total} total alerts
          </p>
        </div>
      </div>

      <AlertFiltersComponent filters={filters} onChange={setFilters} />

      <div className="mt-4 grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 card p-0 overflow-hidden">
          <AlertList
            alerts={alerts}
            onSelect={setSelectedAlert}
            selectedId={selectedAlert?.id}
          />
        </div>
        <div>
          {selectedAlert ? (
            <AlertDetail
              alert={selectedAlert}
              onClose={() => setSelectedAlert(null)}
              onUpdate={handleUpdate}
            />
          ) : (
            <div className="card flex flex-col items-center justify-center py-16 text-dark-muted">
              <AlertTriangle className="w-8 h-8 mb-2 opacity-30" />
              <p className="text-sm">Select an alert to view details</p>
            </div>
          )}
        </div>
      </div>
    </Layout>
  );
}