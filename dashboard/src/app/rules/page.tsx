"use client";

import { useEffect, useState } from "react";
import { Layout } from "@/components/layout/Layout";
import { api } from "@/lib/api";
import type { Rule } from "@/lib/types";

export default function RulesPage() {
  const [rules, setRules] = useState<Rule[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const data = await api.rules.list();
        if (!cancelled) setRules(data);
      } catch (e: unknown) {
        if (!cancelled) setError(e instanceof Error ? e.message : "Failed to load rules");
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <Layout>
      <div className="max-w-6xl mx-auto">
        <h1 className="text-2xl font-bold text-white mb-2">Detection rules</h1>
        <p className="text-sm text-dark-muted mb-6">
          Rules are loaded from YAML on the central server. Use the ML model endpoint to reload trained LSTM+GBM artifacts after you deploy new files.
        </p>
        {loading && <p className="text-dark-muted">Loading…</p>}
        {error && <p className="text-red-400">{error}</p>}
        {!loading && !error && (
          <div className="overflow-x-auto rounded-lg border border-dark-border">
            <table className="w-full text-sm text-left text-dark-muted">
              <thead className="bg-dark-card text-xs uppercase text-dark-muted">
                <tr>
                  <th className="px-4 py-3">ID</th>
                  <th className="px-4 py-3">Name</th>
                  <th className="px-4 py-3">Category</th>
                  <th className="px-4 py-3">Severity</th>
                </tr>
              </thead>
              <tbody>
                {rules.map((r) => (
                  <tr key={r.id} className="border-t border-dark-border bg-dark-bg/50">
                    <td className="px-4 py-2 font-mono text-primary-300">{r.id}</td>
                    <td className="px-4 py-2 text-white">{r.name}</td>
                    <td className="px-4 py-2">{r.category}</td>
                    <td className="px-4 py-2 capitalize">{r.severity}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </Layout>
  );
}
