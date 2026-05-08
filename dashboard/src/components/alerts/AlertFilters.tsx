"use client";

import { AlertFilters } from "@/lib/types";
import { Search, Filter, X } from "lucide-react";

interface AlertFiltersComponentProps {
  filters: AlertFilters;
  onChange: (filters: AlertFilters) => void;
}

export function AlertFiltersComponent({
  filters,
  onChange,
}: AlertFiltersComponentProps) {
  const update = (key: keyof AlertFilters, value: string | number | undefined) => {
    onChange({ ...filters, [key]: value || undefined, page: 1 });
  };

  const clearFilters = () => {
    onChange({ page: 1, limit: 25 });
  };

  const hasActiveFilters =
    filters.severity || filters.status || filters.source_agent || filters.search;

  return (
    <div className="card p-4">
      <div className="flex items-center justify-between mb-3">
        <h3 className="text-sm font-semibold text-white flex items-center gap-2">
          <Filter className="w-4 h-4 text-dark-muted" />
          Filters
        </h3>
        {hasActiveFilters && (
          <button
            onClick={clearFilters}
            className="text-xs text-dark-muted hover:text-white flex items-center gap-1 transition-colors"
          >
            <X className="w-3 h-3" />
            Clear
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
        <div className="relative">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-dark-muted" />
          <input
            type="text"
            placeholder="Search alerts..."
            value={filters.search || ""}
            onChange={(e) => update("search", e.target.value)}
            className="w-full bg-dark-bg border border-dark-border rounded px-3 py-1.5 pl-9 text-sm text-white placeholder-dark-muted focus:outline-none focus:border-amber-400/50"
          />
        </div>

        <select
          value={filters.severity || ""}
          onChange={(e) => update("severity", e.target.value)}
          className="bg-dark-bg border border-dark-border rounded px-3 py-1.5 text-sm text-white focus:outline-none focus:border-amber-400/50"
        >
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>

        <select
          value={filters.status || ""}
          onChange={(e) => update("status", e.target.value)}
          className="bg-dark-bg border border-dark-border rounded px-3 py-1.5 text-sm text-white focus:outline-none focus:border-amber-400/50"
        >
          <option value="">All Status</option>
          <option value="new">New</option>
          <option value="investigating">Investigating</option>
          <option value="resolved">Resolved</option>
          <option value="false_positive">False Positive</option>
        </select>

        <input
          type="text"
          placeholder="Filter by agent..."
          value={filters.source_agent || ""}
          onChange={(e) => update("source_agent", e.target.value)}
          className="bg-dark-bg border border-dark-border rounded px-3 py-1.5 text-sm text-white placeholder-dark-muted focus:outline-none focus:border-amber-400/50"
        />
      </div>
    </div>
  );
}