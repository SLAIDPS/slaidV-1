"use client";

import { Shield } from "lucide-react";

interface Props {
  score: number;
}

export function ThreatScoreBar({ score }: Props) {
  const s = Math.max(0, Math.min(100, score));

  let from: string, via: string, to: string, label: string, labelColor: string;

  if (s < 25) {
    from = "from-green-500"; via = "via-green-400"; to = "to-emerald-400";
    label = "LOW RISK"; labelColor = "text-green-400";
  } else if (s < 50) {
    from = "from-amber-500"; via = "via-yellow-400"; to = "to-amber-400";
    label = "MEDIUM RISK"; labelColor = "text-amber-400";
  } else if (s < 75) {
    from = "from-orange-500"; via = "via-orange-400"; to = "to-yellow-500";
    label = "HIGH RISK"; labelColor = "text-orange-400";
  } else {
    from = "from-red-600"; via = "via-red-500"; to = "to-red-400";
    label = "CRITICAL RISK"; labelColor = "text-red-400";
  }

  return (
    <div className="card">
      <div className="flex items-center justify-between mb-3">
        <div className="flex items-center gap-2">
          <Shield className="w-5 h-5 text-primary-400" />
          <h3 className="text-sm font-semibold text-dark-text">Overall Threat Level</h3>
        </div>
        <div className="flex items-center gap-3">
          <span className={`text-xs font-bold tracking-wider ${labelColor}`}>{label}</span>
          <span className="text-2xl font-bold font-mono text-white">{Math.round(s)}</span>
        </div>
      </div>

      <div className="relative h-3 bg-dark-surface rounded-full overflow-hidden">
        <div
          className={`absolute inset-y-0 left-0 bg-gradient-to-r ${from} ${via} ${to} rounded-full transition-all duration-1000 ease-out`}
          style={{ width: `${s}%` }}
        />
        <div
          className={`absolute inset-y-0 left-0 bg-gradient-to-r ${from} ${to} rounded-full blur-sm opacity-40 transition-all duration-1000`}
          style={{ width: `${s}%` }}
        />
      </div>

      <div className="flex justify-between mt-2">
        {[0, 25, 50, 75, 100].map((mark) => (
          <span key={mark} className={`text-[10px] font-mono ${s >= mark ? "text-dark-muted" : "text-dark-muted/40"}`}>
            {mark}
          </span>
        ))}
      </div>
    </div>
  );
}