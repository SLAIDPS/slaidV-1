"use client";

import { cn } from "@/lib/utils";
import { LucideIcon } from "lucide-react";

interface Props {
  label: string;
  value: string | number;
  icon: LucideIcon;
  color: string;
  bg: string;
  border: string;
  trend?: { value: number; label: string };
}

export function StatCard({ label, value, icon: Icon, color, bg, border, trend }: Props) {
  return (
    <div className="card flex flex-col items-center text-center hover:border-opacity-40 transition-all duration-200">
      <div
        className={cn("w-10 h-10 rounded-lg border flex items-center justify-center mb-3", bg, border)}
      >
        <Icon className={cn("w-5 h-5", color)} />
      </div>
      <p className="text-xl font-bold text-white font-mono">{value}</p>
      <p className="text-xs text-dark-muted mt-1">{label}</p>
      {trend && (
        <p className={cn("text-[10px] mt-1.5", trend.value >= 0 ? "text-green-400" : "text-red-400")}>
          {trend.value >= 0 ? "+" : ""}{trend.value}% {trend.label}
        </p>
      )}
    </div>
  );
}