import { clsx, type ClassValue } from "clsx";

export function cn(...inputs: ClassValue[]) {
  return clsx(inputs);
}

export function formatNumber(num: number): string {
  if (num >= 1000000) return `${(num / 1000000).toFixed(1)}M`;
  if (num >= 1000) return `${(num / 1000).toFixed(1)}K`;
  return num.toString();
}

export function formatDate(dateStr: string): string {
  const date = new Date(dateStr);
  return date.toLocaleDateString("en-US", {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatDateFull(dateStr: string): string {
  const date = new Date(dateStr);
  return date.toLocaleString("en-US", {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function getThreatColor(score: number): string {
  if (score < 25) return "#22C55E";
  if (score < 50) return "#F59E0B";
  if (score < 75) return "#F97316";
  return "#EF4444";
}

export function getThreatLabel(score: number): string {
  if (score < 25) return "Low";
  if (score < 50) return "Medium";
  if (score < 75) return "High";
  return "Critical";
}

export function getSeverityColor(severity: string): string {
  switch (severity) {
    case "critical": return "text-red-400 bg-red-400/10 border-red-400/20";
    case "high": return "text-orange-400 bg-orange-400/10 border-orange-400/20";
    case "medium": return "text-yellow-400 bg-yellow-400/10 border-yellow-400/20";
    case "low": return "text-green-400 bg-green-400/10 border-green-400/20";
    default: return "text-gray-400 bg-gray-400/10 border-gray-400/20";
  }
}

export function getStatusColor(status: string): string {
  switch (status) {
    case "online": return "text-green-400";
    case "offline": return "text-red-400";
    case "warning": return "text-yellow-400";
    default: return "text-gray-400";
  }
}