"use client";

import { LogEntry as LogEntryType } from "@/lib/types";
import { formatDate, cn } from "@/lib/utils";

interface Props {
  entry: LogEntryType;
}

const levelColors: Record<string, string> = {
  DEBUG: "text-gray-400",
  INFO: "text-blue-400",
  WARNING: "text-amber-400",
  ERROR: "text-red-400",
};

export function LogEntry({ entry }: Props) {
  return (
    <div
      className={cn(
        "flex gap-3 px-4 py-2.5 border-b border-dark-border/30 hover:bg-dark-surface/30 transition font-mono text-xs",
        entry.level === "ERROR" && "bg-red-500/5"
      )}
    >
      <span className="text-dark-muted w-20 flex-shrink-0 pt-0.5">
        {formatDate(entry.timestamp)}
      </span>
      <span
        className={cn(
          "w-16 flex-shrink-0 font-semibold pt-0.5",
          levelColors[entry.level] || "text-gray-400"
        )}
      >
        {entry.level}
      </span>
      <span className="text-primary-400 w-36 flex-shrink-0 pt-0.5 truncate">
        {entry.source}
      </span>
      <span className="text-dark-text flex-1 pt-0.5 break-all leading-relaxed">
        {entry.message}
      </span>
    </div>
  );
}