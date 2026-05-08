"use client";

import { useState, useEffect, useCallback } from "react";
import { X, CheckCircle, AlertTriangle, Info, XCircle } from "lucide-react";
import { cn } from "@/lib/utils";

export type ToastType = "success" | "error" | "warning" | "info";

interface ToastMessage {
  id: string;
  type: ToastType;
  title: string;
  message: string;
  duration?: number;
}

const iconMap: Record<ToastType, any> = {
  success: CheckCircle,
  error: XCircle,
  warning: AlertTriangle,
  info: Info,
};

const colorMap: Record<ToastType, string> = {
  success: "border-green-500/30 bg-green-500/10",
  error: "border-red-500/30 bg-red-500/10",
  warning: "border-amber-500/30 bg-amber-500/10",
  info: "border-blue-500/30 bg-blue-500/10",
};

const textColorMap: Record<ToastType, string> = {
  success: "text-green-400",
  error: "text-red-400",
  warning: "text-amber-400",
  info: "text-blue-400",
};

let addToastFn: ((toast: Omit<ToastMessage, "id">) => void) | null = null;

export function toast(toast: Omit<ToastMessage, "id">) {
  addToastFn?.(toast);
}

export function ToastContainer() {
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const addToast = useCallback((t: Omit<ToastMessage, "id">) => {
    const id = Math.random().toString(36).slice(2);
    const newToast: ToastMessage = { ...t, id };
    setToasts((prev) => [...prev, newToast]);

    const duration = t.duration ?? 5000;
    setTimeout(() => {
      setToasts((prev) => prev.filter((x) => x.id !== id));
    }, duration);
  }, []);

  useEffect(() => {
    addToastFn = addToast;
    return () => {
      addToastFn = null;
    };
  }, [addToast]);

  const remove = (id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  };

  if (toasts.length === 0) return null;

  return (
    <div className="fixed top-4 right-4 z-[100] space-y-2 max-w-sm">
      {toasts.map((t) => {
        const Icon = iconMap[t.type];
        return (
          <div
            key={t.id}
            className={cn(
              "flex items-start gap-3 p-4 rounded-xl border shadow-2xl shadow-black/40 backdrop-blur-sm animate-in slide-in-from-right",
              colorMap[t.type]
            )}
          >
            <Icon className={cn("w-5 h-5 flex-shrink-0 mt-0.5", textColorMap[t.type])} />
            <div className="flex-1 min-w-0">
              <p className={cn("text-sm font-semibold", textColorMap[t.type])}>{t.title}</p>
              <p className="text-xs text-dark-text mt-0.5">{t.message}</p>
            </div>
            <button onClick={() => remove(t.id)} className="text-dark-muted hover:text-dark-text transition">
              <X className="w-4 h-4" />
            </button>
          </div>
        );
      })}
    </div>
  );
}