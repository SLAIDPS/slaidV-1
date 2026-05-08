"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useAuth } from "@/hooks/useAuth";
import {
  LayoutDashboard,
  AlertTriangle,
  Monitor,
  ScrollText,
  Settings,
  Shield,
  Activity,
  Ban,
  Users,
} from "lucide-react";
import { cn } from "@/lib/utils";

const navItems = [
  { href: "/dashboard", label: "Dashboard", icon: LayoutDashboard, adminOnly: false },
  { href: "/alerts", label: "Alerts", icon: AlertTriangle, adminOnly: false },
  { href: "/agents", label: "Agents", icon: Monitor, adminOnly: true },
  { href: "/rules", label: "Rules", icon: ScrollText, adminOnly: false },
  { href: "/blocked-ips", label: "Blocked IPs", icon: Ban, adminOnly: false },
  { href: "/logs", label: "Logs", icon: Activity, adminOnly: false },
  { href: "/users", label: "Manage Users", icon: Users, adminOnly: true },
  { href: "/settings", label: "Settings", icon: Settings, adminOnly: true },
];

export function Sidebar() {
  const pathname = usePathname();
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";

  const visibleItems = navItems.filter((item) => !item.adminOnly || isAdmin);

  return (
    <aside className="fixed left-0 top-0 z-40 h-screen w-64 bg-dark-card border-r border-dark-border flex flex-col">
      <div className="flex items-center gap-3 px-6 py-5 border-b border-dark-border">
        <div className="w-9 h-9 rounded-lg bg-primary-600 flex items-center justify-center">
          <Shield className="w-5 h-5 text-white" />
        </div>
        <div>
          <h1 className="text-lg font-bold text-white tracking-tight">SLAID</h1>
          <p className="text-[10px] text-dark-muted uppercase tracking-widest">
            HIDS Dashboard
          </p>
        </div>
      </div>

      <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
        {visibleItems.map((item) => {
          const isActive =
            pathname === item.href || pathname?.startsWith(item.href + "/");
          const Icon = item.icon;

          return (
            <Link
              key={item.href}
              href={item.href}
              className={cn(
                "flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-all duration-150",
                isActive
                  ? "bg-primary-600/20 text-primary-400 border border-primary-500/30"
                  : "text-dark-muted hover:bg-dark-surface hover:text-dark-text"
              )}
            >
              <Icon className="w-[18px] h-[18px]" />
              <span>{item.label}</span>
            </Link>
          );
        })}
      </nav>

      <div className="px-4 py-4 border-t border-dark-border">
        <div className="flex items-center gap-2 text-xs text-dark-muted">
          <div className="w-2 h-2 rounded-full bg-green-500 animate-pulse" />
          <span>System Active</span>
          <span className="ml-auto text-[10px] opacity-60">
            {user?.role === "admin" ? "Admin" : "SecOps"}
          </span>
        </div>
        <p className="text-[10px] text-dark-muted/60 mt-2 font-mono">v1.0.0</p>
      </div>
    </aside>
  );
}