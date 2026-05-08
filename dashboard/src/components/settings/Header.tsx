"use client";

import { Bell, Search, User, LogOut, ChevronDown } from "lucide-react";
import { useState, useRef, useEffect } from "react";
import { useAuth } from "@/hooks/useAuth";

export function Header() {
  const { user, logout } = useAuth();
  const [showUserMenu, setShowUserMenu] = useState(false);
  const [showNotifications, setShowNotifications] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    function handleClickOutside(e: MouseEvent) {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setShowUserMenu(false);
        setShowNotifications(false);
      }
    }
    document.addEventListener("mousedown", handleClickOutside);
    return () => document.removeEventListener("mousedown", handleClickOutside);
  }, []);

  return (
    <header className="sticky top-0 z-30 h-16 bg-dark-card/80 backdrop-blur-xl border-b border-dark-border flex items-center justify-between px-6">
      <div className="relative w-80">
        <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-dark-muted" />
        <input
          type="text"
          placeholder="Search alerts, agents, rules..."
          className="w-full pl-10 pr-4 py-2 bg-dark-surface border border-dark-border rounded-lg text-sm text-dark-text placeholder-dark-muted focus:outline-none focus:border-primary-500/50 focus:ring-1 focus:ring-primary-500/25 transition"
        />
      </div>

      <div className="flex items-center gap-3">
        <div className="relative" ref={menuRef}>
          <button
            onClick={() => {
              setShowNotifications(!showNotifications);
              setShowUserMenu(false);
            }}
            className="relative p-2 rounded-lg text-dark-muted hover:bg-dark-surface hover:text-dark-text transition"
          >
            <Bell className="w-5 h-5" />
            <span className="absolute top-1 right-1 w-2.5 h-2.5 bg-red-500 rounded-full border-2 border-dark-card" />
          </button>

          {showNotifications && (
            <div className="absolute right-0 top-12 w-80 bg-dark-card border border-dark-border rounded-xl shadow-2xl shadow-black/40 p-4">
              <h3 className="text-sm font-semibold text-dark-text mb-3">Notifications</h3>
              <div className="space-y-2">
                <div className="p-3 bg-dark-surface rounded-lg">
                  <p className="text-xs text-dark-text">3 new critical alerts detected</p>
                  <p className="text-[10px] text-dark-muted mt-1">2 min ago</p>
                </div>
                <div className="p-3 bg-dark-surface rounded-lg">
                  <p className="text-xs text-dark-text">Agent app-server-02 warning</p>
                  <p className="text-[10px] text-dark-muted mt-1">5 min ago</p>
                </div>
              </div>
            </div>
          )}
        </div>

        <div className="relative" ref={menuRef}>
          <button
            onClick={() => {
              setShowUserMenu(!showUserMenu);
              setShowNotifications(false);
            }}
            className="flex items-center gap-2 px-3 py-2 rounded-lg hover:bg-dark-surface transition"
          >
            <div className="w-8 h-8 rounded-full bg-primary-600/20 border border-primary-500/30 flex items-center justify-center">
              <User className="w-4 h-4 text-primary-400" />
            </div>
            <div className="text-left hidden sm:block">
              <p className="text-sm font-medium text-dark-text">{user?.username || "Admin"}</p>
              <p className="text-[10px] text-dark-muted uppercase">{user?.role || "admin"}</p>
            </div>
            <ChevronDown className="w-4 h-4 text-dark-muted" />
          </button>

          {showUserMenu && (
            <div className="absolute right-0 top-12 w-48 bg-dark-card border border-dark-border rounded-xl shadow-2xl shadow-black/40 py-1">
              <button
                onClick={logout}
                className="w-full flex items-center gap-2 px-4 py-2.5 text-sm text-red-400 hover:bg-dark-surface transition"
              >
                <LogOut className="w-4 h-4" />
                Sign Out
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}