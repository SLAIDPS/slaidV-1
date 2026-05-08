"use client";

import { useAuth } from "@/hooks/useAuth";
import { Shield } from "lucide-react";

interface RoleGuardProps {
  children: React.ReactNode;
  allowedRoles: string[];
}

export function RoleGuard({ children, allowedRoles }: RoleGuardProps) {
  const { user, loading } = useAuth();

  if (loading) return null;

  if (!user || !allowedRoles.includes(user.role)) {
    return (
      <div className="flex flex-col items-center justify-center py-20 text-dark-muted">
        <Shield className="w-12 h-12 mb-4 text-red-400/50" />
        <h2 className="text-lg font-bold text-white mb-1">Access Denied</h2>
        <p className="text-sm">You do not have permission to access this section.</p>
        <p className="text-xs mt-1 opacity-60">Contact your administrator for access.</p>
      </div>
    );
  }

  return <>{children}</>;
}