"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";
import { Sidebar } from "@/components/settings/Sidebar";
import { Header } from "@/components/settings/Header";
import { SettingsPanel } from "@/components/settings/Settings";
import { useAuth } from "@/hooks/useAuth";
import { RoleGuard } from "@/components/RoleGuard";
import Layout from "./layout";

export default function SettingsPage() {
  const router = useRouter();
  const { isAuthenticated, loading } = useAuth();

  useEffect(() => {
    if (!loading && !isAuthenticated) router.replace("/login");
  }, [isAuthenticated, loading, router]);

  if (loading || !isAuthenticated) return null;

  return (
    <Layout>
      <RoleGuard allowedRoles={["admin"]}>
        <div className="min-h-screen bg-dark-bg text-dark-text">
          <Sidebar />
          <div className="ml-64">
            <Header />
            <main className="p-6">
              <SettingsPanel />
            </main>
          </div>
        </div>
      </RoleGuard>
    </Layout>
  );
}