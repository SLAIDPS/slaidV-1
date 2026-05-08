"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";
import { Sidebar } from "@/components/settings/Sidebar";
import { Header } from "@/components/settings/Header";
import { LogViewer } from "@/components/logs/LogViewer";
import { useAuth } from "@/hooks/useAuth";

export default function LogsPage() {
  const router = useRouter();
  const { isAuthenticated,loading } = useAuth();

  useEffect(() => {
    if (!loading && !isAuthenticated) router.replace("/login");
  }, [isAuthenticated,loading, router]);

  if (loading || !isAuthenticated) return null;

  return (
    <div className="min-h-screen bg-dark-bg text-dark-text">
      <Sidebar />
      <div className="ml-64">
        <Header />
        <main className="p-6">
          <LogViewer />
        </main>
      </div>
    </div>
  );
}