"use client";

import { useState, useEffect } from "react";
import { useRouter } from "next/navigation";
import { Layout } from "@/components/layout/Layout";
import { RoleGuard } from "@/components/RoleGuard";
import { useAuth } from "@/hooks/useAuth";
import { Users, Plus, Trash2, Edit3, Search, Shield, X, Check, UserCheck, UserX, ChevronDown } from "lucide-react";
import { formatDate } from "@/lib/utils";

interface User {
  id: string;
  username: string;
  role: string;
  is_active: boolean;
  created_at: string;
  last_login?: string;
}

interface ToastMessage {
  type: "success" | "info" | "error";
  title: string;
  message: string;
}

const mockUsers: User[] = [
  { id: "usr-001", username: "admin", role: "admin", is_active: true, created_at: "2025-01-15T10:00:00Z", last_login: new Date().toISOString() },
  { id: "usr-002", username: "secops_john", role: "secops", is_active: true, created_at: "2025-02-20T14:00:00Z", last_login: "2025-05-07T16:45:00Z" },
  { id: "usr-003", username: "secops_sarah", role: "secops", is_active: true, created_at: "2025-03-10T09:00:00Z", last_login: "2025-05-08T06:15:00Z" },
  { id: "usr-004", username: "secops_mike", role: "secops", is_active: false, created_at: "2025-04-01T11:00:00Z", last_login: "2025-04-15T09:30:00Z" },
];

export default function UsersPage() {
  const router = useRouter();
  const { isAuthenticated, loading, user: currentUser } = useAuth();
  const [users, setUsers] = useState<User[]>(mockUsers);
  const [search, setSearch] = useState("");
  const [roleFilter, setRoleFilter] = useState("all");
  const [showAdd, setShowAdd] = useState(false);
  const [editingUser, setEditingUser] = useState<User | null>(null);
  const [toast, setToast] = useState<ToastMessage | null>(null);

  // Form state
  const [formUsername, setFormUsername] = useState("");
  const [formPassword, setFormPassword] = useState("");
  const [formRole, setFormRole] = useState("secops");

  useEffect(() => {
    if (!loading && !isAuthenticated) router.replace("/login");
  }, [isAuthenticated, loading, router]);

  useEffect(() => {
    if (toast) {
      const timer = setTimeout(() => setToast(null), 3000);
      return () => clearTimeout(timer);
    }
  }, [toast]);

  const showToast = (t: ToastMessage) => setToast(t);

  const filtered = users.filter((u) => {
    const matchSearch = u.username.toLowerCase().includes(search.toLowerCase());
    const matchRole = roleFilter === "all" || u.role === roleFilter;
    return matchSearch && matchRole;
  });

  const adminCount = users.filter((u) => u.role === "admin").length;
  const secopsCount = users.filter((u) => u.role === "secops").length;
  const activeCount = users.filter((u) => u.is_active).length;

  const resetForm = () => {
    setFormUsername("");
    setFormPassword("");
    setFormRole("secops");
    setShowAdd(false);
    setEditingUser(null);
  };

  const handleAdd = () => {
    if (!formUsername.trim() || !formPassword.trim()) {
      showToast({ type: "error", title: "Missing Fields", message: "Username and password are required." });
      return;
    }
    if (formUsername.trim().length < 3) {
      showToast({ type: "error", title: "Invalid Username", message: "Username must be at least 3 characters." });
      return;
    }
    if (users.some((u) => u.username.toLowerCase() === formUsername.trim().toLowerCase())) {
      showToast({ type: "error", title: "Duplicate User", message: "A user with this username already exists." });
      return;
    }

    const newUser: User = {
      id: `usr-${Date.now()}`,
      username: formUsername.trim(),
      role: formRole,
      is_active: true,
      created_at: new Date().toISOString(),
    };
    setUsers([newUser, ...users]);
    showToast({ type: "success", title: "User Created", message: `${formUsername.trim()} has been added as ${formRole}.` });
    resetForm();
  };

  const handleEditRole = (userId: string, newRole: string) => {
    const target = users.find((u) => u.id === userId);
    if (!target) return;
    if (target.username === currentUser?.username) {
      showToast({ type: "error", title: "Cannot Modify Self", message: "You cannot change your own role." });
      return;
    }
    if (target.role === "admin" && newRole !== "admin" && adminCount <= 1) {
      showToast({ type: "error", title: "Last Admin", message: "At least one admin must remain." });
      return;
    }
    setUsers(users.map((u) => (u.id === userId ? { ...u, role: newRole } : u)));
    showToast({ type: "success", title: "Role Updated", message: `${target.username} is now ${newRole}.` });
  };

  const handleToggleActive = (userId: string) => {
    const target = users.find((u) => u.id === userId);
    if (!target) return;
    if (target.username === currentUser?.username) {
      showToast({ type: "error", title: "Cannot Disable Self", message: "You cannot disable your own account." });
      return;
    }
    setUsers(users.map((u) => (u.id === userId ? { ...u, is_active: !u.is_active } : u)));
    showToast({
      type: "info",
      title: target.is_active ? "User Disabled" : "User Enabled",
      message: `${target.username} has been ${target.is_active ? "disabled" : "enabled"}.`,
    });
  };

  const handleDelete = (userId: string) => {
    const target = users.find((u) => u.id === userId);
    if (!target) return;
    if (target.username === currentUser?.username) {
      showToast({ type: "error", title: "Cannot Delete Self", message: "You cannot delete your own account." });
      return;
    }
    if (target.role === "admin" && adminCount <= 1) {
      showToast({ type: "error", title: "Last Admin", message: "Cannot delete the last admin account." });
      return;
    }
    setUsers(users.filter((u) => u.id !== userId));
    showToast({ type: "info", title: "User Deleted", message: `${target.username} has been removed.` });
  };

  const handleResetPassword = (userId: string) => {
    const target = users.find((u) => u.id === userId);
    if (!target) return;
    if (!editingUser || editingUser.id !== userId) {
      setEditingUser({ ...target });
      setFormPassword("");
      return;
    }
    if (!formPassword.trim() || formPassword.trim().length < 6) {
      showToast({ type: "error", title: "Invalid Password", message: "Password must be at least 6 characters." });
      return;
    }
    showToast({ type: "success", title: "Password Reset", message: `Password for ${target.username} has been updated.` });
    setEditingUser(null);
    setFormPassword("");
  };

  if (loading || !isAuthenticated) return null;

  return (
    <Layout>
      <RoleGuard allowedRoles={["admin"]}>
        {/* Toast */}
        {toast && (
          <div className={`fixed top-4 right-4 z-50 flex items-center gap-2 px-4 py-3 rounded-lg border shadow-lg text-sm max-w-sm ${
            toast.type === "success" ? "bg-green-500/10 border-green-500/30 text-green-400" :
            toast.type === "error" ? "bg-red-500/10 border-red-500/30 text-red-400" :
            "bg-blue-500/10 border-blue-500/30 text-blue-400"
          }`}>
            {toast.type === "success" ? <Check className="w-4 h-4 shrink-0" /> :
             toast.type === "error" ? <X className="w-4 h-4 shrink-0" /> : null}
            <div>
              <p className="font-semibold text-xs">{toast.title}</p>
              <p className="text-[11px] opacity-80">{toast.message}</p>
            </div>
            <button onClick={() => setToast(null)} className="ml-2 opacity-60 hover:opacity-100"><X className="w-3.5 h-3.5" /></button>
          </div>
        )}

        {/* Header */}
        <div className="flex items-center justify-between mb-6">
          <div>
            <h1 className="text-xl font-bold text-white flex items-center gap-2">
              <Users className="w-5 h-5 text-blue-400" />
              Manage Users
            </h1>
            <p className="text-sm text-dark-muted mt-0.5">
              {users.length} users &middot; {activeCount} active
            </p>
          </div>
          <button onClick={() => { resetForm(); setShowAdd(true); }} className="btn-primary text-xs flex items-center gap-1.5">
            <Plus className="w-3.5 h-3.5" /> Add User
          </button>
        </div>

        {/* Stats */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 mb-6">
          <div className="card p-4 flex items-center gap-3">
            <div className="w-10 h-10 rounded-lg bg-blue-500/10 flex items-center justify-center">
              <Users className="w-5 h-5 text-blue-400" />
            </div>
            <div>
              <p className="text-2xl font-bold text-white">{users.length}</p>
              <p className="text-xs text-dark-muted">Total Users</p>
            </div>
          </div>
          <div className="card p-4 flex items-center gap-3">
            <div className="w-10 h-10 rounded-lg bg-purple-500/10 flex items-center justify-center">
              <Shield className="w-5 h-5 text-purple-400" />
            </div>
            <div>
              <p className="text-2xl font-bold text-white">{adminCount}</p>
              <p className="text-xs text-dark-muted">Admins</p>
            </div>
          </div>
          <div className="card p-4 flex items-center gap-3">
            <div className="w-10 h-10 rounded-lg bg-green-500/10 flex items-center justify-center">
              <UserCheck className="w-5 h-5 text-green-400" />
            </div>
            <div>
              <p className="text-2xl font-bold text-white">{secopsCount}</p>
              <p className="text-xs text-dark-muted">SecOps</p>
            </div>
          </div>
        </div>

        {/* Add User Form */}
        {showAdd && (
          <div className="card mb-4 border-primary-500/30">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2">
                <UserCheck className="w-4 h-4 text-primary-400" />
                <h3 className="text-sm font-semibold text-dark-text">Create New User</h3>
              </div>
              <button onClick={resetForm} className="text-dark-muted hover:text-white"><X className="w-4 h-4" /></button>
            </div>
            <div className="flex flex-wrap gap-3">
              <input type="text" value={formUsername} onChange={(e) => setFormUsername(e.target.value)} className="input-field flex-1 min-w-[150px]" placeholder="Username (min 3 chars)" />
              <input type="password" value={formPassword} onChange={(e) => setFormPassword(e.target.value)} className="input-field flex-1 min-w-[150px]" placeholder="Password (min 6 chars)" />
              <select value={formRole} onChange={(e) => setFormRole(e.target.value)} className="input-field w-32">
                <option value="secops">SecOps</option>
                <option value="admin">Admin</option>
              </select>
              <button onClick={handleAdd} className="btn-primary text-xs">Create</button>
            </div>
          </div>
        )}

        {/* Filters */}
        <div className="flex flex-wrap gap-3 mb-4">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-dark-muted" />
            <input type="text" value={search} onChange={(e) => setSearch(e.target.value)} className="input-field pl-10 w-full" placeholder="Search by username..." />
          </div>
          <select value={roleFilter} onChange={(e) => setRoleFilter(e.target.value)} className="input-field w-32">
            <option value="all">All Roles</option>
            <option value="admin">Admin</option>
            <option value="secops">SecOps</option>
          </select>
        </div>

        {/* Users Table */}
        <div className="card p-0 overflow-hidden">
          <table className="w-full">
            <thead>
              <tr className="border-b border-dark-border">
                <th className="table-header">User</th>
                <th className="table-header">Role</th>
                <th className="table-header">Status</th>
                <th className="table-header">Created</th>
                <th className="table-header">Last Login</th>
                <th className="table-header text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={6} className="text-center py-12 text-dark-muted text-sm">
                    <Users className="w-6 h-6 mx-auto mb-2 opacity-30" />
                    No users found
                  </td>
                </tr>
              ) : (
                filtered.map((u) => (
                  <tr key={u.id} className="border-b border-dark-border/30 hover:bg-dark-surface/30 transition">
                    <td className="table-cell">
                      <div className="flex items-center gap-2">
                        <div className="w-7 h-7 rounded-full bg-primary-500/20 flex items-center justify-center text-xs font-bold text-primary-400">
                          {u.username.charAt(0).toUpperCase()}
                        </div>
                        <div>
                          <span className="text-sm font-medium text-white">{u.username}</span>
                          {u.username === currentUser?.username && (
                            <span className="ml-2 text-[9px] px-1.5 py-0.5 rounded bg-primary-500/20 text-primary-400">you</span>
                          )}
                        </div>
                      </div>
                    </td>
                    <td className="table-cell">
                      {u.username === currentUser?.username ? (
                        <span className="badge text-[10px] text-purple-400 bg-purple-400/10 border-purple-400/20">{u.role}</span>
                      ) : (
                        <select
                          value={u.role}
                          onChange={(e) => handleEditRole(u.id, e.target.value)}
                          className="text-[10px] bg-dark-surface border border-dark-border rounded px-2 py-1 text-dark-text focus:outline-none focus:border-primary-500/50"
                        >
                          <option value="secops">SecOps</option>
                          <option value="admin">Admin</option>
                        </select>
                      )}
                    </td>
                    <td className="table-cell">
                      <button
                        onClick={() => handleToggleActive(u.id)}
                        className={`inline-flex items-center gap-1 text-[10px] px-2 py-1 rounded ${
                          u.is_active ? "text-green-400 bg-green-400/10" : "text-red-400 bg-red-400/10"
                        }`}
                        disabled={u.username === currentUser?.username}
                      >
                        {u.is_active ? <UserCheck className="w-3 h-3" /> : <UserX className="w-3 h-3" />}
                        {u.is_active ? "Active" : "Disabled"}
                      </button>
                    </td>
                    <td className="table-cell text-xs text-dark-muted">{formatDate(u.created_at)}</td>
                    <td className="table-cell text-xs text-dark-muted">{u.last_login ? formatDate(u.last_login) : "Never"}</td>
                    <td className="table-cell text-right">
                      <div className="flex items-center justify-end gap-1">
                        <button
                          onClick={() => handleResetPassword(u.id)}
                          className="p-1.5 rounded hover:bg-blue-500/10 text-dark-muted hover:text-blue-400 transition"
                          title="Reset password"
                        >
                          <Edit3 className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => handleDelete(u.id)}
                          className="p-1.5 rounded hover:bg-red-500/10 text-dark-muted hover:text-red-400 transition"
                          title="Delete user"
                          disabled={u.username === currentUser?.username}
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Reset Password Modal */}
        {editingUser && (
          <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60" onClick={() => { setEditingUser(null); setFormPassword(""); }}>
            <div className="card p-6 w-full max-w-sm mx-4" onClick={(e) => e.stopPropagation()}>
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-sm font-bold text-white">Reset Password</h3>
                <button onClick={() => { setEditingUser(null); setFormPassword(""); }} className="text-dark-muted hover:text-white"><X className="w-4 h-4" /></button>
              </div>
              <p className="text-xs text-dark-muted mb-3">
                Set a new password for <span className="text-white font-medium">{editingUser.username}</span>
              </p>
              <input
                type="password"
                value={formPassword}
                onChange={(e) => setFormPassword(e.target.value)}
                className="input-field w-full mb-3"
                placeholder="New password (min 6 chars)"
                onKeyDown={(e) => e.key === "Enter" && handleResetPassword(editingUser.id)}
              />
              <div className="flex gap-2">
                <button onClick={() => { setEditingUser(null); setFormPassword(""); }} className="flex-1 btn-secondary text-xs">Cancel</button>
                <button onClick={() => handleResetPassword(editingUser.id)} className="flex-1 btn-primary text-xs">Update Password</button>
              </div>
            </div>
          </div>
        )}
      </RoleGuard>
    </Layout>
  );
}