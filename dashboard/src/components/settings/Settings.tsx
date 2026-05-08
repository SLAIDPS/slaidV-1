"use client";

import { useState } from "react";
import { Shield, Brain, Server, Bell, Lock, Database } from "lucide-react";

interface SettingSection {
  id: string;
  icon: React.ComponentType<{ className?: string }>;
  title: string;
  description: string;
  settings: {
    key: string;
    label: string;
    type: "toggle" | "number" | "text" | "select";
    value: string | number | boolean;
    options?: string[];
    description: string;
  }[];
}

const sections: SettingSection[] = [
  {
    id: "detection",
    icon: Brain,
    title: "Detection Engine",
    description: "Configure ML model and rule engine settings",
    settings: [
      {
        key: "auto_response_enabled",
        label: "Auto-Response",
        type: "toggle",
        value: false,
        description: "Automatically block IPs on critical detections",
      },
      {
        key: "auto_response_min_severity",
        label: "Min Severity",
        type: "select",
        value: "high",
        options: ["medium", "high", "critical"],
        description: "Minimum severity to trigger auto-response",
      },
      {
        key: "ml_confidence_threshold",
        label: "ML Confidence Threshold",
        type: "number",
        value: 0.7,
        description: "Minimum confidence to generate ML alerts",
      },
    ],
  },
  {
    id: "ips",
    icon: Shield,
    title: "IPS / Auto-Block",
    description: "Intrusion Prevention System settings",
    settings: [
      {
        key: "cooldown_seconds",
        label: "Cooldown (seconds)",
        type: "number",
        value: 300,
        description: "Minimum seconds between auto-responses for the same target",
      },
      {
        key: "max_actions_per_hour",
        label: "Max Actions/Hour",
        type: "number",
        value: 5,
        description: "Maximum auto-response actions per target per hour",
      },
    ],
  },
  {
    id: "notifications",
    icon: Bell,
    title: "Notifications",
    description: "Alert notification preferences",
    settings: [
      {
        key: "notify_critical",
        label: "Critical Alerts",
        type: "toggle",
        value: true,
        description: "Receive notifications for critical severity alerts",
      },
      {
        key: "notify_high",
        label: "High Alerts",
        type: "toggle",
        value: true,
        description: "Receive notifications for high severity alerts",
      },
      {
        key: "notify_medium",
        label: "Medium Alerts",
        type: "toggle",
        value: false,
        description: "Receive notifications for medium severity alerts",
      },
    ],
  },
  {
    id: "agents",
    icon: Server,
    title: "Agent Management",
    description: "Agent communication and monitoring settings",
    settings: [
      {
        key: "heartbeat_timeout",
        label: "Heartbeat Timeout (s)",
        type: "number",
        value: 30,
        description: "Seconds before an agent is marked offline",
      },
      {
        key: "max_agents",
        label: "Max Agents",
        type: "number",
        value: 50,
        description: "Maximum number of connected agents",
      },
    ],
  },
];

export function SettingsPanel() {
  const [activeSection, setActiveSection] = useState("detection");
  const current = sections.find((s) => s.id === activeSection) || sections[0];
  const [values, setValues] = useState<Record<string, string | number | boolean>>(() => {
    const initial: Record<string, string | number | boolean> = {};
    for (const section of sections) {
      for (const setting of section.settings) {
        initial[setting.key] = setting.value;
      }
    }
    return initial;
  });
  const [saved, setSaved] = useState(false);

  const updateValue = (key: string, value: string | number | boolean) => {
    setValues((prev) => ({ ...prev, [key]: value }));
    setSaved(false);
  };

  const handleSave = () => {
    setSaved(true);
    setTimeout(() => setSaved(false), 2000);
  };

  return (
    <div className="flex gap-6">
      <div className="w-56 flex-shrink-0">
        <nav className="space-y-1">
          {sections.map((section) => {
            const Icon = section.icon;
            const isActive = section.id === activeSection;
            return (
              <button
                key={section.id}
                onClick={() => setActiveSection(section.id)}
                className={`w-full text-left px-3 py-2.5 rounded-lg flex items-center gap-3 transition-colors text-sm ${
                  isActive
                    ? "bg-dark-card text-white"
                    : "text-dark-muted hover:bg-dark-card/50 hover:text-white"
                }`}
              >
                <Icon className="w-4 h-4" />
                {section.title}
              </button>
            );
          })}
        </nav>
      </div>

      <div className="flex-1">
        <div className="mb-6">
          <h2 className="text-lg font-bold text-white flex items-center gap-2">
            {(() => {
              const Icon = current.icon;
              return <Icon className="w-5 h-5 text-amber-400" />;
            })()}
            {current.title}
          </h2>
          <p className="text-sm text-dark-muted mt-0.5">
            {current.description}
          </p>
        </div>

        <div className="card p-5 space-y-5">
          {current.settings.map((setting) => (
            <div key={setting.key} className="flex items-start justify-between gap-4">
              <div>
                <label className="text-sm font-medium text-white">
                  {setting.label}
                </label>
                <p className="text-xs text-dark-muted mt-0.5">
                  {setting.description}
                </p>
              </div>
              <div className="flex-shrink-0">
                {setting.type === "toggle" && (
                  <button
                    onClick={() =>
                      updateValue(setting.key, !values[setting.key])
                    }
                    className={`relative w-10 h-5 rounded-full transition-colors ${
                      values[setting.key]
                        ? "bg-amber-400"
                        : "bg-dark-border"
                    }`}
                  >
                    <span
                      className={`absolute top-0.5 w-4 h-4 rounded-full bg-white transition-transform ${
                        values[setting.key] ? "translate-x-5" : "translate-x-0.5"
                      }`}
                    />
                  </button>
                )}
                {setting.type === "number" && (
                  <input
                    type="number"
                    value={values[setting.key] as number}
                    onChange={(e) =>
                      updateValue(setting.key, parseInt(e.target.value) || 0)
                    }
                    className="w-24 bg-dark-bg border border-dark-border rounded px-2 py-1 text-sm text-white text-right focus:outline-none focus:border-amber-400/50"
                  />
                )}
                {setting.type === "select" && (
                  <select
                    value={values[setting.key] as string}
                    onChange={(e) => updateValue(setting.key, e.target.value)}
                    className="bg-dark-bg border border-dark-border rounded px-2 py-1 text-sm text-white focus:outline-none focus:border-amber-400/50"
                  >
                    {setting.options?.map((opt) => (
                      <option key={opt} value={opt}>
                        {opt.charAt(0).toUpperCase() + opt.slice(1)}
                      </option>
                    ))}
                  </select>
                )}
              </div>
            </div>
          ))}
        </div>

        <div className="mt-4 flex items-center gap-3">
          <button
            onClick={handleSave}
            className="px-4 py-2 bg-amber-400 text-dark-bg rounded font-medium text-sm hover:bg-amber-500 transition-colors"
          >
            Save Changes
          </button>
          {saved && (
            <span className="text-sm text-green-400">Settings saved!</span>
          )}
        </div>
      </div>
    </div>
  );
}