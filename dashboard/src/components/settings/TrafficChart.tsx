"use client";

import { useState, useEffect } from "react";
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from "recharts";

interface DataPoint {
  time: string;
  inbound: number;
  outbound: number;
  blocked: number;
}

export function TrafficChart() {
  const [data, setData] = useState<DataPoint[]>([]);

  useEffect(() => {
    const points: DataPoint[] = [];
    const now = new Date();
    for (let i = 23; i >= 0; i--) {
      const d = new Date(now.getTime() - i * 3600000);
      const hour = d.getHours().toString().padStart(2, "0") + ":00";
      points.push({
        time: hour,
        inbound: Math.floor(Math.random() * 5000 + 1000),
        outbound: Math.floor(Math.random() * 3000 + 500),
        blocked: Math.floor(Math.random() * 200 + 10),
      });
    }
    setData(points);
  }, []);

  return (
    <div className="card">
      <div className="card-header">
        <h3 className="card-title">Network Traffic (24h)</h3>
      </div>

      <div className="h-[280px]">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data}>
            <defs>
              <linearGradient id="colorInbound" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#3B82F6" stopOpacity={0.3} />
                <stop offset="95%" stopColor="#3B82F6" stopOpacity={0} />
              </linearGradient>
              <linearGradient id="colorOutbound" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#10B981" stopOpacity={0.3} />
                <stop offset="95%" stopColor="#10B981" stopOpacity={0} />
              </linearGradient>
              <linearGradient id="colorBlocked" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#EF4444" stopOpacity={0.3} />
                <stop offset="95%" stopColor="#EF4444" stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="#1F2937" />
            <XAxis dataKey="time" stroke="#6B7280" tick={{ fontSize: 10, fill: "#9CA3AF" }} />
            <YAxis stroke="#6B7280" tick={{ fontSize: 10, fill: "#9CA3AF" }} />
            <Tooltip
              contentStyle={{
                backgroundColor: "#111827",
                border: "1px solid #374151",
                borderRadius: "8px",
                fontSize: "12px",
                color: "#E5E7EB",
              }}
            />
            <Area type="monotone" dataKey="inbound" stroke="#3B82F6" fill="url(#colorInbound)" strokeWidth={2} name="Inbound" />
            <Area type="monotone" dataKey="outbound" stroke="#10B981" fill="url(#colorOutbound)" strokeWidth={2} name="Outbound" />
            <Area type="monotone" dataKey="blocked" stroke="#EF4444" fill="url(#colorBlocked)" strokeWidth={2} name="Blocked" />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}