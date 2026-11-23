"use client";

import React from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import {
  ShieldCheck,
  AlertTriangle,
  ShieldAlert,
  FileSearch,
  ArrowUpRight,
  Clock,
  HardDrive,
  FileText,
  Activity,
  Layers,
  Sparkles,
  ChevronRight
} from "lucide-react";
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  PieChart,
  Pie,
  Cell,
  Legend,
} from "recharts";
import { api, DashboardStats } from "@/lib/api";

const PIE_COLORS = {
  safe: "#22C55E",      // Green
  suspicious: "#F59E0B",// Amber
  malicious: "#EF4444", // Red
  corrupted: "#6366F1", // Indigo
};

export default function DashboardPage() {
  const { data: stats, isLoading, error } = useQuery<DashboardStats>({
    queryKey: ["dashboard-stats"],
    queryFn: api.getDashboardStats,
  });

  const totalScanned = stats?.total_scanned || 0;
  const safeFiles = stats?.safe_files || 0;
  const suspiciousFiles = stats?.suspicious_files || 0;
  const threatsDetected = stats?.threats_detected || 0;

  // Donut chart data
  const donutData = [
    { name: "Safe Files", value: stats?.distribution?.safe || 0, color: PIE_COLORS.safe },
    { name: "Suspicious", value: stats?.distribution?.suspicious || 0, color: PIE_COLORS.suspicious },
    { name: "Malicious Threats", value: stats?.distribution?.malicious || 0, color: PIE_COLORS.malicious },
    { name: "Corrupted/Invalid", value: stats?.distribution?.corrupted || 0, color: PIE_COLORS.corrupted },
  ].filter((d) => d.value > 0);

  const hasDonutData = donutData.length > 0;

  return (
    <div className="space-y-8">
      {/* Banner / Welcome Quick CTA */}
      <div className="relative overflow-hidden rounded-3xl p-8 border bg-gradient-to-r from-indigo-900/30 via-[#151F35] to-[#10182B] border-indigo-500/20 shadow-glow">
        <div className="relative z-10 flex flex-col md:flex-row md:items-center justify-between gap-6">
          <div className="max-w-xl">
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-semibold bg-indigo-500/10 text-cyan-400 border border-indigo-500/20 mb-3">
              <Sparkles className="w-3.5 h-3.5" />
              <span>Multi-Layer Binary Audit Active</span>
            </div>
            <h2 className="text-2xl sm:text-3xl font-extrabold text-white tracking-tight">
              Pre-Execution Threat Defense
            </h2>
            <p className="text-sm text-slate-300 mt-2 leading-relaxed">
              Verify unknown Windows EXEs, DLLs, MSI installers, and compressed archives before launching them. Inspect internal PE structures, magic byte integrity, and YARA signatures in an isolated memory container.
            </p>
          </div>
          <div className="flex-shrink-0">
            <Link
              href="/scan"
              className="inline-flex items-center gap-2.5 px-6 py-3.5 rounded-2xl font-bold text-sm text-white bg-indigo-600 hover:bg-indigo-500 shadow-glow transition-all active:scale-95 group"
            >
              <FileSearch className="w-4 h-4 transition-transform group-hover:scale-110" />
              <span>Scan File Now</span>
              <ChevronRight className="w-4 h-4 text-cyan-300 transition-transform group-hover:translate-x-1" />
            </Link>
          </div>
        </div>
      </div>

      {/* SECTION A: SECURITY OVERVIEW (4 Stat Cards) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
        {/* Card 1: Total Scanned */}
        <div className="p-6 rounded-2xl border transition-all bg-white border-slate-200 dark:bg-[#151F35] dark:border-[#1E2C4A]">
          <div className="flex items-center justify-between">
            <span className="text-xs font-bold text-slate-500 dark:text-slate-400 uppercase tracking-wider">
              Total Scans
            </span>
            <div className="p-2 rounded-xl bg-indigo-500/10 text-indigo-600 dark:text-cyan-400 border border-indigo-500/20">
              <Layers className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-4 flex items-baseline gap-2">
            <span className="text-3xl font-black text-slate-900 dark:text-white font-mono">
              {isLoading ? "..." : totalScanned}
            </span>
            <span className="text-xs text-slate-400">files audited</span>
          </div>
          <div className="mt-3 pt-3 border-t border-slate-100 dark:border-[#1E2C4A] text-[11px] text-slate-400 flex items-center justify-between">
            <span>Persistent Database</span>
            <span className="text-indigo-600 dark:text-cyan-400 font-semibold">Live Real-time</span>
          </div>
        </div>

        {/* Card 2: Safe Files */}
        <div className="p-6 rounded-2xl border transition-all bg-white border-slate-200 dark:bg-[#151F35] dark:border-[#1E2C4A]">
          <div className="flex items-center justify-between">
            <span className="text-xs font-bold text-emerald-600 dark:text-emerald-400 uppercase tracking-wider">
              Safe Files
            </span>
            <div className="p-2 rounded-xl bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20">
              <ShieldCheck className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-4 flex items-baseline gap-2">
            <span className="text-3xl font-black text-slate-900 dark:text-white font-mono">
              {isLoading ? "..." : safeFiles}
            </span>
            <span className="text-xs text-slate-400">passed static checks</span>
          </div>
          <div className="mt-3 pt-3 border-t border-slate-100 dark:border-[#1E2C4A] text-[11px] text-slate-400 flex items-center justify-between">
            <span>Risk Score &lt; 20</span>
            <span className="text-emerald-500 font-semibold">Low Risk</span>
          </div>
        </div>

        {/* Card 3: Suspicious Files */}
        <div className="p-6 rounded-2xl border transition-all bg-white border-slate-200 dark:bg-[#151F35] dark:border-[#1E2C4A]">
          <div className="flex items-center justify-between">
            <span className="text-xs font-bold text-amber-600 dark:text-amber-400 uppercase tracking-wider">
              Suspicious Files
            </span>
            <div className="p-2 rounded-xl bg-amber-500/10 text-amber-600 dark:text-amber-400 border border-amber-500/20">
              <AlertTriangle className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-4 flex items-baseline gap-2">
            <span className="text-3xl font-black text-slate-900 dark:text-white font-mono">
              {isLoading ? "..." : suspiciousFiles}
            </span>
            <span className="text-xs text-slate-400">heuristic flags</span>
          </div>
          <div className="mt-3 pt-3 border-t border-slate-100 dark:border-[#1E2C4A] text-[11px] text-slate-400 flex items-center justify-between">
            <span>Risk Score 20 - 49</span>
            <span className="text-amber-500 font-semibold">Caution Advised</span>
          </div>
        </div>

        {/* Card 4: Threats Detected */}
        <div className="p-6 rounded-2xl border transition-all bg-white border-slate-200 dark:bg-[#151F35] dark:border-[#1E2C4A]">
          <div className="flex items-center justify-between">
            <span className="text-xs font-bold text-rose-600 dark:text-rose-400 uppercase tracking-wider">
              Threats Detected
            </span>
            <div className="p-2 rounded-xl bg-rose-500/10 text-rose-600 dark:text-rose-400 border border-rose-500/20">
              <ShieldAlert className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-4 flex items-baseline gap-2">
            <span className="text-3xl font-black text-slate-900 dark:text-white font-mono">
              {isLoading ? "..." : threatsDetected}
            </span>
            <span className="text-xs text-slate-400">high risk / signatures</span>
          </div>
          <div className="mt-3 pt-3 border-t border-slate-100 dark:border-[#1E2C4A] text-[11px] text-slate-400 flex items-center justify-between">
            <span>Risk Score &gt;= 50</span>
            <span className="text-rose-500 font-semibold">Blocked / Critical</span>
          </div>
        </div>
      </div>

      {/* SECTION B & C: CHARTS */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Section B: File Scan Activity (7 Days) */}
        <div className="lg:col-span-2 p-6 rounded-2xl border transition-all bg-white border-slate-200 dark:bg-[#151F35] dark:border-[#1E2C4A] flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-4">
              <div>
                <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                  File Scan Activity (Last 7 Days)
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Daily comparison of total volume vs detected security alerts
                </p>
              </div>
              <Activity className="w-4 h-4 text-slate-400" />
            </div>

            <div className="h-64 w-full mt-4">
              {stats?.activity_7days && stats.activity_7days.length > 0 ? (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={stats.activity_7days} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                    <XAxis
                      dataKey="date"
                      stroke="#94A3B8"
                      fontSize={11}
                      tickLine={false}
                      axisLine={{ stroke: "#334155" }}
                    />
                    <YAxis
                      stroke="#94A3B8"
                      fontSize={11}
                      tickLine={false}
                      axisLine={{ stroke: "#334155" }}
                      allowDecimals={false}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#10182B",
                        borderColor: "#1E2C4A",
                        borderRadius: "0.75rem",
                        color: "#F8FAFC",
                        fontSize: "12px",
                      }}
                      cursor={{ fill: "rgba(99, 102, 241, 0.08)" }}
                    />
                    <Bar dataKey="scans" name="Total Scanned" fill="#6366F1" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="threats" name="Threats Flagged" fill="#EF4444" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              ) : (
                <div className="h-full flex items-center justify-center text-xs text-slate-400">
                  No scan activity recorded yet.
                </div>
              )}
            </div>
          </div>
          <div className="flex items-center justify-center gap-6 pt-4 border-t border-slate-100 dark:border-[#1E2C4A] text-xs">
            <div className="flex items-center gap-2">
              <span className="w-3 h-3 rounded bg-indigo-500"></span>
              <span className="text-slate-600 dark:text-slate-300">Total Scanned</span>
            </div>
            <div className="flex items-center gap-2">
              <span className="w-3 h-3 rounded bg-rose-500"></span>
              <span className="text-slate-600 dark:text-slate-300">Threats Flagged</span>
            </div>
          </div>
        </div>

        {/* Section C: Security Distribution (Donut Chart) */}
        <div className="p-6 rounded-2xl border transition-all bg-white border-slate-200 dark:bg-[#151F35] dark:border-[#1E2C4A] flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-4">
              <div>
                <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                  Security Distribution
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Breakdown by threat assessment status
                </p>
              </div>
            </div>

            <div className="h-56 w-full flex items-center justify-center">
              {hasDonutData ? (
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={donutData}
                      cx="50%"
                      cy="50%"
                      innerRadius={55}
                      outerRadius={80}
                      paddingAngle={4}
                      dataKey="value"
                    >
                      {donutData.map((entry, index) => (
                        <Cell key={`cell-${index}`} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#10182B",
                        borderColor: "#1E2C4A",
                        borderRadius: "0.75rem",
                        color: "#F8FAFC",
                        fontSize: "12px",
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
              ) : (
                <div className="flex flex-col items-center justify-center text-center p-4 text-slate-400">
                  <div className="w-16 h-16 rounded-full border-2 border-dashed border-slate-300 dark:border-slate-700 flex items-center justify-center mb-2">
                    <Layers className="w-6 h-6 text-slate-400" />
                  </div>
                  <p className="text-xs font-medium">No files scanned yet</p>
                  <p className="text-[11px] text-slate-500 mt-1">Upload a file to populate distribution data</p>
                </div>
              )}
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2 pt-3 border-t border-slate-100 dark:border-[#1E2C4A] text-[11px]">
            <div className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-emerald-500"></span>
              <span className="text-slate-500 dark:text-slate-400">Safe: {safeFiles}</span>
            </div>
            <div className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-amber-500"></span>
              <span className="text-slate-500 dark:text-slate-400">Suspicious: {suspiciousFiles}</span>
            </div>
            <div className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-rose-500"></span>
              <span className="text-slate-500 dark:text-slate-400">Threats: {threatsDetected}</span>
            </div>
            <div className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-indigo-500"></span>
              <span className="text-slate-500 dark:text-slate-400">Corrupted: {stats?.distribution?.corrupted || 0}</span>
            </div>
          </div>
        </div>
      </div>

      {/* SECTION D: RECENT SCANS TABLE */}
      <div className="p-6 rounded-2xl border transition-all bg-white border-slate-200 dark:bg-[#151F35] dark:border-[#1E2C4A]">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className="text-sm font-bold text-slate-900 dark:text-white">
              Recent File Scans
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Latest files processed through the security analysis pipeline
            </p>
          </div>
          <Link
            href="/history"
            className="text-xs font-semibold text-indigo-600 dark:text-cyan-400 hover:underline flex items-center gap-1"
          >
            <span>View All History</span>
            <ArrowUpRight className="w-3.5 h-3.5" />
          </Link>
        </div>

        {stats?.recent_scans && stats.recent_scans.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-[#1E2C4A] text-[11px] font-bold text-slate-400 uppercase tracking-wider">
                  <th className="py-3 px-4">File Name</th>
                  <th className="py-3 px-4">Detected Type</th>
                  <th className="py-3 px-4">Size</th>
                  <th className="py-3 px-4">Scan Timestamp</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4">Risk Score</th>
                  <th className="py-3 px-4 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-[#1E2C4A] text-xs">
                {stats.recent_scans.map((s) => {
                  let badge = "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/20";
                  if (s.risk_score >= 80) badge = "bg-rose-500/10 text-rose-600 dark:text-rose-400 border-rose-500/20";
                  else if (s.risk_score >= 50) badge = "bg-orange-500/10 text-orange-600 dark:text-orange-400 border-orange-500/20";
                  else if (s.risk_score >= 20) badge = "bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/20";

                  return (
                    <tr key={s.id} className="hover:bg-slate-50 dark:hover:bg-[#10182B]/50 transition-colors">
                      <td className="py-3 px-4 font-semibold text-slate-800 dark:text-slate-200 max-w-xs truncate">
                        {s.file_name}
                      </td>
                      <td className="py-3 px-4 text-slate-500 dark:text-slate-400">
                        {s.detected_file_type}
                      </td>
                      <td className="py-3 px-4 text-slate-500 dark:text-slate-400 font-mono">
                        {(s.file_size / 1024).toFixed(1)} KB
                      </td>
                      <td className="py-3 px-4 text-slate-500 dark:text-slate-400">
                        {new Date(s.scan_timestamp).toLocaleString()}
                      </td>
                      <td className="py-3 px-4">
                        <span className={`inline-block px-2.5 py-0.5 rounded-full text-[10px] font-bold uppercase border ${badge}`}>
                          {s.overall_status}
                        </span>
                      </td>
                      <td className="py-3 px-4 font-mono font-bold text-slate-900 dark:text-white">
                        {s.risk_score}/100
                      </td>
                      <td className="py-3 px-4 text-right">
                        <Link
                          href={`/scan/${s.id}`}
                          className="inline-flex items-center gap-1 px-3 py-1.5 rounded-xl font-medium text-xs bg-slate-100 hover:bg-slate-200 text-slate-700 dark:bg-[#10182B] dark:hover:bg-indigo-600 dark:text-slate-200 dark:hover:text-white transition-all"
                        >
                          <span>Report</span>
                          <ArrowUpRight className="w-3.5 h-3.5" />
                        </Link>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="py-12 flex flex-col items-center justify-center text-center">
            <div className="w-12 h-12 rounded-2xl bg-slate-100 dark:bg-[#10182B] flex items-center justify-center text-slate-400 mb-3 border border-slate-200 dark:border-[#1E2C4A]">
              <FileSearch className="w-6 h-6" />
            </div>
            <p className="text-sm font-semibold text-slate-700 dark:text-slate-300">
              No recent scans available
            </p>
            <p className="text-xs text-slate-400 mt-1 max-w-sm">
              Your audit history is completely clean. Upload an executable, script, or archive to view security analysis results here.
            </p>
            <Link
              href="/scan"
              className="mt-4 px-4 py-2 rounded-xl text-xs font-bold text-white bg-indigo-600 hover:bg-indigo-500 transition-all shadow-glow"
            >
              Start First Scan
            </Link>
          </div>
        )}
      </div>
    </div>
  );
}
