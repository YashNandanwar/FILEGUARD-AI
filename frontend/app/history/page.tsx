"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  Search,
  Filter,
  Trash2,
  ArrowUpRight,
  History,
  FileCheck2,
  AlertTriangle,
  RefreshCw,
  X,
  SlidersHorizontal
} from "lucide-react";
import { api } from "@/lib/api";
import { formatBytes } from "@/lib/utils";

export default function ScanHistoryPage() {
  const queryClient = useQueryClient();

  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [extFilter, setExtFilter] = useState("ALL");
  const [sortBy, setSortBy] = useState("date");
  const [order, setOrder] = useState("desc");
  const [showClearModal, setShowClearModal] = useState(false);

  const { data: historyList, isLoading, refetch } = useQuery({
    queryKey: ["scan-history", search, statusFilter, extFilter, sortBy, order],
    queryFn: () =>
      api.getScanHistory({
        search: search || undefined,
        status: statusFilter !== "ALL" ? statusFilter : undefined,
        extension: extFilter !== "ALL" ? extFilter : undefined,
        sort_by: sortBy,
        order: order,
      }),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => api.deleteScan(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["scan-history"] });
      queryClient.invalidateQueries({ queryKey: ["dashboard-stats"] });
    },
  });

  const clearMutation = useMutation({
    mutationFn: api.clearHistory,
    onSuccess: () => {
      setShowClearModal(false);
      queryClient.invalidateQueries({ queryKey: ["scan-history"] });
      queryClient.invalidateQueries({ queryKey: ["dashboard-stats"] });
    },
  });

  const handleDeleteItem = (id: string, fileName: string) => {
    if (confirm(`Are you sure you want to delete the scan record for "${fileName}"?`)) {
      deleteMutation.mutate(id);
    }
  };

  const handleClearAll = () => {
    clearMutation.mutate();
  };

  return (
    <div className="space-y-8 max-w-6xl mx-auto">
      {/* Header and Clear Action */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-black text-slate-900 dark:text-white tracking-tight">
            Security Audit History
          </h2>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            Complete records of previous file integrity, signature, and heuristic evaluations.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={() => refetch()}
            className="p-2.5 rounded-xl border transition-colors bg-white hover:bg-slate-50 text-slate-600 border-slate-200 dark:bg-[#151F35] dark:hover:bg-[#1E2C4A] dark:border-[#1E2C4A] dark:text-slate-300"
            title="Refresh history"
          >
            <RefreshCw className="w-4 h-4" />
          </button>

          {historyList && historyList.length > 0 && (
            <button
              onClick={() => setShowClearModal(true)}
              className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl text-xs font-bold text-rose-600 bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/20 transition-all active:scale-95"
            >
              <Trash2 className="w-4 h-4" />
              <span>Clear History</span>
            </button>
          )}
        </div>
      </div>

      {/* SEARCH AND FILTERS BAR */}
      <div className="p-4 rounded-2xl border bg-white border-slate-200 dark:bg-[#151F35] dark:border-[#1E2C4A] grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
        {/* Search Input */}
        <div className="relative md:col-span-1">
          <Search className="w-4 h-4 absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            placeholder="Filter filename or SHA-256..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full pl-9 pr-3 py-2 rounded-xl bg-slate-50 border border-slate-200 text-slate-900 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-indigo-500 dark:bg-[#10182B] dark:border-[#1E2C4A] dark:text-white"
          />
        </div>

        {/* Status Dropdown */}
        <div>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="w-full px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 text-slate-900 focus:outline-none focus:ring-2 focus:ring-indigo-500 dark:bg-[#10182B] dark:border-[#1E2C4A] dark:text-white"
          >
            <option value="ALL">All Security Statuses</option>
            <option value="LOW RISK">Low Risk (0-19)</option>
            <option value="MODERATE RISK">Moderate Risk (20-49)</option>
            <option value="HIGH RISK">High Risk (50-79)</option>
            <option value="CRITICAL RISK">Critical Risk (80-100)</option>
          </select>
        </div>

        {/* Extension Dropdown */}
        <div>
          <select
            value={extFilter}
            onChange={(e) => setExtFilter(e.target.value)}
            className="w-full px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 text-slate-900 focus:outline-none focus:ring-2 focus:ring-indigo-500 dark:bg-[#10182B] dark:border-[#1E2C4A] dark:text-white"
          >
            <option value="ALL">All File Extensions</option>
            <option value=".exe">.EXE (Executables)</option>
            <option value=".dll">.DLL (Libraries)</option>
            <option value=".msi">.MSI (Installers)</option>
            <option value=".zip">.ZIP (Archives)</option>
            <option value=".rar">.RAR (Archives)</option>
            <option value=".7z">.7Z (Archives)</option>
            <option value=".pdf">.PDF (Documents)</option>
            <option value=".bat">.BAT / .CMD (Scripts)</option>
            <option value=".ps1">.PS1 (PowerShell)</option>
          </select>
        </div>

        {/* Sort By Dropdown */}
        <div>
          <select
            value={`${sortBy}_${order}`}
            onChange={(e) => {
              const [sb, ord] = e.target.value.split("_");
              setSortBy(sb);
              setOrder(ord);
            }}
            className="w-full px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 text-slate-900 focus:outline-none focus:ring-2 focus:ring-indigo-500 dark:bg-[#10182B] dark:border-[#1E2C4A] dark:text-white"
          >
            <option value="date_desc">Newest First</option>
            <option value="date_asc">Oldest First</option>
            <option value="risk_score_desc">Highest Risk First</option>
            <option value="risk_score_asc">Lowest Risk First</option>
            <option value="size_desc">Largest File Size</option>
          </select>
        </div>
      </div>

      {/* HISTORY TABLE */}
      <div className="rounded-3xl border bg-white border-slate-200 dark:bg-[#151F35] dark:border-[#1E2C4A] overflow-hidden shadow-sm">
        {isLoading ? (
          <div className="py-20 flex flex-col items-center justify-center space-y-3">
            <div className="w-8 h-8 rounded-full border-2 border-indigo-500 border-t-transparent animate-spin"></div>
            <p className="text-xs text-slate-400">Loading audit history...</p>
          </div>
        ) : historyList && historyList.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-[#1E2C4A] text-[11px] font-bold text-slate-400 uppercase tracking-wider bg-slate-50/50 dark:bg-[#10182B]/50">
                  <th className="py-3.5 px-4">File Name</th>
                  <th className="py-3.5 px-4">Format</th>
                  <th className="py-3.5 px-4">Size</th>
                  <th className="py-3.5 px-4">Audit Timestamp</th>
                  <th className="py-3.5 px-4">Integrity</th>
                  <th className="py-3.5 px-4">Status</th>
                  <th className="py-3.5 px-4">Risk Score</th>
                  <th className="py-3.5 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-[#1E2C4A]">
                {historyList.map((item: any) => {
                  let badge = "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/20";
                  if (item.risk_score >= 80) badge = "bg-rose-500/10 text-rose-600 dark:text-rose-400 border-rose-500/20";
                  else if (item.risk_score >= 50) badge = "bg-orange-500/10 text-orange-600 dark:text-orange-400 border-orange-500/20";
                  else if (item.risk_score >= 20) badge = "bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/20";

                  return (
                    <tr key={item.id} className="hover:bg-slate-50 dark:hover:bg-[#10182B]/60 transition-colors">
                      <td className="py-3.5 px-4 font-semibold text-slate-900 dark:text-slate-100 max-w-xs truncate">
                        {item.file_name}
                      </td>
                      <td className="py-3.5 px-4 text-slate-500 dark:text-slate-400">
                        {item.detected_file_type}
                      </td>
                      <td className="py-3.5 px-4 font-mono text-slate-500 dark:text-slate-400">
                        {formatBytes(item.file_size)}
                      </td>
                      <td className="py-3.5 px-4 text-slate-500 dark:text-slate-400">
                        {new Date(item.scan_timestamp).toLocaleDateString()} {new Date(item.scan_timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                      </td>
                      <td className="py-3.5 px-4 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                        {item.integrity_status}
                      </td>
                      <td className="py-3.5 px-4">
                        <span className={`inline-block px-2.5 py-0.5 rounded-full text-[10px] font-bold uppercase border ${badge}`}>
                          {item.overall_status}
                        </span>
                      </td>
                      <td className="py-3.5 px-4 font-mono font-bold text-slate-900 dark:text-white">
                        {item.risk_score}/100
                      </td>
                      <td className="py-3.5 px-4 text-right space-x-2">
                        <Link
                          href={`/scan/${item.id}`}
                          className="inline-flex items-center gap-1 px-3 py-1.5 rounded-xl font-medium bg-slate-100 hover:bg-slate-200 text-slate-700 dark:bg-[#10182B] dark:hover:bg-indigo-600 dark:text-slate-200 dark:hover:text-white transition-all"
                        >
                          <span>Report</span>
                          <ArrowUpRight className="w-3.5 h-3.5" />
                        </Link>
                        <button
                          onClick={() => handleDeleteItem(item.id, item.file_name)}
                          className="p-1.5 rounded-xl text-slate-400 hover:text-rose-500 hover:bg-rose-500/10 transition-colors"
                          title="Delete record"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="py-16 text-center space-y-3">
            <div className="w-12 h-12 rounded-2xl bg-slate-100 dark:bg-[#10182B] flex items-center justify-center text-slate-400 mx-auto border border-slate-200 dark:border-[#1E2C4A]">
              <History className="w-6 h-6" />
            </div>
            <h3 className="text-sm font-bold text-slate-700 dark:text-slate-300">
              No matching audit records found
            </h3>
            <p className="text-xs text-slate-400 max-w-sm mx-auto">
              Try adjusting your search query, status filters, or upload a new file for analysis.
            </p>
          </div>
        )}
      </div>

      {/* CONFIRMATION MODAL FOR CLEAR HISTORY */}
      {showClearModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4">
          <div className="max-w-md w-full p-6 rounded-3xl bg-white dark:bg-[#151F35] border border-slate-200 dark:border-[#1E2C4A] shadow-2xl space-y-4">
            <div className="w-12 h-12 rounded-2xl bg-rose-500/10 text-rose-500 border border-rose-500/20 flex items-center justify-center">
              <AlertTriangle className="w-6 h-6" />
            </div>
            <h3 className="text-lg font-bold text-slate-900 dark:text-white">
              Clear All Audit History?
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
              This action will permanently purge all stored scan records, findings, and metadata from your database. This action cannot be undone.
            </p>
            <div className="flex items-center justify-end gap-3 pt-3">
              <button
                onClick={() => setShowClearModal(false)}
                className="px-4 py-2 rounded-xl text-xs font-semibold text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-[#10182B]"
              >
                Cancel
              </button>
              <button
                onClick={handleClearAll}
                className="px-5 py-2 rounded-xl text-xs font-bold text-white bg-rose-600 hover:bg-rose-500 shadow-glow-danger transition-all"
              >
                Yes, Purge History
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
