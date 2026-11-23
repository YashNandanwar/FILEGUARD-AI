"use client";

import React, { useState, useEffect } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  Settings,
  Cpu,
  Key,
  HardDrive,
  Clock,
  Shield,
  CheckCircle2,
  AlertTriangle,
  Save,
  RefreshCw,
  Sun,
  Moon,
  Lock,
  Globe
} from "lucide-react";
import { api } from "@/lib/api";
import { useTheme } from "@/lib/themeContext";

export default function SecuritySettingsPage() {
  const queryClient = useQueryClient();
  const { theme, setTheme } = useTheme();

  const { data: currentSettings, isLoading, refetch } = useQuery({
    queryKey: ["security-settings"],
    queryFn: api.getSecuritySettings,
  });

  const [maxUploadSize, setMaxUploadSize] = useState<number>(100);
  const [retentionMinutes, setRetentionMinutes] = useState<number>(60);
  const [vtApiKey, setVtApiKey] = useState<string>("");
  const [clamavEnabled, setClamavEnabled] = useState<boolean>(true);
  const [savedSuccess, setSavedSuccess] = useState<boolean>(false);

  useEffect(() => {
    if (currentSettings) {
      setMaxUploadSize(currentSettings.max_upload_size_mb || 100);
      setRetentionMinutes(currentSettings.file_retention_minutes || 60);
      setClamavEnabled(currentSettings.clamav_enabled ?? true);
    }
  }, [currentSettings]);

  const updateMutation = useMutation({
    mutationFn: (payload: any) => api.updateSecuritySettings(payload),
    onSuccess: () => {
      setSavedSuccess(true);
      setTimeout(() => setSavedSuccess(false), 3000);
      queryClient.invalidateQueries({ queryKey: ["security-settings"] });
      queryClient.invalidateQueries({ queryKey: ["engines-status"] });
    },
  });

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    updateMutation.mutate({
      max_upload_size_mb: maxUploadSize,
      file_retention_minutes: retentionMinutes,
      virustotal_api_key: vtApiKey || undefined,
      clamav_enabled: clamavEnabled,
    });
  };

  const engines = currentSettings?.engines || {};

  return (
    <div className="space-y-8 max-w-5xl mx-auto">
      {/* Header */}
      <div>
        <h2 className="text-2xl font-black text-slate-900 dark:text-white tracking-tight">
          Security & Engine Configuration
        </h2>
        <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
          Configure scanning boundaries, external reputation keys, and view engine health diagnostics.
        </p>
      </div>

      {/* SECTION 1: LIVE ENGINE OPERATIONAL HEALTH */}
      <div className="p-6 rounded-3xl border bg-white border-slate-200 dark:bg-[#151F35] dark:border-[#1E2C4A] space-y-4 shadow-sm">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <Cpu className="w-5 h-5 text-indigo-500 dark:text-cyan-400" />
            <h3 className="text-sm font-bold text-slate-900 dark:text-white">
              Live Engine Health Diagnostics
            </h3>
          </div>
          <button
            onClick={() => refetch()}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-100 dark:hover:bg-[#10182B]"
            title="Refresh status"
          >
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
          {Object.entries(engines).map(([key, eng]: any) => {
            const isOp = eng.operational;
            return (
              <div
                key={key}
                className="p-4 rounded-2xl bg-slate-50 dark:bg-[#10182B]/60 border border-slate-200 dark:border-[#1E2C4A] space-y-1"
              >
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-slate-800 dark:text-slate-200 truncate max-w-[70%]">
                    {eng.name}
                  </span>
                  <span
                    className={`text-[10px] font-bold px-2 py-0.5 rounded-full border uppercase ${
                      isOp
                        ? "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/20"
                        : "bg-slate-500/10 text-slate-500 dark:text-slate-400 border-slate-500/20"
                    }`}
                  >
                    {isOp ? "Active" : "Offline"}
                  </span>
                </div>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                  {eng.status_text}
                </p>
              </div>
            );
          })}
        </div>
      </div>

      {/* SECTION 2: CONFIGURATION FORM */}
      <form onSubmit={handleSave} className="space-y-6">
        <div className="p-8 rounded-3xl border bg-white border-slate-200 dark:bg-[#151F35] dark:border-[#1E2C4A] space-y-6 shadow-sm">
          <h3 className="text-sm font-bold text-slate-900 dark:text-white border-b border-slate-100 dark:border-[#1E2C4A] pb-3">
            Core Scanner Parameters
          </h3>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6 text-xs">
            {/* Max Upload Size */}
            <div className="space-y-2">
              <label className="font-bold text-slate-800 dark:text-slate-200 flex items-center gap-2">
                <HardDrive className="w-4 h-4 text-indigo-500" />
                <span>Maximum Upload Size Limit (MB)</span>
              </label>
              <input
                type="number"
                min={1}
                max={500}
                value={maxUploadSize}
                onChange={(e) => setMaxUploadSize(parseInt(e.target.value) || 100)}
                className="w-full px-4 py-2.5 rounded-xl bg-slate-50 border border-slate-200 text-slate-900 focus:outline-none focus:ring-2 focus:ring-indigo-500 dark:bg-[#10182B] dark:border-[#1E2C4A] dark:text-white"
              />
              <p className="text-[11px] text-slate-400">
                Current limit: {maxUploadSize} MB. Uploads exceeding this threshold will be safely rejected before staging.
              </p>
            </div>

            {/* Retention Period */}
            <div className="space-y-2">
              <label className="font-bold text-slate-800 dark:text-slate-200 flex items-center gap-2">
                <Clock className="w-4 h-4 text-cyan-400" />
                <span>Temporary File Retention Period (Minutes)</span>
              </label>
              <input
                type="number"
                min={5}
                max={1440}
                value={retentionMinutes}
                onChange={(e) => setRetentionMinutes(parseInt(e.target.value) || 60)}
                className="w-full px-4 py-2.5 rounded-xl bg-slate-50 border border-slate-200 text-slate-900 focus:outline-none focus:ring-2 focus:ring-indigo-500 dark:bg-[#10182B] dark:border-[#1E2C4A] dark:text-white"
              />
              <p className="text-[11px] text-slate-400">
                Analyzed files are deleted after {retentionMinutes} minutes to ensure zero disk clutter.
              </p>
            </div>
          </div>

          {/* VirusTotal API Key */}
          <div className="space-y-2 pt-2 border-t border-slate-100 dark:border-[#1E2C4A] text-xs">
            <label className="font-bold text-slate-800 dark:text-slate-200 flex items-center justify-between">
              <span className="flex items-center gap-2">
                <Key className="w-4 h-4 text-amber-500" />
                <span>VirusTotal API Key (Optional External Reputation)</span>
              </span>
              <span className="text-[10px] text-slate-400 font-normal">
                {currentSettings?.virustotal_configured ? "Key Configured" : "Not Configured"}
              </span>
            </label>
            <input
              type="password"
              placeholder={currentSettings?.virustotal_configured ? "••••••••••••••••••••••••••••" : "Paste your VirusTotal v3 API key here..."}
              value={vtApiKey}
              onChange={(e) => setVtApiKey(e.target.value)}
              className="w-full px-4 py-2.5 rounded-xl bg-slate-50 border border-slate-200 text-slate-900 focus:outline-none focus:ring-2 focus:ring-indigo-500 dark:bg-[#10182B] dark:border-[#1E2C4A] dark:text-white font-mono"
            />
            <p className="text-[11px] text-slate-400">
              When configured, FILEGUARD AI performs zero-disclosure SHA-256 lookups to verify community reputation without sharing file binaries.
            </p>
          </div>

          {/* Interface Theme Preference */}
          <div className="space-y-3 pt-4 border-t border-slate-100 dark:border-[#1E2C4A] text-xs">
            <span className="font-bold text-slate-800 dark:text-slate-200 block">
              Interface Color Theme Preference
            </span>
            <div className="flex gap-4">
              <button
                type="button"
                onClick={() => setTheme("dark")}
                className={`flex-1 flex items-center justify-center gap-2 p-3 rounded-2xl border transition-all ${
                  theme === "dark"
                    ? "bg-[#10182B] text-cyan-400 border-indigo-500 shadow-glow"
                    : "bg-slate-50 text-slate-600 border-slate-200 dark:bg-[#10182B]/40"
                }`}
              >
                <Moon className="w-4 h-4" />
                <span className="font-bold text-xs">Dark Interface (#0B1020)</span>
              </button>
              <button
                type="button"
                onClick={() => setTheme("light")}
                className={`flex-1 flex items-center justify-center gap-2 p-3 rounded-2xl border transition-all ${
                  theme === "light"
                    ? "bg-white text-indigo-600 border-indigo-500 shadow-sm"
                    : "bg-slate-50 text-slate-600 border-slate-200 dark:bg-[#10182B]/40"
                }`}
              >
                <Sun className="w-4 h-4 text-amber-500" />
                <span className="font-bold text-xs">Light Interface (#F5F7FC)</span>
              </button>
            </div>
          </div>

          {/* Privacy & Retention Notice */}
          <div className="p-4 rounded-2xl bg-indigo-50/50 dark:bg-[#10182B]/40 border border-indigo-100 dark:border-[#1E2C4A] text-xs text-slate-600 dark:text-slate-400 space-y-1">
            <div className="flex items-center gap-2 font-bold text-indigo-900 dark:text-cyan-400">
              <Lock className="w-3.5 h-3.5" />
              <span>Data Retention & Privacy Assurance</span>
            </div>
            <p className="text-[11px] leading-relaxed">
              Uploaded files are stored exclusively in an isolated temporary directory during inspection. File contents are deleted immediately after analysis completes or upon expiration of the retention window. Only metadata (hashes, risk score, findings) is recorded for audit history.
            </p>
          </div>

          {/* Submit Action */}
          <div className="flex items-center justify-end gap-3 pt-4 border-t border-slate-100 dark:border-[#1E2C4A]">
            {savedSuccess && (
              <span className="text-xs font-bold text-emerald-500 flex items-center gap-1.5 animate-fade-in">
                <CheckCircle2 className="w-4 h-4" />
                <span>Configuration Saved</span>
              </span>
            )}
            <button
              type="submit"
              disabled={updateMutation.isPending}
              className="inline-flex items-center gap-2 px-6 py-2.5 rounded-xl text-xs font-bold text-white bg-indigo-600 hover:bg-indigo-500 shadow-glow transition-all active:scale-95 disabled:opacity-50"
            >
              <Save className="w-4 h-4" />
              <span>Save Changes</span>
            </button>
          </div>
        </div>
      </form>
    </div>
  );
}
