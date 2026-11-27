"use client";

import React, { useState, useEffect } from "react";
import { usePathname, useRouter } from "next/navigation";
import {
  Search,
  Bell,
  Cpu,
  ShieldAlert,
  ArrowRight,
  ExternalLink,
  PlusCircle,
  CheckCircle2,
  AlertCircle
} from "lucide-react";
import { api } from "@/lib/api";

const pageTitles: Record<string, { title: string; subtitle: string }> = {
  "/": { title: "Security Overview Dashboard", subtitle: "Real-time threat status & scan activity analytics" },
  "/scan": { title: "File Analysis & Scanner", subtitle: "Safe multi-stage binary inspection & signature verification" },
  "/history": { title: "Scan Audit History", subtitle: "Searchable records of previous file security audits" },
  "/threats": { title: "Threat Intelligence & Knowledge Base", subtitle: "Taxonomy of malware classes, attack vectors & mitigation" },
  "/settings": { title: "Security & Engine Configuration", subtitle: "Scanning preferences, API keys, and engine availability" },
  "/about": { title: "About FILEGUARD AI", subtitle: "System architecture, capabilities, and defensive methodologies" },
};

export function Navbar() {
  const pathname = usePathname();
  const router = useRouter();
  const [searchQuery, setSearchQuery] = useState("");
  const [showNotifications, setShowNotifications] = useState(false);
  const [backendStatus, setBackendStatus] = useState<"ready" | "offline" | "checking">("checking");

  useEffect(() => {
    let isMounted = true;
    const checkStatus = async () => {
      try {
        await api.getEnginesStatus();
        if (isMounted) setBackendStatus("ready");
      } catch {
        if (isMounted) setBackendStatus("offline");
      }
    };
    checkStatus();
    const interval = setInterval(checkStatus, 20000);
    return () => {
      isMounted = false;
      clearInterval(interval);
    };
  }, []);

  // If path starts with /scan/ and has an ID
  const isScanReport = pathname.startsWith("/scan/") && pathname !== "/scan";
  const pageMeta = isScanReport
    ? { title: "Security Analysis Report", subtitle: "Comprehensive multi-engine threat & integrity evaluation" }
    : pageTitles[pathname] || { title: "FILEGUARD AI", subtitle: "Security Platform" };

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    if (searchQuery.trim()) {
      router.push(`/history?search=${encodeURIComponent(searchQuery.trim())}`);
    }
  };

  return (
    <header className="h-20 border-b flex items-center justify-between px-8 z-20 sticky top-0 transition-colors duration-200 bg-[#FFFFFF]/90 dark:bg-[#0B1020]/90 backdrop-blur-md border-[#E2E8F0] dark:border-[#1E2C4A]">
      {/* Page Title & Subtitle */}
      <div>
        <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-white">
          {pageMeta.title}
        </h1>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
          {pageMeta.subtitle}
        </p>
      </div>

      {/* Right Controls: Search, Notifications, CTA */}
      <div className="flex items-center gap-4">
        {/* Search bar */}
        <form onSubmit={handleSearch} className="relative hidden md:block">
          <Search className="w-4 h-4 absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            placeholder="Search hash or file..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-64 pl-10 pr-4 py-2 rounded-xl text-xs bg-slate-100 border border-slate-200 text-slate-900 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-indigo-500/20 focus:border-indigo-500 transition-all dark:bg-[#151F35] dark:border-[#1E2C4A] dark:text-white dark:placeholder-slate-500"
          />
        </form>

        {/* Engine Status Indicator Pill */}
        {backendStatus === "ready" && (
          <div className="hidden lg:flex items-center gap-2 px-3 py-1.5 rounded-xl border bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-950/30 dark:text-emerald-400 dark:border-emerald-800/40" title="Backend connected & inspection engines active">
            <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse"></span>
            <span className="text-xs font-semibold tracking-wide">Engines Ready</span>
          </div>
        )}
        {backendStatus === "offline" && (
          <div className="hidden lg:flex items-center gap-2 px-3 py-1.5 rounded-xl border bg-rose-50 text-rose-700 border-rose-200 dark:bg-rose-950/30 dark:text-rose-400 dark:border-rose-800/40" title="FastAPI backend is offline or unreachable. Start backend on port 8000.">
            <span className="w-2 h-2 rounded-full bg-rose-500"></span>
            <span className="text-xs font-semibold tracking-wide">Backend Offline</span>
          </div>
        )}
        {backendStatus === "checking" && (
          <div className="hidden lg:flex items-center gap-2 px-3 py-1.5 rounded-xl border bg-slate-50 text-slate-500 border-slate-200 dark:bg-slate-900/30 dark:text-slate-400 dark:border-slate-800/40">
            <span className="w-2 h-2 rounded-full bg-slate-400 animate-pulse"></span>
            <span className="text-xs font-semibold tracking-wide">Checking Engine...</span>
          </div>
        )}

        {/* Notifications Icon with popover */}
        <div className="relative">
          <button
            onClick={() => setShowNotifications(!showNotifications)}
            aria-label="View notifications"
            className="relative p-2.5 rounded-xl border transition-colors bg-white hover:bg-slate-50 border-slate-200 text-slate-600 dark:bg-[#151F35] dark:hover:bg-[#1E2C4A] dark:border-[#1E2C4A] dark:text-slate-300"
          >
            <Bell className="w-4 h-4" />
            <span className="absolute top-1.5 right-1.5 w-2 h-2 rounded-full bg-indigo-500"></span>
          </button>

          {showNotifications && (
            <div className="absolute right-0 mt-2 w-80 rounded-2xl shadow-xl border p-4 z-50 transition-all bg-white border-slate-200 dark:bg-[#151F35] dark:border-[#1E2C4A]">
              <div className="flex items-center justify-between pb-3 border-b border-slate-100 dark:border-[#1E2C4A]">
                <span className="font-bold text-xs uppercase tracking-wider text-slate-700 dark:text-slate-300">
                  System Feed
                </span>
                <span className="text-[10px] text-indigo-600 dark:text-cyan-400 font-semibold cursor-pointer">
                  Dismiss
                </span>
              </div>
              <div className="mt-3 space-y-2.5">
                <div className="flex items-start gap-2.5 p-2 rounded-xl bg-slate-50 dark:bg-[#10182B]/60">
                  <CheckCircle2 className="w-4 h-4 text-emerald-500 mt-0.5 flex-shrink-0" />
                  <div>
                    <p className="text-xs font-medium text-slate-800 dark:text-slate-200">
                      YARA Heuristic rules loaded
                    </p>
                    <p className="text-[10px] text-slate-400">Ransomware & webshell patterns active</p>
                  </div>
                </div>
                <div className="flex items-start gap-2.5 p-2 rounded-xl bg-slate-50 dark:bg-[#10182B]/60">
                  <Cpu className="w-4 h-4 text-indigo-500 mt-0.5 flex-shrink-0" />
                  <div>
                    <p className="text-xs font-medium text-slate-800 dark:text-slate-200">
                      PE Parser initialized
                    </p>
                    <p className="text-[10px] text-slate-400">Windows 32/64-bit binary inspection ready</p>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Quick Scan CTA Button */}
        <button
          onClick={() => router.push("/scan")}
          className="flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-bold text-white bg-indigo-600 hover:bg-indigo-700 dark:bg-indigo-600 dark:hover:bg-indigo-500 shadow-glow transition-all active:scale-95"
        >
          <PlusCircle className="w-4 h-4" />
          <span>New Scan</span>
        </button>
      </div>
    </header>
  );
}
