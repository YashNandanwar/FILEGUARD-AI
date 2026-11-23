"use client";

import React from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Shield,
  LayoutDashboard,
  FileSearch,
  History,
  Activity,
  Settings,
  Info,
  Sun,
  Moon,
  ShieldCheck,
  UserCheck
} from "lucide-react";
import { useTheme } from "@/lib/themeContext";

interface NavItem {
  name: string;
  href: string;
  icon: React.ElementType;
  badge?: string;
}

const mainNavItems: NavItem[] = [
  { name: "Dashboard", href: "/", icon: LayoutDashboard },
  { name: "Scan File", href: "/scan", icon: FileSearch, badge: "CORE" },
  { name: "Scan History", href: "/history", icon: History },
  { name: "Threat Intelligence", href: "/threats", icon: Activity },
];

const systemNavItems: NavItem[] = [
  { name: "Security Settings", href: "/settings", icon: Settings },
  { name: "About FILEGUARD", href: "/about", icon: Info },
];

export function Sidebar() {
  const pathname = usePathname();
  const { theme, toggleTheme } = useTheme();

  return (
    <aside className="w-64 flex-shrink-0 flex flex-col justify-between h-screen border-r transition-colors duration-200 z-30 sticky top-0 bg-[#FFFFFF] border-[#E2E8F0] dark:bg-[#10182B] dark:border-[#1E2C4A]">
      {/* Top Branding */}
      <div>
        <div className="h-20 flex items-center px-6 gap-3 border-b border-[#E2E8F0] dark:border-[#1E2C4A]">
          <div className="relative flex items-center justify-center w-10 h-10 rounded-xl bg-gradient-to-br from-indigo-500 to-cyan-400 text-white shadow-glow">
            <Shield className="w-6 h-6" />
            <span className="absolute -top-1 -right-1 flex h-3 w-3">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
              <span className="relative inline-flex rounded-full h-3 w-3 bg-emerald-500"></span>
            </span>
          </div>
          <div>
            <div className="flex items-center gap-1.5">
              <span className="font-extrabold text-base tracking-wider text-[#111827] dark:text-white">
                FILEGUARD
              </span>
              <span className="text-xs font-bold px-1.5 py-0.5 rounded bg-indigo-500/10 text-indigo-600 dark:bg-indigo-500/20 dark:text-cyan-400 border border-indigo-500/30">
                AI
              </span>
            </div>
            <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
              Integrity & Threat Shield
            </p>
          </div>
        </div>

        {/* Navigation Section */}
        <div className="px-4 py-6 space-y-6">
          {/* MAIN */}
          <div>
            <p className="px-3 text-[11px] font-bold tracking-wider text-slate-400 dark:text-slate-500 uppercase mb-2">
              Main Navigation
            </p>
            <nav className="space-y-1">
              {mainNavItems.map((item) => {
                const isActive = pathname === item.href;
                const Icon = item.icon;
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    className={`flex items-center justify-between px-3 py-2.5 rounded-xl font-medium text-sm transition-all duration-150 group ${
                      isActive
                        ? "bg-indigo-600 text-white shadow-sm dark:bg-indigo-600/90 dark:text-white"
                        : "text-slate-600 hover:text-slate-900 hover:bg-slate-100 dark:text-slate-300 dark:hover:text-white dark:hover:bg-[#151F35]"
                    }`}
                  >
                    <div className="flex items-center gap-3">
                      <Icon
                        className={`w-4 h-4 transition-transform group-hover:scale-110 ${
                          isActive ? "text-white" : "text-slate-400 dark:text-slate-400 group-hover:text-indigo-500 dark:group-hover:text-cyan-400"
                        }`}
                      />
                      <span>{item.name}</span>
                    </div>
                    {item.badge && (
                      <span
                        className={`text-[10px] font-extrabold px-1.5 py-0.5 rounded-md ${
                          isActive
                            ? "bg-white/20 text-white"
                            : "bg-indigo-50 text-indigo-600 dark:bg-cyan-500/10 dark:text-cyan-400 border border-cyan-500/20"
                        }`}
                      >
                        {item.badge}
                      </span>
                    )}
                  </Link>
                );
              })}
            </nav>
          </div>

          {/* SYSTEM */}
          <div>
            <p className="px-3 text-[11px] font-bold tracking-wider text-slate-400 dark:text-slate-500 uppercase mb-2">
              System & Rules
            </p>
            <nav className="space-y-1">
              {systemNavItems.map((item) => {
                const isActive = pathname === item.href;
                const Icon = item.icon;
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    className={`flex items-center gap-3 px-3 py-2.5 rounded-xl font-medium text-sm transition-all duration-150 group ${
                      isActive
                        ? "bg-indigo-600 text-white shadow-sm dark:bg-indigo-600/90 dark:text-white"
                        : "text-slate-600 hover:text-slate-900 hover:bg-slate-100 dark:text-slate-300 dark:hover:text-white dark:hover:bg-[#151F35]"
                    }`}
                  >
                    <Icon
                      className={`w-4 h-4 transition-transform group-hover:scale-110 ${
                        isActive ? "text-white" : "text-slate-400 dark:text-slate-400 group-hover:text-indigo-500 dark:group-hover:text-cyan-400"
                      }`}
                    />
                    <span>{item.name}</span>
                  </Link>
                );
              })}
            </nav>
          </div>
        </div>
      </div>

      {/* Bottom Section: User Profile & Theme Toggle */}
      <div className="p-4 border-t border-[#E2E8F0] dark:border-[#1E2C4A] space-y-3">
        {/* User Profile Pill */}
        <div className="flex items-center justify-between p-2.5 rounded-xl bg-slate-50 dark:bg-[#151F35] border border-slate-200 dark:border-[#1E2C4A]/80">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-indigo-500/10 dark:bg-indigo-500/20 border border-indigo-500/30 flex items-center justify-center text-indigo-600 dark:text-cyan-400">
              <UserCheck className="w-4 h-4" />
            </div>
            <div>
              <p className="text-xs font-semibold text-slate-900 dark:text-white leading-tight">
                SecOps Analyst
              </p>
              <p className="text-[10px] text-slate-500 dark:text-slate-400">
                Local Enterprise Tier
              </p>
            </div>
          </div>
          <span className="w-2 h-2 rounded-full bg-emerald-500" title="Active"></span>
        </div>

        {/* Theme Toggle Button */}
        <button
          onClick={toggleTheme}
          type="button"
          aria-label="Toggle Theme"
          className="w-full flex items-center justify-between px-3 py-2 rounded-xl text-xs font-medium border transition-colors bg-white hover:bg-slate-50 text-slate-700 border-slate-200 dark:bg-[#151F35] dark:hover:bg-[#1E2C4A] dark:text-slate-200 dark:border-[#1E2C4A]"
        >
          <div className="flex items-center gap-2">
            {theme === "dark" ? (
              <Moon className="w-3.5 h-3.5 text-cyan-400" />
            ) : (
              <Sun className="w-3.5 h-3.5 text-amber-500" />
            )}
            <span>{theme === "dark" ? "Dark Interface" : "Light Interface"}</span>
          </div>
          <span className="text-[10px] uppercase font-bold tracking-wider px-1.5 py-0.5 rounded bg-slate-100 dark:bg-[#10182B] text-slate-500 dark:text-slate-400">
            {theme}
          </span>
        </button>
      </div>
    </aside>
  );
}
