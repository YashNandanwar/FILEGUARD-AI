"use client";

import React from "react";
import { CheckCircle2, AlertTriangle, XCircle, HelpCircle, Shield, LucideIcon } from "lucide-react";

interface AnalysisCardProps {
  title: string;
  status: string;
  statusType?: "safe" | "warning" | "danger" | "neutral";
  icon: LucideIcon;
  description: string;
  badgeText?: string;
  items?: Array<{ label: string; value: string | React.ReactNode; isMono?: boolean }>;
}

export function AnalysisCard({
  title,
  status,
  statusType = "safe",
  icon: Icon,
  description,
  badgeText,
  items,
}: AnalysisCardProps) {
  let badgeStyle = "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/20";
  let StatusIcon = CheckCircle2;
  let statusColor = "text-emerald-500";

  if (statusType === "danger") {
    badgeStyle = "bg-rose-500/10 text-rose-600 dark:text-rose-400 border-rose-500/20";
    StatusIcon = XCircle;
    statusColor = "text-rose-500";
  } else if (statusType === "warning") {
    badgeStyle = "bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/20";
    StatusIcon = AlertTriangle;
    statusColor = "text-amber-500";
  } else if (statusType === "neutral") {
    badgeStyle = "bg-slate-500/10 text-slate-600 dark:text-slate-400 border-slate-500/20";
    StatusIcon = HelpCircle;
    statusColor = "text-slate-400";
  }

  return (
    <div className="flex flex-col justify-between p-5 rounded-2xl border transition-all duration-200 bg-white border-slate-200 hover:border-slate-300 dark:bg-[#151F35] dark:border-[#1E2C4A] dark:hover:border-indigo-500/30">
      <div>
        {/* Top Header */}
        <div className="flex items-start justify-between gap-3 mb-3">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-xl bg-slate-100 dark:bg-[#10182B] text-slate-700 dark:text-cyan-400 border border-slate-200 dark:border-[#1E2C4A]">
              <Icon className="w-4 h-4" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-slate-900 dark:text-white leading-tight">
                {title}
              </h3>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                {description}
              </p>
            </div>
          </div>
          <span
            className={`text-[10px] font-bold px-2 py-0.5 rounded-full border uppercase tracking-wider ${badgeStyle}`}
          >
            {badgeText || status}
          </span>
        </div>

        {/* Primary Status Line */}
        <div className="flex items-center gap-2 py-2 px-3 rounded-xl my-2 bg-slate-50 dark:bg-[#10182B]/60 border border-slate-100 dark:border-[#1E2C4A]/50">
          <StatusIcon className={`w-4 h-4 flex-shrink-0 ${statusColor}`} />
          <span className="text-xs font-semibold text-slate-800 dark:text-slate-200 truncate">
            {status}
          </span>
        </div>
      </div>

      {/* Details List */}
      {items && items.length > 0 && (
        <div className="mt-3 pt-3 border-t border-slate-100 dark:border-[#1E2C4A] space-y-1.5">
          {items.map((it, idx) => (
            <div key={idx} className="flex items-center justify-between text-xs">
              <span className="text-slate-500 dark:text-slate-400">{it.label}</span>
              <span
                className={`font-medium text-slate-800 dark:text-slate-200 truncate max-w-[65%] text-right ${
                  it.isMono ? "font-mono text-[11px]" : ""
                }`}
              >
                {it.value}
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
