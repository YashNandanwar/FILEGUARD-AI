"use client";

import React from "react";
import { ShieldCheck, AlertTriangle, AlertOctagon, ShieldAlert } from "lucide-react";

interface RiskGaugeProps {
  score: number;
  overallStatus: string;
}

export function RiskGauge({ score, overallStatus }: RiskGaugeProps) {
  // Normalize score 0-100
  const normalizedScore = Math.min(100, Math.max(0, score));

  // Determine severity attributes
  let color = "#22C55E"; // Green
  let glowColor = "rgba(34, 197, 94, 0.35)";
  let badgeBg = "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/20";
  let Icon = ShieldCheck;

  if (normalizedScore >= 80) {
    color = "#EF4444"; // Red
    glowColor = "rgba(239, 68, 68, 0.4)";
    badgeBg = "bg-rose-500/10 text-rose-600 dark:text-rose-400 border-rose-500/20";
    Icon = AlertOctagon;
  } else if (normalizedScore >= 50) {
    color = "#F97316"; // Orange
    glowColor = "rgba(249, 115, 22, 0.4)";
    badgeBg = "bg-orange-500/10 text-orange-600 dark:text-orange-400 border-orange-500/20";
    Icon = ShieldAlert;
  } else if (normalizedScore >= 20) {
    color = "#F59E0B"; // Amber
    glowColor = "rgba(245, 158, 11, 0.35)";
    badgeBg = "bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/20";
    Icon = AlertTriangle;
  }

  // SVG parameters
  const size = 180;
  const strokeWidth = 14;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (normalizedScore / 100) * circumference;

  return (
    <div className="flex flex-col items-center justify-center p-6 rounded-2xl border transition-all duration-300 bg-white border-slate-200 dark:bg-[#151F35] dark:border-[#1E2C4A]">
      <div className="relative flex items-center justify-center" style={{ width: size, height: size }}>
        {/* Background track circle */}
        <svg width={size} height={size} className="transform -rotate-90">
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            stroke="currentColor"
            strokeWidth={strokeWidth}
            className="text-slate-100 dark:text-[#10182B]"
            fill="transparent"
          />
          {/* Progress circle */}
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            stroke={color}
            strokeWidth={strokeWidth}
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            strokeLinecap="round"
            fill="transparent"
            style={{
              transition: "stroke-dashoffset 1.2s cubic-bezier(0.4, 0, 0.2, 1)",
              filter: `drop-shadow(0 0 8px ${glowColor})`,
            }}
          />
        </svg>

        {/* Center content */}
        <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
          <Icon className="w-6 h-6 mb-1" style={{ color }} />
          <span className="text-3xl font-extrabold tracking-tight text-slate-900 dark:text-white font-mono">
            {normalizedScore.toString().padStart(2, "0")}
            <span className="text-sm font-medium text-slate-400 dark:text-slate-500">/100</span>
          </span>
          <span className="text-[11px] font-semibold text-slate-400 dark:text-slate-400 uppercase tracking-widest mt-0.5">
            Risk Score
          </span>
        </div>
      </div>

      {/* Status Badge */}
      <div className="mt-4 flex flex-col items-center">
        <span
          className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-bold uppercase tracking-wider border ${badgeBg}`}
        >
          <span className="w-2 h-2 rounded-full" style={{ backgroundColor: color }}></span>
          {overallStatus}
        </span>
      </div>
    </div>
  );
}
