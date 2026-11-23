"use client";

import React, { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  ShieldAlert,
  AlertOctagon,
  Lock,
  Eye,
  Terminal,
  Cpu,
  Layers,
  CheckCircle2,
  ChevronRight,
  ShieldCheck,
  BookOpen,
  ArrowRight,
  Sparkles
} from "lucide-react";
import { api } from "@/lib/api";

export default function ThreatIntelligencePage() {
  const { data: intelData, isLoading } = useQuery({
    queryKey: ["threat-intel"],
    queryFn: api.getThreatIntel,
  });

  const [activeCategory, setActiveCategory] = useState<string>("ransomware");

  const categories = intelData?.categories || [];
  const selectedCat = categories.find((c: any) => c.id === activeCategory) || categories[0];
  const protectionGuide = intelData?.protection_guide;

  return (
    <div className="space-y-8 max-w-6xl mx-auto">
      {/* Header */}
      <div>
        <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-semibold bg-indigo-500/10 text-cyan-400 border border-indigo-500/20 mb-2">
          <BookOpen className="w-3.5 h-3.5" />
          <span>Threat Knowledge Base</span>
        </div>
        <h2 className="text-2xl font-black text-slate-900 dark:text-white tracking-tight">
          Malware Taxonomy & Threat Intelligence
        </h2>
        <p className="text-sm text-slate-500 dark:text-slate-400 mt-1 max-w-2xl">
          Understanding the techniques, common vectors, and payload characteristics leveraged by modern Windows adversaries.
        </p>
      </div>

      {/* INTERACTIVE CATEGORY SELECTOR & DETAIL VIEW */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left Column: Category Pills */}
        <div className="space-y-2">
          <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400 px-1 mb-2">
            Threat Classifications
          </h3>
          {categories.map((cat: any) => {
            const isSelected = cat.id === activeCategory;
            return (
              <button
                key={cat.id}
                onClick={() => setActiveCategory(cat.id)}
                className={`w-full flex items-center justify-between p-4 rounded-2xl border text-left transition-all ${
                  isSelected
                    ? "bg-indigo-600 text-white shadow-glow border-indigo-500 dark:bg-indigo-600 dark:text-white"
                    : "bg-white hover:bg-slate-50 border-slate-200 text-slate-700 dark:bg-[#151F35] dark:hover:bg-[#1E2C4A] dark:border-[#1E2C4A] dark:text-slate-300"
                }`}
              >
                <div>
                  <p className="text-xs font-bold leading-tight">{cat.name}</p>
                  <p
                    className={`text-[11px] mt-0.5 ${
                      isSelected ? "text-cyan-200" : "text-slate-400"
                    }`}
                  >
                    Risk Level: {cat.risk_level}
                  </p>
                </div>
                <ChevronRight
                  className={`w-4 h-4 transition-transform ${
                    isSelected ? "translate-x-1 text-white" : "text-slate-400"
                  }`}
                />
              </button>
            );
          })}
        </div>

        {/* Right Column: Deep Dive Card */}
        {selectedCat && (
          <div className="lg:col-span-2 p-8 rounded-3xl border bg-white border-slate-200 dark:bg-[#151F35] dark:border-[#1E2C4A] space-y-6 shadow-sm">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 dark:border-[#1E2C4A] pb-5">
              <div>
                <span
                  className="text-[10px] font-extrabold uppercase tracking-wider px-2.5 py-1 rounded-full border mb-2 inline-block"
                  style={{
                    backgroundColor: `${selectedCat.severity_color}15`,
                    color: selectedCat.severity_color,
                    borderColor: `${selectedCat.severity_color}30`,
                  }}
                >
                  {selectedCat.risk_level} Threat
                </span>
                <h3 className="text-xl font-bold text-slate-900 dark:text-white">
                  {selectedCat.name}
                </h3>
              </div>
            </div>

            {/* Description */}
            <p className="text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
              {selectedCat.description}
            </p>

            {/* Common Attack Vectors */}
            <div>
              <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400 mb-2">
                Common Attack Vectors:
              </h4>
              <div className="space-y-1.5">
                {selectedCat.common_vectors.map((vec: string, idx: number) => (
                  <div
                    key={idx}
                    className="flex items-start gap-2 text-xs text-slate-700 dark:text-slate-300 p-2.5 rounded-xl bg-slate-50 dark:bg-[#10182B]/60 border border-slate-100 dark:border-[#1E2C4A]"
                  >
                    <ArrowRight className="w-3.5 h-3.5 text-indigo-500 mt-0.5 flex-shrink-0" />
                    <span>{vec}</span>
                  </div>
                ))}
              </div>
            </div>

            {/* Typical Payloads & Behavioral Markers */}
            <div>
              <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400 mb-2">
                Payload Characteristics & Behavior:
              </h4>
              <div className="space-y-1.5 font-mono text-xs">
                {selectedCat.typical_payloads.map((pay: string, idx: number) => (
                  <div
                    key={idx}
                    className="p-2.5 rounded-xl bg-slate-900 text-cyan-300 dark:bg-[#0B1020] border border-slate-800 dark:border-[#1E2C4A]/80 text-[11px]"
                  >
                    {pay}
                  </div>
                ))}
              </div>
            </div>

            {/* Detection & Prevention */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2">
              <div className="p-4 rounded-2xl bg-indigo-50/50 dark:bg-[#10182B]/40 border border-indigo-100 dark:border-[#1E2C4A]">
                <h5 className="text-xs font-bold text-indigo-900 dark:text-cyan-400 mb-2">
                  FILEGUARD Detection
                </h5>
                <ul className="space-y-1 text-xs text-slate-600 dark:text-slate-400">
                  {selectedCat.detection_methods.map((det: string, idx: number) => (
                    <li key={idx} className="flex items-start gap-1.5">
                      <span className="text-cyan-500">•</span>
                      <span>{det}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="p-4 rounded-2xl bg-emerald-50/50 dark:bg-[#10182B]/40 border border-emerald-100 dark:border-[#1E2C4A]">
                <h5 className="text-xs font-bold text-emerald-900 dark:text-emerald-400 mb-2">
                  Best Practice Defenses
                </h5>
                <ul className="space-y-1 text-xs text-slate-600 dark:text-slate-400">
                  {selectedCat.prevention_tips.map((tip: string, idx: number) => (
                    <li key={idx} className="flex items-start gap-1.5">
                      <span className="text-emerald-500">•</span>
                      <span>{tip}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* EDUCATIONAL SECTION: HOW FILEGUARD AI PROTECTS YOUR COMPUTER */}
      {protectionGuide && (
        <div className="p-8 rounded-3xl border bg-white border-slate-200 dark:bg-[#151F35] dark:border-[#1E2C4A] space-y-6 shadow-sm">
          <div>
            <div className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20 mb-2">
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>Architectural Resilience</span>
            </div>
            <h3 className="text-xl font-bold text-slate-900 dark:text-white">
              {protectionGuide.title}
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              {protectionGuide.subtitle}
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {protectionGuide.principles.map((p: any, idx: number) => (
              <div
                key={idx}
                className="p-5 rounded-2xl bg-slate-50 dark:bg-[#10182B]/60 border border-slate-200 dark:border-[#1E2C4A] space-y-2 hover:border-indigo-500/40 transition-colors"
              >
                <div className="flex items-center gap-2 text-indigo-600 dark:text-cyan-400 font-bold text-xs">
                  <CheckCircle2 className="w-4 h-4 text-emerald-500" />
                  <span>{p.step}</span>
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                  {p.description}
                </p>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
