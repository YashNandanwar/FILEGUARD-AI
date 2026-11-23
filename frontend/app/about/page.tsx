"use client";

import React from "react";
import Link from "next/link";
import {
  Shield,
  Layers,
  Cpu,
  Binary,
  FileCheck2,
  Lock,
  Globe,
  CheckCircle2,
  ArrowRight,
  FileSearch,
  AlertTriangle
} from "lucide-react";

const PIPELINE_STEPS = [
  {
    step: "01",
    title: "Stage 1: File Signature Identification",
    desc: "Inspects raw magic bytes (e.g. 4D 5A for PE, PK for ZIP) to establish the true file container and flags extension spoofing attacks (such as .pdf.exe or disguised scripts).",
  },
  {
    step: "02",
    title: "Stage 2: Cryptographic Integrity & Archive Parsing",
    desc: "Calculates SHA-256 and MD5 hashes in streaming chunks. Inspects ZIP, RAR, and 7Z archives in memory to identify decompression bombs and path traversal overwrites without extracting to disk.",
  },
  {
    step: "03",
    title: "Stage 3: Antivirus Signature Inspection",
    desc: "Connects to ClamAV engine to detect known trojans, worms, ransomware, and virus signatures with graceful offline fallback reporting.",
  },
  {
    step: "04",
    title: "Stage 4: YARA Pattern & Heuristics",
    desc: "Matches file contents against curated YARA rulesets detecting shadow copy deletion commands, AMSI bypass stubs, webshell signatures, and evasive scripting constructs.",
  },
  {
    step: "05",
    title: "Stage 5: Windows PE Binary Deconstruction",
    desc: "Leverages pefile to parse DOS, COFF, and Optional Headers. Checks for dual Write+Execute (W+X) sections, Shannon entropy anomalies (>7.2), Authenticode signatures, and dangerous API import clusters.",
  },
  {
    step: "06",
    title: "Stage 6: External Community Reputation",
    desc: "Optionally transmits the SHA-256 hash to VirusTotal to query global telemetry ratios without exposing private file binaries.",
  },
  {
    step: "07",
    title: "Stage 7: Transparent Multi-Factor Risk Scoring",
    desc: "Evaluates multi-engine evidence to generate a transparent 0-100 score, categorized into Low, Moderate, High, or Critical risk, paired with plain-language recommendations.",
  },
];

export default function AboutPage() {
  return (
    <div className="space-y-8 max-w-5xl mx-auto">
      {/* Hero Section */}
      <div className="p-8 rounded-3xl border bg-gradient-to-br from-indigo-950/40 via-[#151F35] to-[#10182B] border-indigo-500/20 shadow-glow space-y-4">
        <div className="flex items-center gap-3">
          <div className="w-12 h-12 rounded-2xl bg-indigo-600 flex items-center justify-center text-white shadow-glow">
            <Shield className="w-6 h-6" />
          </div>
          <div>
            <h2 className="text-2xl font-black text-white tracking-tight">
              FILEGUARD AI Architecture & Mission
            </h2>
            <p className="text-xs text-cyan-300 font-medium">
              Enterprise Pre-Execution File Security & Integrity Engine
            </p>
          </div>
        </div>
        <p className="text-sm text-slate-300 leading-relaxed max-w-3xl">
          Users frequently download games, software installers, archives, and system utilities from the internet. Attackers often compromise software supply chains or disguise weaponized loaders as legitimate tools. FILEGUARD AI gives users, security analysts, and IT administrators an automated, non-destructive static analysis platform to evaluate files before executing them on Windows machines.
        </p>
      </div>

      {/* PIPELINE ARCHITECTURE FLOW */}
      <div className="p-8 rounded-3xl border bg-white border-slate-200 dark:bg-[#151F35] dark:border-[#1E2C4A] space-y-6 shadow-sm">
        <div>
          <h3 className="text-base font-bold text-slate-900 dark:text-white">
            7-Stage Defensive Analysis Pipeline
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            How files are processed from upload to generated security verdict
          </p>
        </div>

        <div className="space-y-4">
          {PIPELINE_STEPS.map((ps) => (
            <div
              key={ps.step}
              className="flex items-start gap-4 p-4 rounded-2xl bg-slate-50 dark:bg-[#10182B]/60 border border-slate-200 dark:border-[#1E2C4A]"
            >
              <div className="flex-shrink-0 w-9 h-9 rounded-xl bg-indigo-500/10 text-indigo-600 dark:text-cyan-400 font-mono font-bold text-xs flex items-center justify-center border border-indigo-500/20">
                {ps.step}
              </div>
              <div>
                <h4 className="text-xs font-bold text-slate-900 dark:text-white">
                  {ps.title}
                </h4>
                <p className="text-xs text-slate-600 dark:text-slate-400 mt-1 leading-relaxed">
                  {ps.desc}
                </p>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* CORE DESIGN PRINCIPLES */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
        <div className="p-6 rounded-3xl border bg-white border-slate-200 dark:bg-[#151F35] dark:border-[#1E2C4A] space-y-2">
          <div className="w-10 h-10 rounded-xl bg-emerald-500/10 text-emerald-500 flex items-center justify-center mb-3">
            <Lock className="w-5 h-5" />
          </div>
          <h4 className="text-sm font-bold text-slate-900 dark:text-white">
            Zero Execution Isolation
          </h4>
          <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            Files are never launched or installed. Parsing is performed strictly using read-only binary decoders and memory inspectors to protect the host environment.
          </p>
        </div>

        <div className="p-6 rounded-3xl border bg-white border-slate-200 dark:bg-[#151F35] dark:border-[#1E2C4A] space-y-2">
          <div className="w-10 h-10 rounded-xl bg-indigo-500/10 text-cyan-400 flex items-center justify-center mb-3">
            <Layers className="w-5 h-5" />
          </div>
          <h4 className="text-sm font-bold text-slate-900 dark:text-white">
            Independent Integrity Checks
          </h4>
          <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            File corruption (e.g. truncated downloads or broken archives) is measured independently from malicious intent, preventing misclassified risk ratings.
          </p>
        </div>

        <div className="p-6 rounded-3xl border bg-white border-slate-200 dark:bg-[#151F35] dark:border-[#1E2C4A] space-y-2">
          <div className="w-10 h-10 rounded-xl bg-amber-500/10 text-amber-500 flex items-center justify-center mb-3">
            <Globe className="w-5 h-5" />
          </div>
          <h4 className="text-sm font-bold text-slate-900 dark:text-white">
            Privacy-First Telemetry
          </h4>
          <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            Reputation queries transmit only cryptographic SHA-256 hashes. Your proprietary or private software packages are never shared with external services without consent.
          </p>
        </div>
      </div>

      {/* LIMITATIONS & DISCLAIMER */}
      <div className="p-6 rounded-3xl border bg-slate-50 dark:bg-[#10182B]/60 border-slate-200 dark:border-[#1E2C4A] text-xs text-slate-500 dark:text-slate-400 space-y-2">
        <div className="flex items-center gap-2 font-bold text-slate-700 dark:text-slate-300">
          <AlertTriangle className="w-4 h-4 text-amber-500" />
          <span>Security Disclaimer & Intended Use</span>
        </div>
        <p className="text-[11px] leading-relaxed">
          FILEGUARD AI is intended as a defensive advisory tool. Static heuristic analysis cannot detect every polymorphic runtime behavior or novel zero-day payload. A clean score indicates that no known malware signatures or overt structural anomalies were identified; it does not substitute for maintaining up-to-date operating system security patches and real-time antivirus defenses.
        </p>
      </div>
    </div>
  );
}
