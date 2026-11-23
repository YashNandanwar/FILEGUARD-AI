"use client";

import React, { useState } from "react";
import { useParams, useRouter } from "next/navigation";
import { useQuery } from "@tanstack/react-query";
import Link from "next/link";
import {
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  FileCheck,
  FileText,
  Download,
  Copy,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Cpu,
  Layers,
  Globe,
  Binary,
  ArrowLeft,
  FileArchive,
  Info,
  Shield,
  ExternalLink,
  Code2
} from "lucide-react";
import { api, ScanReport } from "@/lib/api";
import { RiskGauge } from "@/components/RiskGauge";
import { AnalysisCard } from "@/components/AnalysisCard";
import { formatBytes } from "@/lib/utils";

export default function ScanReportPage() {
  const params = useParams();
  const router = useRouter();
  const scanId = params.id as string;

  const [copiedHash, setCopiedHash] = useState(false);
  const [showTechnicalDetails, setShowTechnicalDetails] = useState(false);

  const { data: report, isLoading, error } = useQuery<ScanReport>({
    queryKey: ["scan-report", scanId],
    queryFn: () => api.getScanReport(scanId),
    enabled: Boolean(scanId),
  });

  const handleCopyHash = () => {
    if (report?.sha256_hash) {
      navigator.clipboard.writeText(report.sha256_hash);
      setCopiedHash(true);
      setTimeout(() => setCopiedHash(false), 2000);
    }
  };

  const handleDownloadPdf = () => {
    window.open(api.getPdfUrl(scanId), "_blank");
  };

  if (isLoading) {
    return (
      <div className="py-24 flex flex-col items-center justify-center space-y-4">
        <div className="w-12 h-12 rounded-2xl border-2 border-indigo-500 border-t-transparent animate-spin"></div>
        <p className="text-sm font-semibold text-slate-400">Loading audit report...</p>
      </div>
    );
  }

  if (error || !report) {
    return (
      <div className="py-24 text-center space-y-4">
        <div className="w-14 h-14 rounded-2xl bg-rose-500/10 text-rose-500 border border-rose-500/20 flex items-center justify-center mx-auto">
          <AlertTriangle className="w-7 h-7" />
        </div>
        <h3 className="text-lg font-bold text-slate-900 dark:text-white">Report Not Found</h3>
        <p className="text-xs text-slate-400 max-w-sm mx-auto">
          The requested scan record does not exist or has expired according to your data retention policy.
        </p>
        <Link
          href="/scan"
          className="inline-flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-bold text-white bg-indigo-600 hover:bg-indigo-500 transition-all"
        >
          <ArrowLeft className="w-4 h-4" />
          <span>Upload Another File</span>
        </Link>
      </div>
    );
  }

  // Determine status types for cards
  const isMalware = report.malware_status.includes("MALWARE") || report.risk_score >= 80;
  const isIntegritySafe = report.integrity_status === "VALID";
  const isCorrupted = report.integrity_status === "CORRUPTED";
  const isSigned = report.authenticity_status.includes("SIGNED");
  const vtMalicious = report.technical_details?.virustotal_details?.malicious_count || 0;

  return (
    <div className="max-w-6xl mx-auto space-y-8">
      {/* Top Navigation Back & Export PDF */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <Link
          href="/scan"
          className="inline-flex items-center gap-2 text-xs font-semibold text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white transition-colors"
        >
          <ArrowLeft className="w-4 h-4" />
          <span>Back to Scanner</span>
        </Link>

        <div className="flex items-center gap-3">
          <button
            onClick={handleDownloadPdf}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-bold text-white bg-indigo-600 hover:bg-indigo-500 shadow-glow transition-all active:scale-95"
          >
            <Download className="w-4 h-4" />
            <span>Download Report (PDF)</span>
          </button>
        </div>
      </div>

      {/* TOP FILE METADATA BANNER */}
      <div className="p-6 rounded-3xl border bg-white border-slate-200 dark:bg-[#151F35] dark:border-[#1E2C4A] shadow-sm">
        <div className="grid grid-cols-1 lg:grid-cols-4 gap-6 items-center">
          {/* File details (3 cols) */}
          <div className="lg:col-span-3 space-y-4">
            <div className="flex flex-wrap items-center gap-3">
              <h2 className="text-xl sm:text-2xl font-black text-slate-900 dark:text-white tracking-tight break-all">
                {report.file_name}
              </h2>
              <span className="text-xs font-mono font-bold px-2.5 py-0.5 rounded-lg bg-indigo-50 text-indigo-600 dark:bg-[#10182B] dark:text-cyan-400 border border-indigo-200 dark:border-indigo-500/20">
                {report.file_extension}
              </span>
            </div>

            {/* Metadata Pills */}
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 text-xs">
              <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#10182B]/60 border border-slate-100 dark:border-[#1E2C4A]">
                <p className="text-[11px] text-slate-400">File Size</p>
                <p className="font-bold font-mono text-slate-800 dark:text-slate-200 mt-0.5">
                  {formatBytes(report.file_size)}
                </p>
              </div>
              <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#10182B]/60 border border-slate-100 dark:border-[#1E2C4A]">
                <p className="text-[11px] text-slate-400">Detected Format</p>
                <p className="font-bold text-slate-800 dark:text-slate-200 mt-0.5 truncate">
                  {report.detected_file_type}
                </p>
              </div>
              <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#10182B]/60 border border-slate-100 dark:border-[#1E2C4A]">
                <p className="text-[11px] text-slate-400">Analysis Date</p>
                <p className="font-bold text-slate-800 dark:text-slate-200 mt-0.5">
                  {new Date(report.scan_timestamp).toLocaleDateString()} {new Date(report.scan_timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                </p>
              </div>
            </div>

            {/* SHA-256 Hash Bar */}
            <div className="flex items-center justify-between p-3 rounded-xl bg-slate-50 dark:bg-[#10182B] border border-slate-200 dark:border-[#1E2C4A]">
              <div className="flex items-center gap-2 overflow-hidden">
                <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400 flex-shrink-0">
                  SHA-256
                </span>
                <span className="text-xs font-mono text-slate-700 dark:text-cyan-300 truncate">
                  {report.sha256_hash}
                </span>
              </div>
              <button
                onClick={handleCopyHash}
                className="flex items-center gap-1 text-[11px] font-bold text-indigo-600 dark:text-cyan-400 hover:underline flex-shrink-0 ml-3"
              >
                {copiedHash ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-500" />
                    <span className="text-emerald-500">Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    <span>Copy</span>
                  </>
                )}
              </button>
            </div>
          </div>

          {/* Large Circular Risk Gauge (1 col) */}
          <div className="lg:col-span-1 flex justify-center">
            <RiskGauge score={report.risk_score} overallStatus={report.overall_status} />
          </div>
        </div>
      </div>

      {/* 5 DEDICATED ANALYSIS CARDS */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
        {/* Card 1: File Integrity */}
        <AnalysisCard
          title="File Integrity"
          status={report.integrity_status}
          statusType={isCorrupted ? "danger" : report.integrity_status === "SUSPICIOUS" ? "warning" : "safe"}
          icon={FileCheck}
          description="Magic byte signatures & archive safety"
          items={[
            { label: "Detected MIME", value: report.technical_details?.file_meta?.detected_mime || "application/octet-stream" },
            { label: "Extension Spoof", value: report.technical_details?.file_meta?.mismatch ? "Mismatch Detected" : "Verified Match" },
            { label: "MD5 Checksum", value: report.md5_hash, isMono: true },
          ]}
        />

        {/* Card 2: Malware Detection */}
        <AnalysisCard
          title="Malware Detection"
          status={report.malware_status}
          statusType={isMalware ? "danger" : report.malware_status.includes("UNAVAILABLE") ? "neutral" : "safe"}
          icon={ShieldCheck}
          description="ClamAV engine signature inspection"
          items={[
            { label: "Engine Status", value: report.technical_details?.clamav_details?.available ? "Online (Operational)" : "Daemon Offline" },
            { label: "Confirmed Signatures", value: report.technical_details?.clamav_details?.threat_name || "None Detected" },
            { label: "Pattern Rules", value: `${report.technical_details?.yara_details?.total_matches || 0} YARA hits` },
          ]}
        />

        {/* Card 3: File Authenticity */}
        <AnalysisCard
          title="File Authenticity"
          status={report.authenticity_status}
          statusType={isSigned ? "safe" : report.authenticity_status === "UNSIGNED" ? "warning" : "neutral"}
          icon={Shield}
          description="Authenticode digital certificate table"
          items={[
            { label: "Digital Signature", value: isSigned ? "Embedded Certificate Found" : "Unsigned Binary" },
            { label: "Architecture", value: report.technical_details?.pe_details?.machine || "N/A" },
            { label: "Subsystem", value: report.technical_details?.pe_details?.subsystem || "N/A" },
          ]}
        />

        {/* Card 4: Suspicious Indicators */}
        <AnalysisCard
          title="Suspicious Indicators"
          status={report.findings.length > 0 ? `${report.findings.length} Heuristic Flag(s)` : "Zero Anomalies"}
          statusType={report.findings.some(f => f.severity === "CRITICAL") ? "danger" : report.findings.some(f => f.severity === "HIGH") ? "warning" : "safe"}
          icon={Cpu}
          description="W+X permissions, packers & APIs"
          items={[
            { label: "W+X Permissions", value: report.technical_details?.pe_details?.has_wx_section ? "FLAGGED (Self-Modifying)" : "None" },
            { label: "Packer Heuristic", value: report.technical_details?.pe_details?.is_packed ? (report.technical_details?.pe_details?.packer_name || "Detected") : "Standard PE" },
            { label: "Total Findings", value: `${report.findings.length} item(s) logged` },
          ]}
        />

        {/* Card 5: File Reputation */}
        <AnalysisCard
          title="Community Reputation"
          status={report.reputation_status}
          statusType={vtMalicious >= 5 ? "danger" : vtMalicious > 0 ? "warning" : report.reputation_status === "NOT_CONFIGURED" ? "neutral" : "safe"}
          icon={Globe}
          description="VirusTotal external intelligence"
          items={[
            { label: "Detection Ratio", value: report.technical_details?.virustotal_details?.detection_ratio || "Not Queried" },
            { label: "Query Method", value: report.technical_details?.virustotal_details?.queried_by || "SHA-256 Lookup" },
            { label: "External Record", value: report.reputation_status },
          ]}
        />

        {/* Card 6: Aggregate Evaluation */}
        <AnalysisCard
          title="Risk Classification"
          status={report.overall_status}
          statusType={report.risk_score >= 80 ? "danger" : report.risk_score >= 50 ? "warning" : "safe"}
          icon={Binary}
          description="Multi-factor scoring assessment"
          items={[
            { label: "Calculated Score", value: `${report.risk_score} / 100` },
            { label: "Scan Mode", value: "Static Zero-Execution" },
            { label: "Audit Result", value: report.overall_status },
          ]}
        />
      </div>

      {/* "WHAT DOES THIS MEAN?" PLAIN-LANGUAGE SECTION */}
      <div className="p-8 rounded-3xl border bg-white border-slate-200 dark:bg-[#151F35] dark:border-[#1E2C4A] space-y-4 shadow-sm">
        <div className="flex items-center gap-3">
          <div className="p-2 rounded-xl bg-indigo-500/10 text-indigo-600 dark:text-cyan-400 border border-indigo-500/20">
            <Info className="w-5 h-5" />
          </div>
          <div>
            <h3 className="text-base font-bold text-slate-900 dark:text-white">
              What Does This Mean?
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Plain-language security assessment for informed decision making
            </p>
          </div>
        </div>

        <p className="text-sm text-slate-700 dark:text-slate-200 leading-relaxed bg-slate-50 dark:bg-[#10182B]/70 p-4 rounded-2xl border border-slate-200 dark:border-[#1E2C4A]">
          {report.explanation || report.summary}
        </p>

        {/* Actionable Recommendations Checklist */}
        <div className="mt-4 pt-4 border-t border-slate-100 dark:border-[#1E2C4A] space-y-3">
          <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400">
            Recommended Next Steps:
          </h4>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            {report.recommendations.map((rec, idx) => (
              <div
                key={idx}
                className="flex items-start gap-2.5 p-3 rounded-xl bg-slate-50 dark:bg-[#10182B]/40 border border-slate-100 dark:border-[#1E2C4A]/60 text-xs text-slate-700 dark:text-slate-300"
              >
                <CheckCircle2 className="w-4 h-4 text-emerald-500 flex-shrink-0 mt-0.5" />
                <span>{rec}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* EXPANDABLE TECHNICAL DETAILS ACCORDION */}
      <div className="rounded-3xl border bg-white border-slate-200 dark:bg-[#151F35] dark:border-[#1E2C4A] overflow-hidden shadow-sm">
        <button
          onClick={() => setShowTechnicalDetails(!showTechnicalDetails)}
          className="w-full flex items-center justify-between p-6 hover:bg-slate-50 dark:hover:bg-[#10182B]/40 transition-colors text-left"
        >
          <div className="flex items-center gap-3">
            <Code2 className="w-5 h-5 text-indigo-500 dark:text-cyan-400" />
            <div>
              <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                Detailed Technical Breakdown & Findings ({report.findings.length})
              </h3>
              <p className="text-xs text-slate-400">
                PE sections, entropy analysis, imported API functions, and YARA rule matches
              </p>
            </div>
          </div>
          {showTechnicalDetails ? (
            <ChevronUp className="w-5 h-5 text-slate-400" />
          ) : (
            <ChevronDown className="w-5 h-5 text-slate-400" />
          )}
        </button>

        {showTechnicalDetails && (
          <div className="p-6 pt-0 border-t border-slate-100 dark:border-[#1E2C4A] space-y-6">
            {/* Findings Table */}
            <div>
              <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400 mb-3">
                Detected Findings & Heuristic Alerts
              </h4>
              {report.findings.length > 0 ? (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs border-collapse">
                    <thead>
                      <tr className="border-b border-slate-200 dark:border-[#1E2C4A] text-slate-400 font-bold">
                        <th className="py-2.5 px-3">Engine</th>
                        <th className="py-2.5 px-3">Severity</th>
                        <th className="py-2.5 px-3">Type</th>
                        <th className="py-2.5 px-3">Description</th>
                        <th className="py-2.5 px-3">Technical Details</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-[#1E2C4A]">
                      {report.findings.map((f, idx) => {
                        let sevBadge = "bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300";
                        if (f.severity === "CRITICAL") sevBadge = "bg-rose-500/10 text-rose-600 dark:text-rose-400 border border-rose-500/20";
                        else if (f.severity === "HIGH") sevBadge = "bg-orange-500/10 text-orange-600 dark:text-orange-400 border border-orange-500/20";
                        else if (f.severity === "MEDIUM") sevBadge = "bg-amber-500/10 text-amber-600 dark:text-amber-400 border border-amber-500/20";

                        return (
                          <tr key={idx} className="hover:bg-slate-50 dark:hover:bg-[#10182B]/50">
                            <td className="py-2.5 px-3 font-semibold text-slate-800 dark:text-slate-200">{f.engine_name}</td>
                            <td className="py-2.5 px-3">
                              <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${sevBadge}`}>
                                {f.severity}
                              </span>
                            </td>
                            <td className="py-2.5 px-3 font-mono text-[11px] text-slate-600 dark:text-slate-300">{f.finding_type}</td>
                            <td className="py-2.5 px-3 text-slate-700 dark:text-slate-200">{f.description}</td>
                            <td className="py-2.5 px-3 text-slate-500 dark:text-slate-400 font-mono text-[10px] max-w-xs truncate">
                              {f.technical_details || "—"}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="text-xs text-slate-400 py-3">No suspicious patterns or signatures were detected.</p>
              )}
            </div>

            {/* PE Sections Table (if available) */}
            {report.technical_details?.pe_details?.sections && (
              <div>
                <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400 mb-3">
                  PE Memory Sections ({report.technical_details.pe_details.sections.length})
                </h4>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs border-collapse">
                    <thead>
                      <tr className="border-b border-slate-200 dark:border-[#1E2C4A] text-slate-400 font-bold">
                        <th className="py-2 px-3">Section</th>
                        <th className="py-2 px-3">Virtual Address</th>
                        <th className="py-2 px-3">Raw Size</th>
                        <th className="py-2 px-3">Entropy (0-8)</th>
                        <th className="py-2 px-3">Permissions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-[#1E2C4A]">
                      {report.technical_details.pe_details.sections.map((sec: any, idx: number) => {
                        const isHighEntropy = sec.entropy > 7.2;
                        const isWX = sec.permissions?.write && sec.permissions?.execute;
                        return (
                          <tr key={idx} className="font-mono text-[11px]">
                            <td className="py-2 px-3 font-bold text-slate-800 dark:text-slate-200">{sec.name}</td>
                            <td className="py-2 px-3 text-slate-500 dark:text-slate-400">{sec.virtual_address}</td>
                            <td className="py-2 px-3 text-slate-500 dark:text-slate-400">{sec.raw_size} bytes</td>
                            <td className="py-2 px-3">
                              <span className={isHighEntropy ? "text-amber-500 font-bold" : "text-slate-600 dark:text-slate-300"}>
                                {sec.entropy} {isHighEntropy ? "(Packed/Encrypted)" : ""}
                              </span>
                            </td>
                            <td className="py-2 px-3">
                              <span className={isWX ? "text-rose-500 font-bold px-1.5 py-0.5 rounded bg-rose-500/10" : "text-slate-500"}>
                                {sec.permissions?.read ? "R" : ""}{sec.permissions?.write ? "W" : ""}{sec.permissions?.execute ? "X" : ""}
                              </span>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {/* Suspicious APIs Detected */}
            {report.technical_details?.pe_details?.suspicious_apis_detected &&
              Object.keys(report.technical_details.pe_details.suspicious_apis_detected).length > 0 && (
                <div>
                  <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400 mb-2">
                    Imported Windows APIs of Interest
                  </h4>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    {Object.entries(report.technical_details.pe_details.suspicious_apis_detected).map(([category, apis]: any) => (
                      <div key={category} className="p-3 rounded-xl bg-slate-50 dark:bg-[#10182B]/60 border border-slate-200 dark:border-[#1E2C4A]">
                        <p className="text-xs font-bold text-slate-800 dark:text-slate-200 mb-1">
                          {category.replace(/_/g, " ")}
                        </p>
                        <div className="flex flex-wrap gap-1">
                          {apis.map((apiName: string) => (
                            <span key={apiName} className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-slate-200 text-slate-700 dark:bg-[#151F35] dark:text-cyan-300">
                              {apiName}
                            </span>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
            )}
          </div>
        )}
      </div>

      {/* SECURITY LIMITATIONS & DISCLAIMER */}
      <div className="p-6 rounded-3xl border bg-slate-50/50 dark:bg-[#10182B]/40 border-slate-200 dark:border-[#1E2C4A] text-xs text-slate-500 dark:text-slate-400 space-y-2">
        <h4 className="font-bold text-slate-700 dark:text-slate-300">
          Analysis Scope & Operational Disclaimer
        </h4>
        <ul className="list-disc pl-5 space-y-1 text-[11px]">
          {report.limitations.map((lim, idx) => (
            <li key={idx}>{lim}</li>
          ))}
        </ul>
      </div>
    </div>
  );
}
