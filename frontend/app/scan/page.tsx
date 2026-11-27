"use client";

import React, { useState, useRef, useCallback } from "react";
import { useRouter } from "next/navigation";
import {
  UploadCloud,
  FileCheck2,
  AlertTriangle,
  X,
  ShieldCheck,
  Cpu,
  Layers,
  Search,
  CheckCircle2,
  ArrowRight,
  FileCode,
  FileArchive,
  FileText,
  Binary,
  Loader2,
  Lock,
  Globe
} from "lucide-react";
import { api } from "@/lib/api";
import { formatBytes } from "@/lib/utils";

const ALLOWED_EXTS = [
  ".exe", ".msi", ".dll", ".zip", ".rar", ".7z",
  ".pdf", ".docx", ".bat", ".cmd", ".ps1", ".js", ".py", ".bin", ".iso"
];

const SCAN_STAGES = [
  { id: 1, name: "File Identification & Magic Bytes", desc: "Validating file signatures against claimed extensions" },
  { id: 2, name: "Integrity & Archive Safety", desc: "Generating SHA-256/MD5 and scanning for path traversal/zip bombs" },
  { id: 3, name: "Antivirus Engine Inspection", desc: "Scanning known virus, trojan, and ransomware signatures" },
  { id: 4, name: "YARA Heuristic Pattern Analysis", desc: "Detecting evasive scripts, shellcode, and persistence keys" },
  { id: 5, name: "Windows PE Binary Parsing", desc: "Analyzing section permissions (W+X), entropy, and injection APIs" },
  { id: 6, name: "Community Reputation Lookup", desc: "Querying external intelligence databases via hash" },
  { id: 7, name: "Multi-Factor Risk Assessment", desc: "Computing 0-100 score and generating plain-language guidance" },
];


export default function FileScannerPage() {
  const router = useRouter();
  const fileInputRef = useRef<HTMLInputElement>(null);

  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  
  // Upload and scanning state
  const [isUploading, setIsUploading] = useState(false);
  const [uploadPercent, setUploadPercent] = useState(0);
  const [isScanning, setIsScanning] = useState(false);
  const [activeStage, setActiveStage] = useState(0);
  const [consentVirusTotal, setConsentVirusTotal] = useState(false);

  const handleDragOver = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(true);
  }, []);

  const handleDragLeave = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
  }, []);

  const validateAndSetFile = (file: File) => {
    setErrorMsg(null);
    const maxBytes = 100 * 1024 * 1024; // 100 MB
    if (file.size > maxBytes) {
      setErrorMsg(`File size (${formatBytes(file.size)}) exceeds maximum limit of 100 MB.`);
      return;
    }
    if (file.size === 0) {
      setErrorMsg("Uploaded file is 0 bytes (empty file).");
      return;
    }
    setSelectedFile(file);
  };

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);

    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      const file = e.dataTransfer.files[0];
      validateAndSetFile(file);
    }
  }, []);

  const handleFileInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files.length > 0) {
      validateAndSetFile(e.target.files[0]);
    }
  };

  const handleRemoveFile = () => {
    setSelectedFile(null);
    setErrorMsg(null);
    if (fileInputRef.current) fileInputRef.current.value = "";
  };

  const getFileIcon = (fileName: string) => {
    const ext = fileName.slice(fileName.lastIndexOf(".")).toLowerCase();
    if ([".exe", ".msi", ".dll"].includes(ext)) return Binary;
    if ([".zip", ".rar", ".7z", ".tar", ".gz"].includes(ext)) return FileArchive;
    if ([".bat", ".cmd", ".ps1", ".js", ".py"].includes(ext)) return FileCode;
    return FileText;
  };

  const handleStartScan = async () => {
    if (!selectedFile) return;

    try {
      setIsUploading(true);
      setErrorMsg(null);

      // Stage 0: Upload file to isolated temp directory
      const uploadRes = await api.uploadFile(selectedFile, (percent) => {
        setUploadPercent(percent);
      });

      setIsUploading(false);
      setIsScanning(true);

      // Simulated visual progression through analysis stages while server processes
      let stageCounter = 1;
      setActiveStage(stageCounter);

      const stageInterval = setInterval(() => {
        stageCounter++;
        if (stageCounter <= SCAN_STAGES.length) {
          setActiveStage(stageCounter);
        }
      }, 500);

      // Execute full server-side scan
      const report = await api.analyzeFile(uploadRes.scan_id, consentVirusTotal);
      clearInterval(stageInterval);

      // Redirect to report view
      router.push(`/scan/${report.id}`);
    } catch (err: any) {
      setIsUploading(false);
      setIsScanning(false);
      let detail = err.message || "An error occurred during file scanning.";
      const backendDetail = err.response?.data?.detail;
      if (backendDetail && backendDetail !== "Not Found" && typeof backendDetail === "string") {
        detail = backendDetail;
      }
      setErrorMsg(detail);
    }
  };

  const FileIconComponent = selectedFile ? getFileIcon(selectedFile.name) : FileText;

  return (
    <div className="max-w-4xl mx-auto space-y-8">
      {/* Page Header */}
      <div>
        <h2 className="text-2xl font-black text-slate-900 dark:text-white tracking-tight">
          File Security & Integrity Audit
        </h2>
        <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
          Perform non-destructive multi-engine static analysis before launching downloads on Windows.
        </p>
      </div>

      {/* Critical Safety Notice Callout */}
      <div className="flex items-start gap-3 p-4 rounded-2xl border bg-amber-500/10 border-amber-500/20 text-amber-900 dark:text-amber-200 text-xs leading-relaxed">
        <AlertTriangle className="w-5 h-5 text-amber-500 flex-shrink-0 mt-0.5" />
        <div>
          <span className="font-bold">Zero-Execution Sandbox: </span>
          FILEGUARD AI operates strictly via read-only memory parsing. Files are never executed or installed.
          However, uploading a file does not automatically make it safe to execute on your machine. Always inspect the generated risk score and publisher authenticity.
        </div>
      </div>

      {/* DRAG AND DROP ZONE */}
      {!selectedFile && !isScanning && (
        <div
          onDragOver={handleDragOver}
          onDragLeave={handleDragLeave}
          onDrop={handleDrop}
          onClick={() => fileInputRef.current?.click()}
          className={`relative border-2 border-dashed rounded-3xl p-12 text-center cursor-pointer transition-all duration-300 flex flex-col items-center justify-center ${
            isDragging
              ? "border-indigo-500 bg-indigo-500/5 dark:bg-indigo-500/10 scale-[1.01]"
              : "border-slate-300 dark:border-[#1E2C4A] hover:border-indigo-500/50 bg-white dark:bg-[#151F35]"
          }`}
        >
          <input
            ref={fileInputRef}
            type="file"
            className="hidden"
            onChange={handleFileInputChange}
          />

          <div className="w-20 h-20 rounded-3xl bg-indigo-50 dark:bg-[#10182B] flex items-center justify-center text-indigo-600 dark:text-cyan-400 mb-5 border border-indigo-100 dark:border-indigo-500/20 shadow-glow">
            <UploadCloud className="w-10 h-10" />
          </div>

          <h3 className="text-lg font-bold text-slate-900 dark:text-white">
            Drag & drop file here or <span className="text-indigo-600 dark:text-cyan-400 underline">browse</span>
          </h3>
          <p className="text-xs text-slate-400 mt-2 max-w-md">
            Supports Windows Executables (.exe, .dll, .msi), Archives (.zip, .rar, .7z), Scripts (.bat, .ps1, .js), Documents (.pdf, .docx), and common installation files up to 100 MB.
          </p>

          {/* Supported Types Badges */}
          <div className="flex flex-wrap items-center justify-center gap-1.5 mt-6 max-w-lg">
            {ALLOWED_EXTS.map((ext) => (
              <span
                key={ext}
                className="text-[10px] font-mono font-bold px-2 py-0.5 rounded-md bg-slate-100 text-slate-600 dark:bg-[#10182B] dark:text-slate-400 border border-slate-200 dark:border-[#1E2C4A]"
              >
                {ext}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* SELECTED FILE PREVIEW CARD */}
      {selectedFile && !isScanning && (
        <div className="p-6 rounded-3xl border bg-white border-slate-200 dark:bg-[#151F35] dark:border-[#1E2C4A] space-y-6">
          <div className="flex items-start justify-between">
            <div className="flex items-center gap-4">
              <div className="w-14 h-14 rounded-2xl bg-indigo-50 dark:bg-[#10182B] border border-indigo-100 dark:border-[#1E2C4A] flex items-center justify-center text-indigo-600 dark:text-cyan-400">
                <FileIconComponent className="w-7 h-7" />
              </div>
              <div>
                <h4 className="text-base font-bold text-slate-900 dark:text-white max-w-md truncate">
                  {selectedFile.name}
                </h4>
                <div className="flex items-center gap-3 text-xs text-slate-500 dark:text-slate-400 mt-1">
                  <span>Size: {formatBytes(selectedFile.size)}</span>
                  <span>•</span>
                  <span>Extension: {selectedFile.name.slice(selectedFile.name.lastIndexOf(".")).toLowerCase()}</span>
                  <span>•</span>
                  <span>Type: {selectedFile.type || "Raw Binary"}</span>
                </div>
              </div>
            </div>

            <button
              onClick={handleRemoveFile}
              className="p-2 rounded-xl text-slate-400 hover:text-rose-500 hover:bg-slate-100 dark:hover:bg-[#10182B] transition-colors"
              title="Remove file"
            >
              <X className="w-5 h-5" />
            </button>
          </div>

          {/* VirusTotal Consent Option */}
          <div className="p-4 rounded-2xl bg-slate-50 dark:bg-[#10182B] border border-slate-200 dark:border-[#1E2C4A] space-y-2">
            <label className="flex items-start gap-3 cursor-pointer">
              <input
                type="checkbox"
                checked={consentVirusTotal}
                onChange={(e) => setConsentVirusTotal(e.target.checked)}
                className="mt-0.5 rounded border-slate-300 text-indigo-600 focus:ring-indigo-500 dark:bg-[#151F35] dark:border-[#1E2C4A]"
              />
              <div className="text-xs">
                <span className="font-bold text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
                  <Globe className="w-3.5 h-3.5 text-cyan-400" />
                  Enable External Community Reputation Lookup (VirusTotal)
                </span>
                <p className="text-slate-500 dark:text-slate-400 mt-0.5">
                  Only the cryptographic SHA-256 hash is transmitted by default. Your uploaded file binary is never shared externally unless explicitly chosen.
                </p>
              </div>
            </label>
          </div>

          {/* Progress bar during upload */}
          {isUploading && (
            <div className="space-y-1.5">
              <div className="flex justify-between text-xs text-slate-500">
                <span>Staging upload to isolated container...</span>
                <span>{uploadPercent}%</span>
              </div>
              <div className="w-full h-2 rounded-full bg-slate-100 dark:bg-[#10182B] overflow-hidden">
                <div
                  className="h-full bg-indigo-600 transition-all duration-200"
                  style={{ width: `${uploadPercent}%` }}
                ></div>
              </div>
            </div>
          )}

          {/* Action CTA */}
          <div className="flex items-center justify-end gap-3 pt-4 border-t border-slate-100 dark:border-[#1E2C4A]">
            <button
              onClick={handleRemoveFile}
              disabled={isUploading}
              className="px-5 py-2.5 rounded-xl text-xs font-semibold text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-[#10182B] transition-colors"
            >
              Cancel
            </button>
            <button
              onClick={handleStartScan}
              disabled={isUploading}
              className="inline-flex items-center gap-2 px-6 py-2.5 rounded-xl text-xs font-bold text-white bg-indigo-600 hover:bg-indigo-500 shadow-glow transition-all active:scale-95 disabled:opacity-50"
            >
              {isUploading ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>Uploading ({uploadPercent}%)...</span>
                </>
              ) : (
                <>
                  <ShieldCheck className="w-4 h-4" />
                  <span>Initiate Security Analysis</span>
                </>
              )}
            </button>
          </div>
        </div>
      )}

      {/* ACTIVE SCAN PROGRESSION VIEW */}
      {isScanning && (
        <div className="p-8 rounded-3xl border bg-white border-slate-200 dark:bg-[#151F35] dark:border-[#1E2C4A] space-y-8">
          <div className="text-center space-y-2">
            <div className="w-16 h-16 rounded-3xl bg-indigo-500/10 border border-indigo-500/30 flex items-center justify-center text-cyan-400 mx-auto shadow-glow animate-pulse">
              <Cpu className="w-8 h-8" />
            </div>
            <h3 className="text-xl font-bold text-slate-900 dark:text-white">
              Analyzing Binary & Signatures...
            </h3>
            <p className="text-xs text-slate-400 max-w-sm mx-auto">
              Running isolated heuristic inspection pipelines. Please do not close this window.
            </p>
          </div>

          {/* Stage list */}
          <div className="space-y-3 max-w-lg mx-auto">
            {SCAN_STAGES.map((stg) => {
              const isPast = activeStage > stg.id;
              const isCurrent = activeStage === stg.id;

              return (
                <div
                  key={stg.id}
                  className={`flex items-center gap-3.5 p-3 rounded-2xl border transition-all ${
                    isCurrent
                      ? "bg-indigo-500/10 border-indigo-500/40 text-slate-900 dark:text-white"
                      : isPast
                      ? "bg-slate-50 dark:bg-[#10182B]/60 border-slate-200 dark:border-[#1E2C4A] text-slate-700 dark:text-slate-300"
                      : "opacity-40 border-transparent text-slate-400"
                  }`}
                >
                  <div className="flex-shrink-0">
                    {isPast ? (
                      <CheckCircle2 className="w-5 h-5 text-emerald-500" />
                    ) : isCurrent ? (
                      <Loader2 className="w-5 h-5 text-cyan-400 animate-spin" />
                    ) : (
                      <div className="w-5 h-5 rounded-full border border-slate-400 flex items-center justify-center text-[10px] font-bold">
                        {stg.id}
                      </div>
                    )}
                  </div>
                  <div className="flex-1 min-w-0">
                    <p className="text-xs font-bold leading-tight truncate">{stg.name}</p>
                    <p className="text-[10px] text-slate-400 truncate">{stg.desc}</p>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* ERROR ALERT */}
      {errorMsg && (
        <div className="flex items-center justify-between p-4 rounded-2xl border bg-rose-500/10 border-rose-500/30 text-rose-600 dark:text-rose-300 text-xs">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 flex-shrink-0 text-rose-500" />
            <span>{errorMsg}</span>
          </div>
          <button onClick={() => setErrorMsg(null)} className="text-rose-400 hover:text-white">
            <X className="w-4 h-4" />
          </button>
        </div>
      )}
    </div>
  );
}
