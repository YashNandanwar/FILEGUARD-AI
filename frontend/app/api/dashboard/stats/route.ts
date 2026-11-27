import { NextResponse } from "next/server";
import { getAllReports } from "@/lib/serverless-engine";

export async function GET() {
  const reports = getAllReports();
  const total_scanned = reports.length;
  const safe_files = reports.filter((r) => r.risk_score < 25).length;
  const suspicious_files = reports.filter((r) => r.risk_score >= 25 && r.risk_score < 50).length;
  const threats_detected = reports.filter((r) => r.risk_score >= 50).length;
  const corrupted_files = reports.filter((r) => r.integrity_status === "CORRUPTED").length;

  const activity_7days = [];
  const today = new Date();
  for (let i = 6; i >= 0; i--) {
    const d = new Date(today);
    d.setDate(today.getDate() - i);
    const dateStr = d.toLocaleDateString("en-US", { month: "short", day: "numeric" });
    const dayReports = reports.filter((r) => {
      const repDate = new Date(r.scan_timestamp);
      return repDate.toDateString() === d.toDateString();
    });
    activity_7days.push({
      date: dateStr,
      scans: dayReports.length,
      threats: dayReports.filter((r) => r.risk_score >= 50).length,
      safe: dayReports.filter((r) => r.risk_score < 25).length,
    });
  }

  const recent_scans = reports.slice(0, 5).map((r) => ({
    id: r.id,
    file_name: r.file_name,
    detected_file_type: r.detected_file_type,
    file_size: r.file_size,
    scan_timestamp: r.scan_timestamp,
    overall_status: r.overall_status,
    integrity_status: r.integrity_status,
    risk_score: r.risk_score,
  }));

  return NextResponse.json({
    total_scanned,
    safe_files,
    suspicious_files,
    threats_detected,
    activity_7days,
    distribution: {
      safe: safe_files,
      suspicious: suspicious_files,
      malicious: threats_detected,
      corrupted: corrupted_files,
    },
    recent_scans,
  });
}
