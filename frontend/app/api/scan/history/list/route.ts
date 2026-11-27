import { NextRequest, NextResponse } from "next/server";
import { getAllReports } from "@/lib/serverless-engine";

export async function GET(req: NextRequest) {
  const { searchParams } = new URL(req.url);
  const search = (searchParams.get("search") || "").toLowerCase();
  const status = (searchParams.get("status") || "").toUpperCase();

  let reports = getAllReports();

  if (search) {
    reports = reports.filter(
      (r) =>
        r.file_name.toLowerCase().includes(search) ||
        r.sha256_hash.toLowerCase().includes(search) ||
        r.file_extension.toLowerCase().includes(search)
    );
  }

  if (status && status !== "ALL") {
    reports = reports.filter((r) => r.overall_status.includes(status));
  }

  const items = reports.map((r) => ({
    id: r.id,
    file_name: r.file_name,
    file_extension: r.file_extension,
    file_size: r.file_size,
    sha256_hash: r.sha256_hash,
    detected_file_type: r.detected_file_type,
    integrity_status: r.integrity_status,
    overall_status: r.overall_status,
    risk_score: r.risk_score,
    scan_timestamp: r.scan_timestamp,
    findings_count: r.findings?.length || 0,
  }));

  return NextResponse.json(items);
}
