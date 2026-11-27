import { NextRequest, NextResponse } from "next/server";
import { getReport, deleteReport } from "@/lib/serverless-engine";

export async function GET(
  req: NextRequest,
  { params }: { params: { id: string } }
) {
  const report = getReport(params.id);
  if (!report) {
    return NextResponse.json({ detail: "Scan report not found or expired." }, { status: 404 });
  }
  return NextResponse.json(report);
}

export async function DELETE(
  req: NextRequest,
  { params }: { params: { id: string } }
) {
  deleteReport(params.id);
  return NextResponse.json({ message: "Scan report deleted successfully." });
}
