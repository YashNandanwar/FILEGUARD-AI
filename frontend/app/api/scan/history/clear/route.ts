import { NextResponse } from "next/server";
import { clearAllReports } from "@/lib/serverless-engine";

export async function DELETE() {
  clearAllReports();
  return NextResponse.json({ message: "Scan audit history cleared successfully." });
}
