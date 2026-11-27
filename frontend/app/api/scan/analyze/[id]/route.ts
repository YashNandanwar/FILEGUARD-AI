import { NextRequest, NextResponse } from "next/server";
import { analyzeStagedFile } from "@/lib/serverless-engine";

export async function POST(
  req: NextRequest,
  { params }: { params: { id: string } }
) {
  try {
    const scanId = params.id;
    let consentVirusTotal = false;

    try {
      const body = await req.json();
      consentVirusTotal = !!body.consent_virustotal;
    } catch {
      // Body is optional
    }

    const report = await analyzeStagedFile(scanId, consentVirusTotal);
    return NextResponse.json(report);
  } catch (err: any) {
    return NextResponse.json(
      { detail: err.message || "Failed to analyze staged file." },
      { status: 400 }
    );
  }
}
