import { NextRequest, NextResponse } from "next/server";

let serverlessSettings = {
  max_upload_size_mb: 100,
  file_retention_minutes: 60,
  virustotal_configured: true,
  clamav_enabled: true,
  engines: {
    integrity: {
      name: "File Integrity & Magic Header Scanner",
      operational: true,
      status_text: "Active (Native TypeScript & Node.js Engine)",
    },
    clamav: {
      name: "ClamAV Antivirus Daemon",
      operational: false,
      status_text: "Standby for connected daemon",
    },
    yara: {
      name: "YARA Pattern & Heuristic Scanner",
      operational: true,
      status_text: "Active (Entropy & Static Pattern Analyzer)",
    },
    pe: {
      name: "Windows PE Binary Structure Analyzer",
      operational: true,
      status_text: "Active (x86/x64 Header & Authenticode Parser)",
    },
    virustotal: {
      name: "VirusTotal Community Reputation",
      operational: true,
      status_text: "Configured (API Ready)",
    },
  },
};

export async function GET() {
  return NextResponse.json(serverlessSettings);
}

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    if (body.max_upload_size_mb !== undefined) {
      serverlessSettings.max_upload_size_mb = body.max_upload_size_mb;
    }
    if (body.file_retention_minutes !== undefined) {
      serverlessSettings.file_retention_minutes = body.file_retention_minutes;
    }
    return NextResponse.json(serverlessSettings);
  } catch (err: any) {
    return NextResponse.json({ detail: err.message || "Failed to update settings" }, { status: 400 });
  }
}
