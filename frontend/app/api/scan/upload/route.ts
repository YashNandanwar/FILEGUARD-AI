import { NextRequest, NextResponse } from "next/server";
import { stageFile } from "@/lib/serverless-engine";

export async function POST(req: NextRequest) {
  try {
    const formData = await req.formData();
    const file = formData.get("file") as File | null;

    if (!file) {
      return NextResponse.json({ detail: "No file uploaded." }, { status: 400 });
    }

    const arrayBuffer = await file.arrayBuffer();
    const buffer = Buffer.from(arrayBuffer);

    const staged = stageFile(file.name, buffer);

    return NextResponse.json({
      scan_id: staged.scan_id,
      file_name: staged.file_name,
      file_size: staged.file_size,
      file_extension: staged.file_extension,
      sha256_hash: staged.sha256_hash,
      md5_hash: staged.md5_hash,
      detected_file_type: staged.detected_file_type,
      message: "File successfully staged for multi-engine security inspection.",
    });
  } catch (err: any) {
    return NextResponse.json({ detail: err.message || "Failed to process file upload." }, { status: 500 });
  }
}
