import os
import json
import uuid
from datetime import datetime, timedelta
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Query, Response
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session
from sqlalchemy import desc, asc

from app.database.session import get_db
from app.models.scan import Scan
from app.models.finding import ScanFinding
from app.schemas.scan import (
    ScanUploadResponse, ScanAnalyzeRequest, ScanReportSchema,
    ScanListItemSchema, FindingSchema, TechnicalDetailsSchema
)
from app.core.config import settings
from app.utils.file_cleaner import ensure_upload_dir, secure_delete_file
from app.utils.magic_types import detect_file_type
from app.services.scanners.integrity_scanner import IntegrityScanner
from app.services.scanners.clamav_scanner import ClamAVScanner
from app.services.scanners.yara_scanner import YaraScanner
from app.services.scanners.pe_analyzer import PEAnalyzer
from app.services.scanners.reputation_scanner import ReputationScanner
from app.services.risk_engine import RiskAssessmentEngine
from app.services.pdf_service import generate_scan_pdf_report

router = APIRouter(prefix="/scan", tags=["Scanning & Reports"])

@router.post("/upload", response_model=ScanUploadResponse)
async def upload_file(
    file: UploadFile = File(...),
    db: Session = Depends(get_db)
):
    """
    Receives and stages a downloaded file in an isolated temporary location.
    Validates size and basic properties before initiating analysis.
    """
    if not file.filename:
        raise HTTPException(status_code=400, detail="Invalid filename provided.")

    upload_dir = ensure_upload_dir()
    scan_id = str(uuid.uuid4())
    _, ext = os.path.splitext(file.filename)
    safe_disk_filename = f"{scan_id}_{os.path.basename(file.filename)}"
    temp_path = os.path.join(upload_dir, safe_disk_filename)

    # Read and stream to disk with strict size limit check
    max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024
    total_bytes = 0

    try:
        with open(temp_path, "wb") as f:
            while chunk := await file.read(65536):
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    f.close()
                    secure_delete_file(temp_path)
                    raise HTTPException(
                        status_code=413,
                        detail=f"File exceeds maximum upload size limit ({settings.MAX_UPLOAD_SIZE_MB} MB)."
                    )
                f.write(chunk)
    except HTTPException:
        raise
    except Exception as e:
        secure_delete_file(temp_path)
        raise HTTPException(status_code=500, detail=f"Failed to save upload safely: {str(e)}")

    # Initial quick magic inspection
    detected_desc, mime_type, _, _ = detect_file_type(temp_path, ext)

    # Compute fast hash
    import hashlib
    sha256_h = hashlib.sha256()
    md5_h = hashlib.md5()
    with open(temp_path, "rb") as f:
        while chunk := f.read(65536):
            sha256_h.update(chunk)
            md5_h.update(chunk)

    sha256_str = sha256_h.hexdigest()
    md5_str = md5_h.hexdigest()

    # Create Initial Database Record
    scan_record = Scan(
        id=scan_id,
        file_name=file.filename,
        file_extension=ext.lower(),
        file_size=total_bytes,
        sha256_hash=sha256_str,
        md5_hash=md5_str,
        detected_file_type=detected_desc,
        integrity_status="PENDING",
        malware_status="PENDING",
        authenticity_status="PENDING",
        reputation_status="PENDING",
        overall_status="QUEUED",
        risk_score=0,
        scan_timestamp=datetime.utcnow()
    )

    db.add(scan_record)
    db.commit()
    db.refresh(scan_record)

    return ScanUploadResponse(
        scan_id=scan_id,
        file_name=file.filename,
        file_size=total_bytes,
        file_extension=ext.lower(),
        sha256_hash=sha256_str,
        md5_hash=md5_str,
        detected_file_type=detected_desc,
        message="File staged safely. Ready for scanning pipeline."
    )

@router.post("/analyze/{scan_id}", response_model=ScanReportSchema)
async def analyze_file(
    scan_id: str,
    req: ScanAnalyzeRequest = ScanAnalyzeRequest(),
    db: Session = Depends(get_db)
):
    """
    Executes all 7 stages of file analysis on the staged file.
    Does not execute the file or embedded scripts under any circumstances.
    """
    scan_record = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan_record:
        raise HTTPException(status_code=404, detail="Scan job not found.")

    upload_dir = ensure_upload_dir()
    safe_disk_filename = f"{scan_id}_{os.path.basename(scan_record.file_name)}"
    temp_path = os.path.join(upload_dir, safe_disk_filename)

    if not os.path.exists(temp_path):
        # File might have already been analyzed or cleaned up; check if report exists
        if scan_record.raw_report_json:
            cached_data = json.loads(scan_record.raw_report_json)
            return build_report_response(scan_record, cached_data)
        raise HTTPException(status_code=410, detail="Staged file is no longer available on disk.")

    # STAGE 1 & 2: Integrity & Archive Safety
    integrity_res = IntegrityScanner.scan(temp_path, scan_record.file_extension)

    # STAGE 3: Malware Detection (ClamAV)
    clamav_res = ClamAVScanner.scan(temp_path)

    # STAGE 4: YARA Pattern & Heuristics
    yara_res = YaraScanner.scan(temp_path)

    # STAGE 5: Windows PE Binary Structure & APIs
    pe_res = PEAnalyzer.scan(temp_path, scan_record.file_extension)

    # STAGE 6: Reputation (VirusTotal)
    reputation_res = ReputationScanner.scan(
        sha256_hash=scan_record.sha256_hash,
        file_path=temp_path,
        user_consent_file_upload=req.consent_virustotal
    )

    # STAGE 7: Security Risk Assessment Engine
    assessment = RiskAssessmentEngine.evaluate(
        integrity_res=integrity_res,
        clamav_res=clamav_res,
        yara_res=yara_res,
        pe_res=pe_res,
        reputation_res=reputation_res,
        file_name=scan_record.file_name,
        file_extension=scan_record.file_extension
    )

    # Clear previous findings if any
    db.query(ScanFinding).filter(ScanFinding.scan_id == scan_id).delete()

    # Save all findings into DB
    for f in assessment["all_findings"]:
        finding_model = ScanFinding(
            id=str(uuid.uuid4()),
            scan_id=scan_id,
            engine_name=f.engine_name,
            finding_type=f.finding_type,
            severity=f.severity,
            description=f.description,
            technical_details=f.technical_details
        )
        db.add(finding_model)

    # Compile Technical Details
    tech_details = {
        "pe_details": pe_res.details,
        "archive_details": integrity_res.details.get("archive_analysis"),
        "yara_details": yara_res.details,
        "clamav_details": clamav_res.details,
        "virustotal_details": reputation_res.details,
        "file_meta": {
            "size": scan_record.file_size,
            "detected_mime": integrity_res.details.get("mime_type"),
            "mismatch": integrity_res.details.get("is_extension_mismatch")
        },
        "score_breakdown": assessment["score_breakdown"]
    }

    # Update Scan Record
    scan_record.integrity_status = assessment["integrity_status"]
    scan_record.malware_status = assessment["malware_status"]
    scan_record.authenticity_status = assessment["authenticity_status"]
    scan_record.reputation_status = assessment["reputation_status"]
    scan_record.risk_score = assessment["risk_score"]
    scan_record.overall_status = assessment["overall_status"]
    scan_record.summary = assessment["summary"]

    full_payload = {
        "explanation": assessment["explanation"],
        "recommendations": assessment["recommendations"],
        "limitations": assessment["limitations"],
        "technical_details": tech_details
    }
    scan_record.raw_report_json = json.dumps(full_payload)

    db.commit()
    db.refresh(scan_record)

    # Cleanup temp file after successful analysis for privacy/security
    secure_delete_file(temp_path)

    return build_report_response(scan_record, full_payload)

@router.get("/{scan_id}", response_model=ScanReportSchema)
def get_scan_report(scan_id: str, db: Session = Depends(get_db)):
    """
    Retrieves the full security report for a previous scan.
    """
    scan_record = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan_record:
        raise HTTPException(status_code=404, detail="Scan record not found.")

    raw_data = json.loads(scan_record.raw_report_json) if scan_record.raw_report_json else {}
    return build_report_response(scan_record, raw_data)

@router.get("/{scan_id}/report/pdf")
def download_scan_pdf(scan_id: str, db: Session = Depends(get_db)):
    """
    Generates and downloads a clean, printable PDF report for the scan.
    """
    scan_record = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan_record:
        raise HTTPException(status_code=404, detail="Scan record not found.")

    raw_data = json.loads(scan_record.raw_report_json) if scan_record.raw_report_json else {}
    
    findings_list = [
        {
            "engine_name": f.engine_name,
            "finding_type": f.finding_type,
            "severity": f.severity,
            "description": f.description
        }
        for f in scan_record.findings
    ]

    scan_dict = {
        "file_name": scan_record.file_name,
        "file_extension": scan_record.file_extension,
        "file_size": scan_record.file_size,
        "sha256_hash": scan_record.sha256_hash,
        "detected_file_type": scan_record.detected_file_type,
        "integrity_status": scan_record.integrity_status,
        "malware_status": scan_record.malware_status,
        "authenticity_status": scan_record.authenticity_status,
        "risk_score": scan_record.risk_score,
        "overall_status": scan_record.overall_status,
        "explanation": raw_data.get("explanation"),
        "summary": scan_record.summary,
        "findings": findings_list,
        "recommendations": raw_data.get("recommendations", [])
    }

    pdf_buffer = generate_scan_pdf_report(scan_dict)
    clean_filename = f"fileguard_report_{scan_record.file_name}_{scan_record.id[:8]}.pdf"

    return StreamingResponse(
        pdf_buffer,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{clean_filename}"'}
    )

@router.get("/history/list", response_model=List[ScanListItemSchema])
def list_scan_history(
    search: Optional[str] = Query(None, description="Search by file name or hash"),
    status: Optional[str] = Query(None, description="Filter by overall status (LOW RISK, MODERATE RISK, HIGH RISK, CRITICAL RISK)"),
    extension: Optional[str] = Query(None, description="Filter by file extension"),
    sort_by: str = Query("date", description="Sort by: date, risk_score, size"),
    order: str = Query("desc", description="Sort order: asc, desc"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db)
):
    """
    Searchable, filterable scan history.
    """
    query = db.query(Scan)

    if search:
        search_filter = f"%{search.strip()}%"
        query = query.filter((Scan.file_name.ilike(search_filter)) | (Scan.sha256_hash.ilike(search_filter)))

    if status and status != "ALL":
        query = query.filter(Scan.overall_status == status)

    if extension and extension != "ALL":
        clean_ext = extension.lower() if extension.startswith(".") else f".{extension.lower()}"
        query = query.filter(Scan.file_extension == clean_ext)

    # Sorting
    if sort_by == "risk_score":
        sort_col = Scan.risk_score
    elif sort_by == "size":
        sort_col = Scan.file_size
    else:
        sort_col = Scan.scan_timestamp

    query = query.order_by(desc(sort_col) if order == "desc" else asc(sort_col))
    scans = query.offset(offset).limit(limit).all()

    return [
        ScanListItemSchema(
            id=s.id,
            file_name=s.file_name,
            file_extension=s.file_extension,
            file_size=s.file_size,
            sha256_hash=s.sha256_hash,
            detected_file_type=s.detected_file_type,
            integrity_status=s.integrity_status,
            malware_status=s.malware_status,
            overall_status=s.overall_status,
            risk_score=s.risk_score,
            scan_timestamp=s.scan_timestamp
        )
        for s in scans
    ]

@router.delete("/history/clear")
def clear_all_history(db: Session = Depends(get_db)):
    """
    Clears all scan history records and findings.
    """
    count = db.query(Scan).count()
    db.query(ScanFinding).delete()
    db.query(Scan).delete()
    db.commit()
    return {"message": f"Successfully cleared {count} scan records."}

@router.delete("/{scan_id}")
def delete_scan(scan_id: str, db: Session = Depends(get_db)):
    """
    Deletes an individual scan record.
    """
    scan_record = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan_record:
        raise HTTPException(status_code=404, detail="Scan record not found.")

    db.delete(scan_record)
    db.commit()
    return {"message": "Scan record deleted successfully."}

def build_report_response(scan_record: Scan, raw_data: dict) -> ScanReportSchema:
    tech = raw_data.get("technical_details", {})
    return ScanReportSchema(
        id=scan_record.id,
        file_name=scan_record.file_name,
        file_extension=scan_record.file_extension,
        file_size=scan_record.file_size,
        sha256_hash=scan_record.sha256_hash,
        md5_hash=scan_record.md5_hash,
        detected_file_type=scan_record.detected_file_type,
        integrity_status=scan_record.integrity_status,
        malware_status=scan_record.malware_status,
        authenticity_status=scan_record.authenticity_status,
        reputation_status=scan_record.reputation_status,
        risk_score=scan_record.risk_score,
        overall_status=scan_record.overall_status,
        scan_timestamp=scan_record.scan_timestamp,
        summary=scan_record.summary,
        explanation=raw_data.get("explanation"),
        recommendations=raw_data.get("recommendations", []),
        limitations=raw_data.get("limitations", []),
        findings=[
            FindingSchema(
                id=f.id,
                engine_name=f.engine_name,
                finding_type=f.finding_type,
                severity=f.severity,
                description=f.description,
                technical_details=f.technical_details
            )
            for f in scan_record.findings
        ],
        technical_details=TechnicalDetailsSchema(
            pe_details=tech.get("pe_details"),
            archive_details=tech.get("archive_details"),
            yara_details=tech.get("yara_details"),
            clamav_details=tech.get("clamav_details"),
            virustotal_details=tech.get("virustotal_details"),
            file_meta=tech.get("file_meta")
        )
    )
