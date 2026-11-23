import os
import io
import zipfile
import pytest
from fastapi.testclient import TestClient
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.main import app
from app.services.scanners.integrity_scanner import IntegrityScanner
from app.services.scanners.yara_scanner import YaraScanner
from app.services.risk_engine import RiskAssessmentEngine
from app.services.pdf_service import generate_scan_pdf_report
from app.utils.archive_validator import inspect_archive_safety

client = TestClient(app)

def test_health_check():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"

def test_engines_status():
    response = client.get("/api/engines/status")
    assert response.status_code == 200
    data = response.json()
    assert data["integrity_engine"]["status"] == "OPERATIONAL"
    assert data["yara"]["status"] == "OPERATIONAL"

def test_threat_intel():
    response = client.get("/api/threats/intel")
    assert response.status_code == 200
    data = response.json()
    assert len(data["categories"]) >= 5
    assert "protection_guide" in data

def test_integrity_scanner_hashes(tmp_path):
    test_file = tmp_path / "sample.txt"
    test_content = b"FILEGUARD AI test content for cryptographic hashing 123456"
    test_file.write_bytes(test_content)

    res = IntegrityScanner.scan(str(test_file), ".txt")
    assert res.status == "VALID"
    assert "sha256" in res.details
    assert "md5" in res.details
    assert res.details["file_size"] == len(test_content)

def test_extension_spoofing_detection(tmp_path):
    # Executable header MZ disguised as .pdf
    fake_doc = tmp_path / "invoice.pdf"
    fake_doc.write_bytes(b"MZ\x90\x00\x03\x00\x00\x00fake pe binary payload")

    res = IntegrityScanner.scan(str(fake_doc), ".pdf")
    assert res.details["is_extension_mismatch"] is True
    # Should flag extension mismatch finding
    mismatch_findings = [f for f in res.findings if f.finding_type == "EXTENSION_MISMATCH"]
    assert len(mismatch_findings) > 0

def test_corrupted_archive_detection(tmp_path):
    corrupt_zip = tmp_path / "broken.zip"
    corrupt_zip.write_bytes(b"PK\x03\x04truncated garbage data not a real zip")

    res = inspect_archive_safety(str(corrupt_zip), ".zip")
    assert res["is_corrupted"] is True
    assert res["error_message"] is not None

def test_path_traversal_archive_detection(tmp_path):
    zip_path = tmp_path / "traversal.zip"
    with zipfile.ZipFile(zip_path, "w") as z:
        # Create an entry with path traversal
        z.writestr("../../../windows/system32/evil.dll", b"evil code")
        z.writestr("safe_file.txt", b"safe content")

    res = inspect_archive_safety(str(zip_path), ".zip")
    assert res["has_path_traversal"] is True
    assert len(res["suspicious_members"]) > 0

def test_yara_eicar_detection(tmp_path):
    YaraScanner._compiled_rules = None
    eicar_file = tmp_path / "eicar_test.sample"
    eicar_file.write_bytes(b"Sample payload with EICAR-STANDARD-ANTIVIRUS-TEST-FILE string.")

    res = YaraScanner.scan(str(eicar_file))
    assert res.status == "MALICIOUS PATTERNS DETECTED"
    assert any("EICAR" in f.description for f in res.findings)

def test_yara_ransomware_patterns(tmp_path):
    ransom_script = tmp_path / "ransom.bat"
    ransom_script.write_bytes(b"@echo off\r\nvssadmin delete shadows /all /quiet\r\nbcdedit /set {default} recoveryenabled No\r\n")

    res = YaraScanner.scan(str(ransom_script))
    assert res.status == "MALICIOUS PATTERNS DETECTED"
    assert any("Ransomware" in f.description or "ShadowCopy" in f.description for f in res.findings)

def test_pdf_report_generation():
    mock_scan = {
        "file_name": "installer.exe",
        "file_extension": ".exe",
        "file_size": 2048500,
        "sha256_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "detected_file_type": "Windows Executable/DLL",
        "integrity_status": "VALID",
        "malware_status": "NO KNOWN DETECTIONS",
        "authenticity_status": "UNSIGNED",
        "risk_score": 15,
        "overall_status": "LOW RISK",
        "explanation": "File passed static integrity checks.",
        "findings": [
            {
                "engine_name": "PE Analyzer",
                "severity": "INFO",
                "finding_type": "UNSIGNED_EXECUTABLE",
                "description": "Executable lacks embedded digital signature."
            }
        ],
        "recommendations": ["Verify the publisher before running."]
    }

    pdf_buffer = generate_scan_pdf_report(mock_scan)
    content = pdf_buffer.getvalue()
    assert len(content) > 1000
    assert content.startswith(b"%PDF")

def test_end_to_end_upload_and_analyze():
    # 1. Upload
    file_bytes = b"Hello FILEGUARD AI! Safe text test file."
    files = {"file": ("test_readme.txt", io.BytesIO(file_bytes), "text/plain")}
    upload_resp = client.post("/api/scan/upload", files=files)
    assert upload_resp.status_code == 200
    upload_data = upload_resp.json()
    scan_id = upload_data["scan_id"]
    assert scan_id is not None
    assert upload_data["file_size"] == len(file_bytes)

    # 2. Analyze
    analyze_resp = client.post(f"/api/scan/analyze/{scan_id}", json={"consent_virustotal": False})
    assert analyze_resp.status_code == 200
    report = analyze_resp.json()
    assert report["id"] == scan_id
    assert report["integrity_status"] == "VALID"
    assert report["risk_score"] < 20
    assert report["overall_status"] == "LOW RISK"
    assert report["explanation"] is not None

    # 3. Retrieve
    get_resp = client.get(f"/api/scan/{scan_id}")
    assert get_resp.status_code == 200

    # 4. Dashboard Stats
    stats_resp = client.get("/api/dashboard/stats")
    assert stats_resp.status_code == 200
    stats = stats_resp.json()
    assert stats["total_scanned"] >= 1
    assert stats["safe_files"] >= 1
