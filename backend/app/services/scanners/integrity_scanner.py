import hashlib
import os
from typing import Dict, Any
from app.services.scanners.base import BaseScannerResult, ScannerFinding
from app.utils.magic_types import detect_file_type
from app.utils.archive_validator import inspect_archive_safety

class IntegrityScanner:
    ENGINE_NAME = "Integrity & Structure Engine"

    @classmethod
    def scan(cls, file_path: str, claimed_extension: str) -> BaseScannerResult:
        result = BaseScannerResult(cls.ENGINE_NAME)
        
        if not os.path.exists(file_path):
            result.status = "UNREADABLE"
            result.error_message = "File does not exist or cannot be accessed."
            result.findings.append(
                ScannerFinding(
                    engine_name=cls.ENGINE_NAME,
                    finding_type="FILE_ACCESS_ERROR",
                    severity="CRITICAL",
                    description="File could not be opened for integrity analysis."
                )
            )
            return result

        file_size = os.path.getsize(file_path)
        if file_size == 0:
            result.status = "CORRUPTED"
            result.findings.append(
                ScannerFinding(
                    engine_name=cls.ENGINE_NAME,
                    finding_type="EMPTY_FILE",
                    severity="HIGH",
                    description="Uploaded file is 0 bytes (empty/truncated)."
                )
            )
            return result

        # 1. Calculate Hashes (SHA-256 and MD5)
        sha256_h = hashlib.sha256()
        md5_h = hashlib.md5()
        
        try:
            with open(file_path, "rb") as f:
                while chunk := f.read(65536):
                    sha256_h.update(chunk)
                    md5_h.update(chunk)
        except Exception as e:
            result.status = "UNREADABLE"
            result.findings.append(
                ScannerFinding(
                    engine_name=cls.ENGINE_NAME,
                    finding_type="READ_ERROR",
                    severity="HIGH",
                    description=f"Error reading file chunks: {str(e)}"
                )
            )
            return result

        sha256_str = sha256_h.hexdigest()
        md5_str = md5_h.hexdigest()

        # 2. Magic Bytes & Extension Spoofing Detection
        detected_desc, mime_type, is_mismatch, mismatch_warning = detect_file_type(file_path, claimed_extension)

        if is_mismatch and mismatch_warning:
            severity = "HIGH" if "CRITICAL" in mismatch_warning or "HIGH RISK" in mismatch_warning else "MEDIUM"
            result.findings.append(
                ScannerFinding(
                    engine_name=cls.ENGINE_NAME,
                    finding_type="EXTENSION_MISMATCH",
                    severity=severity,
                    description=mismatch_warning,
                    technical_details=f"Detected: {detected_desc} ({mime_type}), Claimed extension: {claimed_extension}"
                )
            )

        # 3. Archive Safety & Corruption Checks
        archive_res = inspect_archive_safety(file_path, claimed_extension)
        
        integrity_status = "VALID"

        if archive_res.get("is_archive"):
            if archive_res.get("is_corrupted"):
                integrity_status = "CORRUPTED"
                result.findings.append(
                    ScannerFinding(
                        engine_name=cls.ENGINE_NAME,
                        finding_type="ARCHIVE_CORRUPTION",
                        severity="MEDIUM",
                        description=f"Archive structural validation failed: {archive_res.get('error_message')}"
                    )
                )

            if archive_res.get("is_zip_bomb"):
                result.findings.append(
                    ScannerFinding(
                        engine_name=cls.ENGINE_NAME,
                        finding_type="ZIP_BOMB_DETECTED",
                        severity="CRITICAL",
                        description=f"Decompression safety limit exceeded: {archive_res.get('error_message')}",
                        technical_details=f"Compression ratio: {archive_res.get('compression_ratio')}:1"
                    )
                )

            if archive_res.get("has_path_traversal"):
                result.findings.append(
                    ScannerFinding(
                        engine_name=cls.ENGINE_NAME,
                        finding_type="PATH_TRAVERSAL",
                        severity="CRITICAL",
                        description="Archive contains files with relative path traversal patterns (e.g. '../').",
                        technical_details=str([m["name"] for m in archive_res.get("suspicious_members", []) if "path traversal" in m["reason"].lower()])
                    )
                )

            # Embedded dangerous files
            dangerous_in_archive = [m for m in archive_res.get("suspicious_members", []) if "dangerous" in m["reason"].lower()]
            if dangerous_in_archive:
                result.findings.append(
                    ScannerFinding(
                        engine_name=cls.ENGINE_NAME,
                        finding_type="EMBEDDED_EXECUTABLES",
                        severity="MEDIUM",
                        description=f"Archive contains {len(dangerous_in_archive)} executable or script file(s).",
                        technical_details=", ".join([m["name"] for m in dangerous_in_archive[:5]])
                    )
                )

        if is_mismatch and "HIGH RISK" in (mismatch_warning or ""):
            integrity_status = "SUSPICIOUS"

        result.status = integrity_status
        result.details = {
            "sha256": sha256_str,
            "md5": md5_str,
            "file_size": file_size,
            "detected_file_type": detected_desc,
            "mime_type": mime_type,
            "is_extension_mismatch": is_mismatch,
            "archive_analysis": archive_res
        }

        return result
