import os
import httpx
import logging
from typing import Optional, Dict, Any, Tuple
from app.services.scanners.base import BaseScannerResult, ScannerFinding
from app.core.config import settings

logger = logging.getLogger(__name__)

VT_BASE_URL = "https://www.virustotal.com/api/v3"

class ReputationScanner:
    ENGINE_NAME = "VirusTotal Community Reputation"

    @classmethod
    def is_configured(cls) -> Tuple[bool, str]:
        key = settings.VIRUSTOTAL_API_KEY.strip()
        if not key:
            return False, "VirusTotal API key is not configured."
        return True, "API Key configured"

    @classmethod
    def scan(cls, sha256_hash: str, file_path: Optional[str] = None, user_consent_file_upload: bool = False) -> BaseScannerResult:
        result = BaseScannerResult(cls.ENGINE_NAME)
        configured, msg = cls.is_configured()
        
        if not configured:
            result.status = "NOT_CONFIGURED"
            result.details = {
                "available": False,
                "reason": msg,
                "reputation_status": "NOT_QUERIED",
                "detection_ratio": None
            }
            return result

        headers = {
            "x-apikey": settings.VIRUSTOTAL_API_KEY.strip()
        }

        # 1. Look up SHA-256 Hash First (Zero file disclosure)
        try:
            with httpx.Client(timeout=10.0) as client:
                resp = client.get(f"{VT_BASE_URL}/files/{sha256_hash}", headers=headers)
                
                if resp.status_code == 200:
                    data = resp.json().get("data", {})
                    attributes = data.get("attributes", {})
                    stats = attributes.get("last_analysis_stats", {})
                    
                    malicious = stats.get("malicious", 0)
                    suspicious = stats.get("suspicious", 0)
                    harmless = stats.get("harmless", 0)
                    undetected = stats.get("undetected", 0)
                    total_engines = malicious + suspicious + harmless + undetected

                    ratio_str = f"{malicious}/{total_engines}" if total_engines > 0 else "0/0"
                    permalink = f"https://www.virustotal.com/gui/file/{sha256_hash}"

                    if malicious >= 5:
                        reputation_status = "MALICIOUS"
                        severity = "CRITICAL"
                    elif malicious > 0 or suspicious > 2:
                        reputation_status = "SUSPICIOUS"
                        severity = "HIGH"
                    else:
                        reputation_status = "CLEAN"
                        severity = "INFO"

                    if malicious > 0:
                        result.findings.append(
                            ScannerFinding(
                                engine_name=cls.ENGINE_NAME,
                                finding_type="REPUTATION_DETECTION",
                                severity=severity,
                                description=f"VirusTotal engines flagged file as malicious: {ratio_str} engines.",
                                technical_details=f"Stats: {malicious} malicious, {suspicious} suspicious, {harmless} harmless out of {total_engines} scanners."
                            )
                        )

                    result.status = reputation_status
                    result.details = {
                        "available": True,
                        "reputation_status": reputation_status,
                        "detection_ratio": ratio_str,
                        "malicious_count": malicious,
                        "suspicious_count": suspicious,
                        "harmless_count": harmless,
                        "undetected_count": undetected,
                        "total_engines": total_engines,
                        "permalink": permalink,
                        "queried_by": "hash_lookup"
                    }
                    return result

                elif resp.status_code == 404:
                    # Hash not in VT database
                    result.status = "NOT_FOUND"
                    result.details = {
                        "available": True,
                        "reputation_status": "NO_RECORD",
                        "detection_ratio": "0/0 (Unknown to VT)",
                        "reason": "File hash has not been previously observed or analyzed by VirusTotal.",
                        "can_upload": user_consent_file_upload and file_path and os.path.exists(file_path)
                    }
                    # Note: We do NOT classify not_found as "clean", adhering strictly to requirements!
                    return result

                elif resp.status_code == 429:
                    result.status = "RATE_LIMITED"
                    result.error_message = "VirusTotal API rate limit reached (standard tier allows 4 req/min)."
                    result.details = {"available": False, "reason": "Rate limited (HTTP 429)"}
                    return result

                else:
                    result.status = "API_ERROR"
                    result.error_message = f"VirusTotal API responded with status {resp.status_code}"
                    result.details = {"available": False, "reason": result.error_message}
                    return result

        except Exception as e:
            logger.warning(f"VirusTotal lookup error: {e}")
            result.status = "SERVICE_UNAVAILABLE"
            result.error_message = str(e)
            result.details = {"available": False, "reason": f"Connection error: {str(e)}"}
            return result
