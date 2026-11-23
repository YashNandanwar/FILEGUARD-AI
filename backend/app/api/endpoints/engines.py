from fastapi import APIRouter
from app.services.scanners.clamav_scanner import ClamAVScanner
from app.services.scanners.yara_scanner import YaraScanner
from app.services.scanners.reputation_scanner import ReputationScanner

router = APIRouter(prefix="/engines", tags=["Engines Status"])

@router.get("/status")
def get_engines_status():
    clam_op, clam_msg = ClamAVScanner.is_operational()
    yara_op, yara_msg = YaraScanner.is_operational()
    vt_op, vt_msg = ReputationScanner.is_configured()

    return {
        "integrity_engine": {
            "name": "File Integrity & Magic Signature Engine",
            "status": "OPERATIONAL",
            "message": "Pure-python native byte signature & archive inspector active"
        },
        "clamav": {
            "name": "ClamAV Antivirus Daemon",
            "status": "OPERATIONAL" if clam_op else "OFFLINE",
            "message": clam_msg
        },
        "yara": {
            "name": "YARA Heuristic Pattern Engine",
            "status": "OPERATIONAL" if yara_op else "ERROR",
            "message": yara_msg
        },
        "pe_analyzer": {
            "name": "Windows PE Binary Structure Analyzer",
            "status": "OPERATIONAL",
            "message": "Pefile parser ready for 32/64-bit EXE and DLL analysis"
        },
        "virustotal": {
            "name": "VirusTotal External Reputation Service",
            "status": "CONFIGURED" if vt_op else "NOT_CONFIGURED",
            "message": vt_msg
        }
    }
