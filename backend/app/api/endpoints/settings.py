from fastapi import APIRouter
from app.core.config import settings
from app.schemas.settings import SecuritySettings, SettingsUpdate, EngineStatus
from app.services.scanners.clamav_scanner import ClamAVScanner
from app.services.scanners.yara_scanner import YaraScanner
from app.services.scanners.reputation_scanner import ReputationScanner

router = APIRouter(prefix="/settings", tags=["Security Settings"])

@router.get("", response_model=SecuritySettings)
def get_security_settings():
    clam_op, clam_txt = ClamAVScanner.is_operational()
    yara_op, yara_txt = YaraScanner.is_operational()
    vt_op, vt_txt = ReputationScanner.is_configured()

    engines = {
        "integrity": EngineStatus(name="File Integrity & Magic Header Scanner", operational=True, status_text="Active (Pure-Python native parser)"),
        "clamav": EngineStatus(name="ClamAV Antivirus Daemon", operational=clam_op, status_text=clam_txt),
        "yara": EngineStatus(name="YARA Pattern & Heuristic Scanner", operational=yara_op, status_text=yara_txt),
        "pe": EngineStatus(name="Windows PE Binary Structure Analyzer", operational=True, status_text="Active (pefile v2024.8.26)"),
        "virustotal": EngineStatus(name="VirusTotal Community Reputation", operational=vt_op, status_text=vt_txt)
    }

    return SecuritySettings(
        max_upload_size_mb=settings.MAX_UPLOAD_SIZE_MB,
        file_retention_minutes=settings.FILE_RETENTION_MINUTES,
        virustotal_configured=bool(settings.VIRUSTOTAL_API_KEY.strip()),
        clamav_enabled=settings.CLAMAV_ENABLED,
        engines=engines
    )

@router.post("", response_model=SecuritySettings)
def update_security_settings(payload: SettingsUpdate):
    if payload.max_upload_size_mb is not None:
        settings.MAX_UPLOAD_SIZE_MB = payload.max_upload_size_mb
    if payload.file_retention_minutes is not None:
        settings.FILE_RETENTION_MINUTES = payload.file_retention_minutes
    if payload.virustotal_api_key is not None:
        settings.VIRUSTOTAL_API_KEY = payload.virustotal_api_key.strip()
    if payload.clamav_enabled is not None:
        settings.CLAMAV_ENABLED = payload.clamav_enabled

    return get_security_settings()
