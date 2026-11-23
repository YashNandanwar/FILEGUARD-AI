from pydantic import BaseModel
from typing import Optional, Dict

class EngineStatus(BaseModel):
    name: str
    operational: bool
    status_text: str
    details: Optional[str] = None

class SecuritySettings(BaseModel):
    max_upload_size_mb: int
    file_retention_minutes: int
    virustotal_configured: bool
    clamav_enabled: bool
    engines: Dict[str, EngineStatus]

class SettingsUpdate(BaseModel):
    max_upload_size_mb: Optional[int] = None
    file_retention_minutes: Optional[int] = None
    virustotal_api_key: Optional[str] = None
    clamav_enabled: Optional[bool] = None
