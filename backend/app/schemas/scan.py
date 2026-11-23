from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from datetime import datetime

class FindingSchema(BaseModel):
    id: Optional[str] = None
    engine_name: str
    finding_type: str
    severity: str
    description: str
    technical_details: Optional[str] = None

    class Config:
        from_attributes = True

class ScanUploadResponse(BaseModel):
    scan_id: str
    file_name: str
    file_size: int
    file_extension: str
    sha256_hash: str
    md5_hash: str
    detected_file_type: str
    message: str

class ScanAnalyzeRequest(BaseModel):
    consent_virustotal: bool = False

class TechnicalDetailsSchema(BaseModel):
    pe_details: Optional[Dict[str, Any]] = None
    archive_details: Optional[Dict[str, Any]] = None
    yara_details: Optional[Dict[str, Any]] = None
    clamav_details: Optional[Dict[str, Any]] = None
    virustotal_details: Optional[Dict[str, Any]] = None
    hash_details: Optional[Dict[str, Any]] = None
    file_meta: Optional[Dict[str, Any]] = None

class ScanReportSchema(BaseModel):
    id: str
    file_name: str
    file_extension: str
    file_size: int
    sha256_hash: str
    md5_hash: str
    detected_file_type: str
    integrity_status: str
    malware_status: str
    authenticity_status: str
    reputation_status: str
    risk_score: int
    overall_status: str
    scan_timestamp: datetime
    summary: Optional[str] = None
    explanation: Optional[str] = None
    recommendations: List[str] = Field(default_factory=list)
    limitations: List[str] = Field(default_factory=list)
    findings: List[FindingSchema] = Field(default_factory=list)
    technical_details: Optional[TechnicalDetailsSchema] = None

    class Config:
        from_attributes = True

class ScanListItemSchema(BaseModel):
    id: str
    file_name: str
    file_extension: str
    file_size: int
    sha256_hash: str
    detected_file_type: str
    integrity_status: str
    malware_status: str
    overall_status: str
    risk_score: int
    scan_timestamp: datetime

    class Config:
        from_attributes = True
