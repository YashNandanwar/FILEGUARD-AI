from sqlalchemy import Column, String, Integer, BigInteger, DateTime, Text, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime
import uuid
from app.database.base import Base

class Scan(Base):
    __tablename__ = "scans"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String(36), ForeignKey("users.id"), nullable=True, index=True)
    file_name = Column(String(256), nullable=False, index=True)
    file_extension = Column(String(32), nullable=False)
    file_size = Column(BigInteger, nullable=False)
    sha256_hash = Column(String(64), nullable=False, index=True)
    md5_hash = Column(String(32), nullable=False)
    detected_file_type = Column(String(128), nullable=False)
    
    # Analysis statuses
    integrity_status = Column(String(64), default="PENDING")     # VALID, CORRUPTED, SUSPICIOUS, TRUNCATED
    malware_status = Column(String(64), default="PENDING")       # NO KNOWN DETECTIONS, MALWARE DETECTED, ENGINE UNAVAILABLE
    authenticity_status = Column(String(64), default="PENDING")  # SIGNED_VALID, SIGNED_INVALID, UNSIGNED, NOT_APPLICABLE
    reputation_status = Column(String(64), default="PENDING")    # CLEAN, SUSPICIOUS, MALICIOUS, NOT_FOUND, NOT_QUERIED, UNAVAILABLE
    
    risk_score = Column(Integer, default=0)                      # 0 - 100
    overall_status = Column(String(32), default="LOW RISK")      # LOW RISK, MODERATE RISK, HIGH RISK, CRITICAL RISK
    scan_timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    
    summary = Column(Text, nullable=True)
    raw_report_json = Column(Text, nullable=True)                # Full serialized JSON report

    findings = relationship("ScanFinding", back_populates="scan", cascade="all, delete-orphan")
