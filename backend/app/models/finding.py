from sqlalchemy import Column, String, Text, ForeignKey
from sqlalchemy.orm import relationship
import uuid
from app.database.base import Base

class ScanFinding(Base):
    __tablename__ = "scan_findings"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    scan_id = Column(String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    engine_name = Column(String(64), nullable=False) # ClamAV, YARA, PE Analyzer, Integrity, VirusTotal
    finding_type = Column(String(64), nullable=False) # MALWARE, HEURISTIC, SUSPICIOUS_API, PATH_TRAVERSAL, PACKER, etc.
    severity = Column(String(32), nullable=False) # INFO, LOW, MEDIUM, HIGH, CRITICAL
    description = Column(String(512), nullable=False)
    technical_details = Column(Text, nullable=True)

    scan = relationship("Scan", back_populates="findings")
