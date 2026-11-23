from typing import List, Dict, Any, Optional

class ScannerFinding:
    def __init__(
        self,
        engine_name: str,
        finding_type: str,
        severity: str,
        description: str,
        technical_details: Optional[str] = None
    ):
        self.engine_name = engine_name
        self.finding_type = finding_type
        self.severity = severity
        self.description = description
        self.technical_details = technical_details

    def to_dict(self) -> Dict[str, Any]:
        return {
            "engine_name": self.engine_name,
            "finding_type": self.finding_type,
            "severity": self.severity,
            "description": self.description,
            "technical_details": self.technical_details
        }

class BaseScannerResult:
    def __init__(self, engine_name: str):
        self.engine_name = engine_name
        self.operational: bool = True
        self.status: str = "COMPLETED"
        self.findings: List[ScannerFinding] = []
        self.details: Dict[str, Any] = {}
        self.error_message: Optional[str] = None
