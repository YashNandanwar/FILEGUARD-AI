from pydantic import BaseModel
from typing import List, Dict, Any

class ActivityDay(BaseModel):
    date: str
    scans: int
    threats: int
    safe: int

class DistributionStats(BaseModel):
    safe: int
    suspicious: int
    malicious: int
    corrupted: int

class DashboardStats(BaseModel):
    total_scanned: int
    safe_files: int
    suspicious_files: int
    threats_detected: int
    activity_7days: List[ActivityDay]
    distribution: DistributionStats
    recent_scans: List[Dict[str, Any]]
