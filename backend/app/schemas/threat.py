from pydantic import BaseModel
from typing import List

class ThreatCategory(BaseModel):
    id: str
    name: str
    risk_level: str
    severity_color: str
    description: str
    common_vectors: List[str]
    typical_payloads: List[str]
    prevention_tips: List[str]
    detection_methods: List[str]
