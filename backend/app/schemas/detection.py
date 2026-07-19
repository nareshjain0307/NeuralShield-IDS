from pydantic import BaseModel, Field
from typing import Optional, Dict, List, Any
from datetime import datetime

class AlertBase(BaseModel):
    id: str
    timestamp: float
    type: str
    detection: str
    severity: str = "medium"

class AlertCreate(AlertBase):
    ml_result: Dict[str, Any]
    packet_summary: Dict[str, Any]
    explanation: Optional[Dict[str, Any]] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None

class AlertResponse(AlertBase):
    features: Optional[List[float]] = None
    explanation: Optional[Dict[str, Any]] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    acknowledged: bool = False
    acknowledged_at: Optional[float] = None

class DetectionRequest(BaseModel):
    features: List[float]
    sequence: Optional[List[List[float]]] = None

class DetectionResponse(BaseModel):
    is_anomaly: bool
    score: float
    confidence: float
    threshold: float
    explanation: Optional[Dict[str, Any]] = None
    supervised_prob: Optional[float] = None

class ThreatIntelRequest(BaseModel):
    ip: str

class ThreatIntelResponse(BaseModel):
    ip: str
    threat_score: float
    is_known_malicious: bool
    country: Optional[str] = None
    org: Optional[str] = None
    sources: List[str]
    abuse_reports: Optional[int] = None
