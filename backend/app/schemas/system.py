from pydantic import BaseModel
from typing import Dict, List, Optional, Any

class SystemStats(BaseModel):
    total_packets: int
    anomalies_detected: int
    false_positives: int
    blocks_triggered: int
    uptime: float

class ModelStatus(BaseModel):
    name: str
    is_trained: bool
    parameters: Optional[int] = None
    threshold: Optional[float] = None

class EngineStatus(BaseModel):
    is_running: bool
    interface: str
    stats: Dict[str, Any]
    models: Dict[str, bool]
    buffer_size: int
    sequence_size: int

class HealthResponse(BaseModel):
    status: str
    version: str
    models_loaded: bool
    capture_active: bool

class SettingsUpdate(BaseModel):
    virustotal_api_key: Optional[str] = None
    abuseipdb_api_key: Optional[str] = None
    interface: Optional[str] = None
    enable_auto_block: Optional[bool] = None