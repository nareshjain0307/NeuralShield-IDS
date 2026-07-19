from pydantic_settings import BaseSettings
from typing import List, Optional
import os

class Settings(BaseSettings):
    PROJECT_NAME: str = "NeuralShield IDS"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/api/v1"
    
    # Server
    HOST: str = "0.0.0.0"
    PORT: int = 8000
    RELOAD: bool = True
    
    # Database
    REDIS_URL: str = "redis://localhost:6379/0"
    
    # ML Models
    MODEL_PATH: str = "/home/xploit/Desktop/intership/ids_project/data/models"
    ANOMALY_THRESHOLD: float = 0.75
    SEQUENCE_LENGTH: int = 50
    FEATURE_COUNT: int = 25
    
    # Packet Capture
    INTERFACE: str = "eth0"
    PACKET_BUFFER_SIZE: int = 10000
    CAPTURE_FILTER: str = ""
    
    # Security
    SECRET_KEY: str = "your-secret-key-change-in-production"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    
    # CORS
    BACKEND_CORS_ORIGINS: List[str] = ["http://localhost:3000", "http://127.0.0.1:3000"]
    
    # Threat Intelligence
    ABUSEIPDB_API_KEY: Optional[str] = None
    VIRUSTOTAL_API_KEY: Optional[str] = None
    ALIENVAULT_API_KEY: Optional[str] = None
    
    # Webhooks
    SLACK_WEBHOOK_URL: Optional[str] = None
    DISCORD_WEBHOOK_URL: Optional[str] = None
    PAGERDUTY_KEY: Optional[str] = None
    
    # Response Actions
    ENABLE_AUTO_BLOCK: bool = False
    BLOCK_DURATION_SECONDS: int = 3600
    MAX_BLOCKS_PER_HOUR: int = 10
    
    # Logging
    LOG_LEVEL: str = "INFO"
    LOG_FORMAT: str = "json"
    
    class Config:
        env_file = ".env"
        case_sensitive = True

settings = Settings()
