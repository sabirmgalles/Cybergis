from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict


SeverityStr = Literal["low", "medium", "high"]
StatusStr = Literal["secure", "suspicious", "under_attack", "offline"]


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


class LoginRequest(BaseModel):
    username: str
    password: str


class VulnerabilityOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    name: str
    severity: str
    detail: str
    resolved: bool
    detected_at: datetime


class AttackEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    name: str
    severity: str
    occurred_at: datetime


class RiskHistoryPoint(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    score: float
    recorded_at: datetime


class SiteSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    code: str
    name: str
    region: str
    lat: float
    lng: float
    status: str
    risk_score: float
    users_connected: int
    updated_at: datetime


class SiteDetail(SiteSummary):
    uptime_pct: float
    latency_ms: float
    throughput_gbps: float
    traffic_in_gbps: float
    traffic_out_gbps: float
    risk_confidence: float
    ai_prediction: str
    vulnerabilities: list[VulnerabilityOut] = []
    attacks: list[AttackEventOut] = []
    risk_history: list[RiskHistoryPoint] = []


class SiteCreate(BaseModel):
    code: str
    name: str
    region: str = ""
    lat: float
    lng: float
    status: StatusStr = "secure"
    uptime_pct: float = 99.9
    latency_ms: float = 10.0
    throughput_gbps: float = 10.0
    traffic_in_gbps: float = 1.0
    traffic_out_gbps: float = 1.0
    users_connected: int = 0


class VulnerabilityCreate(BaseModel):
    name: str
    severity: SeverityStr
    detail: str = ""


class AttackEventCreate(BaseModel):
    name: str
    severity: SeverityStr


class UserCreate(BaseModel):
    username: str
    password: str
    role: str = "viewer"


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    username: str
    role: str
    created_at: datetime


class ApiKeyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    key: str
    label: str
    active: bool
    created_at: datetime


class TelemetryIngest(BaseModel):
    site_code: str
    latency_ms: Optional[float] = None
    uptime_pct: Optional[float] = None
    throughput_gbps: Optional[float] = None
    traffic_in_gbps: Optional[float] = None
    traffic_out_gbps: Optional[float] = None
    users_connected: Optional[int] = None


class SiemEventIngest(BaseModel):
    site_code: str
    event_type: str  # "vulnerability" ou "attack"
    name: str
    severity: str  # low | medium | high
    detail: str = ""


class FleetStats(BaseModel):
    total: int
    secure: int
    suspicious: int
    under_attack: int
    offline: int
    total_users: int
    avg_risk: float
