import enum
import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Enum, Float, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def _now() -> datetime:
    return datetime.now(timezone.utc)


class SiteStatus(str, enum.Enum):
    secure = "secure"
    suspicious = "suspicious"
    under_attack = "under_attack"
    offline = "offline"


class Severity(str, enum.Enum):
    low = "low"
    medium = "medium"
    high = "high"


class Role(str, enum.Enum):
    admin = "admin"
    operator = "operator"
    viewer = "viewer"


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    username: Mapped[str] = mapped_column(String, unique=True, index=True)
    hashed_password: Mapped[str] = mapped_column(String)
    role: Mapped[Role] = mapped_column(Enum(Role), default=Role.viewer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class ApiKey(Base):
    """Cle d'API pour les systemes externes (SIEM, sondes reseau) qui
    poussent de la telemetrie ou des evenements sans compte utilisateur."""

    __tablename__ = "api_keys"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    key: Mapped[str] = mapped_column(String, unique=True, index=True)
    label: Mapped[str] = mapped_column(String, default="")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Site(Base):
    __tablename__ = "sites"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    code: Mapped[str] = mapped_column(String, unique=True, index=True)
    name: Mapped[str] = mapped_column(String)
    region: Mapped[str] = mapped_column(String, default="")
    lat: Mapped[float] = mapped_column(Float)
    lng: Mapped[float] = mapped_column(Float)

    status: Mapped[SiteStatus] = mapped_column(Enum(SiteStatus), default=SiteStatus.secure, index=True)

    uptime_pct: Mapped[float] = mapped_column(Float, default=99.9)
    latency_ms: Mapped[float] = mapped_column(Float, default=10.0)
    throughput_gbps: Mapped[float] = mapped_column(Float, default=10.0)
    traffic_in_gbps: Mapped[float] = mapped_column(Float, default=1.0)
    traffic_out_gbps: Mapped[float] = mapped_column(Float, default=1.0)
    users_connected: Mapped[int] = mapped_column(Integer, default=0)

    risk_score: Mapped[float] = mapped_column(Float, default=10.0)
    risk_confidence: Mapped[float] = mapped_column(Float, default=80.0)
    ai_prediction: Mapped[str] = mapped_column(String, default="")

    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)

    vulnerabilities: Mapped[list["Vulnerability"]] = relationship(back_populates="site", cascade="all, delete-orphan")
    attacks: Mapped[list["AttackEvent"]] = relationship(back_populates="site", cascade="all, delete-orphan")
    risk_history: Mapped[list["RiskHistory"]] = relationship(back_populates="site", cascade="all, delete-orphan")


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    site_id: Mapped[str] = mapped_column(ForeignKey("sites.id"), index=True)
    name: Mapped[str] = mapped_column(String)
    severity: Mapped[Severity] = mapped_column(Enum(Severity))
    detail: Mapped[str] = mapped_column(String, default="")
    resolved: Mapped[bool] = mapped_column(Boolean, default=False)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    site: Mapped["Site"] = relationship(back_populates="vulnerabilities")


class AttackEvent(Base):
    __tablename__ = "attack_events"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    site_id: Mapped[str] = mapped_column(ForeignKey("sites.id"), index=True)
    name: Mapped[str] = mapped_column(String)
    severity: Mapped[Severity] = mapped_column(Enum(Severity))
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    site: Mapped["Site"] = relationship(back_populates="attacks")


class RiskHistory(Base):
    __tablename__ = "risk_history"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    site_id: Mapped[str] = mapped_column(ForeignKey("sites.id"), index=True)
    score: Mapped[float] = mapped_column(Float)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    site: Mapped["Site"] = relationship(back_populates="risk_history")


class RiskFeatureLog(Base):
    """Journal du vecteur de features a chaque calcul de risque: la vraie
    collecte de donnees historiques. Une fois `analyst_label` renseigne
    par un analyste, ces lignes servent a reentrainer le modele
    (voir backend/train_model.py)."""

    __tablename__ = "risk_feature_log"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    site_id: Mapped[str] = mapped_column(ForeignKey("sites.id"), index=True)
    vuln_high: Mapped[int] = mapped_column(Integer)
    vuln_medium: Mapped[int] = mapped_column(Integer)
    vuln_low: Mapped[int] = mapped_column(Integer)
    attacks_24h_high: Mapped[int] = mapped_column(Integer)
    attacks_24h_medium: Mapped[int] = mapped_column(Integer)
    attacks_24h_low: Mapped[int] = mapped_column(Integer)
    latency_ms: Mapped[float] = mapped_column(Float)
    uptime_pct: Mapped[float] = mapped_column(Float)
    predicted_score: Mapped[float] = mapped_column(Float)
    analyst_label: Mapped[float | None] = mapped_column(Float, nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
