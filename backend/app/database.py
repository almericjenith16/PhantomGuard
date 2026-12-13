"""SQLAlchemy database models and session management."""

from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    Integer,
    String,
    Text,
    create_engine,
)
from sqlalchemy.orm import declarative_base, sessionmaker

from app.config import settings


connect_args = {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
engine = create_engine(settings.database_url, connect_args=connect_args, future=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)
Base = declarative_base()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    email = Column(String(128), unique=True, nullable=False)
    hashed_password = Column(String(256), nullable=False)
    role = Column(String(32), default="analyst", nullable=False)  # admin | analyst | viewer
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    event_uid = Column(String(64), unique=True, index=True, nullable=False)
    timestamp = Column(DateTime(timezone=True), default=utcnow, index=True)
    source_module = Column(String(64), nullable=False)  # network_ids | ml_detector | ransomware | phishing | fim | honeypot | cyber_range
    category = Column(String(64), nullable=False)
    severity = Column(String(16), nullable=False)  # critical | high | medium | low | info
    risk_score = Column(Float, default=0.0)
    source_ip = Column(String(64), default="0.0.0.0")
    target_asset = Column(String(128), default="localhost")
    source_country = Column(String(64), default="Unknown")
    source_lat = Column(Float, default=0.0)
    source_lon = Column(Float, default=0.0)
    mitre_tactic = Column(String(64), default="TA0001 - Initial Access")
    mitre_technique = Column(String(64), default="T1190")
    title = Column(String(256), nullable=False)
    description = Column(Text, nullable=False)
    raw_payload = Column(Text, default="{}")
    status = Column(String(32), default="open")  # open | investigating | contained | resolved
    assigned_agent = Column(String(64), default="Sentinel Agent")


class BlockedIP(Base):
    __tablename__ = "blocked_ips"

    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(String(64), unique=True, nullable=False, index=True)
    reason = Column(String(256), nullable=False)
    risk_score = Column(Float, default=0.9)
    blocked_by = Column(String(64), default="Defender Agent")
    policy_action = Column(String(64), default="DROP_ALL_INGRESS")
    active = Column(Boolean, default=True)
    blocked_at = Column(DateTime(timezone=True), default=utcnow)


class QuarantinedFile(Base):
    __tablename__ = "quarantined_files"

    id = Column(Integer, primary_key=True, index=True)
    original_path = Column(String(512), nullable=False)
    quarantine_path = Column(String(512), nullable=False)
    sha256_hash = Column(String(128), nullable=False)
    entropy = Column(Float, default=0.0)
    reason = Column(String(256), nullable=False)
    status = Column(String(32), default="quarantined")  # quarantined | restored | deleted
    quarantined_by = Column(String(64), default="Defender Agent")
    quarantined_at = Column(DateTime(timezone=True), default=utcnow)


class FileIntegrityBaseline(Base):
    __tablename__ = "fim_baselines"

    id = Column(Integer, primary_key=True, index=True)
    file_path = Column(String(512), unique=True, nullable=False, index=True)
    sha256_hash = Column(String(128), nullable=False)
    size_bytes = Column(Integer, default=0)
    entropy = Column(Float, default=0.0)
    status = Column(String(32), default="verified")  # verified | modified | missing | suspicious
    last_checked = Column(DateTime(timezone=True), default=utcnow)


class HoneypotLog(Base):
    __tablename__ = "honeypot_logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), default=utcnow)
    service = Column(String(64), nullable=False)  # SSH-Decoy | HTTP-Admin-Trap | SMB-Bait
    attacker_ip = Column(String(64), nullable=False)
    attacker_port = Column(Integer, default=0)
    username_tried = Column(String(128), default="")
    payload_preview = Column(Text, default="")
    threat_level = Column(String(16), default="high")


class ForensicsTimeline(Base):
    __tablename__ = "forensics_timeline"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(String(64), index=True, nullable=False)
    timestamp = Column(DateTime(timezone=True), default=utcnow)
    actor = Column(String(64), nullable=False)
    phase = Column(String(64), nullable=False)  # Detection | Hunting | Investigation | Containment | Reporting
    action = Column(String(256), nullable=False)
    evidence_hash = Column(String(128), nullable=False)
    details = Column(Text, default="")


class IncidentReport(Base):
    __tablename__ = "incident_reports"

    id = Column(Integer, primary_key=True, index=True)
    report_uid = Column(String(64), unique=True, index=True, nullable=False)
    incident_id = Column(String(64), nullable=False)
    title = Column(String(256), nullable=False)
    severity = Column(String(16), nullable=False)
    executive_summary = Column(Text, nullable=False)
    markdown_content = Column(Text, nullable=False)
    generated_by = Column(String(64), default="Reporter Agent")
    created_at = Column(DateTime(timezone=True), default=utcnow)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    Base.metadata.create_all(bind=engine)
