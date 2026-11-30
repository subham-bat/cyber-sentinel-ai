import enum
import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Enum, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


class Severity(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IncidentStatus(str, enum.Enum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    CLOSED = "closed"


class Network(Base):
    __tablename__ = "networks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(120), unique=True)
    cidr: Mapped[str] = mapped_column(String(43))
    environment: Mapped[str] = mapped_column(String(40), default="office")
    status: Mapped[str] = mapped_column(String(20), default="healthy")
    learning_started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    baseline_locked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    devices: Mapped[list["Device"]] = relationship(back_populates="network")


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    network_id: Mapped[str] = mapped_column(ForeignKey("networks.id"))
    name: Mapped[str] = mapped_column(String(120))
    ip_address: Mapped[str] = mapped_column(String(45))
    mac_address: Mapped[str] = mapped_column(String(17), unique=True)
    device_type: Mapped[str] = mapped_column(String(60), default="unknown")
    status: Mapped[str] = mapped_column(String(20), default="active")
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    is_trusted: Mapped[bool] = mapped_column(Boolean, default=True)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))
    network: Mapped["Network"] = relationship(back_populates="devices")


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    network_id: Mapped[str | None] = mapped_column(ForeignKey("networks.id"), nullable=True)
    device_id: Mapped[str | None] = mapped_column(ForeignKey("devices.id"), nullable=True)
    title: Mapped[str] = mapped_column(String(180))
    description: Mapped[str] = mapped_column(Text)
    category: Mapped[str] = mapped_column(String(80))
    severity: Mapped[Severity] = mapped_column(Enum(Severity), default=Severity.MEDIUM)
    status: Mapped[IncidentStatus] = mapped_column(Enum(IncidentStatus), default=IncidentStatus.OPEN)
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    mitre_technique: Mapped[str | None] = mapped_column(String(20), nullable=True)
    evidence: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))


class DecoyAsset(Base):
    __tablename__ = "decoy_assets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    network_id: Mapped[str] = mapped_column(ForeignKey("networks.id"))
    name: Mapped[str] = mapped_column(String(120))
    asset_type: Mapped[str] = mapped_column(String(60))
    status: Mapped[str] = mapped_column(String(20), default="active")
    access_count: Mapped[int] = mapped_column(Integer, default=0)
    is_isolated: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))
    device_id: Mapped[str | None] = mapped_column(ForeignKey("devices.id"), nullable=True)
    location: Mapped[str | None] = mapped_column(String(400), nullable=True)
    token: Mapped[str | None] = mapped_column(String(40), nullable=True)
    last_accessed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_accessed_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    last_access_kind: Mapped[str | None] = mapped_column(String(20), nullable=True)


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    network_id: Mapped[str] = mapped_column(ForeignKey("networks.id"))
    device_id: Mapped[str | None] = mapped_column(ForeignKey("devices.id"), nullable=True)
    event_type: Mapped[str] = mapped_column(String(80))
    source_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    destination_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    bytes_transferred: Mapped[int] = mapped_column(Integer, default=0)
    failed: Mapped[bool] = mapped_column(Boolean, default=False)
    metadata_json: Mapped[str] = mapped_column(Text, default="{}")
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))


class MetricSample(Base):
    """One interval of a device's behaviour, as measured by the collector, plus what the Anomaly AI made of it."""

    __tablename__ = "metric_samples"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id"), index=True)
    network_id: Mapped[str | None] = mapped_column(ForeignKey("networks.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, index=True, default=lambda: datetime.now(timezone.utc))
    interval_seconds: Mapped[int] = mapped_column(Integer)
    bytes_sent_ps: Mapped[float] = mapped_column(Float)
    bytes_recv_ps: Mapped[float] = mapped_column(Float)
    packets_sent_ps: Mapped[float] = mapped_column(Float)
    packets_recv_ps: Mapped[float] = mapped_column(Float)
    connections: Mapped[int] = mapped_column(Integer)
    remote_ips: Mapped[int] = mapped_column(Integer)
    new_remote_ips: Mapped[int] = mapped_column(Integer)
    failed_logons: Mapped[int] = mapped_column(Integer)
    simulated: Mapped[bool] = mapped_column(Boolean, default=False)   # test samples never teach the model
    flagged: Mapped[bool] = mapped_column(Boolean, default=False)     # flagged samples never teach the model
    risk: Mapped[int | None] = mapped_column(Integer, nullable=True)
    if_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    reasons: Mapped[str] = mapped_column(Text, default="[]")


class NetworkFlow(Base):
    """A connection path between this host and a LAN peer on an administrative port (possible lateral movement)."""
    __tablename__ = "network_flows"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    network_id: Mapped[str] = mapped_column(ForeignKey("networks.id"), index=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id"), index=True)       # the machine that observed it
    peer_ip: Mapped[str] = mapped_column(String(45))
    peer_device_id: Mapped[str | None] = mapped_column(ForeignKey("devices.id"), nullable=True)
    direction: Mapped[str] = mapped_column(String(10))                                  # outbound | inbound
    port: Mapped[int] = mapped_column(Integer)
    service: Mapped[str] = mapped_column(String(40))
    process: Mapped[str | None] = mapped_column(String(120), nullable=True)
    account: Mapped[str | None] = mapped_column(String(120), nullable=True)
    status: Mapped[str] = mapped_column(String(12), default="baseline")                # baseline | new | trusted
    score: Mapped[int] = mapped_column(Integer, default=0)
    signals: Mapped[str] = mapped_column(Text, default="[]")
    hits: Mapped[int] = mapped_column(Integer, default=1)
    simulated: Mapped[bool] = mapped_column(Boolean, default=False)
    incident_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))


class ServiceRecord(Base):
    """A network service (open port) seen on a device, with the evidence used to judge it."""
    __tablename__ = "service_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    network_id: Mapped[str] = mapped_column(ForeignKey("networks.id"), index=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id"), index=True)
    port: Mapped[int] = mapped_column(Integer)
    service: Mapped[str] = mapped_column(String(40))
    source: Mapped[str] = mapped_column(String(10), default="probe")                   # listen | probe
    process: Mapped[str | None] = mapped_column(String(120), nullable=True)
    process_path: Mapped[str | None] = mapped_column(String(400), nullable=True)
    title: Mapped[str | None] = mapped_column(String(200), nullable=True)
    has_login_form: Mapped[bool] = mapped_column(Boolean, default=False)
    cert_problem: Mapped[str | None] = mapped_column(String(20), nullable=True)
    status: Mapped[str] = mapped_column(String(12), default="baseline")                # baseline | approved | unverified | suspicious
    score: Mapped[int] = mapped_column(Integer, default=0)
    signals: Mapped[str] = mapped_column(Text, default="[]")
    note: Mapped[str] = mapped_column(String(200), default="")
    simulated: Mapped[bool] = mapped_column(Boolean, default=False)
    incident_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))
