import ipaddress
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, Field, field_validator


class NetworkCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    cidr: str = Field(max_length=43)
    environment: str = "office"

    @field_validator("cidr")
    @classmethod
    def valid_cidr(cls, value: str) -> str:
        try:
            return str(ipaddress.ip_network(value.strip(), strict=False))
        except ValueError as exc:
            raise ValueError("cidr must be a valid network such as 192.168.1.0/24") from exc


class NetworkOut(BaseModel):
    id: str
    name: str
    cidr: str
    environment: str
    status: str

    model_config = {"from_attributes": True}


class NetworkSummary(BaseModel):
    id: str
    name: str
    cidr: str
    environment: str
    status: str  # healthy | warning | critical, computed from active incidents
    device_count: int
    online_devices: int
    untrusted_devices: int
    active_incidents: int
    max_risk: int
    last_seen: datetime | None


class DeviceOut(BaseModel):
    id: str
    network_id: str
    name: str
    ip_address: str
    mac_address: str
    device_type: str
    status: str
    risk_score: int
    is_trusted: bool
    last_seen: datetime
    online: bool = False

    model_config = {"from_attributes": True}


class DeviceUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    device_type: str | None = Field(default=None, min_length=1, max_length=60)
    is_trusted: bool | None = None


class HeartbeatItem(BaseModel):
    mac_address: str
    ip_address: str | None = None


class HeartbeatRequest(BaseModel):
    devices: list[HeartbeatItem] = Field(max_length=500)


class IncidentOut(BaseModel):
    id: str
    title: str
    description: str
    category: str
    severity: str
    status: str
    risk_score: int
    mitre_technique: str | None
    created_at: datetime
    network_id: str | None = None
    network_name: str | None = None
    device_id: str | None = None
    device_name: str | None = None
    device_ip: str | None = None
    device_status: str | None = None
    factors: list[str] = Field(default_factory=list)
    evidence: dict = Field(default_factory=dict)


class IncidentStatusUpdate(BaseModel):
    status: Literal["open", "investigating", "contained", "closed"]


class DecoyCreate(BaseModel):
    network_id: str
    name: str = Field(min_length=1, max_length=120)
    asset_type: str = Field(min_length=1, max_length=60)
    location: str | None = Field(default=None, max_length=400)
    device_id: str | None = None
    token: str | None = Field(default=None, max_length=40)


class DecoyOut(BaseModel):
    id: str
    network_id: str
    network_name: str | None = None
    device_id: str | None = None
    device_name: str | None = None
    name: str
    asset_type: str
    status: str
    access_count: int
    is_isolated: bool
    location: str | None = None
    last_accessed_at: datetime | None = None
    last_accessed_by: str | None = None
    last_access_kind: str | None = None
    created_at: datetime


class DecoyAccess(BaseModel):
    kind: Literal["read", "modified", "deleted"] = "read"
    process: str | None = Field(default=None, max_length=260)
    user: str | None = Field(default=None, max_length=200)
    count: int = Field(default=1, ge=1, le=100000)
    device_id: str | None = None
    source_ip: str | None = Field(default=None, max_length=45)
    simulated: bool = False


class LoginRequest(BaseModel):
    username: str
    password: str


class DeviceCreate(BaseModel):
    network_id: str
    name: str = Field(min_length=1, max_length=120)
    ip_address: str = Field(max_length=45)
    mac_address: str = Field(min_length=11, max_length=17)
    device_type: str = "unknown"
    is_trusted: bool = True


class EventCreate(BaseModel):
    network_id: str
    device_id: str | None = None
    event_type: str
    source_ip: str | None = None
    destination_ip: str | None = None
    bytes_transferred: int = Field(default=0, ge=0)
    failed: bool = False
    metadata_json: dict = Field(default_factory=dict)


Rate = Annotated[float, Field(ge=0, le=1e12)]
Count = Annotated[int, Field(ge=0, le=10_000_000)]


class MetricIn(BaseModel):
    device_id: str
    network_id: str | None = None
    interval_seconds: int = Field(ge=1, le=3600)
    bytes_sent_ps: Rate
    bytes_recv_ps: Rate
    packets_sent_ps: Rate
    packets_recv_ps: Rate
    connections: Count
    remote_ips: Count
    new_remote_ips: Count
    failed_logons: Count
    simulated: bool = False


class FlowIn(BaseModel):
    direction: Literal["outbound", "inbound"]
    peer_ip: str = Field(max_length=45)
    port: int = Field(ge=1, le=65535)
    process: str | None = Field(default=None, max_length=120)
    account: str | None = Field(default=None, max_length=120)

    @field_validator("peer_ip")
    @classmethod
    def valid_ip(cls, value: str) -> str:
        try:
            return str(ipaddress.ip_address(value.strip()))
        except ValueError as exc:
            raise ValueError("peer_ip must be an IP address") from exc


class FlowBatch(BaseModel):
    device_id: str
    simulated: bool = False
    flows: list[FlowIn] = Field(max_length=200)


class ServiceIn(BaseModel):
    port: int = Field(ge=1, le=65535)
    source: Literal["listen", "probe"] = "probe"
    process: str | None = Field(default=None, max_length=120)
    process_path: str | None = Field(default=None, max_length=400)
    title: str | None = Field(default=None, max_length=200)
    has_login_form: bool = False
    cert_problem: Literal["self_signed", "expired", "untrusted_issuer"] | None = None


class ServiceBatch(BaseModel):
    device_id: str
    simulated: bool = False
    services: list[ServiceIn] = Field(max_length=100)
