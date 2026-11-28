from datetime import datetime
from pydantic import BaseModel, Field


class NetworkCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    cidr: str = Field(max_length=43)
    environment: str = "office"


class NetworkOut(BaseModel):
    id: str
    name: str
    cidr: str
    environment: str
    status: str

    model_config = {"from_attributes": True}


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

    model_config = {"from_attributes": True}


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

    model_config = {"from_attributes": True}


class DecoyCreate(BaseModel):
    network_id: str
    name: str
    asset_type: str


class DecoyOut(BaseModel):
    id: str
    network_id: str
    name: str
    asset_type: str
    status: str
    access_count: int
    is_isolated: bool

    model_config = {"from_attributes": True}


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
