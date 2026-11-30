import json
import secrets
from collections import Counter
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from .config import settings
from .database import Base, engine, get_db
from .decoy_logic import GROUP_WINDOW_MINUTES, KINDS, incident_title, merge_evidence, new_incident_fields
from .migrate import ensure_columns
from .anomaly import router as anomaly_router
from .netwatch import router as netwatch_router
from .models import DecoyAsset, Device, Incident, IncidentStatus, Network, SecurityEvent, Severity
from .risk import classify_risk, score_event
from .schemas import (
    DecoyAccess, DecoyCreate, DecoyOut, DeviceCreate, DeviceOut, DeviceUpdate, EventCreate,
    HeartbeatRequest, IncidentOut, IncidentStatusUpdate, LoginRequest, NetworkCreate, NetworkOut, NetworkSummary,
)
from .security import create_access_token, require_user
from .seed import seed_demo

@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    for column in ensure_columns(engine, Base.metadata):
        print(f"migration: added column {column}", flush=True)
    if settings.demo_seed:
        db = next(get_db())
        try:
            seed_demo(db)
        finally:
            db.close()
    yield


app = FastAPI(title=settings.app_name, version="1.0.0", lifespan=lifespan)
app.include_router(anomaly_router)
app.include_router(netwatch_router)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

ACTIVE_STATUSES = [IncidentStatus.OPEN, IncidentStatus.INVESTIGATING]


def utcnow() -> datetime:
    """Naive UTC, matching how timestamps come back from the database."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def is_online(last_seen: datetime | None) -> bool:
    if last_seen is None:
        return False
    if last_seen.tzinfo is not None:
        last_seen = last_seen.astimezone(timezone.utc).replace(tzinfo=None)
    return (utcnow() - last_seen).total_seconds() <= settings.device_online_seconds


def device_out(device: Device) -> DeviceOut:
    out = DeviceOut.model_validate(device)
    out.online = is_online(device.last_seen)
    return out


def normalize_mac(mac: str) -> str:
    return mac.strip().lower().replace("-", ":")


@app.get("/api/health")
def health():
    return {"status": "healthy", "service": "cyber-sentinel-api"}


@app.post("/api/auth/login")
def login(payload: LoginRequest):
    # Credentials are always verified (constant-time), in every environment.
    ok_user = secrets.compare_digest(payload.username.encode(), settings.admin_username.encode())
    ok_pass = secrets.compare_digest(payload.password.encode(), settings.admin_password.encode())
    if not (ok_user and ok_pass):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return {"access_token": create_access_token(payload.username), "token_type": "bearer"}


@app.get("/api/dashboard")
def dashboard(db: Session = Depends(get_db), _user: str = Depends(require_user)):
    networks = db.query(Network).count()
    devices = db.query(Device).count()
    active_incidents = db.query(Incident).filter(Incident.status.in_(ACTIVE_STATUSES)).count()
    decoys = db.query(DecoyAsset).count()
    severities = Counter(row[0].value for row in db.query(Incident.severity).all())
    active_scores = [row[0] for row in db.query(Incident.risk_score).filter(Incident.status.in_(ACTIVE_STATUSES)).all()]
    since = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=24)
    events_24h = db.query(SecurityEvent).filter(SecurityEvent.created_at >= since).count()
    global_risk = max(active_scores) if active_scores else 0
    return {
        "global_risk": global_risk,
        "global_risk_label": classify_risk(global_risk).upper() if active_scores else "NO ACTIVE THREATS",
        "events_24h": events_24h,
        "totals": {
            "networks": networks,
            "devices": devices,
            "active_incidents": active_incidents,
            "decoys": decoys,
        },
        "risk_distribution": {
            "critical": severities["critical"],
            "high": severities["high"],
            "medium": severities["medium"],
            "low": severities["low"],
        },
        "recent_incidents": [
            {
                "id": incident.id,
                "title": incident.title,
                "category": incident.category,
                "severity": incident.severity.value,
                "risk_score": incident.risk_score,
                "created_at": incident.created_at.isoformat(),
            }
            for incident in db.query(Incident).order_by(Incident.created_at.desc()).limit(6)
        ],
    }


@app.get("/api/networks", response_model=list[NetworkOut])
def list_networks(db: Session = Depends(get_db), _user: str = Depends(require_user)):
    return db.query(Network).all()


@app.get("/api/networks/summary", response_model=list[NetworkSummary])
def network_summary(db: Session = Depends(get_db), _user: str = Depends(require_user)):
    """One row per network with live device and incident counts."""
    devices_by_net: dict[str, list[Device]] = {}
    for device in db.query(Device).all():
        devices_by_net.setdefault(device.network_id, []).append(device)
    incidents_by_net: dict[str, list[int]] = {}
    for net_id, score in db.query(Incident.network_id, Incident.risk_score).filter(Incident.status.in_(ACTIVE_STATUSES)):
        if net_id:
            incidents_by_net.setdefault(net_id, []).append(score)

    rows = []
    for network in db.query(Network).order_by(Network.name).all():
        devices = devices_by_net.get(network.id, [])
        scores = incidents_by_net.get(network.id, [])
        max_risk = max(scores) if scores else 0
        rows.append(NetworkSummary(
            id=network.id, name=network.name, cidr=network.cidr, environment=network.environment,
            status="critical" if max_risk >= 65 else "warning" if scores else "healthy",
            device_count=len(devices),
            online_devices=sum(1 for d in devices if is_online(d.last_seen)),
            untrusted_devices=sum(1 for d in devices if not d.is_trusted),
            active_incidents=len(scores),
            max_risk=max_risk,
            last_seen=max((d.last_seen for d in devices), default=None),
        ))
    return rows


@app.post("/api/networks", response_model=NetworkOut, status_code=201)
def create_network(payload: NetworkCreate, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    if db.query(Network).filter(Network.name == payload.name).first():
        raise HTTPException(status_code=409, detail="A network with that name already exists")
    network = Network(**payload.model_dump())
    db.add(network)
    db.commit()
    db.refresh(network)
    return network


@app.get("/api/devices", response_model=list[DeviceOut])
def list_devices(network_id: str | None = Query(default=None), db: Session = Depends(get_db), _user: str = Depends(require_user)):
    query = db.query(Device)
    if network_id:
        query = query.filter(Device.network_id == network_id)
    return [device_out(d) for d in query.order_by(Device.risk_score.desc(), Device.name).all()]


@app.post("/api/devices", response_model=DeviceOut)
def register_device(payload: DeviceCreate, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    """Create or update a device, keyed by MAC address (used by sensors/collectors)."""
    if not db.get(Network, payload.network_id):
        raise HTTPException(status_code=404, detail="Network not found")
    mac = normalize_mac(payload.mac_address)
    device = db.query(Device).filter(Device.mac_address == mac).first()
    if device:
        device.ip_address = payload.ip_address
        device.name = payload.name
        device.last_seen = utcnow()
    else:
        device = Device(**payload.model_dump(exclude={"mac_address"}), mac_address=mac, risk_score=0, last_seen=utcnow())
        db.add(device)
    db.commit()
    db.refresh(device)
    return device_out(device)


@app.post("/api/devices/heartbeat")
def device_heartbeat(payload: HeartbeatRequest, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    """Refresh last_seen (and IP) for devices a sensor can still see. Unknown MACs are ignored."""
    updated = 0
    now = utcnow()
    for item in payload.devices:
        device = db.query(Device).filter(Device.mac_address == normalize_mac(item.mac_address)).first()
        if device:
            device.last_seen = now
            if item.ip_address:
                device.ip_address = item.ip_address
            updated += 1
    db.commit()
    return {"updated": updated}


@app.patch("/api/devices/{device_id}", response_model=DeviceOut)
def update_device(device_id: str, payload: DeviceUpdate, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    device = db.get(Device, device_id)
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    for field, value in payload.model_dump(exclude_unset=True).items():
        if value is not None:
            setattr(device, field, value)
    db.commit()
    db.refresh(device)
    return device_out(device)


@app.get("/api/events/trend")
def event_trend(hours: int = Query(default=24, ge=1, le=168), db: Session = Depends(get_db), _user: str = Depends(require_user)):
    """Hourly event counts for the last N hours, computed from stored security events."""
    end = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0, tzinfo=None)
    start = end - timedelta(hours=hours - 1)
    buckets = {start + timedelta(hours=i): {"events": 0, "threats": 0} for i in range(hours)}
    rows = db.query(SecurityEvent.created_at, SecurityEvent.risk_score).filter(SecurityEvent.created_at >= start).all()
    for created_at, score in rows:
        if created_at.tzinfo is not None:
            created_at = created_at.astimezone(timezone.utc).replace(tzinfo=None)
        key = created_at.replace(minute=0, second=0, microsecond=0)
        if key in buckets:
            buckets[key]["events"] += 1
            if score >= 40:
                buckets[key]["threats"] += 1
    return [{"hour": hour.isoformat() + "Z", **counts} for hour, counts in buckets.items()]


@app.post("/api/events")
def ingest_event(payload: EventCreate, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    if not db.get(Network, payload.network_id):
        raise HTTPException(status_code=404, detail="Network not found")
    score, factors = score_event(
        payload.event_type,
        bytes_transferred=payload.bytes_transferred,
        failed=payload.failed,
        metadata=payload.metadata_json,
    )
    event = SecurityEvent(
        **payload.model_dump(exclude={"metadata_json"}),
        metadata_json=json.dumps(payload.metadata_json),
        risk_score=score,
    )
    db.add(event)
    if payload.device_id:
        device = db.get(Device, payload.device_id)
        if device:
            device.risk_score = min(max(device.risk_score, score), 100)
            if score >= 65:
                device.status = "suspicious"
    if score >= 40:
        incident = Incident(
            network_id=payload.network_id,
            device_id=payload.device_id,
            title=f"{payload.event_type.replace('_', ' ').title()} detected",
            description="; ".join(factors) or "Suspicious security event detected.",
            category="Behavioral Detection",
            severity=classify_risk(score),
            risk_score=score,
            evidence=json.dumps(payload.metadata_json),
        )
        db.add(incident)
    db.commit()
    db.refresh(event)
    return {"id": event.id, "risk_score": score, "severity": classify_risk(score), "factors": factors}


def incident_out(incident: Incident, network: Network | None, device: Device | None) -> IncidentOut:
    try:
        evidence = json.loads(incident.evidence or "{}")
    except ValueError:
        evidence = {}
    return IncidentOut(
        id=incident.id, title=incident.title, description=incident.description, category=incident.category,
        severity=incident.severity.value, status=incident.status.value, risk_score=incident.risk_score,
        mitre_technique=incident.mitre_technique, created_at=incident.created_at,
        network_id=incident.network_id, network_name=network.name if network else None,
        device_id=incident.device_id, device_name=device.name if device else None,
        device_ip=device.ip_address if device else None, device_status=device.status if device else None,
        factors=[f.strip() for f in incident.description.split(";") if f.strip()],
        evidence=evidence if isinstance(evidence, dict) else {"value": evidence},
    )


@app.get("/api/incidents", response_model=list[IncidentOut])
def list_incidents(db: Session = Depends(get_db), _user: str = Depends(require_user)):
    networks = {n.id: n for n in db.query(Network).all()}
    devices = {d.id: d for d in db.query(Device).all()}
    return [
        incident_out(i, networks.get(i.network_id), devices.get(i.device_id))
        for i in db.query(Incident).order_by(Incident.created_at.desc()).all()
    ]


def apply_incident_status(db: Session, incident: Incident, new_status: IncidentStatus) -> None:
    """Change an incident's status and keep its device's quarantine state consistent."""
    incident.status = new_status
    device = db.get(Device, incident.device_id) if incident.device_id else None
    if not device:
        return
    if new_status == IncidentStatus.CONTAINED:
        device.status = "quarantined"
    elif device.status == "quarantined":
        # Release only if no other incident still holds this device in containment.
        still_held = db.query(Incident).filter(
            Incident.device_id == device.id, Incident.id != incident.id,
            Incident.status == IncidentStatus.CONTAINED,
        ).count()
        if not still_held:
            device.status = "active"


@app.post("/api/incidents/{incident_id}/status", response_model=IncidentOut)
def set_incident_status(incident_id: str, payload: IncidentStatusUpdate, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    apply_incident_status(db, incident, IncidentStatus(payload.status))
    db.commit()
    db.refresh(incident)
    return incident_out(incident, db.get(Network, incident.network_id) if incident.network_id else None,
                        db.get(Device, incident.device_id) if incident.device_id else None)


@app.post("/api/incidents/{incident_id}/contain")
def contain_incident(incident_id: str, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    apply_incident_status(db, incident, IncidentStatus.CONTAINED)
    db.commit()
    return {"id": incident.id, "status": incident.status.value, "action": "containment approved"}


def decoy_out(decoy: DecoyAsset, network: Network | None, device: Device | None) -> DecoyOut:
    return DecoyOut(
        id=decoy.id, network_id=decoy.network_id, network_name=network.name if network else None,
        device_id=decoy.device_id, device_name=device.name if device else None,
        name=decoy.name, asset_type=decoy.asset_type, status=decoy.status, access_count=decoy.access_count,
        is_isolated=decoy.is_isolated, location=decoy.location, last_accessed_at=decoy.last_accessed_at,
        last_accessed_by=decoy.last_accessed_by, last_access_kind=decoy.last_access_kind, created_at=decoy.created_at,
    )


def decoy_response(db: Session, decoy: DecoyAsset) -> DecoyOut:
    return decoy_out(decoy, db.get(Network, decoy.network_id), db.get(Device, decoy.device_id) if decoy.device_id else None)


@app.get("/api/decoys", response_model=list[DecoyOut])
def list_decoys(db: Session = Depends(get_db), _user: str = Depends(require_user)):
    networks = {n.id: n for n in db.query(Network).all()}
    devices = {d.id: d for d in db.query(Device).all()}
    return [decoy_out(d, networks.get(d.network_id), devices.get(d.device_id))
            for d in db.query(DecoyAsset).order_by(DecoyAsset.created_at.desc()).all()]


@app.post("/api/decoys", response_model=DecoyOut, status_code=201)
def create_decoy(payload: DecoyCreate, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    if not db.get(Network, payload.network_id):
        raise HTTPException(status_code=404, detail="Network not found")
    if payload.device_id and not db.get(Device, payload.device_id):
        raise HTTPException(status_code=404, detail="Device not found")
    # Idempotent: file decoys per network + location (collector restarts), manual decoys per network + name.
    if payload.location:
        existing = db.query(DecoyAsset).filter(
            DecoyAsset.network_id == payload.network_id, DecoyAsset.location == payload.location).first()
    else:
        existing = db.query(DecoyAsset).filter(
            DecoyAsset.network_id == payload.network_id, DecoyAsset.name == payload.name,
            DecoyAsset.location.is_(None)).first()
    if existing:
        for field, value in payload.model_dump().items():
            if value is not None:
                setattr(existing, field, value)
        decoy = existing
    else:
        decoy = DecoyAsset(**payload.model_dump())
        db.add(decoy)
    db.commit()
    db.refresh(decoy)
    return decoy_response(db, decoy)


@app.post("/api/decoys/{decoy_id}/access")
def record_decoy_access(decoy_id: str, payload: DecoyAccess | None = None, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    """A decoy was opened, modified or deleted. Repeat hits within a short window extend one incident."""
    payload = payload or DecoyAccess()
    decoy = db.get(DecoyAsset, decoy_id)
    if not decoy:
        raise HTTPException(status_code=404, detail="Decoy not found")
    device = db.get(Device, payload.device_id or decoy.device_id) if (payload.device_id or decoy.device_id) else None
    meta = KINDS[payload.kind]
    now = utcnow()
    now_iso = now.isoformat() + "Z"
    who = " / ".join(x for x in (payload.process, payload.user) if x) or None

    decoy.access_count += payload.count
    decoy.status = meta["status"]
    decoy.last_accessed_at = now
    decoy.last_access_kind = payload.kind
    decoy.last_accessed_by = who

    db.add(SecurityEvent(
        network_id=decoy.network_id, device_id=device.id if device else None, event_type="decoy_access",
        source_ip=payload.source_ip, metadata_json=json.dumps({
            "decoy_asset": decoy.name, "kind": payload.kind, "process": payload.process, "user": payload.user,
            "count": payload.count, "simulated": payload.simulated}),
        risk_score=meta["score"],
    ))
    if device:
        device.risk_score = max(device.risk_score, meta["score"])
        if device.status != "quarantined":
            device.status = "suspicious"

    title = incident_title(payload.kind, decoy.name)
    window_start = now - timedelta(minutes=GROUP_WINDOW_MINUTES)
    is_simulated = Incident.evidence.contains('"simulated": true')
    open_incident = db.query(Incident).filter(
        Incident.status.in_(ACTIVE_STATUSES), Incident.title == title, Incident.created_at >= window_start,
        Incident.evidence.contains(f'"decoy_id": "{decoy.id}"'),
        is_simulated if payload.simulated else ~is_simulated,  # a test never mixes into a real incident
    ).order_by(Incident.created_at.desc()).first()

    if open_incident:
        merged = merge_evidence(json.loads(open_incident.evidence or "{}"), count=payload.count,
                                process=payload.process, user=payload.user, now_iso=now_iso)
        open_incident.evidence = json.dumps(merged)
        open_incident.risk_score = max(open_incident.risk_score, meta["score"])
        incident = open_incident
    else:
        fields = new_incident_fields(
            decoy_id=decoy.id, decoy_name=decoy.name, location=decoy.location, kind=payload.kind,
            process=payload.process, user=payload.user, count=payload.count, simulated=payload.simulated, now_iso=now_iso)
        incident = Incident(
            network_id=decoy.network_id, device_id=device.id if device else None, title=fields["title"],
            description=fields["description"], category="Deception", severity=classify_risk(fields["score"]),
            risk_score=fields["score"], mitre_technique=fields["technique"], evidence=json.dumps(fields["evidence"]),
        )
        db.add(incident)
    db.commit()
    return {"access_count": decoy.access_count, "alert": classify_risk(meta["score"]),
            "incident_id": incident.id, "grouped": open_incident is not None}


@app.post("/api/decoys/{decoy_id}/rearm", response_model=DecoyOut)
def rearm_decoy(decoy_id: str, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    decoy = db.get(DecoyAsset, decoy_id)
    if not decoy:
        raise HTTPException(status_code=404, detail="Decoy not found")
    decoy.status = "active"
    db.commit()
    db.refresh(decoy)
    return decoy_response(db, decoy)


@app.delete("/api/decoys/{decoy_id}", status_code=204)
def delete_decoy(decoy_id: str, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    """Remove a manual decoy record. File decoys belong to the collector; their incidents are always kept."""
    decoy = db.get(DecoyAsset, decoy_id)
    if not decoy:
        raise HTTPException(status_code=404, detail="Decoy not found")
    if decoy.location:
        raise HTTPException(status_code=409, detail="File decoys are managed by the collector and cannot be removed here")
    db.delete(decoy)
    db.commit()
