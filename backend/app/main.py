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
from .models import DecoyAsset, Device, Incident, IncidentStatus, Network, SecurityEvent, Severity
from .risk import classify_risk, score_event
from .schemas import (
    DecoyCreate, DecoyOut, DeviceCreate, DeviceOut, EventCreate, IncidentOut,
    LoginRequest, NetworkCreate, NetworkOut,
)
from .security import create_access_token, require_user
from .seed import seed_demo

@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    if settings.demo_seed:
        db = next(get_db())
        try:
            seed_demo(db)
        finally:
            db.close()
    yield


app = FastAPI(title=settings.app_name, version="1.0.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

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
    active_incidents = db.query(Incident).filter(Incident.status.in_([IncidentStatus.OPEN, IncidentStatus.INVESTIGATING])).count()
    decoys = db.query(DecoyAsset).count()
    severities = Counter(row[0].value for row in db.query(Incident.severity).all())
    active_scores = [row[0] for row in db.query(Incident.risk_score).filter(Incident.status.in_([IncidentStatus.OPEN, IncidentStatus.INVESTIGATING])).all()]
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


@app.post("/api/networks", response_model=NetworkOut, status_code=201)
def create_network(payload: NetworkCreate, db: Session = Depends(get_db), _user: str = Depends(require_user)):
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
    return query.order_by(Device.risk_score.desc()).all()


@app.post("/api/devices", response_model=DeviceOut)
def register_device(payload: DeviceCreate, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    """Create or update a device, keyed by MAC address (used by sensors/collectors)."""
    if not db.get(Network, payload.network_id):
        raise HTTPException(status_code=404, detail="Network not found")
    mac = payload.mac_address.lower()
    device = db.query(Device).filter(Device.mac_address == mac).first()
    if device:
        device.ip_address = payload.ip_address
        device.name = payload.name
        device.last_seen = datetime.now(timezone.utc)
    else:
        device = Device(**payload.model_dump(exclude={"mac_address"}), mac_address=mac, risk_score=0)
        db.add(device)
    db.commit()
    db.refresh(device)
    return device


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


@app.get("/api/incidents", response_model=list[IncidentOut])
def list_incidents(db: Session = Depends(get_db), _user: str = Depends(require_user)):
    return db.query(Incident).order_by(Incident.created_at.desc()).all()


@app.post("/api/incidents/{incident_id}/contain")
def contain_incident(incident_id: str, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    incident.status = IncidentStatus.CONTAINED
    if incident.device_id:
        device = db.get(Device, incident.device_id)
        if device:
            device.status = "quarantined"
    db.commit()
    return {"id": incident.id, "status": incident.status.value, "action": "containment approved"}


@app.get("/api/decoys", response_model=list[DecoyOut])
def list_decoys(db: Session = Depends(get_db), _user: str = Depends(require_user)):
    return db.query(DecoyAsset).all()


@app.post("/api/decoys", response_model=DecoyOut, status_code=201)
def create_decoy(payload: DecoyCreate, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    if not db.get(Network, payload.network_id):
        raise HTTPException(status_code=404, detail="Network not found")
    decoy = DecoyAsset(**payload.model_dump())
    db.add(decoy)
    db.commit()
    db.refresh(decoy)
    return decoy


@app.post("/api/decoys/{decoy_id}/access")
def record_decoy_access(decoy_id: str, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    decoy = db.get(DecoyAsset, decoy_id)
    if not decoy:
        raise HTTPException(status_code=404, detail="Decoy not found")
    decoy.access_count += 1
    event = SecurityEvent(
        network_id=decoy.network_id,
        event_type="decoy_access",
        metadata_json=json.dumps({"decoy_asset": decoy.name}),
        risk_score=35,
    )
    db.add(event)
    db.add(Incident(
        network_id=decoy.network_id,
        title=f"Decoy asset accessed: {decoy.name}",
        description="An unauthorized process or identity accessed an isolated synthetic asset.",
        category="Deception",
        severity=Severity.CRITICAL,
        risk_score=92,
        mitre_technique="T1555",
        evidence=json.dumps({"asset": decoy.name}),
    ))
    db.commit()
    return {"access_count": decoy.access_count, "alert": "critical"}
