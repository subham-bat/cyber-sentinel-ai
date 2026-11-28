import json
from collections import Counter
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from .config import settings
from .database import Base, engine, get_db
from .models import DecoyAsset, Device, Incident, IncidentStatus, Network, SecurityEvent, Severity
from .risk import classify_risk, score_event
from .schemas import DecoyCreate, DecoyOut, DeviceOut, EventCreate, IncidentOut, NetworkCreate, NetworkOut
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
def login(username: str = "admin", password: str = "change-me"):
    if settings.environment == "production" and (
        username != settings.admin_username or password != settings.admin_password
    ):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return {"access_token": create_access_token(username), "token_type": "bearer"}


@app.get("/api/dashboard")
def dashboard(db: Session = Depends(get_db), _user: str = Depends(require_user)):
    networks = db.query(Network).count()
    devices = db.query(Device).count()
    active_incidents = db.query(Incident).filter(Incident.status != IncidentStatus.CLOSED).count()
    decoys = db.query(DecoyAsset).count()
    severities = Counter(row[0].value for row in db.query(Incident.severity).all())
    return {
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
