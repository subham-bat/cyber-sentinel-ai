"""Lateral-movement paths, rogue-infrastructure (services) findings and the network learning window."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from . import lateral_logic as lat
from . import rogue_logic as rogue
from .config import settings
from .database import get_db
from .learning_logic import learning_status
from .models import Device, Incident, IncidentStatus, Network, NetworkFlow, SecurityEvent, ServiceRecord
from .risk import classify_risk
from .schemas import FlowBatch, ServiceBatch
from .security import require_user

router = APIRouter(prefix="/api")
ACTIVE = [IncidentStatus.OPEN, IncidentStatus.INVESTIGATING]
SERIOUS = ("high", "critical")


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def iso(value: datetime | None) -> str | None:
    return value.isoformat() + "Z" if value else None


def advance_learning(network: Network, now: datetime, simulated: bool) -> bool:
    """Start the network's learning window on its first real observation and lock it when it ends."""
    if simulated:
        return False  # tests are always judged as if learning were over
    state = learning_status(network.learning_started_at, network.baseline_locked_at, now, settings.netwatch_learn_minutes)
    if network.learning_started_at is None:
        network.learning_started_at = now
    if not state["learning"] and network.baseline_locked_at is None:
        network.baseline_locked_at = state["ends_at"]
    return state["learning"]


def is_flagged(db: Session, device: Device | None) -> bool:
    if device is None:
        return False
    if device.status in ("suspicious", "quarantined"):
        return True
    return db.query(Incident).filter(Incident.device_id == device.id, Incident.status.in_(ACTIVE),
                                     Incident.risk_score >= 65).count() > 0


def find_open_incident(db: Session, title: str, device_id: str, now: datetime, simulated: bool, window: int | None) -> Incident | None:
    is_sim = Incident.evidence.contains('"simulated": true')
    query = db.query(Incident).filter(
        Incident.status.in_(ACTIVE), Incident.title == title,
        Incident.evidence.contains(f'"device_id": "{device_id}"'), is_sim if simulated else ~is_sim)
    if window:
        query = query.filter(Incident.created_at >= now - timedelta(minutes=window))
    return query.order_by(Incident.created_at.desc()).first()


def mark_device(device: Device | None, score: int, simulated: bool) -> None:
    if device is None or simulated:
        return
    device.risk_score = max(device.risk_score, score)
    if score >= 65 and device.status != "quarantined":
        device.status = "suspicious"


def release_device(db: Session, incident: Incident) -> None:
    """After an analyst approves something, a device that was only 'suspicious' because of it goes back to normal."""
    device = db.get(Device, incident.device_id) if incident.device_id else None
    if device and device.status == "suspicious":
        others = db.query(Incident).filter(Incident.device_id == device.id, Incident.id != incident.id,
                                           Incident.status.in_(ACTIVE), Incident.risk_score >= 65).count()
        if not others:
            device.status = "active"


# ---------------------------------------------------------------- lateral movement

def peer_label(peer: Device | None, ip: str) -> str:
    return peer.name if peer else ip


def raise_flow_incident(db: Session, device: Device, peer: Device | None, flow: NetworkFlow, a: lat.FlowAssessment,
                        recent: list[NetworkFlow], now: datetime) -> Incident:
    inbound = flow.direction == "inbound"
    origin = peer_label(peer, flow.peer_ip) if inbound else device.name
    target = device.name if inbound else peer_label(peer, flow.peer_ip)
    title = lat.incident_title(flow.direction, origin, target, flow.service, a.sweep)
    now_iso = iso(now)
    entry = lat.flow_entry(peer_label(peer, flow.peer_ip), flow.port, flow.direction, a.score)
    existing = find_open_incident(db, title, device.id, now, flow.simulated, lat.GROUP_WINDOW_MINUTES)
    description = "; ".join(s["text"] for s in a.signals)
    if existing:
        existing.evidence = json.dumps(lat.merge_flows(json.loads(existing.evidence or "{}"), entry, flow.id, now_iso))
        if a.score >= existing.risk_score:
            existing.description = description
        existing.risk_score = max(existing.risk_score, a.score)
        existing.severity = classify_risk(existing.risk_score)
        incident = existing
    else:
        evidence = {"device_id": device.id, "kind": "lateral", "origin": origin, "flows": [], "flow_ids": [],
                    "devices_reached": 0, "first_seen": now_iso, "last_seen": now_iso}
        if flow.simulated:
            evidence["simulated"] = True
        if a.sweep:  # a sweep incident lists every recent path, not just the one that crossed the threshold
            for other in recent:
                other_peer = db.get(Device, other.peer_device_id) if other.peer_device_id else None
                evidence = lat.merge_flows(evidence, lat.flow_entry(peer_label(other_peer, other.peer_ip), other.port,
                                                                    other.direction, other.score), other.id, now_iso)
        evidence = lat.merge_flows(evidence, entry, flow.id, now_iso)
        if flow.simulated:
            description += "; Simulated test, not a real connection"
        incident = Incident(
            id=str(uuid.uuid4()), network_id=device.network_id, device_id=device.id, title=title, description=description,
            category="Lateral Movement", severity=classify_risk(a.score), risk_score=a.score, mitre_technique=a.technique,
            evidence=json.dumps(evidence))
        db.add(incident)
    flow.incident_id = incident.id
    originator = peer if inbound else device
    mark_device(originator, a.score, flow.simulated)
    db.add(SecurityEvent(
        network_id=device.network_id, device_id=device.id, event_type="lateral_connection",
        source_ip=flow.peer_ip if inbound else device.ip_address, destination_ip=device.ip_address if inbound else flow.peer_ip,
        metadata_json=json.dumps({"port": flow.port, "service": flow.service, "direction": flow.direction, "simulated": flow.simulated}),
        risk_score=a.score))
    return incident


@router.post("/flows")
def ingest_flows(payload: FlowBatch, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    device = db.get(Device, payload.device_id)
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    network = db.get(Network, device.network_id)
    now = utcnow()
    learning = advance_learning(network, now, payload.simulated)
    results = []
    for f in payload.flows:
        flow = db.query(NetworkFlow).filter(
            NetworkFlow.device_id == device.id, NetworkFlow.direction == f.direction, NetworkFlow.peer_ip == f.peer_ip,
            NetworkFlow.port == f.port, NetworkFlow.simulated.is_(payload.simulated)).first()
        if flow:
            flow.hits += 1
            flow.last_seen = now
            flow.process = f.process or flow.process
            flow.account = f.account or flow.account
            results.append({"peer_ip": f.peer_ip, "port": f.port, "status": flow.status, "score": flow.score, "incident_id": flow.incident_id})
            continue
        peer = db.query(Device).filter(Device.network_id == device.network_id, Device.ip_address == f.peer_ip,
                                       Device.id != device.id).order_by(Device.last_seen.desc()).first()
        flow = NetworkFlow(
            id=str(uuid.uuid4()), network_id=device.network_id, device_id=device.id, peer_ip=f.peer_ip,
            peer_device_id=peer.id if peer else None, direction=f.direction, port=f.port, service=lat.service_name(f.port),
            process=f.process, account=f.account, simulated=payload.simulated, first_seen=now, last_seen=now,
            status="baseline", score=0, signals="[]", hits=1)
        incident = None
        if learning:
            flow.status = "baseline"
        else:
            recent = db.query(NetworkFlow).filter(
                NetworkFlow.device_id == device.id, NetworkFlow.direction == f.direction, NetworkFlow.status == "new",
                NetworkFlow.simulated.is_(payload.simulated), NetworkFlow.peer_ip != f.peer_ip,
                NetworkFlow.first_seen >= now - timedelta(minutes=lat.FANOUT_WINDOW_MINUTES)).all()
            fanout = 1 + len({r.peer_ip for r in recent})
            inbound = f.direction == "inbound"
            a = lat.assess_flow(f.port, f.direction, peer_known=peer is not None, peer_flagged=is_flagged(db, peer),
                                origin_flagged=False if inbound else is_flagged(db, device), fanout=fanout, account=f.account)
            flow.status, flow.score, flow.signals = "new", a.score, json.dumps(a.signals)
            db.add(flow)
            if a.incident:
                incident = raise_flow_incident(db, device, peer, flow, a, recent, now)
        db.add(flow)
        db.flush()  # the session has autoflush off: later paths in this batch must see this one
        results.append({"peer_ip": f.peer_ip, "port": f.port, "status": flow.status, "score": flow.score,
                        "incident_id": incident.id if incident else None})
    db.commit()
    return {"learning": learning, "results": results}


def flow_out(flow: NetworkFlow, devices: dict[str, Device]) -> dict:
    device, peer = devices.get(flow.device_id), devices.get(flow.peer_device_id or "")
    return {
        "id": flow.id, "device_id": flow.device_id, "device_name": device.name if device else None,
        "device_ip": device.ip_address if device else None, "peer_ip": flow.peer_ip,
        "peer_name": peer.name if peer else None, "direction": flow.direction, "port": flow.port, "service": flow.service,
        "process": flow.process, "account": flow.account, "status": flow.status, "score": flow.score,
        "signals": json.loads(flow.signals or "[]"), "hits": flow.hits, "simulated": flow.simulated,
        "incident_id": flow.incident_id, "first_seen": iso(flow.first_seen), "last_seen": iso(flow.last_seen),
    }


@router.get("/lateral")
def list_flows(db: Session = Depends(get_db), _user: str = Depends(require_user)):
    devices = {d.id: d for d in db.query(Device).all()}
    rows = db.query(NetworkFlow).order_by(NetworkFlow.last_seen.desc()).limit(300).all()
    return [flow_out(r, devices) for r in rows]


def close_incident(db: Session, incident_id: str | None) -> None:
    incident = db.get(Incident, incident_id) if incident_id else None
    if incident and incident.status in ACTIVE:
        incident.status = IncidentStatus.CLOSED
        release_device(db, incident)


@router.post("/lateral/flows/{flow_id}/trust")
def trust_flow(flow_id: str, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    flow = db.get(NetworkFlow, flow_id)
    if not flow:
        raise HTTPException(status_code=404, detail="Path not found")
    flow.status = "trusted"
    db.flush()
    incident = db.get(Incident, flow.incident_id) if flow.incident_id else None
    if incident:
        ids = json.loads(incident.evidence or "{}").get("flow_ids", [])
        pending = db.query(NetworkFlow).filter(NetworkFlow.id.in_(ids), NetworkFlow.status == "new").count() if ids else 0
        if not pending:
            close_incident(db, incident.id)
    db.commit()
    return {"id": flow.id, "status": flow.status}


# ---------------------------------------------------------------- rogue infrastructure

def raise_service_incident(db: Session, device: Device, rec: ServiceRecord, a: rogue.ServiceAssessment, now: datetime) -> Incident:
    title = rogue.incident_title(device.name, rec.port)
    now_iso = iso(now)
    description = "; ".join(s["text"] for s in a.signals)
    evidence = {"device_id": device.id, "kind": "rogue_service", "service_id": rec.id, "port": rec.port, "service": rec.service,
                "process": rec.process, "page_title": rec.title, "signals": [s["text"] for s in a.signals],
                "first_seen": now_iso, "last_seen": now_iso}
    if rec.simulated:
        evidence["simulated"] = True
        description += "; Simulated test, not a real service"
    existing = find_open_incident(db, title, device.id, now, rec.simulated, None)
    if existing:
        old = json.loads(existing.evidence or "{}")
        evidence["first_seen"] = old.get("first_seen", now_iso)
        existing.evidence = json.dumps(evidence)
        existing.description = description
        existing.risk_score = max(existing.risk_score, a.score)
        existing.severity = classify_risk(existing.risk_score)
        incident = existing
    else:
        incident = Incident(
            id=str(uuid.uuid4()), network_id=device.network_id, device_id=device.id, title=title, description=description,
            category="Rogue Infrastructure", severity=classify_risk(a.score), risk_score=a.score,
            mitre_technique=a.technique, evidence=json.dumps(evidence))
        db.add(incident)
    rec.incident_id = incident.id
    mark_device(device, a.score, rec.simulated)
    db.add(SecurityEvent(
        network_id=device.network_id, device_id=device.id, event_type="suspicious_service", source_ip=device.ip_address,
        metadata_json=json.dumps({"port": rec.port, "service": rec.service, "simulated": rec.simulated}), risk_score=a.score))
    return incident


def judge(rec: ServiceRecord, device: Device, has_baseline: bool) -> rogue.ServiceAssessment:
    return rogue.assess_service(rec.port, device_trusted=device.is_trusted, device_has_baseline=has_baseline,
                                has_login_form=rec.has_login_form, cert_problem=rec.cert_problem,
                                process=rec.process, process_path=rec.process_path)


@router.post("/services")
def ingest_services(payload: ServiceBatch, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    device = db.get(Device, payload.device_id)
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    network = db.get(Network, device.network_id)
    now = utcnow()
    learning = advance_learning(network, now, payload.simulated)
    has_baseline = db.query(ServiceRecord).filter(
        ServiceRecord.device_id == device.id, ServiceRecord.status.in_(["baseline", "approved"]),
        ServiceRecord.simulated.is_(False)).count() > 0
    results = []
    for s in payload.services:
        rec = db.query(ServiceRecord).filter(ServiceRecord.device_id == device.id, ServiceRecord.port == s.port,
                                             ServiceRecord.simulated.is_(payload.simulated)).first()
        incident, is_new = None, rec is None
        if rec is None:
            rec = ServiceRecord(id=str(uuid.uuid4()), network_id=device.network_id, device_id=device.id, port=s.port,
                                service=rogue.service_name(s.port), source=s.source, simulated=payload.simulated,
                                first_seen=now, status="baseline", score=0, signals="[]", note="")
            db.add(rec)
        before_status, before_score = rec.status, rec.score
        rec.last_seen, rec.source = now, s.source
        rec.process, rec.process_path = s.process or rec.process, s.process_path or rec.process_path
        rec.title = s.title or rec.title
        rec.has_login_form, rec.cert_problem = s.has_login_form, s.cert_problem
        if is_new and learning and device.is_trusted:
            pass  # first seen while learning on an approved device: normal by definition
        elif is_new or rec.status in ("unverified", "suspicious"):
            a = judge(rec, device, has_baseline)
            rec.score, rec.signals, rec.note = a.score, json.dumps(a.signals), a.note
            rec.status = "suspicious" if a.suspicious else "unverified"
            if a.suspicious and (before_status != "suspicious" or a.score > before_score or is_new):
                incident = raise_service_incident(db, device, rec, a, now)
        db.flush()
        results.append({"port": s.port, "status": rec.status, "score": rec.score,
                        "incident_id": incident.id if incident else rec.incident_id})
    db.commit()
    return {"learning": learning, "results": results}


def service_out(rec: ServiceRecord, devices: dict[str, Device]) -> dict:
    device = devices.get(rec.device_id)
    return {
        "id": rec.id, "device_id": rec.device_id, "device_name": device.name if device else None,
        "device_ip": device.ip_address if device else None, "device_trusted": device.is_trusted if device else None,
        "port": rec.port, "service": rec.service, "source": rec.source, "process": rec.process,
        "process_path": rec.process_path, "title": rec.title, "has_login_form": rec.has_login_form,
        "cert_problem": rec.cert_problem, "status": rec.status, "score": rec.score, "signals": json.loads(rec.signals or "[]"),
        "note": rec.note, "simulated": rec.simulated, "incident_id": rec.incident_id,
        "first_seen": iso(rec.first_seen), "last_seen": iso(rec.last_seen),
    }


@router.get("/services")
def list_services(db: Session = Depends(get_db), _user: str = Depends(require_user)):
    devices = {d.id: d for d in db.query(Device).all()}
    rows = db.query(ServiceRecord).order_by(ServiceRecord.last_seen.desc()).limit(500).all()
    rank = {"suspicious": 0, "unverified": 1, "approved": 2, "baseline": 3}
    rows.sort(key=lambda r: (rank.get(r.status, 9), -r.score))
    return [service_out(r, devices) for r in rows]


@router.post("/services/{service_id}/approve")
def approve_service(service_id: str, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    rec = db.get(ServiceRecord, service_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Service not found")
    rec.status, rec.note = "approved", ""
    close_incident(db, rec.incident_id)
    db.commit()
    return {"id": rec.id, "status": rec.status}


@router.delete("/services/{service_id}", status_code=204)
def forget_service(service_id: str, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    rec = db.get(ServiceRecord, service_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Service not found")
    db.delete(rec)
    db.commit()


# ---------------------------------------------------------------- shared: approve from an incident, learning window

@router.post("/incidents/{incident_id}/approve")
def approve_incident(incident_id: str, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    """Analyst feedback for lateral-movement and rogue-service incidents: this is expected, treat it as normal."""
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    evidence = json.loads(incident.evidence or "{}")
    if incident.category == "Lateral Movement":
        for flow in db.query(NetworkFlow).filter(NetworkFlow.id.in_(evidence.get("flow_ids", []))):
            flow.status = "trusted"
    elif incident.category == "Rogue Infrastructure":
        rec = db.get(ServiceRecord, evidence.get("service_id", ""))
        if rec:
            rec.status, rec.note = "approved", ""
    else:
        raise HTTPException(status_code=409, detail="Only lateral-movement and rogue-infrastructure incidents can be approved")
    incident.status = IncidentStatus.CLOSED
    release_device(db, incident)
    db.commit()
    return {"status": "closed"}


def baseline_out(db: Session, network: Network, now: datetime) -> dict:
    state = learning_status(network.learning_started_at, network.baseline_locked_at, now, settings.netwatch_learn_minutes)
    waiting = network.learning_started_at is None and network.baseline_locked_at is None
    return {
        "network_id": network.id, "network_name": network.name, "waiting": waiting, "learning": state["learning"],
        "started_at": iso(network.learning_started_at), "ends_at": iso(state["ends_at"]) if not waiting else None,
        "minutes": settings.netwatch_learn_minutes,
        "paths": db.query(NetworkFlow).filter(NetworkFlow.network_id == network.id, NetworkFlow.status == "baseline").count(),
        "services": db.query(ServiceRecord).filter(ServiceRecord.network_id == network.id, ServiceRecord.status == "baseline").count(),
    }


@router.get("/network-baseline")
def get_baselines(db: Session = Depends(get_db), _user: str = Depends(require_user)):
    now = utcnow()
    return [baseline_out(db, n, now) for n in db.query(Network).order_by(Network.name).all()]


@router.post("/network-baseline/{network_id}/finish")
def finish_learning(network_id: str, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    network = db.get(Network, network_id)
    if not network:
        raise HTTPException(status_code=404, detail="Network not found")
    now = utcnow()
    network.learning_started_at = network.learning_started_at or now
    network.baseline_locked_at = now
    db.commit()
    return baseline_out(db, network, now)


@router.post("/network-baseline/{network_id}/relearn")
def relearn(network_id: str, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    network = db.get(Network, network_id)
    if not network:
        raise HTTPException(status_code=404, detail="Network not found")
    now = utcnow()
    network.learning_started_at, network.baseline_locked_at = now, None
    db.commit()
    return baseline_out(db, network, now)
