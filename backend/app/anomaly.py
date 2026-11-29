"""Anomaly AI endpoints: metric intake, per-device model state, chart data, retraining and analyst feedback."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from . import anomaly_logic as logic
from . import anomaly_model as model_mod
from .config import settings
from .database import get_db
from .models import Device, Incident, IncidentStatus, MetricSample, Network, SecurityEvent
from .risk import classify_risk
from .schemas import MetricIn
from .security import require_user

router = APIRouter(prefix="/api")
ACTIVE = [IncidentStatus.OPEN, IncidentStatus.INVESTIGATING]
RETRAIN_AFTER = timedelta(hours=6)
_bundles: dict[str, model_mod.Bundle] = {}  # trained models, per device; rebuilt from the database after a restart


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def iso(value: datetime | None) -> str | None:
    return value.isoformat() + "Z" if value else None


def row_dict(row: MetricSample) -> dict:
    return {f: getattr(row, f) for f in logic.FEATURES}


def trainable(db: Session, device_id: str, interval: int, now: datetime):
    """Ordinary behaviour only: not a test, not previously flagged, same sampling interval, recent."""
    return db.query(MetricSample).filter(
        MetricSample.device_id == device_id, MetricSample.interval_seconds == interval,
        MetricSample.simulated.is_(False), MetricSample.flagged.is_(False),
        MetricSample.created_at >= now - timedelta(days=settings.anomaly_train_days))


def get_bundle(db: Session, device_id: str, interval: int, now: datetime, force: bool = False) -> model_mod.Bundle | None:
    query = trainable(db, device_id, interval, now)
    available = min(query.count(), settings.anomaly_max_train)
    bundle = _bundles.get(device_id)
    if (bundle and not force and bundle.interval == interval and available - bundle.n_samples < settings.anomaly_retrain_every
            and now - bundle.trained_at < RETRAIN_AFTER):
        return bundle
    if available < settings.anomaly_min_samples:
        _bundles.pop(device_id, None)
        return None
    rows = query.order_by(MetricSample.created_at.desc()).limit(settings.anomaly_max_train).all()
    bundle = model_mod.train([row_dict(r) for r in rows], interval, now)
    _bundles[device_id] = bundle
    db.query(MetricSample).filter(
        MetricSample.device_id == device_id,
        MetricSample.created_at < now - timedelta(days=settings.anomaly_retention_days)).delete(synchronize_session=False)
    return bundle


def raise_incident(db: Session, device: Device, row: MetricSample, a: logic.Assessment, now: datetime) -> Incident:
    now_iso = iso(now)
    title = logic.incident_title(device.name)
    simulated = Incident.evidence.contains('"simulated": true')
    existing = db.query(Incident).filter(
        Incident.status.in_(ACTIVE), Incident.title == title,
        Incident.created_at >= now - timedelta(minutes=logic.GROUP_WINDOW_MINUTES),
        Incident.evidence.contains(f'"device_id": "{device.id}"'),
        simulated if row.simulated else ~simulated,  # a test never mixes into a real incident
    ).order_by(Incident.created_at.desc()).first()
    if existing:
        existing.evidence = json.dumps(logic.merge_evidence(json.loads(existing.evidence or "{}"), a, now_iso))
        existing.risk_score = max(existing.risk_score, a.risk)
        existing.severity = classify_risk(existing.risk_score)
        incident = existing
    else:
        fields = logic.new_incident_fields(device_id=device.id, device_name=device.name, a=a,
                                           interval=row.interval_seconds, simulated=row.simulated, now_iso=now_iso)
        incident = Incident(
            network_id=device.network_id, device_id=device.id, title=fields["title"], description=fields["description"],
            category="Anomaly", severity=classify_risk(fields["score"]), risk_score=fields["score"],
            mitre_technique=fields["technique"], evidence=json.dumps(fields["evidence"]))
        db.add(incident)
    if not row.simulated:
        device.risk_score = max(device.risk_score, a.risk)
        if a.risk >= 65 and device.status != "quarantined":
            device.status = "suspicious"
    db.add(SecurityEvent(
        network_id=device.network_id, device_id=device.id, event_type="anomaly", source_ip=device.ip_address,
        metadata_json=json.dumps({"peak_ratio": a.peak_ratio, "features": list(a.features), "simulated": row.simulated}),
        risk_score=a.risk))
    return incident


@router.post("/metrics")
def ingest_metrics(payload: MetricIn, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    device = db.get(Device, payload.device_id)
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    now = utcnow()
    bundle = get_bundle(db, device.id, payload.interval_seconds, now)  # trained before this sample, so it cannot teach itself
    row = MetricSample(device_id=device.id, network_id=device.network_id, created_at=now,
                       **payload.model_dump(exclude={"device_id", "network_id"}))
    db.add(row)
    assessment, incident = None, None
    if bundle:
        sample = row_dict(row)
        unusual, raw = model_mod.score(bundle, sample)
        assessment = logic.assess(sample, bundle.baseline, unusual)
        row.if_score = raw
        row.flagged = assessment.flagged
        row.risk = assessment.risk if assessment.flagged else 0
        row.reasons = json.dumps(assessment.reasons)
        if assessment.flagged:
            incident = raise_incident(db, device, row, assessment, now)
    db.flush()
    samples = trainable(db, device.id, row.interval_seconds, now).count()
    db.commit()
    flagged = bool(assessment and assessment.flagged)
    return {
        "status": "active" if bundle else "learning", "samples": samples, "needed": settings.anomaly_min_samples,
        "flagged": flagged, "risk": assessment.risk if flagged else None,
        "reasons": assessment.reasons if flagged else [], "incident_id": incident.id if incident else None,
    }


@router.get("/anomaly/devices")
def anomaly_devices(db: Session = Depends(get_db), _user: str = Depends(require_user)):
    now = utcnow()
    networks = {n.id: n.name for n in db.query(Network).all()}
    out = []
    for device in db.query(Device).order_by(Device.name).all():
        entry = {"device_id": device.id, "device_name": device.name, "ip_address": device.ip_address,
                 "network_name": networks.get(device.network_id), "status": "no_data", "samples": 0,
                 "needed": settings.anomaly_min_samples, "interval_seconds": None, "last_sample_at": None,
                 "last_risk": None, "flagged_24h": 0, "trained_at": None, "baseline": None}
        last = db.query(MetricSample).filter(MetricSample.device_id == device.id).order_by(MetricSample.created_at.desc()).first()
        if last:
            samples = trainable(db, device.id, last.interval_seconds, now).count()
            stale = (now - last.created_at).total_seconds() > max(120, 4 * last.interval_seconds)
            bundle = _bundles.get(device.id)
            entry.update(
                status="stale" if stale else ("active" if samples >= settings.anomaly_min_samples else "learning"),
                samples=samples, interval_seconds=last.interval_seconds, last_sample_at=iso(last.created_at),
                last_risk=last.risk, trained_at=iso(bundle.trained_at) if bundle else None,
                baseline=bundle.baseline if bundle and bundle.interval == last.interval_seconds else None,
                flagged_24h=db.query(MetricSample).filter(
                    MetricSample.device_id == device.id, MetricSample.flagged.is_(True), MetricSample.simulated.is_(False),
                    MetricSample.created_at >= now - timedelta(hours=24)).count())
        out.append(entry)
    return out


@router.get("/anomaly/devices/{device_id}/series")
def anomaly_series(device_id: str, hours: int = Query(default=3, ge=1, le=48), db: Session = Depends(get_db),
                   _user: str = Depends(require_user)):
    if not db.get(Device, device_id):
        raise HTTPException(status_code=404, detail="Device not found")
    now = utcnow()
    rows = db.query(MetricSample).filter(
        MetricSample.device_id == device_id, MetricSample.created_at >= now - timedelta(hours=hours)
    ).order_by(MetricSample.created_at.desc()).limit(4000).all()
    rows.reverse()
    bundle = _bundles.get(device_id)
    return {
        "baseline": bundle.baseline if bundle else None,
        "points": [{"t": iso(r.created_at), **row_dict(r), "risk": r.risk, "flagged": r.flagged, "simulated": r.simulated,
                    "reasons": json.loads(r.reasons or "[]") if r.flagged else []} for r in rows],
    }


@router.post("/anomaly/devices/{device_id}/retrain")
def anomaly_retrain(device_id: str, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    if not db.get(Device, device_id):
        raise HTTPException(status_code=404, detail="Device not found")
    last = db.query(MetricSample).filter(MetricSample.device_id == device_id).order_by(MetricSample.created_at.desc()).first()
    bundle = get_bundle(db, device_id, last.interval_seconds, utcnow(), force=True) if last else None
    if not bundle:
        raise HTTPException(status_code=409, detail=f"Not enough ordinary samples yet (needs {settings.anomaly_min_samples})")
    db.commit()
    return {"trained_at": iso(bundle.trained_at), "samples": bundle.n_samples}


@router.post("/anomaly/devices/{device_id}/reset")
def anomaly_reset(device_id: str, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    """Forget what is normal for this device, for example after it moved to a different network."""
    if not db.get(Device, device_id):
        raise HTTPException(status_code=404, detail="Device not found")
    deleted = db.query(MetricSample).filter(MetricSample.device_id == device_id).delete(synchronize_session=False)
    _bundles.pop(device_id, None)
    db.commit()
    return {"deleted": deleted}


@router.post("/incidents/{incident_id}/mark-normal")
def mark_incident_normal(incident_id: str, db: Session = Depends(get_db), _user: str = Depends(require_user)):
    """Analyst feedback: this behaviour was fine. Its samples become ordinary and the incident is closed."""
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    if incident.category != "Anomaly":
        raise HTTPException(status_code=409, detail="Only anomaly incidents can be marked as normal behavior")
    evidence = json.loads(incident.evidence or "{}")
    relabelled = 0
    if incident.device_id and evidence.get("first_seen") and evidence.get("last_seen"):
        start = datetime.fromisoformat(evidence["first_seen"].rstrip("Z")) - timedelta(seconds=1)
        end = datetime.fromisoformat(evidence["last_seen"].rstrip("Z")) + timedelta(seconds=1)
        for row in db.query(MetricSample).filter(
                MetricSample.device_id == incident.device_id, MetricSample.flagged.is_(True),
                MetricSample.simulated.is_(False), MetricSample.created_at >= start, MetricSample.created_at <= end):
            row.flagged, row.risk = False, 0
            relabelled += 1
        _bundles.pop(incident.device_id, None)  # learn from it at the next sample
    incident.status = IncidentStatus.CLOSED
    db.commit()
    return {"status": "closed", "samples_relabelled": relabelled}
