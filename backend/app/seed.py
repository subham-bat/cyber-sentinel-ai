import json

from sqlalchemy.orm import Session

from .models import DecoyAsset, Device, Incident, IncidentStatus, Network, SecurityEvent, Severity


def seed_demo(db: Session) -> None:
    if db.query(Network).first():
        return

    specs = [
        ("Network A - Office", "10.10.0.0/24", "office"),
        ("Network B - Enterprise", "10.20.0.0/24", "enterprise"),
        ("Network C - Laboratory", "10.30.0.0/24", "laboratory"),
        ("Network D - IoT", "10.40.0.0/24", "iot"),
        ("Network E - Home", "10.50.0.0/24", "home"),
    ]
    networks = [Network(name=name, cidr=cidr, environment=env) for name, cidr, env in specs]
    db.add_all(networks)
    db.flush()

    devices = []
    types = ["Laptop", "Server", "Mobile", "IoT Device", "Router"]
    for network_index, network in enumerate(networks):
        for index in range(4):
            devices.append(Device(
                network_id=network.id,
                name=f"{network.environment.title()}-{index + 1}",
                ip_address=f"10.{10 + network_index * 10}.{0}.{10 + index}",
                mac_address=f"02:42:ac:{network_index:02x}:{index:02x}:{index + 10:02x}",
                device_type=types[index % len(types)],
                risk_score=[18, 92, 64, 31][index],
                status="active",
            ))
    db.add_all(devices)

    db.add_all([
        DecoyAsset(network_id=networks[1].id, name="Employee_Passwords.xlsx", asset_type="Fake file"),
        DecoyAsset(network_id=networks[1].id, name="Customer_Database", asset_type="Fake database"),
        DecoyAsset(network_id=networks[2].id, name="Lab_Admin_Portal", asset_type="Fake login portal"),
    ])
    db.flush()

    db.add_all([
        Incident(network_id=networks[0].id, device_id=devices[1].id, title="Suspicious file access",
                 description="A honeytoken file was accessed by an unrecognized process.",
                 category="Deception", severity=Severity.CRITICAL, status=IncidentStatus.OPEN,
                 risk_score=92, mitre_technique="T1565", evidence=json.dumps({"asset": "Employee_Passwords.xlsx"})),
        Incident(network_id=networks[1].id, title="Unknown server detected",
                 description="A newly introduced server has no verified identity and advertises authentication services.",
                 category="Anti-Honeypot", severity=Severity.HIGH, status=IncidentStatus.INVESTIGATING,
                 risk_score=78, mitre_technique="T1583.004", evidence=json.dumps({"unregistered": True, "invalid_certificate": True})),
        Incident(network_id=networks[2].id, device_id=devices[10].id, title="Unusual data transfer",
                 description="Device transfer volume exceeded its learned behavioral baseline.",
                 category="Anomaly", severity=Severity.HIGH, status=IncidentStatus.OPEN,
                 risk_score=64, mitre_technique="T1041", evidence=json.dumps({"bytes": 5242880})),
    ])
    db.commit()
