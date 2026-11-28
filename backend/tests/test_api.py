"""Backend tests. They run against a throwaway SQLite file, with no demo data and real login."""
import os

os.environ["DATABASE_URL"] = "sqlite:///./test_cyber_sentinel.db"
os.environ["DEMO_SEED"] = "false"
os.environ["ENVIRONMENT"] = "production"
os.environ["ADMIN_USERNAME"] = "admin"
os.environ["ADMIN_PASSWORD"] = "test-password"
os.environ["JWT_SECRET"] = "test-secret"

from fastapi.testclient import TestClient

from app.database import Base, engine
from app.main import app

Base.metadata.drop_all(bind=engine)
Base.metadata.create_all(bind=engine)

client = TestClient(app)
token = client.post("/api/auth/login", json={"username": "admin", "password": "test-password"}).json()["access_token"]
AUTH = {"Authorization": f"Bearer {token}"}
NET = client.post("/api/networks", headers=AUTH, json={"name": "Test LAN", "cidr": "10.9.0.0/24"}).json()


def device_body(mac="AA:BB:CC:00:11:22", ip="10.9.0.10", name="pc-1"):
    return {"network_id": NET["id"], "name": name, "ip_address": ip, "mac_address": mac, "device_type": "Laptop"}


def test_health_is_public():
    assert client.get("/api/health").json()["status"] == "healthy"


def test_login_rejects_bad_credentials():
    assert client.post("/api/auth/login", json={"username": "admin", "password": "wrong"}).status_code == 401


def test_api_requires_token():
    assert client.get("/api/dashboard").status_code == 401
    assert client.get("/api/devices", headers={"Authorization": "Bearer nonsense"}).status_code == 401


def test_starts_empty_no_demo_data():
    fresh = client.get("/api/dashboard", headers=AUTH).json()
    assert fresh["totals"]["networks"] == 1  # only the network this test file created
    assert fresh["global_risk_label"] == "NO ACTIVE THREATS"


def test_network_rejects_bad_cidr_and_duplicates():
    assert client.post("/api/networks", headers=AUTH, json={"name": "Bad", "cidr": "not-a-cidr"}).status_code == 422
    assert client.post("/api/networks", headers=AUTH, json={"name": "Test LAN", "cidr": "10.9.0.0/24"}).status_code == 409


def test_register_device_upserts_by_mac():
    first = client.post("/api/devices", headers=AUTH, json=device_body()).json()
    second = client.post("/api/devices", headers=AUTH, json=device_body(mac="aa-bb-cc-00-11-22", ip="10.9.0.11")).json()
    assert first["id"] == second["id"]
    assert second["ip_address"] == "10.9.0.11"
    assert second["online"] is True


def test_heartbeat_updates_known_and_ignores_unknown():
    client.post("/api/devices", headers=AUTH, json=device_body(mac="aa:bb:cc:00:11:33", ip="10.9.0.20", name="pc-2"))
    result = client.post("/api/devices/heartbeat", headers=AUTH, json={"devices": [
        {"mac_address": "AA:BB:CC:00:11:33", "ip_address": "10.9.0.21"},
        {"mac_address": "de:ad:be:ef:00:00"},
    ]}).json()
    assert result == {"updated": 1}
    devices = {d["name"]: d for d in client.get("/api/devices", headers=AUTH).json()}
    assert devices["pc-2"]["ip_address"] == "10.9.0.21"


def test_update_device_trust_name_and_type():
    dev = client.post("/api/devices", headers=AUTH, json={**device_body(mac="aa:bb:cc:00:11:44", ip="10.9.0.30", name="unknown-x"), "is_trusted": False}).json()
    assert dev["is_trusted"] is False
    updated = client.patch(f"/api/devices/{dev['id']}", headers=AUTH, json={"is_trusted": True, "name": "printer", "device_type": "IoT Device"}).json()
    assert (updated["is_trusted"], updated["name"], updated["device_type"]) == (True, "printer", "IoT Device")
    assert client.patch("/api/devices/missing", headers=AUTH, json={"name": "x"}).status_code == 404


def test_network_summary_counts_devices_and_incidents():
    before = next(n for n in client.get("/api/networks/summary", headers=AUTH).json() if n["id"] == NET["id"])
    assert before["device_count"] >= 3 and before["online_devices"] >= 3
    assert before["untrusted_devices"] == 0 and before["status"] == "healthy"

    client.post("/api/events", headers=AUTH, json={"network_id": NET["id"], "event_type": "rogue_server",
                                                   "metadata_json": {"unregistered": True, "invalid_certificate": True}})
    after = next(n for n in client.get("/api/networks/summary", headers=AUTH).json() if n["id"] == NET["id"])
    assert after["active_incidents"] == 1
    assert after["max_risk"] >= 40 and after["status"] == "warning"


def test_ingest_event_creates_risk_and_incident():
    body = client.post("/api/events", headers=AUTH, json={
        "network_id": NET["id"], "event_type": "rogue_server", "failed": True, "bytes_transferred": 20971520,
        "metadata_json": {"unregistered": True, "invalid_certificate": True},
    }).json()
    assert body["risk_score"] == 97
    assert body["severity"] == "critical"


def test_trend_counts_ingested_events():
    client.post("/api/events", headers=AUTH, json={"network_id": NET["id"], "event_type": "malicious_domain", "failed": True,
                                                   "metadata_json": {"count": 6}})
    trend = client.get("/api/events/trend?hours=24", headers=AUTH).json()
    assert len(trend) == 24
    assert sum(p["events"] for p in trend) >= 1
    assert sum(p["threats"] for p in trend) >= 1


def test_contained_incident_is_no_longer_active():
    incidents = client.get("/api/incidents", headers=AUTH).json()
    top = max(incidents, key=lambda i: i["risk_score"])
    before = client.get("/api/dashboard", headers=AUTH).json()["totals"]["active_incidents"]
    assert client.post(f"/api/incidents/{top['id']}/contain", headers=AUTH).json()["status"] == "contained"
    after = client.get("/api/dashboard", headers=AUTH).json()["totals"]["active_incidents"]
    assert after == before - 1


def _new_incident(mac, event_type="rogue_server"):
    dev = client.post("/api/devices", headers=AUTH, json=device_body(mac=mac, ip="10.9.0.77", name=f"d-{mac[-2:]}")).json()
    client.post("/api/events", headers=AUTH, json={
        "network_id": NET["id"], "device_id": dev["id"], "event_type": event_type, "failed": True,
        "metadata_json": {"unregistered": True, "invalid_certificate": True}})
    incident = next(i for i in client.get("/api/incidents", headers=AUTH).json() if i["device_id"] == dev["id"])
    return dev, incident


def _device(dev_id):
    return next(d for d in client.get("/api/devices", headers=AUTH).json() if d["id"] == dev_id)


def test_incident_list_has_context_factors_and_evidence():
    dev, incident = _new_incident("aa:bb:cc:00:22:01")
    assert incident["network_name"] == "Test LAN"
    assert incident["device_name"] == dev["name"] and incident["device_ip"] == "10.9.0.77"
    assert "Invalid or suspicious certificate" in incident["factors"]
    assert incident["evidence"]["unregistered"] is True
    assert incident["status"] == "open"


def test_incident_status_workflow_quarantines_and_releases_device():
    dev, incident = _new_incident("aa:bb:cc:00:22:02")
    url = f"/api/incidents/{incident['id']}/status"
    assert client.post(url, headers=AUTH, json={"status": "investigating"}).json()["status"] == "investigating"
    contained = client.post(url, headers=AUTH, json={"status": "contained"}).json()
    assert contained["status"] == "contained" and contained["device_status"] == "quarantined"
    assert _device(dev["id"])["status"] == "quarantined"
    closed = client.post(url, headers=AUTH, json={"status": "closed"}).json()
    assert closed["status"] == "closed"
    assert _device(dev["id"])["status"] == "active"


def test_device_stays_quarantined_while_another_incident_holds_it():
    dev, first = _new_incident("aa:bb:cc:00:22:03")
    client.post("/api/events", headers=AUTH, json={
        "network_id": NET["id"], "device_id": dev["id"], "event_type": "malicious_domain", "failed": True,
        "bytes_transferred": 10485760})
    second = next(i for i in client.get("/api/incidents", headers=AUTH).json() if i["device_id"] == dev["id"] and i["id"] != first["id"])
    for inc in (first, second):
        client.post(f"/api/incidents/{inc['id']}/status", headers=AUTH, json={"status": "contained"})
    client.post(f"/api/incidents/{first['id']}/status", headers=AUTH, json={"status": "closed"})
    assert _device(dev["id"])["status"] == "quarantined"
    client.post(f"/api/incidents/{second['id']}/status", headers=AUTH, json={"status": "closed"})
    assert _device(dev["id"])["status"] == "active"


def test_incident_status_rejects_bad_values_and_unknown_ids():
    _, incident = _new_incident("aa:bb:cc:00:22:04")
    assert client.post(f"/api/incidents/{incident['id']}/status", headers=AUTH, json={"status": "deleted"}).status_code == 422
    assert client.post("/api/incidents/missing/status", headers=AUTH, json={"status": "closed"}).status_code == 404
