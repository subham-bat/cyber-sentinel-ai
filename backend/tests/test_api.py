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


# ---------------------------------------------------------------- decoys (step 3)
def _decoy(name="Employee_Passwords.csv", location=None, device_id=None):
    body = {"network_id": NET["id"], "name": name, "asset_type": "Fake file"}
    if location:
        body["location"] = location
    if device_id:
        body["device_id"] = device_id
    return client.post("/api/decoys", headers=AUTH, json=body).json()


def _incidents_for(decoy_name):
    return [i for i in client.get("/api/incidents", headers=AUTH).json() if i["title"].endswith(f": {decoy_name}")]


def test_file_decoy_create_is_idempotent_by_location():
    first = _decoy("Idem.csv", location=r"C:\Decoys\Idem.csv")
    second = _decoy("Idem.csv", location=r"C:\Decoys\Idem.csv")
    assert first["id"] == second["id"]
    assert sum(1 for d in client.get("/api/decoys", headers=AUTH).json() if d["name"] == "Idem.csv") == 1


def test_decoy_create_validates_network_and_device():
    bad_net = client.post("/api/decoys", headers=AUTH, json={"network_id": "nope", "name": "x", "asset_type": "Fake file"})
    assert bad_net.status_code == 404
    bad_dev = client.post("/api/decoys", headers=AUTH, json={"network_id": NET["id"], "name": "x", "asset_type": "Fake file", "device_id": "nope"})
    assert bad_dev.status_code == 404


def test_access_without_body_still_raises_critical_incident():
    decoy = _decoy("Legacy.xlsx")
    result = client.post(f"/api/decoys/{decoy['id']}/access", headers=AUTH).json()
    assert result["alert"] == "critical" and result["grouped"] is False
    incident = _incidents_for("Legacy.xlsx")[0]
    assert incident["title"] == "Decoy asset accessed: Legacy.xlsx" and incident["risk_score"] == 92


def test_file_read_links_device_and_records_actor():
    host = client.post("/api/devices", headers=AUTH, json=device_body(mac="aa:bb:cc:00:33:01", ip="10.9.0.50", name="host-a")).json()
    decoy = _decoy("Actor.csv", location=r"C:\Decoys\Actor.csv", device_id=host["id"])
    client.post(f"/api/decoys/{decoy['id']}/access", headers=AUTH, json={
        "kind": "read", "process": r"C:\Windows\System32\notepad.exe", "user": "SUBHxBAT", "device_id": host["id"], "source_ip": "10.9.0.50"})
    incident = _incidents_for("Actor.csv")[0]
    assert incident["device_name"] == "host-a" and incident["evidence"]["users"] == ["SUBHxBAT"]
    assert any("notepad.exe" in f for f in incident["factors"])
    assert _device(host["id"])["status"] == "suspicious" and _device(host["id"])["risk_score"] >= 92
    listed = next(d for d in client.get("/api/decoys", headers=AUTH).json() if d["id"] == decoy["id"])
    assert listed["status"] == "triggered" and listed["last_access_kind"] == "read"
    assert listed["device_name"] == "host-a" and "notepad.exe" in listed["last_accessed_by"]


def test_repeat_hits_are_grouped_into_one_incident():
    decoy = _decoy("Group.csv")
    first = client.post(f"/api/decoys/{decoy['id']}/access", headers=AUTH, json={"kind": "read", "process": "a.exe", "count": 2}).json()
    second = client.post(f"/api/decoys/{decoy['id']}/access", headers=AUTH, json={"kind": "read", "process": "b.exe", "count": 3}).json()
    assert first["grouped"] is False and second["grouped"] is True and first["incident_id"] == second["incident_id"]
    incidents = _incidents_for("Group.csv")
    assert len(incidents) == 1 and incidents[0]["evidence"]["count"] == 5
    assert incidents[0]["evidence"]["processes"] == ["a.exe", "b.exe"]
    assert next(d for d in client.get("/api/decoys", headers=AUTH).json() if d["id"] == decoy["id"])["access_count"] == 5


def test_closed_incident_is_not_reused_for_new_hits():
    decoy = _decoy("Reuse.csv")
    first = client.post(f"/api/decoys/{decoy['id']}/access", headers=AUTH, json={"kind": "read"}).json()
    client.post(f"/api/incidents/{first['incident_id']}/status", headers=AUTH, json={"status": "closed"})
    second = client.post(f"/api/decoys/{decoy['id']}/access", headers=AUTH, json={"kind": "read"}).json()
    assert second["grouped"] is False and second["incident_id"] != first["incident_id"]


def test_modified_and_deleted_use_their_own_status_and_incident():
    decoy = _decoy("Tamper.csv")
    client.post(f"/api/decoys/{decoy['id']}/access", headers=AUTH, json={"kind": "modified"})
    assert next(d for d in client.get("/api/decoys", headers=AUTH).json() if d["id"] == decoy["id"])["status"] == "tampered"
    client.post(f"/api/decoys/{decoy['id']}/access", headers=AUTH, json={"kind": "deleted"})
    assert next(d for d in client.get("/api/decoys", headers=AUTH).json() if d["id"] == decoy["id"])["status"] == "missing"
    assert {i["title"] for i in _incidents_for("Tamper.csv")} == {"Decoy asset tampered: Tamper.csv", "Decoy asset deleted: Tamper.csv"}


def test_simulated_trigger_is_flagged_in_evidence():
    decoy = _decoy("Sim.csv")
    client.post(f"/api/decoys/{decoy['id']}/access", headers=AUTH, json={"kind": "read", "simulated": True})
    assert _incidents_for("Sim.csv")[0]["evidence"]["simulated"] is True


def test_access_rejects_unknown_kind_and_unknown_decoy():
    decoy = _decoy("Kind.csv")
    assert client.post(f"/api/decoys/{decoy['id']}/access", headers=AUTH, json={"kind": "exploded"}).status_code == 422
    assert client.post("/api/decoys/missing/access", headers=AUTH).status_code == 404


def test_rearm_resets_status():
    decoy = _decoy("Rearm.csv")
    client.post(f"/api/decoys/{decoy['id']}/access", headers=AUTH, json={"kind": "read"})
    assert client.post(f"/api/decoys/{decoy['id']}/rearm", headers=AUTH).json()["status"] == "active"
    assert client.post("/api/decoys/missing/rearm", headers=AUTH).status_code == 404


def test_migration_adds_missing_columns_to_an_old_table():
    from sqlalchemy import create_engine, inspect, text
    from app.migrate import ensure_columns

    old = create_engine("sqlite://")
    with old.begin() as conn:  # the decoy_assets table exactly as older versions created it
        conn.execute(text("CREATE TABLE decoy_assets (id VARCHAR(36) PRIMARY KEY, network_id VARCHAR(36), name VARCHAR(120), "
                          "asset_type VARCHAR(60), status VARCHAR(20), access_count INTEGER, is_isolated BOOLEAN, created_at DATETIME)"))
        conn.execute(text("INSERT INTO decoy_assets (id, network_id, name, asset_type, status, access_count, is_isolated) "
                          "VALUES ('1', 'n', 'Old', 'Fake file', 'active', 0, 1)"))
    added = ensure_columns(old, Base.metadata)
    assert {"decoy_assets.location", "decoy_assets.token", "decoy_assets.device_id", "decoy_assets.last_accessed_at"} <= set(added)
    assert "location" in {c["name"] for c in inspect(old).get_columns("decoy_assets")}
    assert ensure_columns(old, Base.metadata) == []  # second run is a no-op
    with old.connect() as conn:
        assert conn.execute(text("SELECT name FROM decoy_assets")).scalar() == "Old"  # existing data survives


def test_simulated_trigger_never_merges_into_a_real_incident():
    decoy = _decoy("Mix.csv")
    url = f"/api/decoys/{decoy['id']}/access"
    real = client.post(url, headers=AUTH, json={"kind": "read", "process": "EXCEL.EXE", "user": "me"}).json()
    test = client.post(url, headers=AUTH, json={"kind": "read", "process": "dashboard test", "simulated": True}).json()
    assert test["grouped"] is False and test["incident_id"] != real["incident_id"]
    real_again = client.post(url, headers=AUTH, json={"kind": "read", "process": "EXCEL.EXE", "user": "me"}).json()
    test_again = client.post(url, headers=AUTH, json={"kind": "read", "simulated": True}).json()
    assert real_again["incident_id"] == real["incident_id"] and test_again["incident_id"] == test["incident_id"]
    by_id = {i["id"]: i for i in _incidents_for("Mix.csv")}
    assert len(by_id) == 2
    assert by_id[real["incident_id"]]["evidence"]["count"] == 2 and "simulated" not in by_id[real["incident_id"]]["evidence"]
    assert by_id[real["incident_id"]]["evidence"]["processes"] == ["EXCEL.EXE"]
    assert by_id[test["incident_id"]]["evidence"]["simulated"] is True


def test_manual_decoy_create_is_idempotent_by_name():
    first, second = _decoy("Portal_Fake"), _decoy("Portal_Fake")
    assert first["id"] == second["id"]
    assert sum(1 for d in client.get("/api/decoys", headers=AUTH).json() if d["name"] == "Portal_Fake") == 1


def test_manual_decoy_can_be_deleted_but_file_decoy_cannot():
    manual = _decoy("Removable")
    client.post(f"/api/decoys/{manual['id']}/access", headers=AUTH, json={"kind": "read"})
    assert client.delete(f"/api/decoys/{manual['id']}", headers=AUTH).status_code == 204
    assert all(d["id"] != manual["id"] for d in client.get("/api/decoys", headers=AUTH).json())
    assert len(_incidents_for("Removable")) == 1  # its incident history is kept
    file_decoy = _decoy("Pinned.csv", location=r"C:\Decoys\Pinned.csv")
    assert client.delete(f"/api/decoys/{file_decoy['id']}", headers=AUTH).status_code == 409
    assert client.delete("/api/decoys/missing", headers=AUTH).status_code == 404
