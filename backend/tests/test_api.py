"""Backend tests. They run against a throwaway SQLite file, with no demo data and real login."""
import os

os.environ["DATABASE_URL"] = "sqlite:///./test_cyber_sentinel.db"
os.environ["DEMO_SEED"] = "false"
os.environ["ENVIRONMENT"] = "production"
os.environ["ADMIN_USERNAME"] = "admin"
os.environ["ADMIN_PASSWORD"] = "test-password"
os.environ["JWT_SECRET"] = "test-secret"
os.environ["ANOMALY_MIN_SAMPLES"] = "30"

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


# ---------------------------------------------------------------- anomaly AI (step 4)
import random as _random


def _normal_sample(rng, **over):
    sent = rng.uniform(5_000, 40_000)
    body = {"interval_seconds": 30, "bytes_sent_ps": sent, "bytes_recv_ps": sent * rng.uniform(4, 10), "packets_sent_ps": sent / 800,
            "packets_recv_ps": sent / 200, "connections": rng.randint(8, 30), "remote_ips": rng.randint(4, 14),
            "new_remote_ips": rng.choice([0, 0, 0, 1, 2]), "failed_logons": 0}
    body.update(over)
    return body


def _metric(device_id, body, **extra):
    return client.post("/api/metrics", headers=AUTH, json={"device_id": device_id, **body, **extra})


def _anomaly_device(name, mac, learned=True, seed=7):
    dev = client.post("/api/devices", headers=AUTH, json=device_body(mac=mac, ip="10.9.0.88", name=name)).json()
    rng = _random.Random(seed)
    last = None
    for _ in range(31 if learned else 5):
        last = _metric(dev["id"], _normal_sample(rng)).json()
    return dev, last


def _anomaly_row(device_id):
    return next(r for r in client.get("/api/anomaly/devices", headers=AUTH).json() if r["device_id"] == device_id)


def _anomaly_incidents(device_name):
    return [i for i in client.get("/api/incidents", headers=AUTH).json() if i["title"] == f"Anomalous behavior: {device_name}"]


def test_model_learns_first_then_goes_active():
    dev, last = _anomaly_device("learner", "aa:bb:cc:00:44:01", learned=False)
    assert last["status"] == "learning" and last["samples"] == 5 and last["needed"] == 30
    assert _anomaly_row(dev["id"])["status"] == "learning"
    rng = _random.Random(3)
    for _ in range(25):
        last = _metric(dev["id"], _normal_sample(rng)).json()
    assert last["status"] == "learning" and last["samples"] == 30
    last = _metric(dev["id"], _normal_sample(rng)).json()  # first sample judged by a trained model
    assert last["status"] == "active" and last["flagged"] is False
    row = _anomaly_row(dev["id"])
    assert row["status"] == "active" and row["baseline"]["bytes_sent_ps"]["normal_max"] > 0 and row["trained_at"]


def test_device_without_metrics_reports_no_data():
    dev = client.post("/api/devices", headers=AUTH, json=device_body(mac="aa:bb:cc:00:44:02", ip="10.9.0.89", name="silent")).json()
    assert _anomaly_row(dev["id"])["status"] == "no_data"


def test_normal_behaviour_raises_no_incident():
    dev, _ = _anomaly_device("calm", "aa:bb:cc:00:44:03", seed=11)
    rng = _random.Random(12)
    flagged = [_metric(dev["id"], _normal_sample(rng)).json()["flagged"] for _ in range(40)]
    assert flagged.count(True) <= 1 and len(_anomaly_incidents("calm")) <= 1


def test_upload_spike_is_flagged_with_explained_incident():
    dev, _ = _anomaly_device("leaker", "aa:bb:cc:00:44:04")
    before = _anomaly_row(dev["id"])["samples"]
    result = _metric(dev["id"], _normal_sample(_random.Random(5), bytes_sent_ps=8_000_000.0)).json()
    assert result["flagged"] is True and result["risk"] >= 85 and result["reasons"][0].startswith("Outbound traffic")
    incident = _anomaly_incidents("leaker")[0]
    assert incident["category"] == "Anomaly" and incident["mitre_technique"] == "T1041" and incident["device_id"] == dev["id"]
    assert incident["severity"] == "critical" and incident["evidence"]["features"]["bytes_sent_ps"]["ratio"] > 50
    assert _device(dev["id"])["status"] == "suspicious"
    assert _anomaly_row(dev["id"])["samples"] == before  # the spike did not become part of "normal"
    assert _anomaly_row(dev["id"])["flagged_24h"] == 1


def test_scanning_and_password_guessing_are_flagged_with_their_own_technique():
    dev, _ = _anomaly_device("scanner", "aa:bb:cc:00:44:05")
    rng = _random.Random(6)
    scan = _metric(dev["id"], _normal_sample(rng, connections=400, remote_ips=250, new_remote_ips=240)).json()
    assert scan["flagged"] is True and any("never seen before" in r for r in scan["reasons"])
    dev2, _ = _anomaly_device("guesser", "aa:bb:cc:00:44:06")
    guess = _metric(dev2["id"], _normal_sample(rng, failed_logons=40)).json()
    assert guess["flagged"] is True and "failed logons" in guess["reasons"][0]
    assert _anomaly_incidents("guesser")[0]["mitre_technique"] == "T1110"


def test_consecutive_spikes_extend_one_incident():
    dev, _ = _anomaly_device("steady-leak", "aa:bb:cc:00:44:07")
    rng = _random.Random(8)
    first = _metric(dev["id"], _normal_sample(rng, bytes_sent_ps=6_000_000.0)).json()
    second = _metric(dev["id"], _normal_sample(rng, bytes_sent_ps=9_000_000.0)).json()
    assert first["incident_id"] == second["incident_id"]
    incidents = _anomaly_incidents("steady-leak")
    assert len(incidents) == 1 and incidents[0]["evidence"]["samples"] == 2
    assert incidents[0]["evidence"]["features"]["bytes_sent_ps"]["value"] == 9_000_000.0  # worst reading kept


def test_simulated_spike_has_its_own_labelled_incident_and_leaves_the_device_alone():
    dev, _ = _anomaly_device("drill", "aa:bb:cc:00:44:08")
    real = _metric(dev["id"], _normal_sample(_random.Random(9), bytes_sent_ps=7_000_000.0)).json()
    test = _metric(dev["id"], _normal_sample(_random.Random(9), bytes_sent_ps=7_000_000.0), simulated=True).json()
    assert test["flagged"] is True and test["incident_id"] != real["incident_id"]
    by_id = {i["id"]: i for i in _anomaly_incidents("drill")}
    assert by_id[test["incident_id"]]["evidence"]["simulated"] is True and "simulated" not in by_id[real["incident_id"]]["evidence"]
    dev3, _ = _anomaly_device("drill-only", "aa:bb:cc:00:44:09")
    _metric(dev3["id"], _normal_sample(_random.Random(9), bytes_sent_ps=7_000_000.0), simulated=True)
    assert _device(dev3["id"])["status"] != "suspicious" and _anomaly_row(dev3["id"])["flagged_24h"] == 0


def test_series_returns_points_with_flags_and_baseline():
    dev, _ = _anomaly_device("charted", "aa:bb:cc:00:44:10")
    _metric(dev["id"], _normal_sample(_random.Random(2), bytes_sent_ps=6_000_000.0))
    series = client.get(f"/api/anomaly/devices/{dev['id']}/series?hours=3", headers=AUTH).json()
    assert len(series["points"]) == 32 and series["baseline"]["connections"]["normal_max"] > 0
    last = series["points"][-1]
    assert last["flagged"] is True and last["reasons"] and last["t"].endswith("Z")
    assert client.get("/api/anomaly/devices/nope/series", headers=AUTH).status_code == 404


def test_marking_normal_relabels_samples_closes_incident_and_lets_the_model_learn_it():
    dev, _ = _anomaly_device("backup-pc", "aa:bb:cc:00:44:11")
    result = _metric(dev["id"], _normal_sample(_random.Random(4), bytes_sent_ps=6_000_000.0)).json()
    before = _anomaly_row(dev["id"])["samples"]
    done = client.post(f"/api/incidents/{result['incident_id']}/mark-normal", headers=AUTH).json()
    assert done == {"status": "closed", "samples_relabelled": 1}
    assert next(i for i in client.get("/api/incidents", headers=AUTH).json() if i["id"] == result["incident_id"])["status"] == "closed"
    assert _anomaly_row(dev["id"])["samples"] == before + 1 and _anomaly_row(dev["id"])["flagged_24h"] == 0


def test_mark_normal_rejects_other_incident_types_and_unknown_ids():
    other = client.get("/api/incidents", headers=AUTH).json()
    non_anomaly = next(i for i in other if i["category"] != "Anomaly")
    assert client.post(f"/api/incidents/{non_anomaly['id']}/mark-normal", headers=AUTH).status_code == 409
    assert client.post("/api/incidents/missing/mark-normal", headers=AUTH).status_code == 404


def test_retrain_and_reset():
    fresh = client.post("/api/devices", headers=AUTH, json=device_body(mac="aa:bb:cc:00:44:12", ip="10.9.0.91", name="newbie")).json()
    assert client.post(f"/api/anomaly/devices/{fresh['id']}/retrain", headers=AUTH).status_code == 409
    dev, _ = _anomaly_device("resettable", "aa:bb:cc:00:44:13")
    trained = client.post(f"/api/anomaly/devices/{dev['id']}/retrain", headers=AUTH).json()
    assert trained["samples"] == 31
    assert client.post(f"/api/anomaly/devices/{dev['id']}/reset", headers=AUTH).json() == {"deleted": 31}
    assert _anomaly_row(dev["id"])["status"] == "no_data"
    assert client.post("/api/anomaly/devices/nope/retrain", headers=AUTH).status_code == 404


def test_changing_the_sampling_interval_starts_a_separate_baseline():
    dev, _ = _anomaly_device("shifter", "aa:bb:cc:00:44:14")
    fast = _metric(dev["id"], _normal_sample(_random.Random(1), interval_seconds=10)).json()
    assert fast["status"] == "learning" and fast["samples"] == 1


def test_metric_validation():
    dev = client.post("/api/devices", headers=AUTH, json=device_body(mac="aa:bb:cc:00:44:15", ip="10.9.0.92", name="valid")).json()
    assert _metric(dev["id"], _normal_sample(_random.Random(1), bytes_sent_ps=-5)).status_code == 422
    assert _metric(dev["id"], _normal_sample(_random.Random(1), interval_seconds=0)).status_code == 422
    assert _metric("missing", _normal_sample(_random.Random(1))).status_code == 404
