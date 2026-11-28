import os

os.environ["DATABASE_URL"] = "sqlite:///./test_cyber_sentinel.db"
os.environ["DEMO_SEED"] = "true"

from fastapi.testclient import TestClient

from app.database import Base, engine
from app.database import SessionLocal
from app.main import app
from app.seed import seed_demo


client = TestClient(app)
Base.metadata.drop_all(bind=engine)
Base.metadata.create_all(bind=engine)
db = SessionLocal()
try:
    seed_demo(db)
finally:
    db.close()


def test_health():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_dashboard_seed_data():
    response = client.get("/api/dashboard")
    assert response.status_code == 200
    totals = response.json()["totals"]
    assert totals["networks"] >= 5
    assert totals["devices"] >= 20


def test_ingest_event_creates_risk():
    networks = client.get("/api/networks").json()
    response = client.post("/api/events", json={
        "network_id": networks[0]["id"],
        "event_type": "rogue_server",
        "metadata_json": {"unregistered": True, "invalid_certificate": True},
    })
    assert response.status_code == 200
    body = response.json()
    assert body["risk_score"] >= 40


def test_register_device_upserts_by_mac():
    network_id = client.get("/api/networks").json()[0]["id"]
    body = {"network_id": network_id, "name": "pc-1", "ip_address": "10.10.0.99",
            "mac_address": "AA:BB:CC:00:11:22", "device_type": "Laptop"}
    first = client.post("/api/devices", json=body).json()
    second = client.post("/api/devices", json={**body, "ip_address": "10.10.0.100"}).json()
    assert first["id"] == second["id"]
    assert second["ip_address"] == "10.10.0.100"


def test_trend_counts_ingested_events():
    network_id = client.get("/api/networks").json()[0]["id"]
    client.post("/api/events", json={"network_id": network_id, "event_type": "malicious_domain", "failed": True,
                                     "metadata_json": {"count": 6}})
    trend = client.get("/api/events/trend?hours=24").json()
    assert len(trend) == 24
    assert sum(p["events"] for p in trend) >= 1
    assert sum(p["threats"] for p in trend) >= 1


def test_login_rejects_bad_credentials():
    assert client.post("/api/auth/login", json={"username": "admin", "password": "wrong"}).status_code == 401
