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
