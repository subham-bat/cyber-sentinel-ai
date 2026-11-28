# Cyber Sentinel AI

A production-oriented security operations platform for multi-network monitoring, behavioral anomaly detection, deception assets, rogue infrastructure detection, risk assessment, incident containment, and forensic visibility.

## Technology

- React 19 and TypeScript dashboard
- FastAPI backend
- PostgreSQL with SQLAlchemy
- Docker Compose deployment
- Recharts SOC visualization
- JWT authentication and role-ready API boundary

## Quick start

```bash
docker compose up --build
```

Open `http://localhost`. The API is available at `http://localhost:8000/docs`.

For local development:

```bash
cd backend
python -m pip install -r requirements.txt
uvicorn app.main:app --reload

cd ../frontend
npm install
npm run dev
```

Copy `.env.example` to `.env` before production deployment and replace every default secret.

## API smoke tests

```bash
curl http://localhost:8000/api/health
curl http://localhost:8000/api/dashboard
```

## Safety and scope

The included detections use synthetic/demo data and controlled event APIs. Automated response is modeled with approval and status changes; it does not execute OS firewall or endpoint commands. Real network sensors, Suricata/Zeek ingestion, and Keycloak integration should be deployed through approved infrastructure adapters.
