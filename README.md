# Cyber Sentinel AI

A security operations dashboard that monitors networks and devices, scores security events, tracks decoy (honeytoken) assets, raises incidents and records containment. It runs on real data: nothing is pre-filled, and every number on screen comes from the database.

## What is built

| Area | Status |
| --- | --- |
| Login (JWT), API, PostgreSQL | Working |
| Overview dashboard (trend, risk score, incidents, top devices) | Working |
| Networks page (live counts, add network) | Working |
| Devices page (filter, trust, rename, type, online status) | Working |
| Collector (this PC + LAN ARP table, new devices, outbound traffic, failed Windows logons) | Working |
| Decoy assets and incident containment (API only) | Working, no page yet |
| Live Threats page (filters, evidence, investigate, contain, release) | Working |
| Other sidebar tabs | Placeholders, marked "Not built yet" |

Containment only changes a status in the database. It does not block anything on the real network.

## Run it (Windows PowerShell, Docker Desktop running)

1. Copy `.env.example` to `.env` and set your own `POSTGRES_PASSWORD`, `JWT_SECRET` and `ADMIN_PASSWORD`. Keep `DEMO_SEED=false`.
2. Start: `docker compose up -d --build`
3. Open `http://localhost` and sign in as `admin`. The API docs are at `http://localhost:8000/docs`.
4. Start the collector in an Administrator PowerShell (needed to read failed logons):

```powershell
cd collector
pip install -r requirements.txt
$env:SENTINEL_PASSWORD = "<your ADMIN_PASSWORD>"
python collector.py
```

5. Stop: `docker compose down`. Add `-v` only if you want to wipe the database.

VS Code users can run the same steps from Ctrl+Shift+P, "Tasks: Run Task" (tasks 1 to 9).

## Tests

```powershell
docker compose build backend
docker compose run --rm --no-deps -v "${PWD}/backend/tests:/app/tests" backend python -m pytest -q tests
```

The tests use a throwaway SQLite file and real login. They never touch your Postgres data.

## Testing detections

- Real: generate failed logons with `1..12 | ForEach-Object { net use \\localhost\IPC$ /user:fakeuser "wrong$_" 2>$null | Out-Null }` and watch the collector.
- Simulated: `powershell -File scripts/simulate_attacks.ps1 -Password "<your ADMIN_PASSWORD>"` sends six scripted attack events to the API. These are simulations, not real attacks, and should be labelled that way in any report.

## Limits

The collector only sees what this PC and its ARP table can see. It is not a full network sensor such as Zeek or Suricata. Risk scores are a rule-based index, not an attack probability.
