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
| Anomaly AI page (per-device learned baseline + Isolation Forest on live collector telemetry, explains every alert, "Mark as normal" feedback) | Working |
| Honeypots page + decoy files (planted bait files; detects open, change and delete with the program and account responsible; auto-restores) | Working |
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

## Decoy (honeytoken) files

When the collector starts it plants four synthetic bait files in `Documents\Sentinel_Decoys` (fake passwords, VPN login, cloud keys, database dump) and registers them on the Honeypots page. Run the collector as Administrator to also detect files being **opened**; without it, changes and deletions are still caught. To try it, use VS Code task 10 or:

```powershell
powershell -File scripts/test_decoys.ps1 -Action read     # or modify / delete
```

Settings: `SENTINEL_DECOYS=0` turns decoys off, `SENTINEL_DECOY_DIR` moves the folder, `SENTINEL_DECOY_IGNORE=backupagent.exe` ignores a trusted program. Antivirus and the search indexer are ignored by default.

## Anomaly AI

The collector measures its own computer every interval (outbound/inbound traffic, connections, remote addresses, new addresses, failed logons) and sends it to the API. Each device learns its own normal from at least 200 ordinary samples (about 33 minutes at `SENTINEL_INTERVAL=10`, about 100 minutes at the default 30 s), then unusual intervals raise an "Anomalous behavior" incident that lists which measures broke their normal peak. Flagged and simulated intervals are never learned from. `SENTINEL_METRICS=0` turns telemetry off.

Try it: VS Code task 12 shows learning progress; once the page says **Watching**, task 13 sends a simulated spike (marked simulated). On a false alarm use **Mark as normal** in Live Threats.

## Tests

```powershell
docker compose build backend
docker compose run --rm --no-deps -v "${PWD}/backend/tests:/app/tests" backend python -m pytest -q tests
```

Collector tests (decoy detection, no Docker needed; `pip install pytest` once): `python -m pytest -q collector/tests`

The backend tests use a throwaway SQLite file and real login. They never touch your Postgres data.

## Testing detections

- Real: generate failed logons with `1..12 | ForEach-Object { net use \\localhost\IPC$ /user:fakeuser "wrong$_" 2>$null | Out-Null }` and watch the collector.
- Simulated: `powershell -File scripts/simulate_attacks.ps1 -Password "<your ADMIN_PASSWORD>"` sends six scripted attack events to the API. These are simulations, not real attacks, and should be labelled that way in any report.

## Limits

The collector only sees what this PC and its ARP table can see. It is not a full network sensor such as Zeek or Suricata. Risk scores are a rule-based index, not an attack probability.
