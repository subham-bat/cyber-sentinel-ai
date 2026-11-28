"""Pure decoy (honeytoken) rules: scoring, incident text and evidence merging. No database access."""
from __future__ import annotations

# kind -> how a decoy interaction is scored and described
KINDS: dict[str, dict] = {
    "read": {"score": 92, "status": "triggered", "verb": "opened", "title": "Decoy asset accessed", "technique": "T1555"},
    "modified": {"score": 95, "status": "tampered", "verb": "modified", "title": "Decoy asset tampered", "technique": "T1565"},
    "deleted": {"score": 95, "status": "missing", "verb": "deleted", "title": "Decoy asset deleted", "technique": "T1485"},
}

GROUP_WINDOW_MINUTES = 10  # repeat hits on the same decoy inside this window extend one incident


def incident_title(kind: str, decoy_name: str) -> str:
    return f"{KINDS[kind]['title']}: {decoy_name}"


def new_incident_fields(*, decoy_id: str, decoy_name: str, location: str | None, kind: str,
                        process: str | None, user: str | None, count: int, simulated: bool, now_iso: str) -> dict:
    meta = KINDS[kind]
    factors = [f"Honeytoken access: a synthetic decoy asset was {meta['verb']}"]
    if process:
        factors.append(f"Process: {process}")
    if user:
        factors.append(f"Account: {user}")
    if simulated:
        factors.append("Simulated trigger (test), not a real access")
    evidence = {
        "decoy_id": decoy_id, "asset": decoy_name, "kind": kind, "count": count,
        "processes": [process] if process else [], "users": [user] if user else [],
        "first_seen": now_iso, "last_seen": now_iso,
    }
    if location:
        evidence["location"] = location
    if simulated:
        evidence["simulated"] = True
    return {
        "title": incident_title(kind, decoy_name),
        "description": "; ".join(factors),
        "score": meta["score"],
        "technique": meta["technique"],
        "evidence": evidence,
    }


def merge_evidence(evidence: dict, *, count: int, process: str | None, user: str | None, now_iso: str) -> dict:
    """Fold another hit on the same decoy into an existing incident's evidence."""
    merged = dict(evidence)
    merged["count"] = int(merged.get("count", 0)) + count
    merged["last_seen"] = now_iso
    for key, value in (("processes", process), ("users", user)):
        values = list(merged.get(key, []))
        if value and value not in values:
            values.append(value)
        merged[key] = values
    return merged
