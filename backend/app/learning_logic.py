"""Learning window for network-level baselines (which paths and services are normal). Pure, no database."""
from __future__ import annotations

from datetime import datetime, timedelta


def learning_status(started_at: datetime | None, locked_at: datetime | None, now: datetime, minutes: int) -> dict:
    """Return {"learning": bool, "started_at", "ends_at"}.

    Learning starts with the first observation on a network and lasts `minutes`, unless an analyst locks it earlier.
    Everything first seen while learning counts as normal; everything first seen afterwards must earn its place.
    """
    if locked_at is not None:
        return {"learning": False, "started_at": started_at, "ends_at": locked_at}
    if started_at is None:
        return {"learning": True, "started_at": now, "ends_at": now + timedelta(minutes=minutes)}
    ends = started_at + timedelta(minutes=minutes)
    return {"learning": now < ends, "started_at": started_at, "ends_at": ends}
