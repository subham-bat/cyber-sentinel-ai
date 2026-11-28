from __future__ import annotations


RISK_LABELS = ((85, "critical"), (65, "high"), (40, "medium"), (0, "low"))


def classify_risk(score: int) -> str:
    for threshold, label in RISK_LABELS:
        if score >= threshold:
            return label
    return "low"


def score_event(event_type: str, *, bytes_transferred: int = 0, failed: bool = False, metadata: dict | None = None) -> tuple[int, list[str]]:
    metadata = metadata or {}
    factors: list[str] = []
    score = 0

    if bytes_transferred >= 5 * 1024 * 1024:
        score += 25
        factors.append("Abnormal data transfer")
    if failed:
        score += 20
        factors.append("Failed authentication or access")
    if event_type in {"decoy_access", "honeytoken_access"}:
        score += 35
        factors.append("Honeytoken access")
    if event_type in {"rogue_server", "fake_login", "suspicious_service"}:
        score += 30
        factors.append("Suspicious deceptive infrastructure")
    if event_type == "lateral_connection":
        score += 28
        factors.append("Potential lateral movement")
    if event_type == "malicious_domain":
        score += 22
        factors.append("Known suspicious domain")
    if event_type == "new_device":
        score += 15
        factors.append("New device appeared on the network")
    if int(metadata.get("count", 0) or 0) >= 5:
        score += 25
        factors.append("Repeated failures in one interval (possible brute force)")
    if metadata.get("unregistered"):
        score += 10
        factors.append("Unregistered asset")
    if metadata.get("invalid_certificate"):
        score += 12
        factors.append("Invalid or suspicious certificate")

    return min(score, 100), factors
