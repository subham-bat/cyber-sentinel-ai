"""Pure lateral-movement rules: which connections matter, how they are scored, and incident text."""
from __future__ import annotations

from dataclasses import dataclass, field

# port -> (service name, base points, MITRE ATT&CK technique)
ADMIN_PORTS: dict[int, tuple[str, int, str]] = {
    22: ("SSH", 24, "T1021.004"),
    23: ("Telnet", 30, "T1021"),
    135: ("RPC", 18, "T1021"),
    139: ("NetBIOS", 12, "T1021.002"),
    445: ("SMB file sharing", 30, "T1021.002"),
    3389: ("Remote Desktop", 32, "T1021.001"),
    5900: ("VNC", 28, "T1021.005"),
    5985: ("WinRM", 32, "T1021.006"),
    5986: ("WinRM (TLS)", 32, "T1021.006"),
}

INCIDENT_THRESHOLD = 40       # below this a new path is listed for review but raises no incident
GROUP_WINDOW_MINUTES = 10     # same path again inside this window extends one incident
FANOUT_WINDOW_MINUTES = 10    # new paths from one origin inside this window are counted together
SWEEP_AT, WIDE_SWEEP_AT = 3, 6


@dataclass
class FlowAssessment:
    score: int
    signals: list[dict] = field(default_factory=list)   # [{"text": ..., "points": n}]
    technique: str = "T1021"
    incident: bool = False
    sweep: bool = False


def service_name(port: int) -> str:
    return ADMIN_PORTS.get(port, (f"port {port}", 0, "T1021"))[0]


def assess_flow(port: int, direction: str, *, peer_known: bool, peer_flagged: bool, origin_flagged: bool,
                fanout: int, account: str | None = None) -> FlowAssessment:
    """Score one connection that was not seen while learning.

    `fanout` is the number of different devices this origin has newly reached (this one included) recently.
    A single new path to a known device is only listed; it takes a second sign to become an incident.
    """
    name, base, technique = ADMIN_PORTS.get(port, (f"port {port}", 10, "T1021"))
    signals = [{"text": f"New {name} path that was not seen while the network was learning", "points": base}]
    if direction == "inbound":
        signals.append({"text": "Another device connected into this computer", "points": 10})
    if not peer_known:
        signals.append({"text": "The other end is not a registered device", "points": 10})
    if peer_flagged:
        signals.append({"text": "The other device is already flagged as suspicious", "points": 20})
    if origin_flagged:
        signals.append({"text": "The device starting the connection already has an open serious alert", "points": 15})
    sweep = fanout >= SWEEP_AT
    if fanout >= WIDE_SWEEP_AT:
        signals.append({"text": f"Reached {fanout} different devices on admin ports within {FANOUT_WINDOW_MINUTES} minutes", "points": 45})
    elif sweep:
        signals.append({"text": f"Reached {fanout} different devices on admin ports within {FANOUT_WINDOW_MINUTES} minutes", "points": 30})
    if account:
        signals.append({"text": f"Logon account: {account}", "points": 0})
    score = min(sum(s["points"] for s in signals), 100)
    return FlowAssessment(score=score, signals=signals, technique=technique, incident=score >= INCIDENT_THRESHOLD, sweep=sweep)


def incident_title(direction: str, origin_name: str, target_name: str, service: str, sweep: bool) -> str:
    if sweep:
        return f"Lateral movement sweep from {origin_name}" if direction == "outbound" else f"Several devices connecting into {target_name}"
    return f"Lateral movement: {origin_name} \u2192 {target_name} ({service})"


def flow_entry(peer: str, port: int, direction: str, score: int) -> dict:
    return {"peer": peer, "port": port, "service": service_name(port), "direction": direction, "score": score}


def merge_flows(evidence: dict, entry: dict, flow_id: str, now_iso: str) -> dict:
    merged = dict(evidence)
    flows = list(merged.get("flows", []))
    if not any(f["peer"] == entry["peer"] and f["port"] == entry["port"] and f["direction"] == entry["direction"] for f in flows):
        flows.append(entry)
    ids = list(merged.get("flow_ids", []))
    if flow_id not in ids:
        ids.append(flow_id)
    merged.update(flows=flows, flow_ids=ids, devices_reached=len({f["peer"] for f in flows}), last_seen=now_iso)
    return merged
