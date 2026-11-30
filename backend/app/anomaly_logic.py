"""Pure rules for the Anomaly AI: what 'normal' looks like, how big a spike is, and how it is explained.

Each device is compared with its own history: a security-relevant measure must rise well above that device's normal
peak (99th percentile). A spike of CONFIRM_RATIO or more is flagged on its own. A smaller spike (SPIKE_RATIO or more)
needs corroboration: the Isolation Forest (anomaly_model.py) also finds the whole sample unusual, or a second measure
spikes at the same time. Measured behaviour of the forest: it scores every value beyond its training range the same,
so it cannot size a spike and is not trusted alone; the per-device baseline sizes and explains it.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field

FEATURES = ("bytes_sent_ps", "bytes_recv_ps", "packets_sent_ps", "packets_recv_ps",
            "connections", "remote_ips", "new_remote_ips", "failed_logons")
# Measures that can raise an alert. Inbound traffic and packet rates only help the model see the bigger picture.
TRIGGERS = ("bytes_sent_ps", "connections", "remote_ips", "new_remote_ips", "failed_logons")
# A device that is normally idle should not alert on trivial amounts, so "normal peak" never counts as lower than this.
FLOORS = {"bytes_sent_ps": 102_400.0, "connections": 20.0, "remote_ips": 10.0, "new_remote_ips": 5.0, "failed_logons": 3.0}

SPIKE_RATIO = 3.0      # a trigger measure must be this many times its normal peak to count
CONFIRM_RATIO = 5.0   # a spike this large is flagged on its own
MIN_RISK, MAX_RISK = 40, 90
FULL_SCALE_RATIO = 50.0  # ratio at which the risk reaches MAX_RISK
GROUP_WINDOW_MINUTES = 10

MITRE = {"bytes_sent_ps": "T1041", "failed_logons": "T1110", "connections": "T1046", "remote_ips": "T1046", "new_remote_ips": "T1046"}


def percentile(values: list[float], q: float) -> float:
    """Linear-interpolated percentile, q in 0..100."""
    if not values:
        return 0.0
    ordered = sorted(values)
    pos = (len(ordered) - 1) * q / 100
    low, high = math.floor(pos), math.ceil(pos)
    return ordered[low] + (ordered[high] - ordered[low]) * (pos - low)


def build_baseline(rows: list[dict]) -> dict[str, dict[str, float]]:
    """Per measure: the typical value (median) and the normal peak (99th percentile) of past ordinary behaviour."""
    return {f: {"typical": percentile([r[f] for r in rows], 50), "normal_max": percentile([r[f] for r in rows], 99)}
            for f in FEATURES}


def ratio(feature: str, value: float, baseline: dict) -> float:
    reference = max(baseline[feature]["normal_max"], FLOORS[feature])
    return value / reference


def fmt_rate(bytes_per_second: float) -> str:
    value = float(bytes_per_second)
    for unit in ("B/s", "KB/s", "MB/s"):
        if value < 1024:
            return f"{value:.0f} {unit}" if unit == "B/s" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GB/s"


def _count(x: float) -> str:
    return f"{x:.0f}"


def describe(feature: str, value: float, normal_max: float, times: float) -> str:
    shown = f"{times:.0f}x" if times >= 10 else f"{times:.1f}x"
    if feature == "bytes_sent_ps":
        return f"Outbound traffic {fmt_rate(value)}, normal peak {fmt_rate(max(normal_max, FLOORS[feature]))} ({shown})"
    text = {
        "connections": "open connections",
        "remote_ips": "different remote addresses contacted",
        "new_remote_ips": "remote addresses never seen before",
        "failed_logons": "failed logons",
    }[feature]
    return f"{_count(value)} {text}, normal peak {_count(max(normal_max, FLOORS[feature]))} ({shown})"


@dataclass
class Assessment:
    flagged: bool
    risk: int = 0
    peak_ratio: float = 0.0
    peak_feature: str | None = None
    features: dict[str, dict] = field(default_factory=dict)  # only the measures that spiked
    reasons: list[str] = field(default_factory=list)
    technique: str | None = None


def risk_from_ratio(peak: float, spiking: int) -> int:
    """40 at a 3x spike rising to 90 around 50x, plus a little when several measures spike together."""
    span = math.log(FULL_SCALE_RATIO / SPIKE_RATIO)
    scaled = min(max(math.log(max(peak, SPIKE_RATIO) / SPIKE_RATIO) / span, 0.0), 1.0)
    return min(95, round(MIN_RISK + (MAX_RISK - MIN_RISK) * scaled) + min(max(spiking - 1, 0) * 3, 9))


def assess(sample: dict, baseline: dict, model_says_unusual: bool) -> Assessment:
    ratios = {f: ratio(f, float(sample[f]), baseline) for f in TRIGGERS}
    spikes = {f: r for f, r in ratios.items() if r >= SPIKE_RATIO}
    if not spikes:
        return Assessment(flagged=False)
    peak_feature = max(spikes, key=spikes.get)
    peak = spikes[peak_feature]
    corroborated = model_says_unusual or len(spikes) >= 2
    if not (peak >= CONFIRM_RATIO or corroborated):
        return Assessment(flagged=False, peak_ratio=peak, peak_feature=peak_feature)
    ordered = sorted(spikes, key=spikes.get, reverse=True)
    return Assessment(
        flagged=True,
        risk=risk_from_ratio(peak, len(spikes)),
        peak_ratio=round(peak, 1),
        peak_feature=peak_feature,
        features={f: {"value": round(float(sample[f]), 1), "typical": round(baseline[f]["typical"], 1),
                      "normal_max": round(max(baseline[f]["normal_max"], FLOORS[f]), 1), "ratio": round(spikes[f], 1)} for f in ordered},
        reasons=[describe(f, float(sample[f]), baseline[f]["normal_max"], spikes[f]) for f in ordered],
        technique=MITRE[peak_feature],
    )


def incident_title(device_name: str) -> str:
    return f"Anomalous behavior: {device_name}"


def new_incident_fields(*, device_id: str, device_name: str, a: Assessment, interval: int, simulated: bool, now_iso: str) -> dict:
    reasons = list(a.reasons) + (["Simulated sample (test), not real traffic"] if simulated else [])
    evidence = {"device_id": device_id, "kind": "anomaly", "samples": 1, "peak_ratio": a.peak_ratio,
                "interval_seconds": interval, "features": a.features, "first_seen": now_iso, "last_seen": now_iso}
    if simulated:
        evidence["simulated"] = True
    return {"title": incident_title(device_name), "description": "; ".join(reasons), "score": a.risk,
            "technique": a.technique, "evidence": evidence}


def merge_evidence(evidence: dict, a: Assessment, now_iso: str) -> dict:
    """Fold another flagged interval into an ongoing incident, keeping the worst reading of each measure."""
    merged = dict(evidence)
    merged["samples"] = int(merged.get("samples", 0)) + 1
    merged["peak_ratio"] = max(float(merged.get("peak_ratio", 0)), a.peak_ratio)
    merged["last_seen"] = now_iso
    features = dict(merged.get("features", {}))
    for name, info in a.features.items():
        if name not in features or info["ratio"] > features[name]["ratio"]:
            features[name] = info
    merged["features"] = features
    return merged
