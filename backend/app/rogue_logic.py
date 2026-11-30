"""Pure rogue-infrastructure rules. A new or unregistered server is NOT automatically malicious:
a service is called suspicious only when several independent kinds of evidence agree."""
from __future__ import annotations

from dataclasses import dataclass, field

WELL_KNOWN = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 135: "RPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB file sharing", 1433: "SQL Server", 3306: "MySQL", 3389: "Remote Desktop",
    5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM", 6379: "Redis", 8000: "HTTP (alt)", 8080: "HTTP (alt)",
    8443: "HTTPS (alt)", 27017: "MongoDB",
}
AUTH_PORTS = {21, 22, 23, 445, 1433, 3306, 3389, 5432, 5900, 5985, 6379, 27017}
SCRIPT_RUNTIMES = {"python", "python3", "pythonw", "py", "node", "php", "ruby", "perl", "nc", "ncat", "netcat", "socat",
                   "powershell", "pwsh"}
USER_FOLDERS = ("\\temp\\", "\\appdata\\", "\\downloads\\", "\\users\\public\\", "/tmp/", "/var/tmp/", "/dev/shm/")
CERT_POINTS = {"self_signed": 15, "expired": 12, "untrusted_issuer": 10}
CERT_TEXT = {"self_signed": "Self-signed certificate", "expired": "Expired certificate",
             "untrusted_issuer": "Certificate from an unknown issuer"}

SUSPICIOUS_AT = 40
MIN_CATEGORIES = 2     # independent kinds of evidence needed before a service is called suspicious
PROCESS_CAP = 15


@dataclass
class ServiceAssessment:
    score: int
    signals: list[dict] = field(default_factory=list)   # [{"text", "points", "category"}]
    suspicious: bool = False
    technique: str | None = None
    note: str = ""


def service_name(port: int) -> str:
    return WELL_KNOWN.get(port, "Unknown service")


def _process_signals(process: str | None, path: str | None) -> list[dict]:
    out = []
    name = (process or "").lower()
    if name.endswith(".exe"):
        name = name[:-4]
    if name in SCRIPT_RUNTIMES:
        out.append({"text": f"Served by a script interpreter ({process})", "points": 10, "category": "process"})
    if path and any(marker in path.lower() for marker in USER_FOLDERS):
        out.append({"text": "The program runs from a temporary or user folder", "points": 10, "category": "process"})
    total = 0
    for s in out:  # cap the whole category so correlated process hints do not dominate
        s["points"] = min(s["points"], max(PROCESS_CAP - total, 0))
        total += s["points"]
    return out


def assess_service(port: int, *, device_trusted: bool, device_has_baseline: bool, has_login_form: bool = False,
                   cert_problem: str | None = None, process: str | None = None, process_path: str | None = None) -> ServiceAssessment:
    signals: list[dict] = []
    if not device_trusted:
        signals.append({"text": "Offered by a device that was never approved", "points": 35, "category": "identity"})
    elif device_has_baseline:
        signals.append({"text": "New service on a known device, not seen while learning", "points": 25, "category": "new"})
    else:
        signals.append({"text": "Service on a device with no learned services", "points": 20, "category": "new"})
    if port in AUTH_PORTS:
        signals.append({"text": f"Exposes a login or remote-access service ({service_name(port)})", "points": 15, "category": "exposure"})
    elif port not in WELL_KNOWN:
        signals.append({"text": "Runs on a non-standard port", "points": 5, "category": "exposure"})
    if has_login_form:
        signals.append({"text": "Its web page asks for a username and password", "points": 25, "category": "content"})
    if cert_problem in CERT_POINTS:
        signals.append({"text": CERT_TEXT[cert_problem], "points": CERT_POINTS[cert_problem], "category": "certificate"})
    signals += _process_signals(process, process_path)

    score = min(sum(s["points"] for s in signals), 100)
    categories = {s["category"] for s in signals}
    suspicious = score >= SUSPICIOUS_AT and len(categories) >= MIN_CATEGORIES
    technique = "T1056.003" if has_login_form else "T1557" if cert_problem else "T1200" if not device_trusted else None
    note = "" if suspicious else "Unverified: one sign is not enough to call it suspicious. Approve it if you know it, or watch it."
    return ServiceAssessment(score=score, signals=signals, suspicious=suspicious, technique=technique, note=note)


def incident_title(device_name: str, port: int) -> str:
    return f"Suspicious service: {device_name}:{port}"
