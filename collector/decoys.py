"""Decoy (honeytoken) files for the Cyber Sentinel collector. Standard library only.

* Creates synthetic bait files (fake passwords, VPN logins, cloud keys, a database dump). Every value is random
  and fake; each file carries a unique reference (SNTL-<token>) so a leaked copy can be traced back.
* Detects opening, modifying and deleting of those files:
    - Windows file auditing (Security log event 4663) shows WHO (account) and WHAT (process). Needs Administrator.
    - A size/modified-time comparison catches modification and deletion even without auditing.
  The collector never reads a decoy's contents after creating it, so it does not trigger its own alerts.
* Restores a clean copy after tampering, so the bait stays in place.
"""
from __future__ import annotations

import json
import ntpath
import os
import platform
import random
import re
import secrets
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass

EVENT_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

# Windows access-mask bits
READ_DATA, WRITE_DATA, APPEND_DATA, DELETE = 0x1, 0x2, 0x4, 0x10000

# Processes that touch every new file (antivirus, indexer). Lower-case file names.
DEFAULT_IGNORED = frozenset({
    "msmpeng.exe", "mpcmdrun.exe", "nissrv.exe", "searchindexer.exe", "searchprotocolhost.exe",
    "searchfilterhost.exe", "smartscreen.exe", "system",
})

FILE_AUDIT_SUBCATEGORY_GUID = "{0CCE921D-69AE-11D9-BED3-505054503030}"  # "File System", same in every language

_FIRST = ["Priya", "Rahul", "Ananya", "Vikram", "Sneha", "Arjun", "Meera", "Karan", "Isha", "Rohan", "Divya", "Aditya"]
_LAST = ["Nair", "Sharma", "Iyer", "Gupta", "Das", "Mehta", "Reddy", "Bose", "Kapoor", "Sen", "Rao", "Ghosh"]
_DEPT = ["Finance", "HR", "Engineering", "Sales", "IT", "Legal", "Operations"]
_WORDS = ["Blue", "Falcon", "River", "Maple", "Orbit", "Cedar", "Lotus", "Tiger", "Delta", "Summit", "Harbor", "Ember"]
_B62 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def new_token() -> str:
    return secrets.token_hex(6)


def _password(rng: random.Random) -> str:
    return f"{rng.choice(_WORDS)}{rng.choice(_WORDS).lower()}{rng.randint(10, 99)}{rng.choice('!@#$%')}"


def _passwords_csv(rng: random.Random, token: str) -> str:
    rows = ["record_id,employee,username,password,department,last_changed"]
    for i in range(14):
        first, last = rng.choice(_FIRST), rng.choice(_LAST)
        rows.append(",".join([
            f"SNTL-{token}-{i:03d}", f"{first} {last}", f"{first[0].lower()}{last.lower()}", _password(rng),
            rng.choice(_DEPT), f"2026-{rng.randint(1, 10):02d}-{rng.randint(1, 28):02d}"]))
    return "\n".join(rows) + "\n"


def _vpn_txt(rng: random.Random, token: str) -> str:
    return (
        "CORPORATE VPN ACCESS (do not share)\n"
        f"Config ID: SNTL-{token}\n\n"
        "Primary gateway : vpn1.corp-internal.example\n"
        "Backup gateway  : vpn2.corp-internal.example\n"
        f"Admin account   : svc_vpn_admin\nPassword        : {_password(rng)}\n"
        f"Pre-shared key  : {''.join(rng.choice(_B62) for _ in range(24))}\n"
        f"Emergency login : breakglass / {_password(rng)}\n"
    )


def _aws_json(rng: random.Random, token: str) -> str:
    key_id = "AKIASNTL" + "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(12))
    return json.dumps({
        "Comment": "production deploy user",
        "AccessKeyId": key_id,
        "SecretAccessKey": "".join(rng.choice(_B62 + "+/") for _ in range(40)),
        "Region": "ap-south-1",
        "ref": f"SNTL-{token}",
    }, indent=2) + "\n"


def _sql_dump(rng: random.Random, token: str) -> str:
    lines = ["-- Customer database backup", f"-- ref SNTL-{token}", "CREATE TABLE customers (id INT, name TEXT, email TEXT, password_hash TEXT);"]
    for i in range(1, 11):
        first, last = rng.choice(_FIRST), rng.choice(_LAST)
        digest = "".join(rng.choice(_B62 + "./") for _ in range(53))
        lines.append(f"INSERT INTO customers VALUES ({i}, '{first} {last}', '{first.lower()}.{last.lower()}@example.com', '$2b$12${digest}');")
    return "\n".join(lines) + "\n"


# (file name, asset type shown in the dashboard, content builder)
TEMPLATES = (
    ("Employee_Passwords.csv", "Fake file", _passwords_csv),
    ("VPN_Credentials.txt", "Fake credentials", _vpn_txt),
    ("aws_credentials.json", "Fake API keys", _aws_json),
    ("Customer_Database_Backup.sql", "Fake database", _sql_dump),
)
_BUILDERS = {name: builder for name, _t, builder in TEMPLATES}


def build_content(name: str, token: str) -> bytes:
    """Deterministic: the same name and token always give the same bytes, so a clean copy can be restored."""
    return _BUILDERS[name](random.Random(token), token).encode("utf-8")


def path_key(path: str) -> str:
    return os.path.normcase(os.path.normpath(path))


def classify_mask(mask: int) -> str | None:
    if mask & DELETE:
        return "deleted"
    if mask & (WRITE_DATA | APPEND_DATA):
        return "modified"
    if mask & READ_DATA:
        return "read"
    return None


def process_name(path: str) -> str:
    return ntpath.basename(path.replace("/", "\\")).lower()


def is_admin() -> bool:
    if platform.system() == "Windows":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


@dataclass
class DecoyFile:
    name: str
    asset_type: str
    path: str
    token: str
    decoy_id: str | None = None
    stat: tuple[int, int] | None = None  # (size, mtime_ns) of the clean copy


@dataclass
class Hit:
    decoy: DecoyFile
    kind: str  # read | modified | deleted
    process: str | None
    user: str | None
    count: int = 1


def parse_4663(xml_text: str) -> list[dict]:
    """Parse `wevtutil qe Security ... /f:xml` output for event 4663 (an attempt was made to access an object)."""
    text = re.sub(r"<\?xml[^>]*\?>", "", xml_text)
    try:
        root = ET.fromstring("<Events>" + text + "</Events>")
    except ET.ParseError:
        return []
    events = []
    for ev in root.findall("e:Event", EVENT_NS):
        data = {d.get("Name"): (d.text or "").strip() for d in ev.findall("e:EventData/e:Data", EVENT_NS)}
        try:
            record = int(ev.findtext("e:System/e:EventRecordID", default="0", namespaces=EVENT_NS))
            mask = int(data.get("AccessMask", "0") or "0", 0)
            pid = int(data.get("ProcessId", "0") or "0", 0)
        except ValueError:
            continue
        events.append({
            "record": record, "path": data.get("ObjectName", ""), "mask": mask, "pid": pid,
            "process": data.get("ProcessName", ""), "user": data.get("SubjectUserName", ""),
            "domain": data.get("SubjectDomainName", ""),
        })
    return events


def read_audit_events(last_record: int) -> tuple[list[dict], int]:
    """File-access audit events (4663) newer than last_record. Needs an Administrator shell."""
    if platform.system() != "Windows":
        return [], last_record
    cmd = ["wevtutil", "qe", "Security", "/q:*[System[(EventID=4663)]]", "/c:200", "/rd:true", "/f:xml"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return [], last_record
    if proc.returncode != 0 or not proc.stdout.strip():
        return [], last_record
    events = [e for e in parse_4663(proc.stdout) if e["record"] > last_record]
    return events, max([last_record] + [e["record"] for e in events])


_AUDIT_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$rights = 'ReadData,WriteData,AppendData,Delete'
$dir = $env:SENTINEL_AUDIT_DIR
$acl = Get-Acl -LiteralPath $dir -Audit
$acl.AddAuditRule((New-Object System.Security.AccessControl.FileSystemAuditRule('Everyone', $rights, 'ObjectInherit', 'InheritOnly', 'Success')))
Set-Acl -LiteralPath $dir -AclObject $acl
foreach ($f in ($env:SENTINEL_AUDIT_FILES -split '\|')) {
  if ($f -and (Test-Path -LiteralPath $f)) {
    $fa = Get-Acl -LiteralPath $f -Audit
    $fa.AddAuditRule((New-Object System.Security.AccessControl.FileSystemAuditRule('Everyone', $rights, 'None', 'None', 'Success')))
    Set-Acl -LiteralPath $f -AclObject $fa
  }
}
'AUDIT_OK'
"""


def enable_file_auditing(directory: str, files: list[str]) -> tuple[bool, str]:
    """Turn on Windows 'File System' auditing and audit opens/changes/deletes of the decoy files."""
    if platform.system() != "Windows":
        return False, "file-open detection is Windows-only"
    if not is_admin():
        return False, "file-open detection needs an Administrator PowerShell"
    try:
        policy = subprocess.run(["auditpol", "/set", f"/subcategory:{FILE_AUDIT_SUBCATEGORY_GUID}", "/success:enable"],
                                capture_output=True, text=True, timeout=30)
        if policy.returncode != 0:
            return False, f"auditpol failed: {(policy.stdout + policy.stderr).strip()}"
        env = dict(os.environ, SENTINEL_AUDIT_DIR=directory, SENTINEL_AUDIT_FILES="|".join(files))
        ps = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", _AUDIT_SCRIPT],
                            capture_output=True, text=True, timeout=60, env=env)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"could not run auditing setup: {exc}"
    if "AUDIT_OK" not in ps.stdout:
        return False, f"setting audit rules failed: {(ps.stderr or ps.stdout).strip()[:300]}"
    return True, "file auditing enabled"


class DecoyManager:
    def __init__(self, directory: str, state_path: str, ignored: set[str] | None = None, own_pid: int | None = None):
        self.directory = directory
        self.state_path = state_path
        self.ignored = set(DEFAULT_IGNORED) | {p.strip().lower() for p in (ignored or set()) if p.strip()}
        self.own_pid = own_pid if own_pid is not None else os.getpid()
        self.files: list[DecoyFile] = []

    # ---- state
    def _load_state(self) -> dict:
        try:
            with open(self.state_path, encoding="utf-8") as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save_state(self) -> None:
        state = {d.name: {"token": d.token, "stat": list(d.stat) if d.stat else None} for d in self.files}
        tmp = self.state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=2)
        os.replace(tmp, self.state_path)

    # ---- files
    def _write(self, decoy: DecoyFile) -> None:
        with open(decoy.path, "wb") as fh:
            fh.write(build_content(decoy.name, decoy.token))
        st = os.stat(decoy.path)
        decoy.stat = (st.st_size, st.st_mtime_ns)

    def provision(self) -> list[DecoyFile]:
        """Create any missing decoys. Files already known from an earlier run are left as they are, so changes made
        while the collector was off are noticed by the first check_tamper()."""
        os.makedirs(self.directory, exist_ok=True)
        state = self._load_state()
        self.files = []
        for name, asset_type, _builder in TEMPLATES:
            entry = state.get(name) if isinstance(state.get(name), dict) else None
            decoy = DecoyFile(name, asset_type, os.path.join(self.directory, name),
                              token=entry["token"] if entry and entry.get("token") else new_token())
            if entry and entry.get("stat"):
                decoy.stat = (int(entry["stat"][0]), int(entry["stat"][1]))
            else:
                self._write(decoy)
            self.files.append(decoy)
        self._save_state()
        return self.files

    def restore(self, decoy: DecoyFile) -> None:
        self._write(decoy)
        self._save_state()

    def check_tamper(self, skip: set[str] | None = None) -> list[Hit]:
        """Size / modified-time comparison. Uses only file attributes, which never triggers an audit event."""
        hits = []
        for decoy in self.files:
            if skip and decoy.name in skip:
                continue
            try:
                st = os.stat(decoy.path)
            except FileNotFoundError:
                hits.append(Hit(decoy, "deleted", "unknown (no audit record)", None))
                continue
            except OSError:
                continue
            if (st.st_size, st.st_mtime_ns) != decoy.stat:
                hits.append(Hit(decoy, "modified", "unknown (no audit record)", None))
        return hits

    def hits_from_events(self, events: list[dict]) -> list[Hit]:
        """Turn audit events into grouped hits on decoy files, dropping our own and antivirus/indexer activity."""
        by_path = {path_key(d.path): d for d in self.files}
        grouped: dict[tuple, Hit] = {}
        for ev in events:
            decoy = by_path.get(path_key(ev["path"])) if ev["path"] else None
            if decoy is None or ev["pid"] == self.own_pid:
                continue
            if process_name(ev["process"]) in self.ignored:
                continue
            kind = classify_mask(ev["mask"])
            if kind is None:
                continue
            user = (f"{ev['domain']}\\{ev['user']}" if ev.get("domain") else ev["user"]) or None
            key = (decoy.name, kind, ev["process"], user)
            if key in grouped:
                grouped[key].count += 1
            else:
                grouped[key] = Hit(decoy, kind, ev["process"] or None, user)
        return list(grouped.values())
