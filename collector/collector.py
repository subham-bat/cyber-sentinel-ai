"""Cyber Sentinel collector: sends REAL observations from this machine and its LAN to the API.

What it reports (all from your own machine / your own network):
  * this host, registered as a device
  * devices seen in the local ARP table (first scan = baseline, later arrivals = "new_device" events)
  * outbound traffic volume per interval (psutil network counters)
  * failed Windows logons (Security log, event 4625) -- needs an Administrator shell
  * behaviour metrics every interval (traffic rates, open connections, new remote addresses, failed logons) that
    the backend's Anomaly AI learns from
  * decoy (honeytoken) files: synthetic bait files in a folder; opening, changing or deleting one raises a critical
    alert with the process and account responsible (opening needs an Administrator shell; see decoys.py)

Config via environment variables:
  SENTINEL_API   default http://localhost:8000
  SENTINEL_USER / SENTINEL_PASSWORD   the ADMIN_USERNAME / ADMIN_PASSWORD from .env
  SENTINEL_NETWORK   network name to create/use   (default "Home LAN")
  SENTINEL_CIDR      e.g. 192.168.1.0/24          (default "192.168.1.0/24")
  SENTINEL_INTERVAL  seconds between scans         (default 30)
  SENTINEL_METRICS   1 to send behaviour metrics for Anomaly AI, 0 to turn off  (default 1)
                     (a shorter SENTINEL_INTERVAL, e.g. 10, lets the model finish learning sooner)
  SENTINEL_LATERAL   1 to watch connections to/from other LAN devices on admin ports (SMB, RDP, SSH...)  (default 1)
  SENTINEL_SERVICES  1 to report the network services this computer offers                  (default 1)
  SENTINEL_PROBE     1 to check what other LAN devices offer (a few TCP connects + one page fetch each, every
                     SENTINEL_PROBE_EVERY seconds, default 600). Only your own LAN. 0 turns it off   (default 1)
  SENTINEL_DECOYS    1 to plant and watch decoy files, 0 to turn off  (default 1)
  SENTINEL_DECOY_DIR folder for the decoys         (default ~/Documents/Sentinel_Decoys)
  SENTINEL_DECOY_INTERVAL  seconds between decoy checks   (default 5)
  SENTINEL_DECOY_IGNORE    extra process names to ignore, comma separated (e.g. backupagent.exe)
"""
from __future__ import annotations

import json
import os
import platform
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
import xml.etree.ElementTree as ET

import psutil

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from decoys import DecoyManager, enable_file_auditing, read_audit_events  # noqa: E402
from metrics import SeenStore, Sampler  # noqa: E402
from netwatch import FlowWatcher, ListenWatcher, Prober, recent_network_logons  # noqa: E402

API = os.environ.get("SENTINEL_API", "http://localhost:8000").rstrip("/")
USER = os.environ.get("SENTINEL_USER", "admin")
PASSWORD = os.environ.get("SENTINEL_PASSWORD", "")
NETWORK_NAME = os.environ.get("SENTINEL_NETWORK", "Home LAN")
CIDR = os.environ.get("SENTINEL_CIDR", "192.168.1.0/24")
INTERVAL = int(os.environ.get("SENTINEL_INTERVAL", "30"))
MIN_TRAFFIC_BYTES = 1 * 1024 * 1024  # only report intervals with >= 1 MB outbound
METRICS_ENABLED = os.environ.get("SENTINEL_METRICS", "1") != "0"
SEEN_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "seen_remote_ips.json")
LATERAL_ENABLED = os.environ.get("SENTINEL_LATERAL", "1") != "0"
SERVICES_ENABLED = os.environ.get("SENTINEL_SERVICES", "1") != "0"
PROBE_ENABLED = os.environ.get("SENTINEL_PROBE", "1") != "0"
PROBE_EVERY = int(os.environ.get("SENTINEL_PROBE_EVERY", "600"))
DECOYS_ENABLED = os.environ.get("SENTINEL_DECOYS", "1") != "0"
DECOY_DIR = os.environ.get("SENTINEL_DECOY_DIR") or os.path.join(os.path.expanduser("~"), "Documents", "Sentinel_Decoys")
DECOY_INTERVAL = int(os.environ.get("SENTINEL_DECOY_INTERVAL", "5"))
DECOY_IGNORE = {p for p in os.environ.get("SENTINEL_DECOY_IGNORE", "").split(",") if p.strip()}
DECOY_STATE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "decoy_state.json")

ARP_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}).*?([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})")


def log(msg: str) -> None:
    print(time.strftime("%H:%M:%S"), msg, flush=True)


class Client:
    def __init__(self) -> None:
        self.token = ""

    def request(self, method: str, path: str, body: dict | None = None, auth: bool = True):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(API + path, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if auth:
            req.add_header("Authorization", f"Bearer {self.token}")
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return json.loads(resp.read() or b"null")
        except urllib.error.HTTPError as exc:
            if exc.code == 401 and auth:
                self.login()
                return self.request(method, path, body, auth)
            raise

    def login(self) -> None:
        result = self.request("POST", "/api/auth/login", {"username": USER, "password": PASSWORD}, auth=False)
        self.token = result["access_token"]


def local_mac() -> str:
    node = uuid.getnode()
    return ":".join(f"{(node >> shift) & 0xFF:02x}" for shift in range(40, -1, -8))


def local_ip() -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("10.255.255.255", 1))  # no packet is sent; picks the outbound interface
            return s.getsockname()[0]
        except OSError:
            return "127.0.0.1"


def parse_arp(text: str) -> dict[str, str]:
    """Return {mac: ip} from `arp -a` output (Windows or Linux/macOS)."""
    found: dict[str, str] = {}
    for line in text.splitlines():
        match = ARP_RE.search(line)
        if not match:
            continue
        ip, mac = match.group(1), match.group(2).lower().replace("-", ":")
        if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00") or mac.startswith("01:00:5e"):
            continue
        if ip.endswith(".255") or ip.startswith(("224.", "239.")):
            continue
        found[mac] = ip
    return found


def scan_arp() -> dict[str, str]:
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.SubprocessError):
        return {}
    return parse_arp(out)


def failed_logons_since(last_record: int) -> tuple[list[dict], int]:
    """Failed Windows logons (4625) newer than last_record. Needs Administrator."""
    if platform.system() != "Windows":
        return [], last_record
    cmd = ["wevtutil", "qe", "Security", "/q:*[System[(EventID=4625)]]", "/c:50", "/rd:true", "/f:xml"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return [], last_record
    if proc.returncode != 0 or not proc.stdout.strip():
        return [], last_record
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    root = ET.fromstring("<Events>" + re.sub(r"<\?xml[^>]*\?>", "", proc.stdout) + "</Events>")
    events, newest = [], last_record
    for ev in root.findall("e:Event", ns):
        record = int(ev.findtext("e:System/e:EventRecordID", default="0", namespaces=ns))
        if record <= last_record:
            continue
        newest = max(newest, record)
        data = {d.get("Name"): (d.text or "") for d in ev.findall("e:EventData/e:Data", ns)}
        events.append({"user": data.get("TargetUserName", ""), "ip": data.get("IpAddress", "")})
    return events, newest


class DecoyWatcher:
    """Plants decoy files, registers them with the API and reports every touch."""

    def __init__(self, client: Client, network_id: str, host_id: str) -> None:
        self.client = client
        self.host_id = host_id
        self.manager = DecoyManager(DECOY_DIR, DECOY_STATE, ignored=DECOY_IGNORE, own_pid=os.getpid())
        files = self.manager.provision()
        for decoy in files:
            registered = client.request("POST", "/api/decoys", {
                "network_id": network_id, "name": decoy.name, "asset_type": decoy.asset_type,
                "location": decoy.path, "device_id": host_id, "token": decoy.token,
            })
            decoy.decoy_id = registered["id"]
        log(f"decoys: {len(files)} armed in {DECOY_DIR}")
        self.audit_on, message = enable_file_auditing(DECOY_DIR, [d.path for d in files])
        if self.audit_on:
            log("decoys: file-open detection ON (Windows file auditing)")
        else:
            log(f"decoys: file-open detection OFF ({message}). Changes and deletions are still detected.")
        self.record = read_audit_events(0)[1] if self.audit_on else 0  # skip history

    def poll(self) -> None:
        hits, newest = [], self.record
        if self.audit_on:
            events, newest = read_audit_events(self.record)
            hits = self.manager.hits_from_events(events)
        audited = {h.decoy.name for h in hits if h.kind in ("modified", "deleted")}
        hits += self.manager.check_tamper(skip=audited)
        restore = []
        for hit in hits:
            if not hit.decoy.decoy_id:
                continue
            self.client.request("POST", f"/api/decoys/{hit.decoy.decoy_id}/access", {
                "kind": hit.kind, "process": hit.process, "user": hit.user, "count": hit.count,
                "device_id": self.host_id, "source_ip": local_ip(),
            })
            log(f"DECOY {hit.kind.upper()}: {hit.decoy.name} by {hit.process or 'unknown'}"
                f"{' (' + hit.user + ')' if hit.user else ''}" + (f" x{hit.count}" if hit.count > 1 else ""))
            if hit.kind in ("modified", "deleted"):
                restore.append(hit.decoy)
        self.record = newest  # only after everything was reported, so a failed report is retried
        for decoy in restore:
            self.manager.restore(decoy)
            log(f"decoys: restored clean copy of {decoy.name}")


class NetWatch:
    """Lateral-movement paths, services this computer offers, and (optionally) what other LAN devices offer."""

    def __init__(self, client: Client, network_id: str, host_id: str) -> None:
        self.client, self.network_id, self.host_id = client, network_id, host_id
        self.flows = FlowWatcher(psutil) if LATERAL_ENABLED else None
        self.listeners = ListenWatcher(psutil) if SERVICES_ENABLED else None
        self.prober = Prober() if SERVICES_ENABLED and PROBE_ENABLED else None
        self.next_probe = time.time() + 20
        self.logged_ok = False
        if self.flows:
            log("lateral movement: watching connections to other LAN devices on admin ports")
        if self.listeners:
            log("services: reporting what this computer offers to the network" + (f"; probing LAN devices every {PROBE_EVERY}s" if self.prober else ""))

    def tick(self) -> None:
        if self.flows:
            self.send_flows()
        if self.listeners:
            services = self.listeners.poll()
            if services is not None:
                try:
                    self.send_services(self.host_id, services, "this computer")
                except (urllib.error.URLError, OSError):
                    self.listeners.last_key = None  # send it again at the next tick
                    raise

    def send_flows(self) -> None:
        batch = self.flows.poll()
        if not batch:
            return
        if any(f["direction"] == "inbound" for f in batch):
            accounts = recent_network_logons(platform.system())
            for f in batch:
                if f["direction"] == "inbound" and f["peer_ip"] in accounts:
                    f["account"] = accounts[f["peer_ip"]]
        try:
            answer = self.client.request("POST", "/api/flows", {"device_id": self.host_id, "flows": batch})
        except (urllib.error.URLError, OSError):
            self.flows.retry(batch)
            raise
        for flow, result in zip(batch, answer.get("results", [])):
            if result["status"] == "new":
                arrow = "->" if flow["direction"] == "outbound" else "<-"
                log(f"LATERAL PATH {arrow} {flow['peer_ip']}:{flow['port']} new, risk {result['score']}"
                    + (" -> INCIDENT" if result.get("incident_id") else " (listed for review)"))
            elif answer.get("learning"):
                log(f"lateral movement: learned path {flow['peer_ip']}:{flow['port']} ({flow['direction']})")

    def send_services(self, device_id: str, services: list[dict], label: str) -> None:
        answer = self.client.request("POST", "/api/services", {"device_id": device_id, "services": services})
        for service, result in zip(services, answer.get("results", [])):
            if result["status"] in ("suspicious", "unverified"):
                log(f"SERVICE {result['status'].upper()}: {label} port {service['port']}"
                    f"{' (' + service['process'] + ')' if service.get('process') else ''} risk {result['score']}")
        if not self.logged_ok:
            self.logged_ok = True
            log(f"services: {len(services)} reported for {label}" + (" (learning what is normal)" if answer.get("learning") else ""))

    def probe_lan(self, visible_ips: set[str]) -> None:
        if not self.prober or time.time() < self.next_probe:
            return
        self.next_probe = time.time() + PROBE_EVERY
        devices = self.client.request("GET", f"/api/devices?network_id={self.network_id}")
        targets = {d["ip_address"]: d for d in devices if d["ip_address"] in visible_ips and d["id"] != self.host_id}
        for ip, services in self.prober.probe_many(targets).items():
            self.send_services(targets[ip]["id"], services, ip)


def main() -> int:
    if not PASSWORD:
        print("Set SENTINEL_PASSWORD (the ADMIN_PASSWORD from .env).", file=sys.stderr)
        return 2
    client = Client()
    client.login()

    networks = client.request("GET", "/api/networks")
    network = next((n for n in networks if n["name"] == NETWORK_NAME), None)
    if network is None:
        network = client.request("POST", "/api/networks", {"name": NETWORK_NAME, "cidr": CIDR, "environment": "home"})
        log(f"created network {NETWORK_NAME}")
    network_id = network["id"]

    host = client.request("POST", "/api/devices", {
        "network_id": network_id, "name": socket.gethostname(), "ip_address": local_ip(),
        "mac_address": local_mac(), "device_type": "Collector host", "is_trusted": True,
    })
    host_id = host["id"]
    log(f"registered host {host['name']} ({host['ip_address']})")

    known = set(scan_arp())  # baseline: everything present at start is registered, not alerted
    for mac, ip in scan_arp().items():
        client.request("POST", "/api/devices", {
            "network_id": network_id, "name": f"host-{ip}", "ip_address": ip,
            "mac_address": mac, "device_type": "LAN device", "is_trusted": True,
        })
    log(f"baseline: {len(known)} LAN devices registered")

    last_sent = psutil.net_io_counters().bytes_sent
    last_record = 0
    _, last_record = failed_logons_since(0)  # skip historical failures

    watcher = DecoyWatcher(client, network_id, host_id) if DECOYS_ENABLED else None
    sampler = Sampler(psutil, SeenStore(SEEN_PATH)) if METRICS_ENABLED else None
    netwatch = NetWatch(client, network_id, host_id) if (LATERAL_ENABLED or SERVICES_ENABLED) else None
    pending_failed = 0
    last_metrics_log = 0
    next_scan = time.time() + INTERVAL
    fast_tick = bool(watcher or netwatch)
    while True:
        time.sleep(DECOY_INTERVAL if fast_tick else INTERVAL)
        try:
            if watcher:
                watcher.poll()
            if netwatch:
                netwatch.tick()
            if fast_tick and time.time() < next_scan:
                continue
            next_scan = time.time() + INTERVAL

            # 0) heartbeat: keeps "online" status and IPs current for everything we can see
            seen = scan_arp()
            beat = [{"mac_address": mac, "ip_address": ip} for mac, ip in seen.items()]
            beat.append({"mac_address": local_mac(), "ip_address": local_ip()})
            client.request("POST", "/api/devices/heartbeat", {"devices": beat})
            if netwatch:
                netwatch.probe_lan(set(seen.values()))

            # 1) new devices on the LAN
            for mac, ip in seen.items():
                if mac in known:
                    continue
                known.add(mac)
                device = client.request("POST", "/api/devices", {
                    "network_id": network_id, "name": f"unknown-{ip}", "ip_address": ip,
                    "mac_address": mac, "device_type": "Unknown", "is_trusted": False,
                })
                result = client.request("POST", "/api/events", {
                    "network_id": network_id, "device_id": device["id"], "event_type": "new_device",
                    "source_ip": ip, "metadata_json": {"unregistered": True, "mac": mac},
                })
                log(f"new device {ip} {mac} -> risk {result['risk_score']}")

            # 2) outbound traffic
            sent = psutil.net_io_counters().bytes_sent
            delta, last_sent = max(sent - last_sent, 0), sent
            if delta >= MIN_TRAFFIC_BYTES:
                result = client.request("POST", "/api/events", {
                    "network_id": network_id, "device_id": host_id, "event_type": "data_transfer",
                    "source_ip": local_ip(), "bytes_transferred": delta,
                    "metadata_json": {"interval_seconds": INTERVAL},
                })
                log(f"outbound {delta / 1048576:.1f} MB -> risk {result['risk_score']}")

            # 3) failed logons (Windows, Administrator)
            failures, last_record = failed_logons_since(last_record)
            if failures:
                result = client.request("POST", "/api/events", {
                    "network_id": network_id, "device_id": host_id, "event_type": "failed_login",
                    "source_ip": failures[0]["ip"] or None, "failed": True,
                    "metadata_json": {"count": len(failures), "users": sorted({f["user"] for f in failures})},
                })
                log(f"{len(failures)} failed logons -> risk {result['risk_score']}")
            pending_failed += len(failures)

            # 4) behaviour metrics for Anomaly AI
            if sampler:
                sample = sampler.sample(INTERVAL, pending_failed)
                answer = client.request("POST", "/api/metrics", {"device_id": host_id, "network_id": network_id, **sample})
                pending_failed = 0
                if answer.get("flagged"):
                    log(f"ANOMALY risk {answer['risk']}: {(answer.get('reasons') or ['unusual behaviour'])[0]}")
                elif answer.get("status") == "learning" and answer["samples"] - last_metrics_log >= 10:
                    last_metrics_log = answer["samples"]
                    log(f"anomaly model: learning {answer['samples']}/{answer['needed']} samples")
                elif answer.get("status") == "active" and last_metrics_log != -1:
                    last_metrics_log = -1
                    log("anomaly model: active, watching for unusual behaviour")
        except (urllib.error.URLError, OSError) as exc:
            log(f"API unreachable, will retry: {exc}")


if __name__ == "__main__":
    raise SystemExit(main())
