"""Network sensors for lateral-movement and rogue-infrastructure detection.

  FlowWatcher    connections between this computer and other LAN devices on administrative ports (SMB, RDP, SSH, ...)
  ListenWatcher  network services this computer is offering (listening ports) and the program behind each
  Prober         gentle, opt-out check of what the other LAN devices offer (TCP connect, one page fetch, certificate)

Everything runs against your own network and uses only the standard library plus psutil. The prober connects to a
fixed list of ~20 common ports on devices already in the ARP table, a few at a time, every ten minutes.
"""
from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
import subprocess
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
from typing import Callable, Iterable

ADMIN_PORTS = {22: "SSH", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB", 3389: "RDP", 5900: "VNC", 5985: "WinRM", 5986: "WinRM (TLS)"}
PROBE_PORTS = (21, 22, 23, 25, 80, 110, 139, 143, 443, 445, 1433, 3306, 3389, 5432, 5900, 5985, 6379, 8000, 8080, 8443, 27017)
HTTP_PORTS, TLS_PORTS = {80, 8000, 8080}, {443, 8443}
INTERPRETERS = {"python", "python3", "pythonw", "py", "node", "php", "ruby", "perl", "nc", "ncat", "netcat", "socat", "powershell", "pwsh"}
DYNAMIC_PORT_START = 49152  # Windows/Linux ephemeral range: services here change on every reboot and are ignored


def is_lan_ip(value: str) -> bool:
    """A private-network address that belongs to some other device (not loopback, link-local or multicast)."""
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_private and not (addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified)


def normalize_ip(value: str) -> str:
    addr = ipaddress.ip_address(value)
    return str(addr.ipv4_mapped) if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped else str(addr)


def process_info(ps, pid: int | None) -> tuple[str | None, str | None]:
    if not pid:
        return None, None
    try:
        proc = ps.Process(pid)
        name = proc.name()
    except Exception:
        return None, None
    try:
        return name, proc.exe() or None
    except Exception:
        return name, None


class FlowWatcher:
    """Reports each new connection to/from a LAN device on an administrative port once, then every `refresh` seconds
    while it stays open (so 'last seen' stays current without flooding the API)."""

    def __init__(self, psutil_module, refresh: float = 120, clock: Callable[[], float] = time.monotonic):
        self.ps, self.refresh, self.clock = psutil_module, refresh, clock
        self.active: dict[tuple[str, str, int], float] = {}

    def poll(self) -> list[dict]:
        try:
            connections = self.ps.net_connections(kind="inet")
        except Exception:
            return []
        now, seen, out = self.clock(), set(), []
        for c in connections:
            if c.status != "ESTABLISHED" or not c.raddr or not c.laddr:
                continue
            remote, rport, lport = c.raddr.ip, c.raddr.port, c.laddr.port
            if not is_lan_ip(remote) or normalize_ip(remote) == normalize_ip(c.laddr.ip):
                continue
            if rport in ADMIN_PORTS and lport not in ADMIN_PORTS:
                direction, port = "outbound", rport
            elif lport in ADMIN_PORTS:
                direction, port = "inbound", lport
            else:
                continue
            key = (direction, normalize_ip(remote), port)
            seen.add(key)
            last = self.active.get(key)
            if last is None or now - last >= self.refresh:
                self.active[key] = now
                name, _ = process_info(self.ps, c.pid)
                out.append({"direction": direction, "peer_ip": key[1], "port": port, "process": name})
        for key in [k for k in self.active if k not in seen]:
            del self.active[key]
        return out

    def retry(self, batch: Iterable[dict]) -> None:
        """The report did not reach the API: forget these so the next poll sends them again."""
        for f in batch:
            self.active.pop((f["direction"], f["peer_ip"], f["port"]), None)


def parse_logon_events(xml_text: str) -> dict[str, str]:
    """{source ip: account} from Windows Security events 4624 (network / remote-desktop logons only)."""
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    try:
        root = ET.fromstring("<Events>" + re.sub(r"<\?xml[^>]*\?>", "", xml_text) + "</Events>")
    except ET.ParseError:
        return {}
    found: dict[str, str] = {}
    for ev in root.findall("e:Event", ns):  # newest first, so the first account seen per address wins
        data = {d.get("Name"): (d.text or "") for d in ev.findall("e:EventData/e:Data", ns)}
        user, ip = data.get("TargetUserName", ""), data.get("IpAddress", "")
        if data.get("LogonType") not in ("3", "10") or not user or user.endswith("$") or user.upper() == "ANONYMOUS LOGON":
            continue
        if not is_lan_ip(ip):
            continue
        domain = data.get("TargetDomainName", "")
        found.setdefault(normalize_ip(ip), f"{domain}\\{user}" if domain else user)
    return found


def recent_network_logons(platform_name: str, minutes: int = 10) -> dict[str, str]:
    """Accounts that logged on from LAN addresses recently. Windows + Administrator only; otherwise empty."""
    if platform_name != "Windows":
        return {}
    query = f"*[System[(EventID=4624) and TimeCreated[timediff(@SystemTime) <= {minutes * 60000}]]]"
    try:
        proc = subprocess.run(["wevtutil", "qe", "Security", f"/q:{query}", "/c:100", "/rd:true", "/f:xml"],
                              capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return {}
    return parse_logon_events(proc.stdout) if proc.returncode == 0 and proc.stdout.strip() else {}


class ListenWatcher:
    """Tracks the services this computer offers to the network. Returns the full list when it changed (or every
    `refresh` seconds), otherwise None."""

    def __init__(self, psutil_module, refresh: float = 600, clock: Callable[[], float] = time.monotonic):
        self.ps, self.refresh, self.clock = psutil_module, refresh, clock
        self.last_key: frozenset | None = None
        self.last_sent = 0.0

    def snapshot(self) -> list[dict]:
        try:
            connections = self.ps.net_connections(kind="inet")
        except Exception:
            return []
        services: dict[int, dict] = {}
        for c in connections:
            if c.status != "LISTEN" or not c.laddr or c.laddr.ip in ("127.0.0.1", "::1"):
                continue
            port = c.laddr.port
            if port in services:
                continue
            name, path = process_info(self.ps, c.pid)
            stem = (name or "").lower().removesuffix(".exe")
            if port >= DYNAMIC_PORT_START and stem not in INTERPRETERS:
                continue
            services[port] = {"port": port, "source": "listen", "process": name, "process_path": path}
        return sorted(services.values(), key=lambda s: s["port"])[:100]

    def poll(self, force: bool = False) -> list[dict] | None:
        services = self.snapshot()
        key = frozenset((s["port"], s["process"]) for s in services)
        now = self.clock()
        if not force and key == self.last_key and now - self.last_sent < self.refresh:
            return None
        if not services and self.last_key is None:
            return None
        self.last_key, self.last_sent = key, now
        return services


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_title, self.title, self.password = False, "", False

    def handle_starttag(self, tag, attrs):
        if tag == "title":
            self.in_title = True
        elif tag == "input" and (dict(attrs).get("type") or "").lower() == "password":
            self.password = True

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title and len(self.title) < 200:
            self.title += data


def inspect_html(text: str) -> dict:
    """{'title': str|None, 'has_login_form': bool} for the start of a web page."""
    parser = _PageParser()
    try:
        parser.feed(text[:65536])
    except Exception:
        pass
    return {"title": " ".join(parser.title.split())[:200] or None, "has_login_form": parser.password}


def classify_ssl_error(exc: BaseException) -> str | None:
    """Map a certificate verification failure to one of the backend's problem codes."""
    if not isinstance(exc, ssl.SSLCertVerificationError):
        return None  # e.g. the port is not TLS at all: no certificate to judge
    text = (getattr(exc, "verify_message", "") or str(exc)).lower()
    if "self-signed" in text or "self signed" in text:
        return "self_signed"
    if "expired" in text:
        return "expired"
    return "untrusted_issuer"


def tcp_connect(ip: str, port: int, timeout: float) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        return s.connect_ex((ip, port)) == 0


def fetch_page(ip: str, port: int, tls: bool, timeout: float) -> dict | None:
    """GET / (following one same-host redirect) and inspect the page. Certificates are checked separately."""
    try:
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            conn = http.client.HTTPSConnection(ip, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(ip, port, timeout=timeout)
        path = "/"
        for _ in range(2):
            conn.request("GET", path, headers={"User-Agent": "CyberSentinel-Probe/1.0", "Connection": "close"})
            resp = conn.getresponse()
            body = resp.read(65536).decode("utf-8", errors="replace")
            location = resp.getheader("Location") or ""
            if resp.status in (301, 302, 303, 307, 308) and location.startswith("/"):
                path = location
                continue
            return inspect_html(body)
        return inspect_html(body)
    except (OSError, http.client.HTTPException, ssl.SSLError):
        return None
    finally:
        try:
            conn.close()
        except Exception:
            pass


def certificate_problem(ip: str, port: int, timeout: float) -> str | None:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False  # we connect by address; the chain and dates are what we judge
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=ip):
                return None
    except ssl.SSLError as exc:
        return classify_ssl_error(exc)
    except OSError:
        return None


class Prober:
    def __init__(self, ports: Iterable[int] = PROBE_PORTS, connect=tcp_connect, page=fetch_page, cert=certificate_problem,
                 timeout: float = 0.7, workers: int = 24):
        self.ports, self.connect, self.page, self.cert = tuple(ports), connect, page, cert
        self.timeout, self.workers = timeout, workers

    def probe(self, ip: str) -> list[dict]:
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            open_ports = [p for p, ok in zip(self.ports, pool.map(lambda p: self.connect(ip, p, self.timeout), self.ports)) if ok]
        services = []
        for port in open_ports:
            service: dict = {"port": port, "source": "probe"}
            if port in HTTP_PORTS or port in TLS_PORTS:
                info = self.page(ip, port, port in TLS_PORTS, self.timeout * 4)
                if info:
                    service["has_login_form"] = info["has_login_form"]
                    if info["title"]:
                        service["title"] = info["title"]
                if port in TLS_PORTS:
                    problem = self.cert(ip, port, self.timeout * 4)
                    if problem:
                        service["cert_problem"] = problem
            services.append(service)
        return services

    def probe_many(self, ips: Iterable[str]) -> dict[str, list[dict]]:
        return {ip: found for ip in ips if (found := self.probe(ip))}
