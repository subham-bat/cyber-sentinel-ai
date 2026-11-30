import ssl
from types import SimpleNamespace as NS

import netwatch as nw


def conn(laddr, raddr, status="ESTABLISHED", pid=100):
    la = NS(ip=laddr[0], port=laddr[1])
    ra = NS(ip=raddr[0], port=raddr[1]) if raddr else ()
    return NS(laddr=la, raddr=ra, status=status, pid=pid)


class FakeProc:
    def __init__(self, name, exe=None, fail=False):
        self._name, self._exe, self._fail = name, exe, fail

    def name(self):
        return self._name

    def exe(self):
        if self._fail:
            raise PermissionError
        return self._exe


class FakePs:
    def __init__(self, conns, procs=None):
        self.conns, self.procs = conns, procs or {}

    def net_connections(self, kind="inet"):
        return self.conns

    def Process(self, pid):
        if pid not in self.procs:
            raise ProcessLookupError
        return self.procs[pid]


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


# ----------------------------------------------------------------------------- addresses
def test_is_lan_ip():
    assert nw.is_lan_ip("192.168.1.5") and nw.is_lan_ip("10.0.0.9") and nw.is_lan_ip("172.16.4.4")
    assert nw.is_lan_ip("::ffff:192.168.1.7")
    assert not nw.is_lan_ip("8.8.8.8") and not nw.is_lan_ip("127.0.0.1") and not nw.is_lan_ip("169.254.1.1")
    assert not nw.is_lan_ip("224.0.0.251") and not nw.is_lan_ip("0.0.0.0") and not nw.is_lan_ip("junk")


# ----------------------------------------------------------------------------- flows
def test_outbound_admin_connection_to_lan_device_is_reported_once_with_process():
    clock = Clock()
    ps = FakePs([conn(("192.168.1.10", 50000), ("192.168.1.20", 445), pid=7)], {7: FakeProc("explorer.exe")})
    w = nw.FlowWatcher(ps, clock=clock)
    first = w.poll()
    assert first == [{"direction": "outbound", "peer_ip": "192.168.1.20", "port": 445, "process": "explorer.exe"}]
    clock.t += 30
    assert w.poll() == []  # still open: not repeated


def test_flow_is_repeated_after_refresh_and_again_after_it_closes_and_reopens():
    clock = Clock()
    ps = FakePs([conn(("192.168.1.10", 50000), ("192.168.1.20", 3389))])
    w = nw.FlowWatcher(ps, refresh=120, clock=clock)
    assert len(w.poll()) == 1
    clock.t += 121
    assert len(w.poll()) == 1  # keeps 'last seen' current
    ps.conns = []
    w.poll()
    ps.conns = [conn(("192.168.1.10", 50001), ("192.168.1.20", 3389))]
    assert len(w.poll()) == 1


def test_inbound_connection_to_a_local_admin_port():
    ps = FakePs([conn(("192.168.1.10", 3389), ("192.168.1.55", 61234))])
    assert nw.FlowWatcher(ps).poll() == [{"direction": "inbound", "peer_ip": "192.168.1.55", "port": 3389, "process": None}]


def test_internet_loopback_and_non_admin_ports_are_ignored():
    ps = FakePs([
        conn(("192.168.1.10", 50000), ("8.8.8.8", 445)),            # not a LAN peer
        conn(("127.0.0.1", 50001), ("127.0.0.1", 445)),             # loopback
        conn(("192.168.1.10", 50002), ("192.168.1.20", 443)),       # ordinary web traffic
        conn(("192.168.1.10", 50003), ("192.168.1.10", 445)),       # to itself
        conn(("192.168.1.10", 50004), ("192.168.1.20", 445), status="TIME_WAIT"),
        conn(("192.168.1.10", 445), ()),                            # listening socket
    ])
    assert nw.FlowWatcher(ps).poll() == []


def test_failed_report_is_retried():
    ps = FakePs([conn(("192.168.1.10", 50000), ("192.168.1.20", 22))])
    w = nw.FlowWatcher(ps)
    batch = w.poll()
    assert w.poll() == []
    w.retry(batch)
    assert len(w.poll()) == 1


def test_connection_listing_failure_is_harmless():
    class Broken:
        def net_connections(self, kind="inet"):
            raise PermissionError
    assert nw.FlowWatcher(Broken()).poll() == []
    assert nw.ListenWatcher(Broken()).poll() is None


# ----------------------------------------------------------------------------- logon accounts
LOGON_XML = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><EventData>
<Data Name='TargetUserName'>alice</Data><Data Name='TargetDomainName'>CORP</Data>
<Data Name='LogonType'>3</Data><Data Name='IpAddress'>192.168.1.55</Data></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><EventData>
<Data Name='TargetUserName'>older</Data><Data Name='LogonType'>3</Data><Data Name='IpAddress'>192.168.1.55</Data></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><EventData>
<Data Name='TargetUserName'>PC$</Data><Data Name='LogonType'>3</Data><Data Name='IpAddress'>192.168.1.60</Data></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><EventData>
<Data Name='TargetUserName'>bob</Data><Data Name='LogonType'>2</Data><Data Name='IpAddress'>192.168.1.61</Data></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><EventData>
<Data Name='TargetUserName'>carol</Data><Data Name='LogonType'>10</Data><Data Name='IpAddress'>8.8.8.8</Data></EventData></Event>"""


def test_logon_parser_keeps_newest_network_logon_per_lan_address_only():
    assert nw.parse_logon_events(LOGON_XML) == {"192.168.1.55": "CORP\\alice"}
    assert nw.parse_logon_events("not xml <<") == {}
    assert nw.recent_network_logons("Linux") == {}


# ----------------------------------------------------------------------------- listeners
def listeners():
    return FakePs(
        [conn(("0.0.0.0", 445), (), status="LISTEN", pid=4), conn(("::", 445), (), status="LISTEN", pid=4),
         conn(("127.0.0.1", 5000), (), status="LISTEN", pid=9),                 # loopback only: not exposed
         conn(("0.0.0.0", 49700), (), status="LISTEN", pid=5),                 # dynamic port: ignored
         conn(("0.0.0.0", 8081), (), status="LISTEN", pid=6),
         conn(("0.0.0.0", 50123), (), status="LISTEN", pid=8)],                 # dynamic but a script interpreter
        {4: FakeProc("System"), 5: FakeProc("svchost.exe"), 6: FakeProc("python.exe", "C:\\Users\\a\\AppData\\python.exe"),
         8: FakeProc("python.exe", None, fail=True)})


def test_listener_snapshot_filters_and_describes_services():
    snap = nw.ListenWatcher(listeners()).snapshot()
    assert [s["port"] for s in snap] == [445, 8081, 50123]
    py = next(s for s in snap if s["port"] == 8081)
    assert py["process"] == "python.exe" and py["process_path"].endswith("python.exe") and py["source"] == "listen"
    assert next(s for s in snap if s["port"] == 50123)["process_path"] is None  # access denied is tolerated


def test_listener_poll_reports_changes_and_refreshes_rarely():
    clock = Clock()
    ps = listeners()
    w = nw.ListenWatcher(ps, refresh=600, clock=clock)
    assert w.poll() is not None
    assert w.poll() is None
    clock.t += 601
    assert w.poll() is not None  # periodic refresh keeps 'last seen' current
    ps.conns.append(conn(("0.0.0.0", 9000), (), status="LISTEN", pid=6))
    assert [s["port"] for s in w.poll()] == [445, 8081, 9000, 50123]
    assert w.poll(force=True) is not None


# ----------------------------------------------------------------------------- web pages and certificates
def test_inspect_html_finds_login_form_and_title():
    page = "<html><head><title>  Sign   in to Corp </title></head><body><form><input type='text'><INPUT TYPE=\"Password\"></form>"
    assert nw.inspect_html(page) == {"title": "Sign in to Corp", "has_login_form": True}
    assert nw.inspect_html("<html><body><p>hello</p></body></html>") == {"title": None, "has_login_form": False}
    assert nw.inspect_html("<<<<>>>> <input type=password <p")["title"] is None  # garbage never raises


def test_classify_ssl_error():
    def err(msg):
        e = ssl.SSLCertVerificationError(1, msg)
        e.verify_message = msg
        return e
    assert nw.classify_ssl_error(err("self-signed certificate")) == "self_signed"
    assert nw.classify_ssl_error(err("self signed certificate in certificate chain")) == "self_signed"
    assert nw.classify_ssl_error(err("certificate has expired")) == "expired"
    assert nw.classify_ssl_error(err("unable to get local issuer certificate")) == "untrusted_issuer"
    assert nw.classify_ssl_error(ssl.SSLError("wrong version number")) is None
    assert nw.classify_ssl_error(OSError("x")) is None


# ----------------------------------------------------------------------------- prober
def test_prober_reports_open_ports_with_page_and_certificate_details():
    open_ports = {22, 443, 8080, 3306}
    pages = {(8080, False): {"title": "Router", "has_login_form": True}, (443, True): {"title": None, "has_login_form": False}}
    p = nw.Prober(connect=lambda ip, port, t: port in open_ports,
                  page=lambda ip, port, tls, t: pages.get((port, tls)),
                  cert=lambda ip, port, t: "self_signed")
    found = {s["port"]: s for s in p.probe("192.168.1.9")}
    assert set(found) == {22, 443, 8080, 3306}
    assert found[22] == {"port": 22, "source": "probe"}
    assert found[8080]["has_login_form"] is True and found[8080]["title"] == "Router" and "cert_problem" not in found[8080]
    assert found[443]["cert_problem"] == "self_signed" and found[443]["has_login_form"] is False


def test_prober_skips_devices_with_nothing_open_and_survives_unreadable_pages():
    p = nw.Prober(connect=lambda ip, port, t: ip == "192.168.1.2" and port == 80, page=lambda *a: None, cert=lambda *a: None)
    result = p.probe_many(["192.168.1.1", "192.168.1.2"])
    assert result == {"192.168.1.2": [{"port": 80, "source": "probe"}]}


def test_prober_only_probes_the_fixed_port_list():
    seen = []
    nw.Prober(connect=lambda ip, port, t: seen.append(port) or False).probe("10.0.0.1")
    assert sorted(seen) == sorted(nw.PROBE_PORTS) and len(seen) <= 25
