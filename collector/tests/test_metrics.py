import json
from collections import namedtuple
from types import SimpleNamespace

import metrics
from metrics import SeenStore, Sampler, established_remote_ips, is_loopback_nic, total_counters

Addr = namedtuple("Addr", "ip port")
Nic = namedtuple("Nic", "bytes_sent bytes_recv packets_sent packets_recv")


def conn(ip, status="ESTABLISHED"):
    return SimpleNamespace(status=status, raddr=Addr(ip, 443) if ip else ())


class FakePsutil:
    def __init__(self):
        self.nics = {"Ethernet": Nic(1000, 2000, 10, 20), "Loopback Pseudo-Interface 1": Nic(10**9, 10**9, 10**6, 10**6)}
        self.conns = [conn("8.8.8.8"), conn("1.1.1.1")]

    def net_io_counters(self, pernic=False):
        return self.nics

    def net_connections(self, kind="inet"):
        return self.conns


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def make(tmp_path, ps=None, clock=None):
    ps, clock = ps or FakePsutil(), clock or Clock()
    return ps, clock, Sampler(ps, SeenStore(str(tmp_path / "seen.json"), clock=clock), clock=clock)


def test_loopback_detection_does_not_catch_real_nics():
    assert is_loopback_nic("lo") and is_loopback_nic("lo0") and is_loopback_nic("Loopback Pseudo-Interface 1")
    assert not is_loopback_nic("Local Area Connection") and not is_loopback_nic("Wi-Fi") and not is_loopback_nic("eth0")


def test_counters_exclude_loopback():
    assert total_counters(FakePsutil().nics) == (1000, 2000, 10, 20)


def test_established_remote_ips_skips_loopback_listeners_and_unconnected():
    conns = [conn("8.8.8.8"), conn("8.8.8.8"), conn("10.0.0.7"), conn("127.0.0.1"), conn("::1"), conn("1.1.1.1", status="TIME_WAIT"), conn(None)]
    assert established_remote_ips(conns) == (3, {"8.8.8.8", "10.0.0.7"})


def test_rates_are_per_second_over_the_real_elapsed_time(tmp_path):
    ps, clock, sampler = make(tmp_path)
    ps.nics["Ethernet"] = Nic(1000 + 30000, 2000 + 60000, 10 + 300, 20 + 600)
    clock.t += 30
    s = sampler.sample(30, failed_logons=2)
    assert (s["bytes_sent_ps"], s["bytes_recv_ps"], s["packets_sent_ps"], s["packets_recv_ps"]) == (1000.0, 2000.0, 10.0, 20.0)
    assert s["connections"] == 2 and s["remote_ips"] == 2 and s["failed_logons"] == 2 and s["interval_seconds"] == 30


def test_addresses_present_at_start_are_not_new_but_later_ones_are(tmp_path):
    ps, clock, sampler = make(tmp_path)
    clock.t += 30
    assert sampler.sample(30)["new_remote_ips"] == 0
    ps.conns = [conn("8.8.8.8"), conn("9.9.9.9"), conn("4.4.4.4")]
    clock.t += 30
    assert sampler.sample(30)["new_remote_ips"] == 2
    clock.t += 30
    assert sampler.sample(30)["new_remote_ips"] == 0  # already seen


def test_counter_reset_gives_zero_not_a_negative_spike(tmp_path):
    ps, clock, sampler = make(tmp_path)
    ps.nics["Ethernet"] = Nic(5, 5, 1, 1)  # e.g. adapter restarted
    clock.t += 30
    s = sampler.sample(30)
    assert s["bytes_sent_ps"] == 0 and s["bytes_recv_ps"] == 0


def test_connection_failure_keeps_features_at_zero(tmp_path):
    ps, clock, sampler = make(tmp_path)
    def boom(kind="inet"):
        raise PermissionError("denied")
    ps.net_connections = boom
    clock.t += 30
    s = sampler.sample(30)
    assert (s["connections"], s["remote_ips"], s["new_remote_ips"]) == (0, 0, 0) and sampler.connections_ok is False


def test_seen_store_persists_flushes_rarely_and_caps(tmp_path):
    clock = Clock()
    path = str(tmp_path / "seen.json")
    store = SeenStore(path, cap=3, flush_every=60, clock=clock)
    assert store.add(["a", "b", "c", "d"]) == 4 and len(store.ips) == 3 and "a" not in store.ips  # oldest dropped
    store.flush()
    assert not (tmp_path / "seen.json").exists()  # too soon
    clock.t += 61
    store.flush()
    assert json.load(open(path)) == ["b", "c", "d"]
    assert list(SeenStore(path).ips) == ["b", "c", "d"]


def test_corrupt_seen_file_starts_empty(tmp_path):
    (tmp_path / "seen.json").write_text("{nope")
    assert SeenStore(str(tmp_path / "seen.json")).ips == {}
