"""Behaviour metrics for the collector's own host, sampled once per scan interval. Standard library only.

Each sample describes one interval: traffic rates, how many connections are open, how many distinct remote
addresses they go to, how many of those were never seen before, and how many logons failed. The backend learns
what is normal for this device from these samples and flags intervals that break the pattern.
"""
from __future__ import annotations

import json
import os
import time
from typing import Callable, Iterable

CONNECTIONS_ESTABLISHED = "ESTABLISHED"
_LOOPBACK_IPS = ("127.", "::1", "0.0.0.0", "::")


def is_loopback_nic(name: str) -> bool:
    lowered = name.lower()
    return lowered == "lo" or lowered.startswith("lo0") or "loopback" in lowered


def total_counters(pernic: dict) -> tuple[int, int, int, int]:
    """(bytes_sent, bytes_recv, packets_sent, packets_recv) over every real network interface."""
    sent = recv = psent = precv = 0
    for name, c in pernic.items():
        if is_loopback_nic(name):
            continue
        sent += c.bytes_sent
        recv += c.bytes_recv
        psent += c.packets_sent
        precv += c.packets_recv
    return sent, recv, psent, precv


def established_remote_ips(connections: Iterable) -> tuple[int, set[str]]:
    """(number of established non-loopback connections, distinct remote IPs they reach)."""
    count, ips = 0, set()
    for conn in connections:
        if getattr(conn, "status", "") != CONNECTIONS_ESTABLISHED or not conn.raddr:
            continue
        ip = conn.raddr.ip if hasattr(conn.raddr, "ip") else conn.raddr[0]
        if ip.startswith(_LOOPBACK_IPS):
            continue
        count += 1
        ips.add(ip)
    return count, ips


class SeenStore:
    """Remote addresses seen so far. Persisted, so a restart does not make every address look new."""

    def __init__(self, path: str, cap: int = 20000, flush_every: float = 60.0, clock: Callable[[], float] = time.monotonic):
        self.path, self.cap, self.flush_every, self.clock = path, cap, flush_every, clock
        self.ips: dict[str, None] = {}  # insertion-ordered, so the oldest can be dropped at the cap
        self.dirty = False
        self.last_flush = clock()
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            self.ips = dict.fromkeys(ip for ip in data if isinstance(ip, str)) if isinstance(data, list) else {}
        except (OSError, ValueError):
            self.ips = {}

    def add(self, ips: Iterable[str]) -> int:
        """Remember these addresses and return how many were new."""
        new = 0
        for ip in ips:
            if ip not in self.ips:
                self.ips[ip] = None
                new += 1
        while len(self.ips) > self.cap:
            self.ips.pop(next(iter(self.ips)))
        self.dirty = self.dirty or new > 0
        return new

    def flush(self, force: bool = False) -> None:
        if not self.dirty or (not force and self.clock() - self.last_flush < self.flush_every):
            return
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(list(self.ips), fh)
            os.replace(tmp, self.path)
            self.dirty, self.last_flush = False, self.clock()
        except OSError:
            pass


class Sampler:
    def __init__(self, psutil_module, seen: SeenStore, clock: Callable[[], float] = time.monotonic):
        self.ps, self.seen, self.clock = psutil_module, seen, clock
        self.connections_ok = True
        self.prev = total_counters(self.ps.net_io_counters(pernic=True))
        self.prev_time = clock()
        self.seen.add(self._remote()[1])  # prime: addresses already connected at start are not "new"

    def _remote(self) -> tuple[int, set[str]]:
        try:
            return established_remote_ips(self.ps.net_connections(kind="inet"))
        except Exception:  # e.g. access denied on some systems; features then stay at 0 consistently
            self.connections_ok = False
            return 0, set()

    def sample(self, interval_seconds: int, failed_logons: int = 0) -> dict:
        now = self.clock()
        cur = total_counters(self.ps.net_io_counters(pernic=True))
        dt = max(now - self.prev_time, 0.001)
        delta = [max(c - p, 0) for c, p in zip(cur, self.prev)]  # a counter reset gives 0, not a huge negative
        self.prev, self.prev_time = cur, now
        connections, ips = self._remote()
        new_ips = self.seen.add(ips)
        self.seen.flush()
        return {
            "interval_seconds": interval_seconds,
            "bytes_sent_ps": round(delta[0] / dt, 1), "bytes_recv_ps": round(delta[1] / dt, 1),
            "packets_sent_ps": round(delta[2] / dt, 1), "packets_recv_ps": round(delta[3] / dt, 1),
            "connections": connections, "remote_ips": len(ips), "new_remote_ips": new_ips,
            "failed_logons": max(int(failed_logons), 0),
        }
