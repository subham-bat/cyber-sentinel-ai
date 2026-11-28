"""End-to-end test of DecoyWatcher (collector.py) against a fake API client."""
import os
import urllib.error

import pytest

import collector
from test_decoys import event_xml
from decoys import parse_4663


class FakeClient:
    def __init__(self):
        self.calls = []
        self.fail = False

    def request(self, method, path, body=None, auth=True):
        if self.fail and path.endswith("/access"):
            raise urllib.error.URLError("api down")
        self.calls.append((method, path, body))
        if path == "/api/decoys":
            return {"id": "id-" + body["name"]}
        return {}

    def accesses(self):
        return [(p, b) for m, p, b in self.calls if p.endswith("/access")]


@pytest.fixture
def setup(tmp_path, monkeypatch):
    monkeypatch.setattr(collector, "DECOY_DIR", str(tmp_path / "bait"))
    monkeypatch.setattr(collector, "DECOY_STATE", str(tmp_path / "state.json"))
    monkeypatch.setattr(collector, "local_ip", lambda: "10.0.0.5")
    monkeypatch.setattr(collector, "enable_file_auditing", lambda d, f: (False, "not windows"))
    client = FakeClient()
    return client, collector.DecoyWatcher(client, "net-1", "host-1")


def test_startup_registers_every_decoy_with_location_and_host(setup):
    client, watcher = setup
    registrations = [b for m, p, b in client.calls if p == "/api/decoys"]
    assert len(registrations) == 4 and all(b["device_id"] == "host-1" and b["location"] and b["token"] for b in registrations)
    assert watcher.audit_on is False and client.accesses() == []


def test_quiet_system_reports_nothing(setup):
    client, watcher = setup
    watcher.poll()
    watcher.poll()
    assert client.accesses() == []


def test_modification_is_reported_once_and_clean_copy_restored(setup):
    client, watcher = setup
    decoy = watcher.manager.files[0]
    with open(decoy.path, "ab") as fh:
        fh.write(b"tamper")
    watcher.poll()
    assert [(p, b["kind"]) for p, b in client.accesses()] == [(f"/api/decoys/id-{decoy.name}/access", "modified")]
    assert client.accesses()[0][1]["device_id"] == "host-1" and client.accesses()[0][1]["source_ip"] == "10.0.0.5"
    watcher.poll()
    assert len(client.accesses()) == 1  # restored, so nothing more to report


def test_deletion_is_reported_and_file_comes_back(setup):
    client, watcher = setup
    decoy = watcher.manager.files[2]
    os.remove(decoy.path)
    watcher.poll()
    assert client.accesses()[0][1]["kind"] == "deleted" and os.path.exists(decoy.path)


def test_audit_read_is_reported_with_process_and_account(setup, monkeypatch):
    client, watcher = setup
    decoy = watcher.manager.files[0]
    xml = event_xml(50, decoy.path, mask="0x1")
    monkeypatch.setattr(watcher, "audit_on", True)
    monkeypatch.setattr(collector, "read_audit_events", lambda last: (parse_4663(xml), 50))
    watcher.poll()
    path, body = client.accesses()[0]
    assert body["kind"] == "read" and body["process"].endswith("notepad.exe") and body["user"] == "DESKTOP-1\\SUBHxBAT"
    assert watcher.record == 50


def test_failed_report_is_retried_not_lost(setup, monkeypatch):
    client, watcher = setup
    decoy = watcher.manager.files[0]
    xml = event_xml(60, decoy.path, mask="0x1")
    monkeypatch.setattr(watcher, "audit_on", True)
    monkeypatch.setattr(collector, "read_audit_events", lambda last: ([e for e in parse_4663(xml) if e["record"] > last], 60))
    client.fail = True
    with pytest.raises(urllib.error.URLError):
        watcher.poll()
    assert watcher.record == 0  # not advanced, so the event is read again
    client.fail = False
    watcher.poll()
    assert len(client.accesses()) == 1 and watcher.record == 60


def test_audit_and_attribute_check_do_not_double_report_a_modification(setup, monkeypatch):
    client, watcher = setup
    decoy = watcher.manager.files[1]
    with open(decoy.path, "ab") as fh:
        fh.write(b"x")
    xml = event_xml(70, decoy.path, mask="0x2")
    monkeypatch.setattr(watcher, "audit_on", True)
    monkeypatch.setattr(collector, "read_audit_events", lambda last: (parse_4663(xml), 70))
    watcher.poll()
    assert [b["kind"] for _p, b in client.accesses()] == ["modified"]
    assert client.accesses()[0][1]["process"].endswith("notepad.exe")  # the audited record won, not "unknown"
