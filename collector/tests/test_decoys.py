import json
import os
import types

import pytest

import decoys
from decoys import DecoyManager, build_content, classify_mask, parse_4663, path_key, process_name


@pytest.fixture
def mgr(tmp_path):
    m = DecoyManager(str(tmp_path / "bait"), str(tmp_path / "state.json"), own_pid=4242)
    m.provision()
    return m


def event_xml(record, path, mask="0x1", pid="0x1a2c", process=r"C:\Windows\System32\notepad.exe", user="SUBHxBAT", domain="DESKTOP-1"):
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
        '<Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-A5BA-3E3B0328C30D}"/>'
        f'<EventID>4663</EventID><Version>1</Version><EventRecordID>{record}</EventRecordID></System><EventData>'
        '<Data Name="SubjectUserSid">S-1-5-21-1-2-3-1001</Data>'
        f'<Data Name="SubjectUserName">{user}</Data><Data Name="SubjectDomainName">{domain}</Data>'
        '<Data Name="SubjectLogonId">0x4d2f3</Data><Data Name="ObjectServer">Security</Data><Data Name="ObjectType">File</Data>'
        f'<Data Name="ObjectName">{path}</Data><Data Name="HandleId">0x1a8</Data><Data Name="AccessList">%%4416 </Data>'
        f'<Data Name="AccessMask">{mask}</Data><Data Name="ProcessId">{pid}</Data><Data Name="ProcessName">{process}</Data>'
        '</EventData></Event>')


def ev(mgr, name="Employee_Passwords.csv", **kw):
    return parse_4663(event_xml(kw.pop("record", 1), next(d.path for d in mgr.files if d.name == name), **kw))[0]


# ---------------------------------------------------------------- content and provisioning
def test_provision_creates_four_distinct_traceable_files(mgr):
    assert [d.name for d in mgr.files] == [t[0] for t in decoys.TEMPLATES]
    assert len({d.token for d in mgr.files}) == 4
    for d in mgr.files:
        body = open(d.path, "rb").read().decode()
        assert f"SNTL-{d.token}" in body and os.path.getsize(d.path) > 100


def test_content_is_deterministic_and_synthetic():
    a, b = build_content("aws_credentials.json", "abc123"), build_content("aws_credentials.json", "abc123")
    assert a == b and a != build_content("aws_credentials.json", "other")
    keys = json.loads(a)
    assert keys["AccessKeyId"].startswith("AKIASNTL") and len(keys["AccessKeyId"]) == 20
    sql = build_content("Customer_Database_Backup.sql", "abc123").decode()
    assert "@example.com" in sql and "gmail" not in sql.lower()
    assert ".example" in build_content("VPN_Credentials.txt", "abc123").decode()


def test_second_run_reuses_tokens_and_does_not_rewrite(tmp_path, mgr):
    before = {d.name: (d.token, os.stat(d.path).st_mtime_ns) for d in mgr.files}
    again = DecoyManager(mgr.directory, mgr.state_path)
    again.provision()
    assert {d.name: (d.token, os.stat(d.path).st_mtime_ns) for d in again.files} == before
    assert again.check_tamper() == []


def test_corrupt_state_file_starts_fresh(tmp_path):
    state = tmp_path / "state.json"
    state.write_text("{not json")
    m = DecoyManager(str(tmp_path / "bait"), str(state))
    assert len(m.provision()) == 4


# ---------------------------------------------------------------- tamper detection
def test_modification_is_detected_then_restored(mgr):
    d = mgr.files[0]
    clean = open(d.path, "rb").read()
    with open(d.path, "ab") as fh:
        fh.write(b"attacker was here")
    hits = mgr.check_tamper()
    assert [(h.decoy.name, h.kind) for h in hits] == [(d.name, "modified")]
    mgr.restore(d)
    assert open(d.path, "rb").read() == clean and mgr.check_tamper() == []


def test_deletion_is_detected_then_restored(mgr):
    d = mgr.files[1]
    os.remove(d.path)
    assert [(h.decoy.name, h.kind) for h in mgr.check_tamper()] == [(d.name, "deleted")]
    mgr.restore(d)
    assert os.path.exists(d.path) and mgr.check_tamper() == []


def test_changes_made_while_collector_was_off_are_reported_on_next_start(tmp_path, mgr):
    with open(mgr.files[2].path, "ab") as fh:
        fh.write(b"x")
    os.remove(mgr.files[3].path)
    restarted = DecoyManager(mgr.directory, mgr.state_path)
    restarted.provision()
    assert {(h.decoy.name, h.kind) for h in restarted.check_tamper()} == {("aws_credentials.json", "modified"), ("Customer_Database_Backup.sql", "deleted")}


def test_check_tamper_skips_files_already_reported_via_audit(mgr):
    os.remove(mgr.files[0].path)
    assert mgr.check_tamper(skip={mgr.files[0].name}) == []


# ---------------------------------------------------------------- audit events
def test_parse_4663_extracts_who_and_what():
    e = parse_4663(event_xml(777, r"C:\Bait\Employee_Passwords.csv", mask="0x10001", pid="0x1a2c"))[0]
    assert e == {"record": 777, "path": r"C:\Bait\Employee_Passwords.csv", "mask": 0x10001, "pid": 0x1a2c,
                 "process": r"C:\Windows\System32\notepad.exe", "user": "SUBHxBAT", "domain": "DESKTOP-1"}


def test_parse_handles_many_events_and_garbage():
    two = event_xml(1, "a") + event_xml(2, "b")
    assert [e["record"] for e in parse_4663('<?xml version="1.0"?>' + two)] == [1, 2]
    assert parse_4663("<<not xml") == [] and parse_4663("") == []


@pytest.mark.parametrize("mask,kind", [(0x1, "read"), (0x2, "modified"), (0x4, "modified"), (0x10000, "deleted"),
                                       (0x10001, "deleted"), (0x3, "modified"), (0x80, None), (0x100000, None), (0, None)])
def test_classify_mask(mask, kind):
    assert classify_mask(mask) == kind


def test_open_by_notepad_becomes_a_read_hit_with_actor(mgr):
    hits = mgr.hits_from_events([ev(mgr)])
    assert len(hits) == 1
    h = hits[0]
    assert (h.decoy.name, h.kind, h.count) == ("Employee_Passwords.csv", "read", 1)
    assert h.process.endswith("notepad.exe") and h.user == "DESKTOP-1\\SUBHxBAT"


def test_same_actor_repeats_are_grouped_but_different_processes_are_not(mgr):
    events = [ev(mgr), ev(mgr, record=2), ev(mgr, record=3), ev(mgr, record=4, process=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")]
    counts = sorted((h.process.rsplit("\\", 1)[-1], h.count) for h in mgr.hits_from_events(events))
    assert counts == [("notepad.exe", 3), ("powershell.exe", 1)]


def test_our_own_pid_antivirus_and_other_files_are_ignored(mgr):
    events = [
        ev(mgr, pid=hex(4242)),                                                        # the collector itself
        ev(mgr, process=r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe"),
        ev(mgr, process=r"C:\Windows\System32\SearchProtocolHost.exe"),
        parse_4663(event_xml(9, r"C:\Users\Someone\Documents\resume.docx"))[0],        # not a decoy
        ev(mgr, mask="0x80"),                                                          # attribute read only
    ]
    assert mgr.hits_from_events(events) == []


def test_extra_ignored_processes_are_configurable(tmp_path):
    m = DecoyManager(str(tmp_path / "b"), str(tmp_path / "s.json"), ignored={" BackupAgent.EXE "}, own_pid=1)
    m.provision()
    e = ev(m, process=r"D:\Tools\backupagent.exe")
    assert m.hits_from_events([e]) == [] and process_name(r"D:\Tools\BackupAgent.exe") == "backupagent.exe"


def test_path_matching_ignores_case_and_dot_segments(mgr):
    d = mgr.files[0]
    weird = d.path.upper() if os.name == "nt" else os.path.join(os.path.dirname(d.path), ".", os.path.basename(d.path))
    assert path_key(weird) == path_key(d.path)


def test_write_then_delete_are_separate_hits(mgr):
    kinds = sorted(h.kind for h in mgr.hits_from_events([ev(mgr, mask="0x2"), ev(mgr, mask="0x10000"), ev(mgr, mask="0x1")]))
    assert kinds == ["deleted", "modified", "read"]


# ---------------------------------------------------------------- wevtutil integration (mocked)
def test_read_audit_events_returns_only_newer_records(monkeypatch):
    xml = event_xml(10, "a") + event_xml(11, "b") + event_xml(12, "c")
    monkeypatch.setattr(decoys.platform, "system", lambda: "Windows")
    monkeypatch.setattr(decoys.subprocess, "run", lambda *a, **k: types.SimpleNamespace(returncode=0, stdout=xml, stderr=""))
    events, newest = decoys.read_audit_events(10)
    assert [e["record"] for e in events] == [11, 12] and newest == 12
    events, newest = decoys.read_audit_events(12)
    assert events == [] and newest == 12


def test_read_audit_events_survives_command_failure(monkeypatch):
    monkeypatch.setattr(decoys.platform, "system", lambda: "Windows")
    monkeypatch.setattr(decoys.subprocess, "run", lambda *a, **k: types.SimpleNamespace(returncode=1, stdout="", stderr="denied"))
    assert decoys.read_audit_events(5) == ([], 5)
    def boom(*a, **k):
        raise OSError("no wevtutil")
    monkeypatch.setattr(decoys.subprocess, "run", boom)
    assert decoys.read_audit_events(5) == ([], 5)


def test_enable_file_auditing_requires_windows_and_admin(monkeypatch):
    monkeypatch.setattr(decoys.platform, "system", lambda: "Linux")
    assert decoys.enable_file_auditing("d", [])[0] is False
    monkeypatch.setattr(decoys.platform, "system", lambda: "Windows")
    monkeypatch.setattr(decoys, "is_admin", lambda: False)
    ok, msg = decoys.enable_file_auditing("d", [])
    assert ok is False and "Administrator" in msg


def test_enable_file_auditing_runs_policy_then_acl_script(monkeypatch):
    calls = []
    def fake_run(cmd, **kw):
        calls.append((cmd, kw.get("env")))
        return types.SimpleNamespace(returncode=0, stdout="AUDIT_OK" if cmd[0] == "powershell" else "ok", stderr="")
    monkeypatch.setattr(decoys.platform, "system", lambda: "Windows")
    monkeypatch.setattr(decoys, "is_admin", lambda: True)
    monkeypatch.setattr(decoys.subprocess, "run", fake_run)
    ok, _ = decoys.enable_file_auditing(r"C:\Bait", [r"C:\Bait\a.csv", r"C:\Bait\b.txt"])
    assert ok is True
    assert calls[0][0][0] == "auditpol" and decoys.FILE_AUDIT_SUBCATEGORY_GUID in calls[0][0][2]
    assert calls[1][1]["SENTINEL_AUDIT_DIR"] == r"C:\Bait" and calls[1][1]["SENTINEL_AUDIT_FILES"] == r"C:\Bait\a.csv|C:\Bait\b.txt"
