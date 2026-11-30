from datetime import datetime, timedelta

from app import lateral_logic as lat
from app.learning_logic import learning_status

NOW = datetime(2026, 11, 30, 12, 0, 0)


def flow(port=3389, direction="outbound", **kw):
    args = dict(peer_known=True, peer_flagged=False, origin_flagged=False, fanout=1)
    args.update(kw)
    return lat.assess_flow(port, direction, **args)


def test_single_new_path_to_known_device_is_listed_but_not_an_incident():
    a = flow(3389)
    assert a.score == 32 and not a.incident and a.technique == "T1021.001"


def test_inbound_smb_needs_only_its_own_two_signals_to_alert():
    a = flow(445, "inbound")
    assert a.score == 40 and a.incident and a.technique == "T1021.002"
    assert [s["points"] for s in a.signals] == [30, 10]


def test_unregistered_peer_and_flagged_peer_add_points():
    assert flow(22, peer_known=False).score == 24 + 10
    assert flow(22, peer_flagged=True).score == 24 + 20


def test_origin_already_flagged_adds_points_and_chains_the_attack():
    assert flow(445, origin_flagged=True).score == 45


def test_sweep_thresholds():
    assert not flow(445, fanout=2).sweep
    a = flow(445, fanout=3)
    assert a.sweep and a.score == 60 and a.incident
    assert flow(445, fanout=6).score == 75


def test_score_is_capped_at_100():
    a = flow(3389, "inbound", peer_known=False, peer_flagged=True, origin_flagged=True, fanout=9)
    assert a.score == 100


def test_account_is_shown_but_costs_no_points():
    a = flow(445, "inbound", account="CORP\\alice")
    assert a.score == 40 and any("alice" in s["text"] for s in a.signals)


def test_unlisted_port_still_scores_a_little():
    a = flow(9999)
    assert a.score == 10 and not a.incident and lat.service_name(9999) == "port 9999"


def test_titles():
    assert lat.incident_title("outbound", "pc-1", "nas", "SMB file sharing", False) == "Lateral movement: pc-1 \u2192 nas (SMB file sharing)"
    assert lat.incident_title("outbound", "pc-1", "nas", "SSH", True) == "Lateral movement sweep from pc-1"
    assert "connecting into pc-1" in lat.incident_title("inbound", "x", "pc-1", "SSH", True)


def test_merge_flows_dedupes_paths_and_counts_devices():
    ev = {"flows": [], "flow_ids": []}
    e1 = lat.flow_entry("a", 445, "outbound", 30)
    ev = lat.merge_flows(ev, e1, "f1", "t1")
    ev = lat.merge_flows(ev, e1, "f1", "t2")
    ev = lat.merge_flows(ev, lat.flow_entry("b", 445, "outbound", 30), "f2", "t3")
    assert len(ev["flows"]) == 2 and ev["flow_ids"] == ["f1", "f2"]
    assert ev["devices_reached"] == 2 and ev["last_seen"] == "t3"


def test_learning_window():
    assert learning_status(None, None, NOW, 60)["learning"] is True
    started = NOW - timedelta(minutes=30)
    assert learning_status(started, None, NOW, 60)["learning"] is True
    assert learning_status(started, None, NOW + timedelta(minutes=31), 60)["learning"] is False
    assert learning_status(started, NOW, NOW, 60)["learning"] is False  # locked early
