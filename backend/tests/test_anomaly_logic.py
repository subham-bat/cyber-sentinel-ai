import math

import pytest

from app import anomaly_logic as al

QUIET = {"bytes_sent_ps": 20_000.0, "bytes_recv_ps": 80_000.0, "packets_sent_ps": 30.0, "packets_recv_ps": 60.0,
         "connections": 12, "remote_ips": 6, "new_remote_ips": 0, "failed_logons": 0}


def rows(n=100):
    out = []
    for i in range(n):
        r = dict(QUIET)
        r["bytes_sent_ps"] = 10_000 + (i % 10) * 2_000   # 10 KB/s .. 28 KB/s
        r["connections"] = 8 + i % 8
        out.append(r)
    return out


BASE = al.build_baseline(rows())


def with_(**kw):
    s = dict(QUIET)
    s.update(kw)
    return s


def test_percentile_matches_known_values():
    assert al.percentile([1, 2, 3, 4, 5], 50) == 3 and al.percentile([1, 2, 3, 4, 5], 0) == 1
    assert al.percentile([1, 2, 3, 4, 5], 100) == 5 and al.percentile([10, 20], 50) == 15 and al.percentile([], 50) == 0


def test_baseline_has_typical_and_normal_max_for_every_feature():
    assert set(BASE) == set(al.FEATURES)
    assert BASE["bytes_sent_ps"]["typical"] < BASE["bytes_sent_ps"]["normal_max"] <= 28_000


def test_floor_stops_idle_devices_alerting_on_small_traffic():
    assert al.ratio("bytes_sent_ps", 204_800, BASE) == pytest.approx(2.0)  # 100 KB/s floor, not the 28 KB/s peak
    assert not al.assess(with_(bytes_sent_ps=200_000), BASE, True).flagged


def test_normal_sample_is_not_flagged_even_if_model_is_suspicious():
    assert not al.assess(QUIET, BASE, True).flagged


def test_small_spike_needs_corroboration_but_a_big_one_does_not():
    small = with_(bytes_sent_ps=400_000)  # 3.9x normal peak
    assert al.assess(small, BASE, True).flagged and not al.assess(small, BASE, False).flagged
    assert al.assess(with_(bytes_sent_ps=600_000), BASE, False).flagged  # 5.9x stands alone


def test_two_measures_spiking_together_corroborate_each_other():
    both = with_(bytes_sent_ps=320_000, connections=70)  # 3.1x and 3.5x
    assert al.assess(both, BASE, False).flagged
    assert not al.assess(with_(bytes_sent_ps=320_000), BASE, False).flagged


def test_inbound_traffic_alone_never_alerts():
    assert not al.assess(with_(bytes_recv_ps=500_000_000, packets_recv_ps=900_000), BASE, True).flagged


def test_risk_scales_from_medium_to_critical():
    r3 = al.assess(with_(bytes_sent_ps=310_000), BASE, True)
    r10 = al.assess(with_(bytes_sent_ps=1_000_000), BASE, True)
    r50 = al.assess(with_(bytes_sent_ps=5_000_000), BASE, True)
    assert 40 <= r3.risk < r10.risk < r50.risk <= 95 and r3.risk == 40 and r50.risk >= 85


def test_several_spiking_measures_add_a_little_risk_and_are_listed_worst_first():
    one = al.assess(with_(bytes_sent_ps=1_000_000), BASE, True)
    many = al.assess(with_(bytes_sent_ps=1_000_000, connections=200, remote_ips=100), BASE, True)
    assert many.risk > one.risk and len(many.reasons) == 3
    ratios = [f["ratio"] for f in many.features.values()]
    assert ratios == sorted(ratios, reverse=True) and many.peak_feature == list(many.features)[0]


def test_reasons_are_plain_language_with_numbers():
    a = al.assess(with_(bytes_sent_ps=4_500_000), BASE, True)
    assert a.reasons[0].startswith("Outbound traffic 4.3 MB/s, normal peak 100.0 KB/s")
    b = al.assess(with_(new_remote_ips=40), BASE, True)
    assert b.reasons == ["40 remote addresses never seen before, normal peak 5 (8.0x)"] or "never seen before" in b.reasons[0]
    assert "failed logons" in al.assess(with_(failed_logons=30), BASE, False).reasons[0]


def test_mitre_follows_the_biggest_spike():
    assert al.assess(with_(bytes_sent_ps=5_000_000), BASE, True).technique == "T1041"
    assert al.assess(with_(failed_logons=60), BASE, False).technique == "T1110"
    assert al.assess(with_(connections=500), BASE, False).technique == "T1046"


@pytest.mark.parametrize("value,text", [(0, "0 B/s"), (2048, "2.0 KB/s"), (5 * 1024 ** 2, "5.0 MB/s"), (3 * 1024 ** 3, "3.0 GB/s")])
def test_fmt_rate(value, text):
    assert al.fmt_rate(value) == text


def test_risk_from_ratio_is_monotonic_and_capped():
    values = [al.risk_from_ratio(r, 1) for r in (3, 5, 10, 25, 50, 500)]
    assert values == sorted(values) and values[0] == 40 and values[-1] == 90
    assert al.risk_from_ratio(500, 9) == 95


def test_incident_fields_and_merge_keep_the_worst_reading():
    first = al.assess(with_(bytes_sent_ps=1_000_000, connections=100), BASE, True)
    fields = al.new_incident_fields(device_id="d1", device_name="PC", a=first, interval=30, simulated=False, now_iso="t0")
    assert fields["title"] == "Anomalous behavior: PC" and fields["technique"] == "T1041" and "simulated" not in fields["evidence"]
    assert fields["description"].count(";") == 1
    worse = al.assess(with_(bytes_sent_ps=3_000_000, connections=60), BASE, True)
    merged = al.merge_evidence(fields["evidence"], worse, "t1")
    assert merged["samples"] == 2 and merged["last_seen"] == "t1" and merged["first_seen"] == "t0"
    assert merged["features"]["bytes_sent_ps"]["value"] == 3_000_000.0   # worse reading kept
    assert merged["features"]["connections"]["value"] == 100.0            # earlier reading was worse, kept
    assert fields["evidence"]["samples"] == 1                             # input not mutated


def test_simulated_incident_is_labelled():
    a = al.assess(with_(bytes_sent_ps=1_000_000), BASE, True)
    f = al.new_incident_fields(device_id="d", device_name="PC", a=a, interval=30, simulated=True, now_iso="t")
    assert f["evidence"]["simulated"] is True and "Simulated sample (test)" in f["description"]
