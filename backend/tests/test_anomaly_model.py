import random
from datetime import datetime

from app import anomaly_logic as al
from app import anomaly_model as am

NOW = datetime(2026, 11, 29, 12, 0, 0)


def normal_rows(n=300, seed=1):
    rng = random.Random(seed)
    rows = []
    for _ in range(n):
        busy = rng.random() < 0.15  # now and then the user streams or downloads
        sent = rng.uniform(5_000, 40_000) * (3 if busy else 1)
        rows.append({"bytes_sent_ps": sent, "bytes_recv_ps": sent * rng.uniform(4, 10), "packets_sent_ps": sent / 800,
                     "packets_recv_ps": sent / 200, "connections": rng.randint(8, 30), "remote_ips": rng.randint(4, 14),
                     "new_remote_ips": rng.choice([0, 0, 0, 1, 2]), "failed_logons": 0})
    return rows


def spike(**kw):
    s = {"bytes_sent_ps": 20_000.0, "bytes_recv_ps": 120_000.0, "packets_sent_ps": 25.0, "packets_recv_ps": 600.0,
         "connections": 15, "remote_ips": 8, "new_remote_ips": 0, "failed_logons": 0}
    s.update(kw)
    return s


def test_training_builds_a_bundle():
    b = am.train(normal_rows(), 30, NOW)
    assert b.n_samples == 300 and b.interval == 30 and b.trained_at == NOW and b.baseline["bytes_sent_ps"]["normal_max"] > 0


def test_attack_like_samples_are_flagged():
    b = am.train(normal_rows(), 30, NOW)
    attacks = [spike(bytes_sent_ps=8_000_000.0, packets_sent_ps=9_000.0),                       # data leaving fast
               spike(connections=400, remote_ips=250, new_remote_ips=240),                      # scanning or beaconing
               spike(failed_logons=40),                                                          # password guessing
               spike(bytes_sent_ps=1_500_000.0, connections=120, remote_ips=60, new_remote_ips=50)]
    for attack in attacks:
        assert al.assess(attack, b.baseline, am.score(b, attack)[0]).flagged, attack


def test_ordinary_samples_rarely_alert():
    b = am.train(normal_rows(seed=1), 30, NOW)
    fresh = normal_rows(n=500, seed=99)  # same kind of behaviour, never seen in training
    flagged = sum(al.assess(r, b.baseline, am.score(b, r)[0]).flagged for r in fresh)
    assert flagged <= 5, f"{flagged}/500 false alarms"


def test_busy_but_ordinary_streaming_is_not_an_attack():
    b = am.train(normal_rows(), 30, NOW)
    streaming = spike(bytes_sent_ps=30_000.0, bytes_recv_ps=6_000_000.0, packets_recv_ps=5_000.0)  # big download only
    assert not al.assess(streaming, b.baseline, am.score(b, streaming)[0]).flagged


def test_model_is_deterministic():
    a, b = am.train(normal_rows(), 30, NOW), am.train(normal_rows(), 30, NOW)
    probe = spike(bytes_sent_ps=2_000_000.0)
    assert am.score(a, probe)[1] == am.score(b, probe)[1]


def test_forest_alone_cannot_size_a_spike_which_is_why_the_baseline_does():
    """Documents a measured property: beyond the training range the forest scores a 5x and a 50x spike alike."""
    b = am.train(normal_rows(), 30, NOW)
    five = am.score(b, spike(bytes_sent_ps=500_000.0))[1]
    fifty = am.score(b, spike(bytes_sent_ps=5_000_000.0))[1]
    assert abs(five - fifty) < 0.01
    assert al.assess(spike(bytes_sent_ps=5_000_000.0), b.baseline, False).risk > al.assess(spike(bytes_sent_ps=700_000.0), b.baseline, False).risk
