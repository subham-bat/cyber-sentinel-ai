from app.decoy_logic import KINDS, incident_title, merge_evidence, new_incident_fields

NOW = "2026-11-28T10:00:00Z"


def make(kind="read", **over):
    args = dict(decoy_id="d1", decoy_name="Employee_Passwords.csv", location=r"C:\Decoys\Employee_Passwords.csv", kind=kind,
                process=r"C:\Windows\System32\notepad.exe", user="SUBHxBAT", count=1, simulated=False, now_iso=NOW)
    args.update(over)
    return new_incident_fields(**args)


def test_scores_are_critical_for_every_kind():
    assert all(meta["score"] >= 85 for meta in KINDS.values())
    assert make("read")["score"] == 92
    assert make("modified")["score"] == 95 and make("deleted")["score"] == 95


def test_titles_and_mitre_by_kind():
    assert make("read")["title"] == "Decoy asset accessed: Employee_Passwords.csv"
    assert incident_title("modified", "x") == "Decoy asset tampered: x"
    assert make("deleted")["technique"] == "T1485"


def test_description_lists_process_and_account_as_factors():
    factors = make()["description"].split("; ")
    assert factors[0].startswith("Honeytoken access") and "opened" in factors[0]
    assert any("notepad.exe" in f for f in factors) and "Account: SUBHxBAT" in factors


def test_simulated_hits_are_labelled_everywhere():
    fields = make(simulated=True, process=None, user=None)
    assert fields["evidence"]["simulated"] is True
    assert "Simulated trigger (test), not a real access" in fields["description"]


def test_evidence_shape():
    ev = make(count=3)["evidence"]
    assert ev["decoy_id"] == "d1" and ev["count"] == 3 and ev["first_seen"] == ev["last_seen"] == NOW
    assert ev["processes"] and ev["users"] == ["SUBHxBAT"]


def test_merge_adds_counts_and_distinct_actors_without_mutating_input():
    base = make()["evidence"]
    merged = merge_evidence(base, count=2, process="powershell.exe", user="SUBHxBAT", now_iso="2026-11-28T10:05:00Z")
    assert merged["count"] == 3 and merged["last_seen"] == "2026-11-28T10:05:00Z" and merged["first_seen"] == NOW
    assert merged["processes"][-1] == "powershell.exe" and merged["users"] == ["SUBHxBAT"]
    assert base["count"] == 1 and len(base["processes"]) == 1
    again = merge_evidence(merged, count=1, process="powershell.exe", user=None, now_iso=NOW)
    assert again["processes"].count("powershell.exe") == 1
