from app import rogue_logic as r

PY = "C:\\Users\\sam\\AppData\\Local\\Programs\\Python\\python.exe"


def svc(port, **kw):
    args = dict(device_trusted=True, device_has_baseline=True)
    args.update(kw)
    return r.assess_service(port, **args)


def test_one_new_service_alone_is_unverified_not_suspicious():
    a = svc(8080)
    assert a.score == 25 and not a.suspicious and "Unverified" in a.note


def test_new_does_not_mean_malicious_even_on_an_unapproved_device():
    a = svc(80, device_trusted=False)
    assert a.score == 35 and not a.suspicious  # a single kind of evidence


def test_unapproved_device_offering_ssh_is_suspicious():
    a = svc(22, device_trusted=False)
    assert a.suspicious and a.score == 50 and a.technique == "T1200"


def test_login_form_on_known_device_is_suspicious_and_mapped_to_web_portal_capture():
    a = svc(8443, has_login_form=True)
    assert a.suspicious and a.score == 50 and a.technique == "T1056.003"


def test_certificate_problems():
    assert svc(443, device_trusted=False, cert_problem="self_signed").score == 50
    assert svc(443, cert_problem="expired").score == 25 + 12
    assert svc(443, cert_problem="self_signed").technique == "T1557"


def test_script_server_from_user_folder_is_suspicious_with_capped_process_points():
    a = svc(8081, process="python.exe", process_path=PY)
    proc = sum(s["points"] for s in a.signals if s["category"] == "process")
    assert proc == 15 and a.suspicious and a.score == 25 + 5 + 15


def test_normal_program_on_standard_port_is_not_penalised():
    a = svc(443, process="nginx.exe", process_path="C:\\Program Files\\nginx\\nginx.exe")
    assert a.score == 25 and not a.suspicious


def test_device_without_learned_services_scores_lower_than_known_device():
    assert svc(8080, device_has_baseline=False).score == 20


def test_signals_explain_every_point():
    a = svc(22, device_trusted=False, cert_problem="expired")
    assert sum(s["points"] for s in a.signals) == a.score
    assert all(s["text"] and s["category"] for s in a.signals)


def test_score_cap():
    a = svc(3389, device_trusted=False, has_login_form=True, cert_problem="self_signed", process="powershell", process_path="C:\\temp\\x")
    assert a.score <= 100 and a.suspicious
