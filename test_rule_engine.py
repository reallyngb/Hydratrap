from detections.rule_engine import evaluate, load_rules


def test_rules_load_from_yaml_directory():
    rules = load_rules("rules")
    names = {r.name for r in rules}
    assert "bruteforce_same_ip" in names
    assert "rapid_multi_service_touch" in names
    assert "http_directory_bruteforce" in names


def test_bruteforce_rule_triggers_above_threshold():
    rules = load_rules("rules")
    triggered = evaluate(rules, {"failed_logins": 25, "services_touched": 0, "http_requests_in_window": 0})
    triggered_names = {r.name for r in triggered}
    assert "bruteforce_same_ip" in triggered_names


def test_no_rules_trigger_below_all_thresholds():
    rules = load_rules("rules")
    triggered = evaluate(rules, {"failed_logins": 1, "services_touched": 1, "http_requests_in_window": 1})
    assert triggered == []


def test_port_scan_rule_triggers_on_service_count():
    rules = load_rules("rules")
    triggered = evaluate(rules, {"failed_logins": 0, "services_touched": 3, "http_requests_in_window": 0})
    assert any(r.name == "rapid_multi_service_touch" for r in triggered)
