from mikrocata.domain.filters import dedupe_alerts, ip_in_whitelist, matches_ignore_rule, should_process_event


def test_ip_in_whitelist_with_cidr():
    assert ip_in_whitelist("192.168.1.10", ["192.168.0.0/16"]) is True
    assert ip_in_whitelist("203.0.113.10", ["192.168.0.0/16"]) is False


def test_matches_ignore_rule_sid_and_regex():
    rules = [
        {"pattern": "1001", "rule_type": "sid"},
        {"pattern": "ET MALWARE", "rule_type": "regex"},
    ]
    assert matches_ignore_rule(1001, "something", rules) is True
    assert matches_ignore_rule(999, "ET MALWARE test", rules) is True
    assert matches_ignore_rule(999, "clean", rules) is False


def test_should_process_event_filters_by_severity_interface_and_ignore():
    event = {
        "in_iface": "tzsp0",
        "alert": {"severity": 1, "signature_id": 1001, "signature": "test"},
    }
    ok, reason = should_process_event(event, [1, 2], ["tzsp0"], [])
    assert ok is True
    assert reason is None

    skipped, reason = should_process_event(event, [2], ["tzsp0"], [])
    assert skipped is False
    assert reason == "severity_filtered"

    skipped, reason = should_process_event(event, [1], ["eth0"], [])
    assert skipped is False
    assert reason == "interface_filtered"

    skipped, reason = should_process_event(event, [1], ["tzsp0"], [{"pattern": "1001", "rule_type": "sid"}])
    assert skipped is False
    assert reason == "ignored"


def test_dedupe_alerts_keeps_latest_per_source_ip():
    events = [
        {"src_ip": "1.1.1.1", "value": 1},
        {"src_ip": "2.2.2.2", "value": 2},
        {"src_ip": "1.1.1.1", "value": 3},
    ]
    result = dedupe_alerts(events)
    assert len(result) == 2
    assert any(item["value"] == 3 for item in result)
