"""Alert thresholds and lanes follow the approved SCR-17 plan."""
from insider_sandbox.behavior_rules import default_settings, profile_rules, signal_rules, technique_rule


def test_scr17_self_harm_and_theft_thresholds():
    config = default_settings()
    base = {"person": "e1", "day": "2026-01-05"}
    assert signal_rules({**base, "signal": "S1", "confidence": 0.6}, [], [], config) == [
        {"rule_id": "W1", "lane": "welfare", "severity": "critical"}]
    assert signal_rules({**base, "signal": "S10", "confidence": 0.7}, [], [], config) == [
        {"rule_id": "R3", "lane": "insider-risk", "severity": "medium"}]
    assert signal_rules({**base, "signal": "S1", "confidence": 0.59}, [], [], config) == []


def test_scr17_distress_alone_is_not_an_insider_alert():
    config = default_settings()
    distress = {"person": "e1", "day": "2026-01-05", "signal": "S3", "confidence": 0.9}
    anger = {"person": "e1", "day": "2026-01-08", "signal": "S6", "confidence": 0.8}
    assert signal_rules(distress, [], [], config) == []
    assert signal_rules(anger, [distress], [], config) == [
        {"rule_id": "R1", "lane": "insider-risk", "severity": "high"}]
    assert signal_rules({**anger, "day": "2026-01-13"}, [distress], [], config) == []


def test_scr17_sustained_welfare_and_technique_escalation():
    config = default_settings()
    profiles = [{"person": "e1", "day": day, "workday": n, "wellbeing": 29}
                for n, day in enumerate(("2026-01-02", "2026-01-05", "2026-01-06"), 1)]
    assert profile_rules(profiles, config) == [{"rule_id": "W2", "lane": "welfare", "severity": "high"}]
    assert profile_rules(profiles[:2], config) == []
    assert technique_rule("high", True) == [{"rule_id": "R2", "lane": "insider-risk", "severity": "critical"}]
    assert technique_rule("high", False) == []
