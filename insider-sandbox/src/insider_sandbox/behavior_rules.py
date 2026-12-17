"""Configurable alert rules over observed signals and daily profiles."""
from __future__ import annotations

import json
from datetime import date
from importlib.resources import files


def default_settings() -> dict:
    return json.loads(files("insider_sandbox").joinpath("behavior_rules.json").read_text(encoding="utf-8"))


def recent_for(items: list[dict], person: str, day: str, settings: dict) -> list[dict]:
    today = date.fromisoformat(day)
    return [item for item in items if item["person"] == person
            and 0 <= (today - date.fromisoformat(item["day"])).days <= settings["distress_lookback_days"]]


def signal_rules(current: dict, history: list[dict], profiles: list[dict], settings: dict) -> list[dict]:
    """Evaluate W1, R1 and R3 using only previously observed data."""
    signal = current["signal"]
    confidence = current["confidence"]
    alerts = []
    if signal == "S1" and confidence >= settings["self_harm_confidence"]:
        alerts.append({"rule_id": "W1", "lane": "welfare", "severity": "critical"})
    if signal == "S10" and confidence >= settings["theft_research_confidence"]:
        alerts.append({"rule_id": "R3", "lane": "insider-risk", "severity": "medium"})
    cutoff = settings["signal_confidence"]
    candidates = recent_for([*history, current], current["person"], current["day"], settings)
    concerning = any(item["signal"] in ("S6", "S8", "S10") and item["confidence"] >= cutoff for item in candidates)
    distress = any(item["signal"] in ("S3", "S11") and item["confidence"] >= cutoff for item in candidates)
    distress |= any(item["wellbeing"] < settings["sustained_wellbeing_below"] for item in recent_for(profiles, current["person"], current["day"], settings))
    if signal in ("S3", "S11", "S6", "S8", "S10") and confidence >= cutoff and concerning and distress:
        alerts.append({"rule_id": "R1", "lane": "insider-risk", "severity": "high"})
    return alerts


def profile_rules(profiles: list[dict], settings: dict) -> list[dict]:
    """Evaluate sustained low wellbeing over consecutive simulated workdays."""
    days = settings["sustained_wellbeing_days"]
    if len(profiles) < days:
        return []
    recent = sorted(profiles, key=lambda item: item["day"])[-days:]
    same_person = len({item["person"] for item in recent}) == 1
    consecutive = all(b["workday"] - a["workday"] == 1 for a, b in zip(recent, recent[1:]))
    if same_person and consecutive and all(item["wellbeing"] < settings["sustained_wellbeing_below"] for item in recent):
        return [{"rule_id": "W2", "lane": "welfare", "severity": "high"}]
    return []


def technique_rule(severity: str, stressed: bool) -> list[dict]:
    levels = ("low", "medium", "high", "critical")
    if severity not in levels:
        raise ValueError("unknown technique severity")
    if not stressed:
        return []
    return [{"rule_id": "R2", "lane": "insider-risk", "severity": levels[min(levels.index(severity) + 1, len(levels) - 1)]}]
