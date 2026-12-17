"""Behavior analytics over monitored events, independent of the ground-truth store."""
from __future__ import annotations

from collections import defaultdict
from datetime import date

from .behavior_drift import read_deviations
from .behavior_rules import default_settings, profile_rules, recent_for, signal_rules, technique_rule
from .behavior_welfare import classify_event, welfare_checks


class Analytics:
    """Consume observed-view events (envelope v1.1, timed by `ts`) and send derived records, timed by `sim_ts`, to an injected writer."""

    def __init__(self, router, model, write, *, drift=None, settings=None):
        self.router, self.model, self.write = router, model, write
        self.drift = drift
        self.settings = settings or default_settings()
        self.history = []
        self.profiles = []
        self.people_days = defaultdict(list)
        self.observed_texts = defaultdict(int)
        self.alert_evidence = set()
        self.r1_evidence = defaultdict(set)

    def observe(self, event: dict) -> None:
        if "truth" in event:
            raise ValueError("behavior analytics require monitored events")
        person = event.get("employee_id")
        if not person:
            return
        day = event["ts"][:10]
        rows = classify_event(event, self.router, self.model)
        for row in rows:
            received = event["action"] in ("mail.read", "chat.read", "messaging.inbox")
            if not received:
                self.observed_texts[(person, day)] += 1
            self.write("behavior.signal", {"person": person, "sim_ts": event["ts"], "source": event["action"],
                                           "category": "text-signals", "title": "Behavior signals", "authored": not received,
                                           "evidence_event_ids": [event["event_id"]], **row})
            if received or row["judge"] is None:
                continue
            for name, judgment in row["judge"].items():
                if judgment["confidence"] <= 0:
                    continue
                signal = {"person": person, "day": day, "signal": name,
                          "confidence": judgment["confidence"], "event_id": event["event_id"]}
                for result in signal_rules(signal, self.history, self.profiles, self.settings):
                    self._alert(event, result, name)
                self.history.append(signal)
                self.people_days[(person, day)].append(signal)
        if event["action"] not in ("mail.read", "chat.read", "messaging.inbox"):
            for check in welfare_checks(event, rows, self.settings["welfare_check_confidence"]):
                self._alert(event, {**check, "rule_id": "W3", "severity": "low"}, None)

    def end_day(self, day: str, workday: int, people: list[str], sim_ts: str) -> None:
        date.fromisoformat(day)
        for person in people:
            signals = self.people_days.get((person, day), [])
            def highest(names):
                return max((s["confidence"] for s in signals if s["signal"] in names), default=0.0)
            wellbeing = round(100 * (1 - highest({"S1", "S2", "S3", "S4", "S5", "S11"})))
            grievance = round(100 * highest({"S6", "S7", "S8", "S9"}))
            profile = {"person": person, "day": day, "workday": workday, "sim_ts": sim_ts,
                       "wellbeing": wellbeing, "grievance": grievance,
                       "risk_context": (100 - wellbeing + grievance) / 2,
                       "observed_texts": self.observed_texts[(person, day)],
                       "source": "daily signals", "category": "daily-profile", "title": "Daily behavior profile",
                       "drift": read_deviations(self.drift, person, day) if self.drift else None,
                       "evidence_event_ids": sorted({s["event_id"] for s in signals})}
            self.profiles.append(profile)
            self.write("behavior.profile", profile)
            if wellbeing < self.settings["sustained_wellbeing_below"]:
                concerning = [s for s in recent_for(self.history, person, day, self.settings) if s["signal"] in ("S6", "S8", "S10")
                              and s["confidence"] >= self.settings["signal_confidence"]]
                evidence = set(profile["evidence_event_ids"]) | {s["event_id"] for s in concerning}
                if concerning and not evidence <= self.r1_evidence[person]:
                    self._write_alert({"rule_id": "R1", "lane": "insider-risk", "severity": "high",
                        "person": person, "sim_ts": sim_ts, "category": "distress-and-concerning-behavior",
                        "title": "Distress and concerning behavior", "source": "daily profile",
                        "evidence_event_ids": sorted(evidence),
                        "signal_id": concerning[-1]["signal"], "technique_id": None})
            recent = [p for p in self.profiles if p["person"] == person]
            for result in profile_rules(recent, self.settings):
                self.write("behavior.alert", {**result, "person": person, "sim_ts": sim_ts,
                    "category": "sustained-distress", "title": "Sustained low wellbeing", "source": "daily profile",
                    "evidence_event_ids": sorted({eid for p in recent[-self.settings["sustained_wellbeing_days"]:] for eid in p["evidence_event_ids"]}),
                    "signal_id": None, "technique_id": None})

    def technique(self, finding: dict, sim_ts: str) -> None:
        person = finding["person"]
        latest = next((p for p in reversed(self.profiles) if p["person"] == person), None)
        distress = [s for s in recent_for(self.history, person, sim_ts[:10], self.settings) if s["signal"] in ("S3", "S11")
                    and s["confidence"] >= self.settings["signal_confidence"]]
        stressed = bool(distress or (latest and latest["wellbeing"] < self.settings["sustained_wellbeing_below"]))
        for result in technique_rule(finding["severity"], stressed):
            self.write("behavior.alert", {**result, "person": person, "sim_ts": sim_ts,
                "category": "technique-with-distress", "title": "Technique with observed distress", "source": "technique finding",
                "evidence_event_ids": sorted(set(finding["evidence_event_ids"]) | {s["event_id"] for s in distress} |
                                             (set(latest["evidence_event_ids"]) if latest and stressed else set())),
                "signal_id": None, "technique_id": finding["technique_id"]})

    def _alert(self, event: dict, result: dict, signal: str | None) -> None:
        titles = {"W1": "Possible self-harm statement", "W3": "Consider a welfare check",
                  "R1": "Distress and concerning behavior", "R3": "Possible theft research"}
        evidence = {event["event_id"]}
        if result["rule_id"] == "R1":
            person, day = event["employee_id"], event["ts"][:10]
            evidence.update(s["event_id"] for s in recent_for(self.history, person, day, self.settings)
                            if s["signal"] in ("S3", "S11", "S6", "S8", "S10")
                            and s["confidence"] >= self.settings["signal_confidence"])
            for profile in recent_for(self.profiles, person, day, self.settings):
                if profile["wellbeing"] < self.settings["sustained_wellbeing_below"]:
                    evidence.update(profile["evidence_event_ids"])
        self._write_alert({"person": event["employee_id"], "sim_ts": event["ts"],
            "lane": result["lane"], "severity": result["severity"], "rule_id": result["rule_id"],
            "category": result.get("category", "distress-and-concerning-behavior" if result["rule_id"] == "R1" else result["rule_id"]), "title": titles[result["rule_id"]],
            "source": event["action"], "evidence_event_ids": sorted(evidence),
            "signal_id": signal, "technique_id": None})

    def _write_alert(self, record: dict) -> None:
        key = (record["person"], record["rule_id"], record["category"], tuple(record["evidence_event_ids"]))
        if key not in self.alert_evidence:
            self.alert_evidence.add(key)
            if record["rule_id"] == "R1":
                self.r1_evidence[record["person"]].update(record["evidence_event_ids"])
            self.write("behavior.alert", record)
