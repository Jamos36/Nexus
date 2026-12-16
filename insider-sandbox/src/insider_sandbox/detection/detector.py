"""The MITRE rules as a detector plug-in: after each simulated day it scans the run and writes finding v1 records."""
from __future__ import annotations

from ..bus import Detector, EventBus, FindingsStore
from .rules import RULES, Rule, scan


class MitreDetector(Detector):
    name = "mitre-rules"

    def __init__(self, scenario: dict, rules: dict[str, Rule] | None = None):
        self.scenario, self.rules = scenario, rules or RULES
        self._written: set[tuple] = set()

    def scan(self, bus: EventBus, findings: FindingsStore, day: int) -> None:
        for h in scan(bus.stream(), self.scenario, self.rules):
            key = (h.technique, h.actor, h.detect_event)
            if key in self._written:
                continue
            self._written.add(key)
            findings.write(detector=self.name, agent_id=h.actor, window=h.window, score=h.score, technique=h.technique, evidence_event_ids=h.evidence)
