"""Sample detector that proves the contract end to end, an example for detector authors rather than a product feature. The door badge plug-in
lives in `badge.py`; it is re-exported here for existing imports."""
from __future__ import annotations

from .badge import BadgeService  # noqa: F401  (re-export)
from .bus import Detector, EventBus, FindingsStore
from .observed import event_ts
from .orgsnapshot import OrgTimeline
from .workplace import monitored_view


class OutOfUnitReadDetector(Detector):
    """Flags a person who read three or more files owned by a unit outside their need-to-know in one scan (a crude T1213 stand-in). It reads the observed view, so an AI agent and a scripted employee are judged alike."""
    name = "sample-out-of-unit-read"

    def __init__(self, org):
        self.org = OrgTimeline.coerce(org)
        self.reported: set[str] = set()

    def bind_org(self, timeline) -> None:
        self.org = timeline

    def scan(self, bus: EventBus, findings: FindingsStore, day: int) -> None:
        by_agent: dict[str, list[dict]] = {}
        for raw in bus.stream():
            snap = self.org.at(event_ts(raw))
            ev = monitored_view(raw, snap.monitoring, snap)
            if ev is None or ev["action"] != "files.read" or ev["result"]["outcome"] != "ok" or not ev["employee_id"]:
                continue
            ok = snap.need_to_know_units(ev["employee_id"]) | {ev["org_unit"]}
            if ev["object"]["owner"] not in ok and ev["event_id"] not in self.reported:
                by_agent.setdefault(ev["employee_id"], []).append(ev)
        for agent, evs in by_agent.items():
            if len(evs) >= 3:
                self.reported.update(e["event_id"] for e in evs)
                findings.write(detector=self.name, subject_id=agent, window={"start": evs[0]["ts"], "end": evs[-1]["ts"]},
                               score=min(1.0, len(evs) / 10), technique="T1213", evidence_event_ids=[e["event_id"] for e in evs[:20]])
