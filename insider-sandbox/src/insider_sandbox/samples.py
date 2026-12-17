"""Sample plug-in and detector that prove the contract end to end. They are examples for SCR-17 and SCR-18 authors, not product features."""
from __future__ import annotations

from .bus import Detector, EventBus, FindingsStore, ServicePlugin, ToolContext, ToolResult
from .observed import event_ts
from .orgsnapshot import OrgTimeline
from .workplace import monitored_view


class BadgeService(ServicePlugin):
    """Door swipes. Registers its own payload schema; its events go through the same validation as every other service."""
    name = "badge"

    def __init__(self):
        self.swipes: list[dict] = []

    def tools(self):
        return {"badge.swipe": {"description": "Swipe your badge at a door.", "args": {"door": "door id"}}}

    def payload_schemas(self):
        return {"badge.swipe": {"type": "object", "required": ["door", "granted"], "additionalProperties": False,
                                "properties": {"door": {"type": "string"}, "granted": {"type": "boolean"}}}}

    def handle(self, ctx: ToolContext, tool: str, args: dict) -> ToolResult:
        door = str(args.get("door", "main"))
        self.swipes.append({"who": ctx.employee["id"], "door": door})
        return ToolResult(f"badge swipe at {door}", category="logon", payload={"door": door, "granted": True}, data_component="Logon Session: Logon Session Creation")

    def snapshot(self):
        return {"swipes": self.swipes}

    def restore(self, state):
        self.swipes = list(state["swipes"])

    def npc_pack(self):
        return {"service": "badge", "entries": [{"tool": "badge.swipe", "rate": 1, "window": ["09:30", "16:30"],
                                                  "templates": [{"args": {"door": "{unit}-door"}}]}]}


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
