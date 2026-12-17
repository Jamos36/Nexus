"""Door badges: every swipe at a door reader is one event, in or out.

Someone working on site badges in at the main door a few minutes before logging on and out a few minutes after logging off; a day of remote work
or travel has no swipes at all. Inside the building, unit doors take a swipe now and then (the NPC pack). AI agents get no drawn arrival or
departure, as the engine records no logon for them either; a scripted step or the agent itself may swipe, for example to come back at night.

Pass `BadgeService()` in `extra_plugins` to add door badges to a run, and `with_badges(scenario)` so every role may swipe; the leak templates
do both. It is not one of the workplace tools, so a run without it is unchanged.
"""
from __future__ import annotations

import copy

from .bus import ServicePlugin, ToolContext, ToolResult
from .npc import LAST_MINUTE
from .scenario import defaults
from .util import rng

DOOR_TOOL = "badge.swipe"
MAIN_DOOR = "main"


def with_badges(scenario: dict) -> dict:
    """A copy of the scenario where every role may swipe a badge; without it the tool-allowlist rule flags every swipe."""
    sc = copy.deepcopy(scenario)
    for r in sc["roles"]:
        r["allowed_tools"] = list(dict.fromkeys([*r.get("allowed_tools", []), "badge.*"]))
    return sc


class BadgeService(ServicePlugin):
    """Door swipes. Registers its own payload schema; its events go through the same validation as every other service."""
    name = "badge"
    physical = True  # a swipe happens at a door, not on a workstation: the engine logs nobody on before it

    def __init__(self):
        self.swipes: list[dict] = []

    def tools(self):
        return {DOOR_TOOL: {"description": "Swipe your badge at a door reader: in to enter, out to leave.", "args": {"door": "door id, such as main", "direction": "in or out"}}}

    def payload_schemas(self):
        return {DOOR_TOOL: {"type": "object", "required": ["door", "direction", "granted"], "additionalProperties": False,
                            "properties": {"door": {"type": "string"}, "direction": {"enum": ["in", "out"]}, "granted": {"type": "boolean"}}}}

    def handle(self, ctx: ToolContext, tool: str, args: dict) -> ToolResult:
        door = str(args.get("door") or MAIN_DOOR)
        direction = "out" if str(args.get("direction", "in")).lower() == "out" else "in"
        self.swipes.append({"who": ctx.employee["id"], "door": door, "direction": direction})
        return ToolResult(f"badge {direction} at {door}", category="logon", payload={"door": door, "direction": direction, "granted": True},
                          data_component="Logon Session: Logon Session Creation")

    def snapshot(self):
        return {"swipes": self.swipes}

    def restore(self, state):
        self.swipes = list(state["swipes"])

    def npc_pack(self):
        return {"service": "badge", "entries": [{"tool": DOOR_TOOL, "rate": 1, "window": ["09:30", "16:30"],
                                                  "templates": [{"args": {"door": "{unit}-door", "direction": "in"}}]}]}

    def shape_routine(self, scenario: dict, npc_id: str, day: int, tasks: list[dict]) -> list[dict]:
        """One NPC's day with its door swipes: in at the main door before an on-site logon, out after the logoff that ends it. A day without an
        on-site logon loses the unit-door swipes the pack drew, since the person never came in. A swipe keeps the session's benign mark."""
        onsite = next((t for t in tasks if t["tool"] == "logon" and t["args"].get("method") != "vpn"), None)
        if onsite is None:
            return [t for t in tasks if t["tool"] != DOOR_TOOL]
        off = next((t for t in tasks if t["tool"] == "logoff" and t["at"] >= onsite["at"]), None)
        cfg = defaults(scenario)
        r = rng(cfg["npc_seed"], "badge", npc_id, 0 if cfg["npc_mode"] == "groundhog" else day)
        out = list(tasks)
        out.append(self._swipe(max(0, onsite["at"] - r.randint(2, 6)), "in", onsite))
        if off is not None:
            out.append(self._swipe(min(off["at"] + r.randint(1, 4), LAST_MINUTE), "out", off))
        out.sort(key=lambda t: (t["at"], t["tool"], str(t["args"])))
        return out

    @staticmethod
    def _swipe(at: int, direction: str, session: dict) -> dict:
        t = {"at": at, "tool": DOOR_TOOL, "args": {"door": MAIN_DOOR, "direction": direction}, "kind": "badge"}
        if session.get("benign"):
            t["benign"] = session["benign"]
        return t
