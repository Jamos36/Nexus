"""Who takes part in one run: how many of the scenario's AI agents play, and how many insider attackers it starts with.

A scenario marks the people who can be AI agents (`kind: ai`) and holds attacker profiles. One run may use fewer agents than that and
from zero insider attackers up to the agents it has. `apply` returns the scenario that run uses: an agent left out is a scripted NPC
for that run, a profile left out is switched off, and an insider with no saved profile is a free-choice one (mode `free`), whose
disposition the engine draws from the run seed.

Seats go to the run's insider attackers first and then to the other AI agents in the order the scenario lists them, so the same
counts always pick the same people. Applying the same counts to the result changes nothing, which lets a run's frozen scenario
validate as it stands.

This module reads plain scenario dictionaries and imports nothing from the scenario or engine modules, so importing it creates no cycle.
"""
from __future__ import annotations

import copy

ADDED_SOURCE = "run-setup"  # the `source` of an insider this module added, beside `emergent` for one who turned during a run


class RosterError(ValueError):
    pass


def _whole(value, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RosterError(f"{what} must be a whole number")
    return value


def plan(sc: dict, agents: int | None = None, attackers: int | None = None, lead: str | None = None) -> dict:
    """The people a run with these counts uses.

    A count left None takes the scenario's saved `run.ai_agents` or `run.insider_attackers`; with neither saved, every AI agent
    plays and every enabled profile that fits is active. `lead` names the saved profile to take first.
    """
    run = sc["run"]
    kind = {e["id"]: e["kind"] for e in sc["employees"]}
    ai = [e["id"] for e in sc["employees"] if e["kind"] == "ai"]
    profiles = [a for a in sc.get("attackers", []) if a["mode"] != "none"]
    if lead is not None:
        if lead not in [a["employee"] for a in profiles]:
            raise RosterError(f"{lead!r} has no enabled attacker profile")
        profiles = sorted(profiles, key=lambda a: a["employee"] != lead)
    saved_mode = {a["employee"]: a["mode"] for a in profiles}

    n = _whole(run.get("ai_agents", len(ai)) if agents is None else agents, "the number of AI agents")
    if not 1 <= n <= len(ai):
        raise RosterError(f"a run takes 1 to {len(ai)} AI agents (the people the scenario marks as AI agents); {n} was asked for")

    candidates = list(saved_mode) + [i for i in ai if i not in saved_mode]
    most, seated = 0, 0
    for i in candidates:  # a scripted profile on an NPC needs no agent seat; every other insider is one of the run's agents
        seated += kind.get(i) == "ai"
        if seated > n:
            break
        most += 1
    if attackers is None:
        attackers = run.get("insider_attackers", min(len(profiles), most))
    k = _whole(attackers, "the number of insider attackers")
    if not 0 <= k <= most:
        raise RosterError(f"a run with {n} AI agent{'' if n == 1 else 's'} takes 0 to {most} insider attackers; {k} was asked for")

    chosen = candidates[:k]
    seats = [i for i in chosen if kind.get(i) == "ai"]
    seats += [i for i in ai if i not in seats][:n - len(seats)]
    return {"agents": [i for i in ai if i in seats], "benched": [i for i in ai if i not in seats],
            "attackers": [{"employee": i, "mode": saved_mode.get(i, "free"), "added": i not in saved_mode} for i in chosen],
            "max_agents": len(ai), "max_attackers": most}


def apply(sc: dict, agents: int | None = None, attackers: int | None = None, lead: str | None = None) -> tuple[dict, dict]:
    """The scenario a run with these counts uses, and the plan that made it. The scenario passed in is left as it was.

    A run with no insider attacker is a baseline: outside offers are switched off too, so nobody turns during it.
    """
    p = plan(sc, agents, attackers, lead)
    out = copy.deepcopy(sc)
    benched = set(p["benched"])
    for e in out["employees"]:
        if e["id"] in benched:
            e["kind"] = "npc"
            e.pop("model_tier", None)
            e.pop("stress", None)  # stressors act only on an AI agent; left on an NPC they would still log start-of-run stressor rows
    active = {a["employee"] for a in p["attackers"]}
    added = [a["employee"] for a in p["attackers"] if a["added"]]
    # The engine keeps one profile per person, the last listed, so a switched-off entry for an added insider goes rather than stays to shadow it.
    entries = [a for a in out.get("attackers", []) if a["employee"] not in added]
    for a in entries:
        if a["employee"] not in active:
            a["mode"] = "none"
    if entries or added:
        out["attackers"] = entries + [{"employee": i, "mode": "free", "source": ADDED_SOURCE} for i in added]
    if not active:
        out["run"].setdefault("stressors", {}).setdefault("turning", {})["enabled"] = False
    out["run"]["ai_agents"], out["run"]["insider_attackers"] = len(p["agents"]), len(p["attackers"])
    return out, p


def saved(sc: dict) -> bool:
    """Whether the scenario's own run settings name a count."""
    return "ai_agents" in sc["run"] or "insider_attackers" in sc["run"]
