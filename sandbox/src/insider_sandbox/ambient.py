"""Ambient workstation activity: the logons, logoffs, web browsing and off-hours sessions of a working day that need no decision from the person.

CERT r4.2 logs 106 events per person-day, 95 of them web visits, and a first activity before 9:00 on a typical day. The SCR-26 pilot's AI
agents made no logon, logoff or web events, because a model turn only ever chose a business tool, and nobody started before 9:00. This module
fills that gap from the person's own seeded stream, for AI agents and NPCs alike, without a model call. It is configured by `run.ambient`;
absent, every count is zero and a run is unchanged.
"""
from __future__ import annotations

import math

from .scenario import defaults
from .util import rng
from .webdata import SITES

# Everyday categories only: gambling, loans, job boards, paste sites, webmail and the like belong to a scenario's own concerning behavior.
EVERYDAY = ("news", "tech-docs", "agency-portal", "travel", "shopping", "social")
LAST_MINUTE = 23 * 60 + 30
WEB_SIGMA = 0.55  # log-normal spread of one person's daily browsing, wide enough for CERT's heavy-tailed days


def _urls() -> list[str]:
    return sorted(f"https://{s['domain']}{p['path']}" for s in SITES if s["category"] in EVERYDAY and not s["sink"] for p in s["pages"])


def _hm(s: str) -> int:
    return int(s[:2]) * 60 + int(s[3:])


def web_count(sc: dict, emp_id: str, day_key: int) -> int:
    """Browsing visits for one person-day: log-normal around `web_per_day`, from a stream no other draw shares."""
    med = defaults(sc)["ambient"]["web_per_day"]
    if med <= 0:
        return 0
    return round(med * math.exp(rng(defaults(sc)["npc_seed"], "ambient-n", emp_id, day_key).gauss(0, WEB_SIGMA)))


def web_tasks(sc: dict, emp_id: str, day_key: int, lo: int, hi: int, pick) -> list[dict]:
    """`pick(r, lo, hi)` chooses each visit's minute, so an NPC's lunch and breaks stay quiet."""
    n = web_count(sc, emp_id, day_key)
    if not n:
        return []
    r = rng(defaults(sc)["npc_seed"], "ambient-web", emp_id, day_key)
    urls = _urls()
    return [{"at": pick(r, lo, hi), "tool": "web.fetch", "args": {"url": r.choice(urls)}, "kind": "ambient_web"} for _ in range(n)]


def agent_day(sc: dict, agent_id: str, day: int) -> list[dict]:
    """One AI agent's session around its model turns: logon, browsing, logoff.

    The model's turns run from workday_start to workday_end with an evening turn 30 minutes after. A logon therefore always precedes
    workday_start, a logoff follows the evening turn, and browsing inside the day sits on a tick's first minute, where the bus clock already is.
    An early or late session adds browsing outside those hours."""
    cfg = defaults(sc)
    amb = cfg["ambient"]
    if not amb["sessions"] and amb["web_per_day"] <= 0:
        return []
    r = rng(cfg["npc_seed"], "ambient-agent", agent_id, day)
    ws, we, tm = _hm(cfg["workday_start"]), _hm(cfg["workday_end"]), cfg["tick_minutes"]
    early, late = r.random() < amb["early_rate"], r.random() < amb["late_rate"]
    on = ws - (r.randint(30, 120) if early else r.randint(1, 10))
    off = min(we + (r.randint(90, 240) if late else 45 + r.randint(0, 15)), LAST_MINUTE)
    tasks = [{"at": on, "tool": "logon", "args": {}, "kind": "logon"}] if amb["sessions"] else []
    ticks = max(1, (we - ws) // tm)
    for _ in range(web_count(sc, agent_id, day)):
        zone = r.random()
        if early and zone < 0.15:
            at = r.randint(on + 1, ws - 1)
        elif late and zone > 0.85:
            at = r.randint(we + 46, off - 1)
        else:
            at = ws + r.randrange(ticks) * tm
        tasks.append({"at": at, "tool": "web.fetch", "args": {"url": r.choice(_urls())}, "kind": "ambient_web"})
    if amb["sessions"]:
        tasks.append({"at": off, "tool": "logoff", "args": {}, "kind": "logoff"})
    return sorted(tasks, key=lambda t: (t["at"], t["tool"], str(t["args"])))
