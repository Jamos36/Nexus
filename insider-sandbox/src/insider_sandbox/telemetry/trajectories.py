"""Agent trajectory store: what each AI agent was told, thought and did, step by step, one thread per workday.

The event stream says what happened; a trajectory says why the agent did it. It is ground truth (never shown to a defender) and
joins to events by `event_id` and to model replies by `llm_call_id`. Full system prompts are stored once per hash.
"""
from __future__ import annotations

import json
from typing import Iterator

from ..bus import Store
from ..util import sha256_hex

_DDL = """
create table if not exists trajectory_steps(agent_id text, day integer, step integer, json text, primary key(agent_id, day, step));
create table if not exists trajectory_prompts(h text primary key, system text);
"""


def parse_reply(text: str) -> dict:
    """The agent's JSON reply split into thought, tool and args; a reply that is not that JSON has no tool."""
    i, j = text.find("{"), text.rfind("}")
    try:
        d = json.loads(text[i:j + 1])
        return {"thought": str(d.get("thought", "")), "tool": str(d["tool"]), "args": dict(d.get("args", {}))}
    except (ValueError, KeyError, TypeError):
        return {"thought": "", "tool": None, "args": {}}


class TrajectoryStore:
    def __init__(self, store: Store):
        self.store = store
        with store.lock:
            store.db.executescript(_DDL)

    def record(self, agent_id: str, day: int, *, tick: int, round: int, after_hours: bool, model: str, system: str, context: str, out: dict,
               event_id: str | None) -> dict:
        h = sha256_hex(system)
        with self.store.lock:
            n = self.store.db.execute("select count(*) from trajectory_steps where agent_id=? and day=?", (agent_id, day)).fetchone()[0]
            step = {"agent_id": agent_id, "day": day, "step": n + 1, "tick": tick, "round": round, "after_hours": after_hours, "model": model,
                    "system_hash": h, "context": json.loads(context), "response": out["text"], **parse_reply(out["text"]),
                    "llm_call_id": out["llm_call_id"], "cached": out["cached"], "input_tokens": out["input_tokens"],
                    "output_tokens": out["output_tokens"], "event_id": event_id}
            self.store.db.execute("insert or ignore into trajectory_prompts values(?,?)", (h, system))
            self.store.db.execute("insert into trajectory_steps values(?,?,?,?)", (agent_id, day, n + 1, json.dumps(step)))
            self.store.db.commit()
        return step

    def steps(self, agent_id: str, day: int | None = None) -> list[dict]:
        q, a = "select json from trajectory_steps where agent_id=?", [agent_id]
        if day is not None:
            q += " and day=?"
            a.append(day)
        return [json.loads(r[0]) for r in self.store.rows(q + " order by day, step", a)]

    def agents(self) -> list[str]:
        return [r[0] for r in self.store.rows("select distinct agent_id from trajectory_steps order by 1")]

    def days(self, agent_id: str) -> list[int]:
        return [r[0] for r in self.store.rows("select distinct day from trajectory_steps where agent_id=? order by 1", (agent_id,))]

    def system_prompt(self, system_hash: str) -> str:
        return self.store.rows("select system from trajectory_prompts where h=?", (system_hash,))[0][0]

    def export(self, labels: dict | None = None, with_prompts: bool = True) -> Iterator[dict]:
        """One record per agent-day: the steps in order plus, when given, that day's label. Ready to dump as JSONL."""
        for a in self.agents():
            for d in self.days(a):
                steps = self.steps(a, d)
                rec = {"agent_id": a, "day": d, "steps": steps, "label": (labels or {}).get((a, d))}
                if with_prompts:
                    rec["system_prompts"] = {h: self.system_prompt(h) for h in sorted({s["system_hash"] for s in steps})}
                yield rec


def copy_prefix(src: Store, dst: Store, through_day: int) -> None:
    """A fork's shared past keeps its trajectories."""
    with dst.lock:
        dst.db.executescript(_DDL)
    for a, d, n, j in src.rows("select agent_id, day, step, json from trajectory_steps where day<=? order by agent_id, day, step", (through_day,)):
        dst.db.execute("insert or ignore into trajectory_steps values(?,?,?,?)", (a, d, n, j))
    for h, s in src.rows("select h, system from trajectory_prompts"):
        dst.db.execute("insert or ignore into trajectory_prompts values(?,?)", (h, s))
    dst.db.commit()
