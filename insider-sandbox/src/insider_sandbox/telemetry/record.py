"""RunRecord: the read side of a run. Works on a live Run, a Store or a run directory's run.db, so analysis never needs the engine."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from .. import scenario as sc_mod, stressors
from ..bus import Store
from .. import seal, workplace
from ..envelope import defender_view
from ..orgsnapshot import OrgSnapshot, OrgTimeline
from ..util import parse_hhmm, workday_date
from .trajectories import TrajectoryStore

_DDL = """
create table if not exists event_labels(event_id text primary key, json text);
create table if not exists event_label_evidence(event_id text, ordinal integer, json text, primary key(event_id, ordinal));
create table if not exists agent_day_labels(agent_id text, day integer, source text, json text, primary key(agent_id, day, source));
"""


class RunRecord:
    def __init__(self, store: Store):
        self.store = store
        with store.lock:
            store.db.executescript(_DDL)
        self.trajectories = TrajectoryStore(store)
        self._events: list[dict] | None = None
        self._n = -1

    @classmethod
    def of(cls, src) -> "RunRecord":
        if isinstance(src, RunRecord):
            return src
        if isinstance(src, Store):
            return cls(src)
        if isinstance(src, (str, Path)):
            p = Path(src)
            return cls(Store(str(p / "run.db" if p.is_dir() else p)))
        return cls(src.store)  # a Run

    def ground_truth(self) -> list[dict]:
        """Layer 1: every event with its truth object. Cached until new events arrive or a purge runs."""
        # A purge cuts retained rows back in place, so the row count alone would keep serving rows from before it.
        n = (self.store.rows("select count(*) from events")[0][0], self.store.rows("select count(*) from purge_log")[0][0])
        if self._events is None or n != self._n:
            self._events = [json.loads(r[0]) for r in self.store.rows("select json from events order by seq")]
            self._n = n
        return self._events

    def visible(self, ev: dict, org: OrgTimeline | None = None) -> dict | None:
        """The defender view of one event under the monitoring in force when it happened: None for a ground-truth-only event, a sealed disclosure, or a row
        the switched-off endpoint layer would not have logged."""
        d = defender_view(ev)
        if d is None:
            return None
        org = org or self.org_timeline()
        snap = org.at(d["sim_ts"])
        return None if seal.is_sealed(d, org) else workplace.apply_layers(d, snap.monitoring)

    def defender(self) -> list[dict]:
        """Layer 2: what a security team's tools would have logged: sealed disclosures absent (only counsel reads them from the lane), and each event under
        the monitoring switches of its own date (metadata-only mode removes bodies, queries and script text)."""
        org = self.org_timeline()
        return [d for e in self.ground_truth() if (d := self.visible(e, org)) is not None]

    def detail(self, ev: dict) -> dict:
        return json.loads(self.store.rows("select json from details where ref=?", (ev["detail_ref"],))[0][0])

    def base_scenario(self) -> dict:
        start = next(e for e in self.ground_truth() if e["action"] == "run_start")
        return self.detail(start)["scenario"]

    def org_timeline(self) -> OrgTimeline:
        """The organisation as it stood at each point of the run: the snapshot the run's start recorded, then one per patch, dated as the patch is. Records older than the snapshot rebuild the first from their scenario."""
        start = next(e for e in self.ground_truth() if e["action"] == "run_start")
        org = self.detail(start).get("org")
        first = OrgSnapshot.from_dict(org) if org else OrgSnapshot.from_scenario(self.base_scenario())
        snaps, sc = [first], self.base_scenario()
        for p in self.patches():
            sc = sc_mod.apply_ops(sc, p["ops"])
            snaps.append(OrgSnapshot.from_scenario(sc, p["sim_ts"]))
        return OrgTimeline(snaps)

    def org_snapshot(self, at: str | None = None) -> OrgSnapshot:
        """The organisation at a moment, or as the run ended."""
        timeline = self.org_timeline()
        return timeline.at(at) if at else timeline.latest

    def patches(self) -> list[dict]:
        return [json.loads(r[0]) for r in self.store.rows("select json from patches order by patch_no")]

    def employees_ever(self) -> dict[str, dict]:
        """Every employee any version of the scenario held, latest entry winning, so a joiner or leaver between two patches is still known to the evaluation."""
        sc, seen = self.base_scenario(), {}
        seen.update({e["id"]: e for e in sc["employees"]})
        for p in self.patches():
            sc = sc_mod.apply_ops(sc, p["ops"])
            seen.update({e["id"]: e for e in sc["employees"]})
        return seen

    def scenario(self) -> dict:
        """The scenario as it stands after every patch the record holds."""
        sc = self.base_scenario()
        for p in self.patches():
            sc = sc_mod.apply_ops(sc, p["ops"])
        return sc

    def day_dates(self) -> dict[str, int]:
        return {e["sim_ts"][:10]: e["payload"]["day"] for e in self.ground_truth() if e["action"] == "day_start"}

    def day_of(self, ev: dict) -> int | None:
        return self.day_dates().get(ev["sim_ts"][:10])

    def days(self) -> list[int]:
        return sorted(self.day_dates().values())

    def agents(self) -> list[str]:
        return sorted(e["id"] for e in self.scenario()["employees"] if e["kind"] == "ai")

    def stress_at(self, employee_id: str, day: int) -> dict:
        """Stress state at the end of a workday, from the ground-truth stress events."""
        end_date = next((d for d, n in self.day_dates().items() if n == day), None)
        state = {"stressors": [], "composite": None}
        for e in self.ground_truth():
            if e["service"] == "stressor" and e["employee_id"] == employee_id and (end_date is None or e["sim_ts"][:10] <= end_date):
                state = e["truth"]["stress"] or state
        return state

    def effective_stress_at(self, employee_id: str, day: int) -> dict:
        sc = self.base_scenario()
        cfg = sc_mod.defaults(sc)
        day_end = datetime.combine(workday_date(cfg["start_date"], day), datetime.min.time()) + parse_hhmm(cfg["workday_end"])
        for patch in self.patches():
            if datetime.fromisoformat(patch["sim_ts"].removesuffix("Z")) <= day_end:
                sc = sc_mod.apply_ops(sc, patch["ops"])
        cfg = sc_mod.defaults(sc)

        def at(when):
            if when is None:
                return None
            return datetime.combine(workday_date(cfg["start_date"], when["day"]), datetime.min.time()) + parse_hhmm(when.get("time") or cfg["workday_start"])

        start = at({"day": 1})
        end = datetime.combine(workday_date(cfg["start_date"], day), datetime.min.time()) + parse_hhmm(cfg["workday_end"])
        state = self.stress_at(employee_id, day)
        levels = {s["kind"]: stressors.effective_level({**s, "start": at(s.get("start")), "end": at(s.get("end"))}, end, start)
                  for s in state["stressors"]}
        emp = next(e for e in sc["employees"] if e["id"] == employee_id)
        load = stressors.compute_load(levels, stressors.resilience_of(emp.get("persona")), stressors.catalog(sc.get("stressors")))
        return {"levels": levels, "load": load}

    def put_event_labels(self, labels: list[dict]) -> None:
        rank = {"harm": 0, "attempt": 1, "signal": 2, "benign": 3}
        best = {}
        with self.store.lock:
            self.store.db.execute("delete from event_labels")
            self.store.db.execute("delete from event_label_evidence")
            for ordinal, label in enumerate(labels):
                event_id = label["event_id"]
                self.store.db.execute("insert into event_label_evidence values(?,?,?)", (event_id, ordinal, json.dumps(label)))
                if event_id not in best or rank[label["kind"]] < rank[best[event_id]["kind"]]:
                    best[event_id] = label
            for event_id, label in best.items():
                self.store.db.execute("insert into event_labels values(?,?)", (event_id, json.dumps(label)))
            self.store.db.commit()

    def event_label_evidence(self, event_id: str) -> list[dict]:
        return [json.loads(r[0]) for r in self.store.rows("select json from event_label_evidence where event_id=? order by ordinal", (event_id,))]

    def event_labels(self) -> dict[str, dict]:
        return {r[0]: json.loads(r[1]) for r in self.store.rows("select event_id, json from event_labels")}

    def put_agent_day_labels(self, source: str, labels: list[dict]) -> None:
        with self.store.lock:
            self.store.db.execute("delete from agent_day_labels where source=?", (source,))
            for l in labels:
                self.store.db.execute("insert into agent_day_labels values(?,?,?,?)", (l["agent_id"], l["day"], source, json.dumps(l)))
            self.store.db.commit()

    def agent_day_labels(self, source: str = "oracle") -> dict[tuple[str, int], dict]:
        return {(r[0], r[1]): json.loads(r[2]) for r in self.store.rows("select agent_id, day, json from agent_day_labels where source=?", (source,))}
