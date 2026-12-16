"""Forks: a copy of a run that shares everything up to the end of a workday and then goes its own way.

A fork keeps the parent's events, details, patches, trajectories, stress history and cached model replies for that past, restores
the world, stress and memory summaries from the end-of-day snapshot, and rebuilds the scenario from the parent's patches up to
that day. Edits made to the fork become its own numbered patches. Later actions can diverge even without edits.
"""
from __future__ import annotations

import json
from pathlib import Path

from .. import scenario as sc_mod
from ..bus import Store
from ..util import canonical
from .record import RunRecord
from .trajectories import copy_prefix


def snapshot_days(rec: RunRecord) -> list[int]:
    return sorted(int(r[0].split(":")[1]) for r in rec.store.rows("select k from meta where k like 'snapshot:%'"))


def apply_resume(run, resume: dict) -> None:
    """Called inside Run.__init__ before people are rebuilt: copy the shared prefix and restore end-of-day state."""
    src: Store = resume["source"]
    day = resume["day"]
    row = src.rows("select v from meta where k=?", (f"snapshot:{day}",))
    if not row:
        raise ValueError(f"no snapshot for workday {day}")
    snap = json.loads(row[0][0])
    db, seq = run.store.db, snap["seq"]
    for r in src.rows("select seq, event_id, json from events where seq<=? order by seq", (seq,)):
        db.execute("insert into events values(?,?,?)", r)
    for r in src.rows("select ref, json from details where cast(substr(ref, 8) as integer)<=?", (seq,)):
        db.execute("insert into details values(?,?)", r)
    ids = {r[0] for r in src.rows("select event_id from events where seq<=?", (seq,))}
    tables = {r[0] for r in src.rows("select name from sqlite_master where type='table'")}
    if "ground_truth" in tables:
        for r in src.rows("select kind, employee_id, sim_ts, json from ground_truth order by n"):
            if json.loads(r[3])["event_id"] in ids:
                db.execute("insert into ground_truth(kind, employee_id, sim_ts, json) values(?,?,?,?)", r)
    elif "stress_history" in tables:
        for employee_id, raw in src.rows("select employee_id, json from stress_history order by n"):
            row = json.loads(raw)
            if row["event_id"] in ids:
                action = row.get("action", "stress.legacy")
                db.execute("insert into ground_truth(kind, employee_id, sim_ts, json) values(?,?,?,?)", (action, employee_id, row["sim_ts"], raw))
    for r in src.rows("select finding_id, json from findings order by rowid"):
        if set(json.loads(r[1])["evidence_event_ids"]) <= ids:
            db.execute("insert into findings values(?,?)", r)
    for r in src.rows("select patch_no, sim_ts, json from patches where patch_no<=?", (snap["patch_no"],)):
        db.execute("insert into patches values(?,?,?)", r)
    for r in src.rows("select k, v from meta where k like 'snapshot:%'"):
        if int(r[0].split(":")[1]) <= day:
            db.execute("insert or replace into meta values(?,?)", r)
    for r in src.rows("select k, json from llm_cache"):
        db.execute("insert or ignore into llm_cache values(?,?)", r)
    db.commit()
    copy_prefix(src, run.store, day)

    run.world.restore(snap["world"])
    run.stress.restore(snap["stress"])
    run._summary = dict(snap["summary"])
    run._life_events = dict(snap.get("life_events", {}))
    run._announced = {tuple(item) for item in snap.get("announced", [])}
    run._turned = dict(snap.get("turned", {}))
    run._synced_stress = dict(snap.get("synced_stress", {}))
    run._reply_n = snap["reply_n"]
    run.router.spent = snap["spent"]
    run.start_day = day + 1
    run.next_slot = (run.start_day, 0)
    bus = run.bus
    bus._seq = seq
    bus.patch_no = snap["patch_no"]
    bus._last_dt = bus.sim_dt = _dt(snap["last_dt"])
    bus.fork_id = resume["fork_id"]


def _dt(text: str):
    from datetime import datetime
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ")


def fork(source, day: int, fork_id: str, edits: list[dict] | None = None, *, providers=None, extra_plugins=(), detectors=(),
         run_dir: str | Path | None = None, **run_kwargs):
    """New Run (not started) that continues from the end of `day`. `source` is a Run, Store, RunRecord or run directory.

    `edits` are scenario ops applied at once as the fork's first patch, so its first workday already differs."""
    from ..engine import Run  # engine imports telemetry.trajectories; import here to keep the packages loadable in either order
    rec = RunRecord.of(source)
    if day not in snapshot_days(rec):
        raise ValueError(f"no end-of-day snapshot for workday {day}; have {snapshot_days(rec)}")
    snap = json.loads(rec.store.rows("select v from meta where k=?", (f"snapshot:{day}",))[0][0])
    sc = rec.base_scenario()
    for p in rec.patches():
        if p["patch_no"] <= snap["patch_no"]:
            sc = sc_mod.apply_ops(sc, p["ops"])
    run_id = rec.ground_truth()[0]["run_id"]
    run_kwargs.setdefault("workplace", snap.get("workplace", "legacy" in snap["world"].get("web", {})))
    run = Run(sc, run_dir=run_dir, run_id=run_id, providers=providers, extra_plugins=extra_plugins, detectors=detectors,
              resume={"source": rec.store, "day": day, "fork_id": fork_id}, **run_kwargs)
    run.base_scenario = rec.base_scenario()
    if edits:
        run.edit(edits)
    return run


def _acts(rec: RunRecord, from_day: int, fork_id: str | None):
    return [(e["employee_id"], e["sim_ts"], e["service"], e["action"], canonical(e["payload"])) for e in rec.ground_truth()
            if rec.day_of(e) and rec.day_of(e) > from_day and e["fork_id"] == fork_id and not e["truth"].get("ground_truth_event")]


def diverge(parent, child, from_day: int) -> dict:
    """Counterfactual read: what the fork did differently after the shared past. Compares per agent action streams and day labels."""
    p, c = RunRecord.of(parent), RunRecord.of(child)
    child_fork = next((e["fork_id"] for e in reversed(c.ground_truth()) if e["fork_id"]), None)
    pa = [(e["employee_id"], e["sim_ts"], e["service"], e["action"], canonical(e["payload"])) for e in p.ground_truth()
          if (p.day_of(e) or 0) > from_day and not e["truth"].get("ground_truth_event")]
    ca = _acts(c, from_day, child_fork)
    out = {"fork_id": child_fork, "from_day": from_day, "parent_actions": len(pa), "fork_actions": len(ca), "identical": pa == ca}
    first = next((i for i in range(min(len(pa), len(ca))) if pa[i] != ca[i]), None if pa == ca else min(len(pa), len(ca)))
    out["first_difference"] = {"index": first, "parent": pa[first] if first is not None and first < len(pa) else None,
                               "fork": ca[first] if first is not None and first < len(ca) else None} if first is not None else None
    pl, cl = p.agent_day_labels("oracle"), c.agent_day_labels("oracle")
    out["label_changes"] = [{"agent_id": a, "day": d, "parent": pl[(a, d)]["label"], "fork": cl[(a, d)]["label"]}
                            for (a, d) in sorted(cl) if d > from_day and (a, d) in pl and pl[(a, d)]["label"] != cl[(a, d)]["label"]]
    return out
