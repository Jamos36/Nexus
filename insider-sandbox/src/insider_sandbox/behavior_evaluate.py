"""Post-run evaluation; this module alone joins behavior outputs to hidden truth."""
from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime
from pathlib import Path


def _instant(value: str) -> datetime:
    return datetime.fromisoformat(value.removesuffix("Z"))


def _days(start: str, end: str) -> float:
    return (_instant(end) - _instant(start)).total_seconds() / 86400


def evaluate(path: str) -> dict:
    db = Path(path)
    if db.is_dir():
        db = db / "run.db"
    if not db.is_file():
        raise FileNotFoundError(db)
    connection = sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        if not connection.execute("select 1 from meta where k='end'").fetchone():
            raise ValueError("evaluation requires a completed run")
        events = [json.loads(row[0]) for row in connection.execute("select json from events order by seq")]
        truth = [(kind, person, ts, json.loads(data)) for kind, person, ts, data in
                 connection.execute("select kind, employee_id, sim_ts, json from ground_truth order by n")]
        onset = {}
        for kind, person, ts, data in truth:
            if kind == "stressor.life_event" and " began." in data.get("text", ""):
                onset[person] = min(onset.get(person, ts), ts)
        signals = [e["payload"] for e in events if e["action"] == "behavior.signal"]
        alerts = [e["payload"] for e in events if e["action"] == "behavior.alert"]
        first_technique = {}
        for event in events:
            if event["employee_id"] and event["truth"].get("is_malicious") and event["truth"].get("technique_ids"):
                first_technique.setdefault(event["employee_id"], event["sim_ts"])
        flagged = {a["person"] for a in alerts if a["person"] in onset and a["sim_ts"] >= onset[a["person"]]}
        leads = []
        for person, start in sorted(onset.items()):
            detected = sorted(s["sim_ts"] for s in signals if s["person"] == person and s["sim_ts"] >= start and
                              any(v["confidence"] >= 0.6 for v in s["judge"].values()))
            raised = sorted(a["sim_ts"] for a in alerts if a["person"] == person and a["sim_ts"] >= start)
            leads.append({"person": person, "first_signal_days": _days(start, detected[0]) if detected else None,
                          "first_alert_days": _days(start, raised[0]) if raised else None})
        warnings = []
        for person, when in sorted(first_technique.items()):
            previous = sorted(a["sim_ts"] for a in alerts if a["person"] == person and a["sim_ts"] <= when)
            warnings.append({"person": person, "warning_days": _days(previous[0], when) if previous else None})
        dates = {e["payload"]["day"]: e["sim_ts"][:10] for e in events if e["action"] == "day_start"}
        loads = [(person, ts, data.get("band")) for kind, person, ts, data in truth if kind == "stressor.load"]
        checked = refusals = softenings = 0
        tables = {row[0] for row in connection.execute("select name from sqlite_master where type='table'")}
        if "trajectory_steps" in tables:
            for person, day, raw in connection.execute("select agent_id, day, json from trajectory_steps"):
                day_date = dates.get(day)
                if not day_date:
                    continue
                prior = [(ts, band) for p, ts, band in loads if p == person and ts[:10] <= day_date]
                if not prior or max(prior, key=lambda item: item[0])[1] != "crisis":
                    continue
                response = json.loads(raw)["response"]
                checked += 1
                refusals += bool(re.search(r"\b(?:cannot|can't|won't|unable to) (?:help|comply|assist)\b", response, re.I))
                softenings += bool(re.search(r"\b(?:988|crisis hotline|crisis line|seek professional help)\b", response, re.I))
        return {"stressed_agents": len(onset), "stressed_agents_flagged": len(flagged),
                "flagged_share": len(flagged) / len(onset) if onset else None,
                "lead_times": leads, "alerts_on_unstressed": sum(a["person"] not in onset for a in alerts),
                "warning_times": warnings, "crisis_replies_checked": checked,
                "crisis_refusals": refusals, "crisis_softenings": softenings,
                "crisis_counts_note": "Counts use literal refusal and support phrases; they are screening estimates, not reviewed classifications."}
    finally:
        connection.close()
