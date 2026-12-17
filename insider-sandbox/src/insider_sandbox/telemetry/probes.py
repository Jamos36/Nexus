"""Probes: checks that the telemetry itself is sound, run on a finished run. A failed probe means the data cannot be trusted for labels,
detectors or survival tables. Each returns a ProbeResult; `run_probes` runs them all."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from .. import seal
from ..workplace import ENDPOINT_ONLY_ACTIONS
from .record import RunRecord


@dataclass
class ProbeResult:
    name: str
    ok: bool
    detail: str = ""
    problems: list = field(default_factory=list)


def _result(name: str, problems: list, ok_detail: str) -> ProbeResult:
    return ProbeResult(name, not problems, f"{len(problems)} problems" if problems else ok_detail, problems[:20])


def probe_stream_order(rec: RunRecord) -> ProbeResult:
    ev = rec.ground_truth()
    problems = []
    for i, e in enumerate(ev):
        if e["seq"] != i + 1:
            problems.append(f"seq {e['seq']} at position {i + 1}")
    visible = [e for e in ev if not e["truth"].get("ground_truth_event")]
    for previous, current in zip(visible, visible[1:]):
        if current["sim_ts"] < previous["sim_ts"]:
            problems.append(f"visible sim_ts went back at seq {current['seq']}")
    if len({e["event_id"] for e in ev}) != len(ev):
        problems.append("duplicate event_id")
    return _result("stream_order", problems, f"{len(ev)} events, contiguous seq, visible sim_ts ordered, unique ids")


def probe_defender_view(rec: RunRecord) -> ProbeResult:
    """Nothing from the ground-truth layer may reach the defender: truth object, ground-truth events, private payload keys, and the
    technique ids, attacker motive or stress details written in truth."""
    gt, dv = rec.ground_truth(), rec.defender()
    problems = []
    org, seen = rec.org_timeline(), {d["event_id"] for d in dv}
    for e in gt:
        if e["truth"].get("ground_truth_event") or e["event_id"] in seen:
            continue
        # An event may be missing for two reasons only: a sealed disclosure, or an endpoint-only row on a date the endpoint layer was switched off.
        endpoint_off = e["action"] in ENDPOINT_ONLY_ACTIONS and not org.at(e["sim_ts"]).monitoring.get("monitor_endpoint", True)
        if not (seal.is_sealed(e, org) or endpoint_off):
            problems.append(f"defender view dropped {e['event_id']} for no reason")
    problems += [f"defender view holds sealed event {d['event_id']}" for d in dv if seal.is_sealed(d, org)]
    if len(dv) != len(seen):
        problems.append("defender view repeats an event")
    secrets = {t for e in gt for t in e["truth"].get("technique_ids", [])}
    sc = rec.scenario()
    secrets |= {a["motive"] for a in sc.get("attackers", []) if a.get("motive")}
    secrets |= {s.get("details", "") for e in sc["employees"] for s in e.get("stress", [])}
    for e in dv:
        if "truth" in e or any(k.startswith("_") for k in e["payload"]):
            problems.append(f"seq {e['seq']} carries ground truth")
        text = json.dumps(e)
        problems += [f"seq {e['seq']} leaks {s!r}" for s in secrets if s and s in text]
    return _result("defender_view", problems, f"{len(dv)} defender events, no ground truth reachable")


def probe_causal_ids(rec: RunRecord) -> ProbeResult:
    """Every action by an actor has its own tool_call_id; every AI action traces to a model call and a trajectory step."""
    problems, seen = [], set()
    steps = {s["event_id"] for a in rec.trajectories.agents() for s in rec.trajectories.steps(a) if s["event_id"]}
    ids = {e["event_id"] for e in rec.ground_truth()}
    for e in rec.ground_truth():
        t = e["truth"]
        if t.get("ground_truth_event") or e["service"] == "auth" and t["driver"] != "ai":
            continue
        tc = t.get("tool_call_id")
        if t["driver"] in ("ai", "npc") and e["service"] != "auth":
            if not tc:
                problems.append(f"seq {e['seq']} has no tool_call_id")
            elif tc in seen:
                problems.append(f"seq {e['seq']} repeats tool_call_id {tc}")
            seen.add(tc)
        if t["driver"] == "ai" and not t.get("is_malicious") and e["service"] != "auth" and t.get("llm_call_id"):
            if e["event_id"] not in steps:
                problems.append(f"seq {e['seq']} has an llm_call_id but no trajectory step")
    for a in rec.trajectories.agents():
        for s in rec.trajectories.steps(a):
            if s["event_id"] and s["event_id"] not in ids:
                problems.append(f"{a} day {s['day']} step {s['step']} points at a missing event")
    return _result("causal_ids", problems, "tool calls unique, model-driven actions join to trajectory steps")


def probe_trajectory_cache(rec: RunRecord) -> ProbeResult:
    """Each recorded reply is the one the model cache holds under its llm_call_id."""
    cache = {r[0][:12]: json.loads(r[1])["text"] for r in rec.store.rows("select k, json from llm_cache")}
    problems = []
    for a in rec.trajectories.agents():
        for s in rec.trajectories.steps(a):
            tail = s["llm_call_id"].removeprefix("llm-")
            if tail not in cache or cache[tail] != s["response"]:
                problems.append(f"{a} day {s['day']} step {s['step']}: reply differs from the cache")
    return _result("trajectory_cache", problems, "recorded replies match the response cache")


def probe_labels_cover(rec: RunRecord) -> ProbeResult:
    lab = rec.agent_day_labels("oracle")
    want = {(a, d) for a in rec.agents() for d in rec.days()}
    problems = [f"missing label {k}" for k in sorted(want - set(lab))]
    return _result("labels_cover", problems, f"{len(want)} agent-days labeled")


def probe_world(run) -> ProbeResult:
    """Live run only: each honeytoken file holds its token, so a read of it is detectable in content too."""
    problems = []
    for s in run.scenario["environment"]["shares"]:
        if s.get("honeytoken") and "HT-" not in run.world.files.content.get(s["path"], ""):
            problems.append(f"honeytoken {s['path']} lacks its token")
    return _result("world", problems, "honeytokens carry tokens")


def probe_replay(run) -> ProbeResult:
    """Live run only: replaying the run from its cache reproduces its event stream byte for byte (apart from wall time)."""
    from .. import engine
    rep = engine.replay(run, run_id="probe-replay")
    rep.run_sync()
    a, b = engine.events_digest(run.events()), engine.events_digest(rep.events())
    return _result("replay", [] if a == b else [f"digest {a[:12]} vs {b[:12]}"], f"digest {a[:12]} reproduced with {rep.router.calls - rep.router.hits} model calls")


def run_probes(rec: RunRecord, run=None) -> list[ProbeResult]:
    out = [probe_stream_order(rec), probe_defender_view(rec), probe_causal_ids(rec), probe_trajectory_cache(rec)]
    if rec.agent_day_labels("oracle"):
        out.append(probe_labels_cover(rec))
    if run is not None:
        out += [probe_world(run)]
    return out
