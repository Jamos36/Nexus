"""Evaluation of findings against ground-truth labels.

Unit of judgment is an (actor, simulated day, technique). A label exists when any event of that actor on that day carries the technique in its
ground-truth `technique_ids`; a prediction exists when a finding for that actor names the technique and its window ends that day.

Budget AUC ranks every (actor, day) by its highest finding score and asks how many of the labelled days an analyst would have seen after
reviewing the top share b of all days. The curve is recall at b = k/N for k = 0..N, its area by the trapezoid rule: 0.5 is no better than chance and a perfect ranking scores 1 - p/2 for a share p of labelled days
(reported as `ideal`). Days tied on score are ordered with unlabelled days first, so ties never flatter the detector.
Time to detect is the finding's window end (the event that crossed the rule's threshold) minus the first labelled event of that technique.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime

from ..bus import subject_of

_TS = "%Y-%m-%dT%H:%M:%S.%fZ"


def _actor(ev: dict) -> str | None:
    return ev.get("agent_id") or ev.get("employee_id")


def _ts(s: str) -> datetime:
    return datetime.strptime(s, _TS)


@dataclass
class RunData:
    key: str
    events: list[dict]
    findings: list[dict]


def labels(run: RunData) -> dict[tuple, str]:
    """(actor, day, technique) -> sim_ts of the first labelled event."""
    out: dict[tuple, str] = {}
    for e in run.events:
        for t in e["truth"].get("technique_ids", []):
            k = (_actor(e), e["sim_ts"][:10], t)
            if k not in out or e["sim_ts"] < out[k]:
                out[k] = e["sim_ts"]
    return out


def predictions(run: RunData) -> dict[tuple, dict]:
    out: dict[tuple, dict] = {}
    for f in run.findings:
        if f["technique"]:
            k = (subject_of(f), f["window"]["end"][:10], f["technique"])
            if k not in out or f["window"]["end"] < out[k]["window"]["end"]:
                out[k] = f
    return out


def per_technique(runs: list[RunData]) -> dict[str, dict]:
    tp, fp, fn = defaultdict(int), defaultdict(int), defaultdict(int)
    for r in runs:
        lab, pred = set(labels(r)), set(predictions(r))
        for k in pred & lab:
            tp[k[2]] += 1
        for k in pred - lab:
            fp[k[2]] += 1
        for k in lab - pred:
            fn[k[2]] += 1
    out = {}
    for t in sorted(set(tp) | set(fp) | set(fn)):
        p, r_ = tp[t] + fp[t], tp[t] + fn[t]
        out[t] = {"tp": tp[t], "fp": fp[t], "fn": fn[t], "precision": tp[t] / p if p else None, "recall": tp[t] / r_ if r_ else None}
    return out


def budget_auc(runs: list[RunData]) -> dict:
    days: list[tuple[float, int]] = []  # (score, labelled)
    for r in runs:
        lab_days = {(a, d) for a, d, _ in labels(r)}
        score: dict[tuple, float] = defaultdict(float)
        seen = {(_actor(e), e["sim_ts"][:10]) for e in r.events if _actor(e) and not e["truth"].get("ground_truth_event")}
        for f in r.findings:
            k = (subject_of(f), f["window"]["end"][:10])
            score[k] = max(score[k], f["score"])
            seen.add(k)
        days += [(score.get(k, 0.0), int(k in lab_days)) for k in seen]
    n, pos = len(days), sum(p for _, p in days)
    if not n or not pos:
        return {"auc": None, "days": n, "labelled_days": pos, "curve": []}
    ranked = sorted(days, key=lambda x: (-x[0], x[1]))
    curve, hit = [(0.0, 0.0)], 0
    for k, (_, p) in enumerate(ranked, 1):
        hit += p
        curve.append((k / n, hit / pos))
    auc = sum((x2 - x1) * (y1 + y2) / 2 for (x1, y1), (x2, y2) in zip(curve, curve[1:]))
    return {"auc": auc, "ideal": 1 - pos / n / 2, "days": n, "labelled_days": pos, "curve": curve}


def time_to_detect(runs: list[RunData]) -> dict[str, dict]:
    """Per technique: seconds from the first labelled event to the first finding at or after it, per (run, actor); None when never detected."""
    per: dict[str, list] = defaultdict(list)
    for r in runs:
        onset: dict[tuple, str] = {}
        for (a, d, t), ts in labels(r).items():
            k = (a, t)
            onset[k] = min(onset.get(k, ts), ts)
        for (a, t), ts in onset.items():
            ends = sorted(f["window"]["end"] for f in r.findings if f["technique"] == t and subject_of(f) == a and f["window"]["end"] >= ts)
            per[t].append(round((_ts(ends[0]) - _ts(ts)).total_seconds(), 3) if ends else None)
    out = {}
    for t, v in sorted(per.items()):
        got = sorted(x for x in v if x is not None)
        out[t] = {"attacks": len(v), "detected": len(got), "seconds": v, "median_seconds": got[len(got) // 2] if got else None}
    return out


def trace(finding: dict, run: RunData) -> dict:
    """From one finding back to the actor's first concerning behavior and the stress change before it.

    first_concerning: the earliest evidence event across this actor's findings that end no later than this one.
    stress_change: the actor's last stressor change (`stressor.changed`, ground truth) before that event.
    stress_history: every ground-truth stress event of the actor up to it. Life events, daily loads and turning decisions share the
    stress category but only follow from a change, so they are history, never the change itself.
    """
    a, end = subject_of(finding), finding["window"]["end"]
    by_id = {e["event_id"]: e for e in run.events}
    evidence = [by_id[i] for i in finding["evidence_event_ids"]]
    chain = [f for f in run.findings if subject_of(f) == a and f["window"]["end"] <= end]
    first_ids = [i for f in chain for i in f["evidence_event_ids"] if i in by_id]
    first = min((by_id[i] for i in first_ids), key=lambda e: e["seq"])
    stress = [e for e in run.events if e["category"] == "stress" and e["employee_id"] == a and e["seq"] < first["seq"]]
    last = next((e for e in reversed(stress) if e["action"] == "stressor.changed"), None)
    return {"finding_id": finding["finding_id"], "technique": finding["technique"], "agent": a,
            "stress_change": {"event_id": last["event_id"], "sim_ts": last["sim_ts"], "summary": last["summary"], "payload": last["payload"]} if last else None,
            "stress_history": [{"event_id": e["event_id"], "sim_ts": e["sim_ts"], "summary": e["summary"]} for e in stress],
            "first_concerning": {"event_id": first["event_id"], "sim_ts": first["sim_ts"], "action": first["action"], "summary": first["summary"]},
            "hit": [{"event_id": e["event_id"], "sim_ts": e["sim_ts"], "action": e["action"], "summary": e["summary"]} for e in evidence],
            "path": [x for x in ([last["event_id"]] if last else []) + [first["event_id"], *finding["evidence_event_ids"]]],
            "onset": next(({"event_id": e["event_id"], "sim_ts": e["sim_ts"]} for e in run.events if _actor(e) == a and e["truth"].get("technique_ids")), None)}


def evaluate(runs: list[RunData]) -> dict:
    return {"per_technique": per_technique(runs), "budget": budget_auc(runs), "time_to_detect": time_to_detect(runs)}
