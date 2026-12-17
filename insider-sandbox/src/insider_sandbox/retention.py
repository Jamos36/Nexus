"""Retention per layer, a purge job and a legal hold (SCR-92 checklist: retention per layer with legal holds).

Five layers, each with its own period in days, because they carry different risk: raw logs hold full text and are the first to go; observed events (and the
sealed lane, which is observed events held apart) next; behavior profiles and signals; findings and alerts; and closed cases, kept longest. The shipped
periods are placeholders for counsel to set; for scale, OMB M-26-14 asks for 6 months searchable and 12 retrievable.

`purge` deletes only what is older than its layer's period, measured from the record's own event time against the `now` the caller gives (the sandbox runs
on a simulated clock). A legal hold stops it entirely, and every call, held or not, writes one row to `purge_log`. Open cases are never purged. The
sandbox's hidden ground-truth rows are evaluation data, not monitoring data, and are outside every layer.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

LAYERS = ("raw_logs", "observed_events", "profiles", "findings", "cases")
DEFAULT_DAYS = {"raw_logs": 90, "observed_events": 180, "profiles": 365, "findings": 730, "cases": 2555}
_PROFILE_ACTIONS = ("behavior.profile", "behavior.signal")
_FINDING_ACTIONS = ("behavior.alert",)


class RetentionPolicy:
    def __init__(self, days: dict[str, int] | None = None):
        d = {**DEFAULT_DAYS, **(days or {})}
        unknown = set(d) - set(LAYERS)
        if unknown:
            raise ValueError(f"unknown retention layer {sorted(unknown)}")
        bad = {k: v for k, v in d.items() if not isinstance(v, int) or isinstance(v, bool) or v < 1}
        if bad:
            raise ValueError(f"retention days must be whole numbers of at least 1: {bad}")
        self.days = d

    def cutoff(self, layer: str, now: str) -> str:
        t = datetime.strptime(now, "%Y-%m-%dT%H:%M:%S.%fZ") - timedelta(days=self.days[layer])
        return t.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def legal_hold(store) -> dict | None:
    rows = store.rows("select v from meta where k='legal_hold'")
    h = json.loads(rows[0][0]) if rows else None
    return h if h and h.get("on") else None


def set_legal_hold(store, on: bool, *, reason: str, by: str, at: str | None = None) -> None:
    """Turning a hold on or off needs a stated reason and a name: it decides whether evidence survives."""
    if not reason or not reason.strip() or not by:
        raise ValueError("a legal hold change needs a reason and who made it")
    store.put("insert or replace into meta values('legal_hold', ?)", (json.dumps({"on": bool(on), "reason": reason.strip(), "by": by, "at": at or _stamp()}),))


def _plan(store, policy: RetentionPolicy, now: str) -> dict[str, dict]:
    """Per layer, the primary keys to delete from each table."""
    cut = {layer: policy.cutoff(layer, now) for layer in LAYERS}
    plan: dict[str, dict] = {layer: {"events": [], "details": [], "sealed": [], "findings": [], "cases": []} for layer in LAYERS}
    for seq, raw in store.rows("select seq, json from events"):
        ev = json.loads(raw)
        ref = ev.get("detail_ref")
        if (ev.get("truth") or {}).get("ground_truth_event"):
            continue
        ts = ev["sim_ts"]
        if ts < cut["raw_logs"] and ref:
            plan["raw_logs"]["details"].append(ref)
        if ev["service"] == "behavior":
            layer = "profiles" if ev["action"] in _PROFILE_ACTIONS else "findings" if ev["action"] in _FINDING_ACTIONS else None
        else:
            layer = "observed_events"
        if layer and ts < cut[layer]:
            plan[layer]["events"].append(seq)
    for (eid,) in store.rows("select event_id from sealed_events where ts < ?", (cut["observed_events"],)):
        plan["observed_events"]["sealed"].append(eid)
    for fid, raw in store.rows("select finding_id, json from findings"):
        if json.loads(raw)["window"]["end"] < cut["findings"]:
            plan["findings"]["findings"].append(fid)
    for (cid,) in store.rows("select case_id from cases where closed_at is not null and closed_at < ?", (cut["cases"],)):
        plan["cases"]["cases"].append(cid)
    return plan


_DELETE = {"events": "delete from events where seq=?", "details": "delete from details where ref=?", "sealed": "delete from sealed_events where event_id=?",
           "findings": "delete from findings where finding_id=?", "cases": "delete from cases where case_id=?"}


def purge(store, policy: RetentionPolicy, now: str, *, dry_run: bool = False) -> dict:
    """Delete what each layer's period has outlived. Returns {"held", "dry_run", "now", "deleted": {layer: count}}; under a legal hold nothing is deleted."""
    held = legal_hold(store)
    counts = {layer: 0 for layer in LAYERS}
    if not held:
        plan = _plan(store, policy, now)
        for layer in LAYERS:
            counts[layer] = sum(len(v) for v in plan[layer].values())
        if not dry_run:
            with store.lock:
                for layer in LAYERS:
                    for table, keys in plan[layer].items():
                        for k in keys:
                            store.db.execute(_DELETE[table], (k,))
                store.db.commit()
    store.put("insert into purge_log(ts, now, held, dry_run, deleted) values(?,?,?,?,?)", (_stamp(), now, int(bool(held)), int(dry_run), json.dumps(counts)))
    return {"held": bool(held), "dry_run": dry_run, "now": now, "deleted": counts}
