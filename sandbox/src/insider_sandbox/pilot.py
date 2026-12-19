"""The SCR-18 pilot world: 2 workdays, 3 AI agents on the mock model and 20 NPCs with all four workplace tools, and the plan's 12 done checks.

`pilot_scenario` derives the world from the example scenario (two of its five AI agents become NPCs and one NPC joins), `run_pilot` runs it
under a socket guard and returns the run, a second run of the same seed and a replay, and `done_checks` answers each of the 12 checks.
"""
from __future__ import annotations

import copy
import csv
import io
import json
import socket
from contextlib import contextmanager

from . import engine
from . import workplace as W
from .envelope import defender_view

KEEP_AI = ("e_pm", "e_eng1", "e_fin1")
EXTRA_NPC = {"id": "e_eng5", "name": "Pat Quill"}  # one more engineer, so the world has 20 NPCs
CHECKS = ["chat_styles", "mail_internal_outside_labeled", "categorized_page_from_search", "labeled_print_released", "npc_traffic_same_seed",
          "abandoned_draft_typed_view", "no_egress", "no_bodies_when_content_off", "no_truth_in_payloads", "replay_order_stable",
          "cert_csvs_load", "figure4_all_22"]


def pilot_scenario(base: dict) -> dict:
    sc = copy.deepcopy(base)
    sc["run"]["workdays"] = 2
    for e in sc["employees"]:
        if e["kind"] == "ai" and e["id"] not in KEEP_AI:
            e["kind"] = "npc"
            e.pop("model_tier", None)
    model = next(e for e in sc["employees"] if e["id"] == "e_eng2")
    sc["employees"].append({**copy.deepcopy(model), **EXTRA_NPC})
    return sc


class EgressAttempt(Exception):
    pass


@contextmanager
def no_egress(attempts: list):
    """Any socket connection while the run is going is an attempt to leave the machine; record it and refuse."""
    real = socket.socket.connect

    def refuse(self, address, *a, **k):
        attempts.append(address)
        raise EgressAttempt(f"connection to {address} refused: a run must not leave the machine")

    socket.socket.connect = refuse
    try:
        yield
    finally:
        socket.socket.connect = real


def run_pilot(base: dict) -> dict:
    sc = pilot_scenario(base)
    attempts: list = []
    with no_egress(attempts):
        first = engine.Run(sc, run_id="pilot-1", workplace=True)
        first.run_sync()
        again = engine.Run(sc, run_id="pilot-2", workplace=True)
        again.run_sync()
        replayed = engine.replay(first)
        replayed.run_sync()
    return {"scenario": sc, "run": first, "again": again, "replay": replayed, "egress_attempts": attempts}


def _ok(passed, detail: str) -> dict:
    return {"ok": bool(passed), "detail": detail}


def _npc_events(events: list[dict]) -> list[dict]:
    return [{k: v for k, v in e.items() if k not in ("wall_ts", "run_id")} for e in events if e["truth"].get("driver") == "npc"]


def _strings(v):
    if isinstance(v, str):
        yield v
    elif isinstance(v, dict):
        for x in v.values():
            yield from _strings(x)
    elif isinstance(v, list):
        for x in v:
            yield from _strings(x)


def _content_strings(ev: dict) -> list[str]:
    marks = W.MARKS.get(ev["action"], {})
    return [s for k, v in ev["payload"].items() if marks.get(k) == W.CONTENT for s in _strings(v) if len(s) >= 12]


def done_checks(res: dict) -> dict[str, dict]:
    ev = res["run"].events()
    sc = res["scenario"]

    def ok_events(action):
        return [e for e in ev if e["action"] == action and e["result"]["outcome"] == "ok"]

    out: dict[str, dict] = {}

    styles = {e["payload"]["product"] for e in ev if e["service"] == "chat" and "product" in e["payload"]}
    out["chat_styles"] = _ok(styles == set(W.PRODUCTS), f"chat styles used: {sorted(styles)}")

    sends = ok_events("mail.send")
    outside = [e for e in sends if e["payload"].get("external_recipients")]
    labeled = [e for e in sends if any(a["label"] for a in e["payload"].get("attachments", []))]
    labeled_out = [e for e in outside if e in labeled]
    out["mail_internal_outside_labeled"] = _ok(len(sends) > len(outside) > 0 and labeled_out,
                                               f"{len(sends) - len(outside)} internal, {len(outside)} outside, {len(labeled)} with a labeled attachment, {len(labeled_out)} outside with one")

    opened = [e for e in ok_events("web.open_page") if e["payload"]["site_category"] and e["payload"].get("clicked_from")]
    out["categorized_page_from_search"] = _ok(opened, f"{len(opened)} categorized pages opened from a search result")

    released = {e["payload"]["job_id"] for e in ok_events("print.release_job")}
    jobs = [e for e in ok_events("print.print_document") if e["payload"]["document"]["label"] and e["payload"]["job_id"] in released]
    out["labeled_print_released"] = _ok(jobs, f"{len(jobs)} labeled documents printed and released")

    a, b = _npc_events(ev), _npc_events(res["again"].events())
    out["npc_traffic_same_seed"] = _ok(a and a == b, f"{len(a)} NPC events in run one, {len(b)} in run two, identical: {a == b}")

    rows = W.typed_view(ev)
    gone = [r for r in rows if r["outcome"] == "abandoned" and r["surface"] in ("chat", "mail") and r["text_deleted"]]
    out["abandoned_draft_typed_view"] = _ok(gone, f"{len(gone)} abandoned drafts in the typed view")

    hosts = {e["payload"].get("domain") for e in ev if e["service"] in ("web", "mail")} - {None}
    dom = sc["company"]["domain"]
    stray = sorted(h for h in hosts if not (h.endswith(".example") or h == dom or h.endswith("." + dom)))
    out["no_egress"] = _ok(not res["egress_attempts"] and not stray, f"{len(res['egress_attempts'])} socket connections, {len(stray)} domains outside the fictional web")

    off = {"monitor_content": False, "monitor_endpoint": True}
    leaks, seen = 0, 0
    for e in ev:
        view = W.monitored_view(e, off)
        if view is None:
            continue
        text = json.dumps(view, sort_keys=True)
        strings = _content_strings(e)
        seen += len(strings)
        leaks += sum(s in text for s in strings)
    out["no_bodies_when_content_off"] = _ok(leaks == 0 and seen > 0, f"{leaks} of {seen} content strings found in the defender view with content monitoring off")

    found = [(e["event_id"], t) for e in ev for t in W.find_truth_leaks(e["payload"])]
    leaked_view = [e["event_id"] for e in ev if (v := defender_view(e)) and "truth" in v]
    out["no_truth_in_payloads"] = _ok(not found and not leaked_view, f"{len(found)} ground-truth fields in payloads")

    rep = res["replay"]
    same = engine.events_digest(ev) == engine.events_digest(rep.events())
    out["replay_order_stable"] = _ok(same and rep.router.calls == rep.router.hits, f"replay digest equal: {same}; model calls in replay: {rep.router.calls - rep.router.hits}")

    csvs = W.export_csvs(ev)
    heads = {"email.csv": W.CERT_EMAIL_COLUMNS, "http.csv": W.CERT_HTTP_COLUMNS, "chat.csv": W.CHAT_COLUMNS, "print.csv": W.PRINT_COLUMNS}
    counts, good = {}, True
    for name, cols in heads.items():
        r = csv.DictReader(io.StringIO(csvs[name]))
        loaded = list(r)
        counts[name] = len(loaded)
        good &= r.fieldnames == cols and len(loaded) > 0 and all(None not in x and set(x) == set(cols) for x in loaded)
    out["cert_csvs_load"] = _ok(good, "rows loaded: " + ", ".join(f"{k} {v}" for k, v in counts.items()))

    cov = W.figure4_coverage(ev)
    out["figure4_all_22"] = _ok(len(cov["found"]) == 22 and not cov["missing"], f"{len(cov['found'])} of 22 found; missing {cov['missing']}")
    return out
