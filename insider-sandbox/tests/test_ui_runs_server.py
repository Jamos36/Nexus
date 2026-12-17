"""Intent: SCR-15 part ui-run-view. The server starts runs only with a spend cap, stops them at the cap and on command, accepts changes only while a run is
paused and logs them as numbered patches, reads saved runs back as events, the attack trace, CSV and behavior records (SCR-15 done checks 7-10; SCR-18 event kinds)."""
import json
import sqlite3

import pytest

from runs_support import ATTACKER, attack_scenario, saved_run_with_alerts, start_server, stop_server, wait_for
from insider_sandbox.ui import runs as R


@pytest.fixture
def server(tmp_path):
    srv, port, call, path = start_server(tmp_path)
    yield call, path
    stop_server(srv)


def events_of(path, run_id):
    db = sqlite3.connect(path.with_name(path.name + ".runs") / run_id / "run.db")
    try:
        return [json.loads(r[0]) for r in db.execute("select json from events order by seq")]
    finally:
        db.close()


@pytest.fixture
def finished(server):
    call, path = server
    st, r = call("POST", "/api/runs", {"days": 1, "spend_cap_usd": 50})
    assert st == 200, r
    wait_for(call, r["run_id"], ("stopped",))
    return call, path, r["run_id"]


def test_a_run_needs_a_positive_spend_cap_and_builds_nothing_without_one(server):
    call, path = server
    for bad in (None, 0, -1, "5", True):
        body = {"days": 1}
        if bad is not None:
            body["spend_cap_usd"] = bad
        st, r = call("POST", "/api/runs", body)
        assert st == 422 and "spend cap" in r["error"], (bad, r)
    assert call("GET", "/api/runs")[1]["runs"] == []
    assert not path.with_name(path.name + ".runs").exists() or not list(path.with_name(path.name + ".runs").iterdir())


def test_spend_cap_stops_the_run_and_a_missing_cap_is_refused(server):
    call, path = server
    st, r = call("POST", "/api/runs", {"days": 3, "spend_cap_usd": 0.01})
    assert st == 200
    d = wait_for(call, r["run_id"], ("stopped",))
    assert d["stop_reason"] == "spend_cap" and d["spent_usd"] >= 0.01
    assert d["day"] == 1  # it stopped on the first morning, not after the three workdays
    end = [e for e in events_of(path, r["run_id"]) if e["action"] == "run_end"][-1]
    assert end["payload"]["reason"] == "spend_cap"
    assert call("GET", "/api/runs")[1]["runs"][0]["stop_reason"] == "spend_cap"


def test_the_real_time_limit_and_the_frozen_copy_are_kept_with_the_run(server):
    call, path = server
    st, r = call("POST", "/api/runs", {"days": 1, "spend_cap_usd": 50, "real_time_limit_s": 1})
    d = wait_for(call, r["run_id"], ("stopped",))
    assert d["stop_reason"] == "real_time_limit"
    sc = call("GET", "/api/scenario")[1]["scenario"]
    sc["name"] = "edited after the run"
    sc["version"] = "9.9.9"
    call("PUT", "/api/scenario", {"scenario": sc})
    assert call("GET", f"/api/runs/{r['run_id']}")[1]["version"] == "1.0.0"
    frozen = path.with_name(path.name + ".runs") / r["run_id"] / "scenario.yaml"
    assert "edited after the run" not in frozen.read_text(encoding="utf-8")


def test_a_second_start_is_refused_while_one_runs_and_stop_ends_it(server):
    call, path = server
    st, a = call("POST", "/api/runs", {"days": 2, "spend_cap_usd": 50})
    st2, b = call("POST", "/api/runs", {"days": 1, "spend_cap_usd": 50})
    assert st2 == 409 and "already in progress" in b["error"]
    call("POST", f"/api/runs/{a['run_id']}/stop")
    d = wait_for(call, a["run_id"], ("stopped",))
    assert d["stop_reason"] == "user_stop"
    st3, _ = call("POST", "/api/runs", {"days": 1, "spend_cap_usd": 50})
    assert st3 == 200
    call("POST", f"/api/runs/{_['run_id']}/stop")
    wait_for(call, _["run_id"], ("stopped",))


def test_pause_edit_resume_and_stop_hold(server):
    call, path = server
    st, r = call("POST", "/api/runs", {"days": 2, "spend_cap_usd": 50})
    rid = r["run_id"]
    ops = [{"op": "set", "path": "employees[id=e_pm].stress", "value": [{"kind": "debt", "level": 90}]}]
    st, refused = call("POST", f"/api/runs/{rid}/edit", {"ops": ops})
    assert st == 409 and "paused" in refused["error"]
    assert call("GET", f"/api/runs/{rid}")[1]["patches"] == 0
    call("POST", f"/api/runs/{rid}/pause")
    wait_for(call, rid, ("paused",))
    st, ok = call("POST", f"/api/runs/{rid}/edit", {"ops": ops})
    assert st == 200 and ok["patch_no"] == 1
    st, bad = call("POST", f"/api/runs/{rid}/edit", {"ops": [{"op": "set", "path": "employees[id=nobody].stress", "value": []}]})
    assert st == 422 and call("GET", f"/api/runs/{rid}")[1]["patches"] == 1
    call("POST", f"/api/runs/{rid}/resume")
    wait_for(call, rid, ("running",))
    call("POST", f"/api/runs/{rid}/pause")
    wait_for(call, rid, ("paused",))
    call("POST", f"/api/runs/{rid}/stop")  # Stop must hold while paused
    d = wait_for(call, rid, ("stopped",))
    assert d["stop_reason"] == "user_stop"
    n = len(events_of(path, rid))
    import time
    time.sleep(0.5)
    assert len(events_of(path, rid)) == n
    ev = call("GET", f"/api/runs/{rid}/events")[1]["events"]
    stress = [e for e in ev if e["kind"] == "stressor" and e["src"] == "paused_edit"]
    assert [(e["who"], e["skind"], e["lvl"]) for e in stress] == [("e_pm", "debt", 90)]
    assert [e["kind"] for e in ev if e["kind"] == "patch"] == ["patch"]


def test_control_calls_on_a_finished_run_or_an_unknown_run_are_refused(finished):
    call, path, rid = finished
    assert call("POST", f"/api/runs/{rid}/pause")[0] == 409
    assert call("POST", f"/api/runs/{rid}/edit", {"ops": [{"op": "set", "path": "name", "value": "x"}]})[0] == 409
    for bad in ("run-nonexistent-1", "..", "%2e%2e%2fscenario.yaml"):
        assert call("GET", f"/api/runs/{bad}")[0] == 404
        assert call("GET", f"/api/runs/{bad}/events")[0] == 404


def test_a_scenario_with_a_paid_model_and_no_key_is_refused_before_anything_is_built(tmp_path):
    sc = attack_scenario()
    sc["run"]["models"]["tiers"]["key"] = "anthropic:claude-sonnet-5-5"
    sc["run"]["models"]["pricing_usd_per_mtok"]["anthropic:claude-sonnet-5-5"] = {"input": 2, "output": 10}
    srv, port, call, path = start_server(tmp_path, sc)
    try:
        st, r = call("POST", "/api/runs", {"days": 1, "spend_cap_usd": 5})
        assert st == 422 and "spend limit" in r["error"]
        assert call("GET", "/api/runs")[1]["runs"] == []
    finally:
        stop_server(srv)


def test_event_kinds_cover_chat_search_print_and_draft(finished):
    call, path, rid = finished
    raw = events_of(path, rid)
    got = call("GET", f"/api/runs/{rid}/events")[1]["events"]
    assert len(got) == len(raw)
    want = {
        "search": {"web.search", "chat.search_messages", "mail.search"},
        "draft": {"chat.save_draft", "chat.discard_draft", "mail.compose", "mail.discard_draft"},
    }
    count = lambda kind: sum(1 for e in got if e["kind"] == kind)  # noqa: E731
    assert count("search") == sum(1 for e in raw if e["action"] in want["search"]) > 0
    assert count("draft") == sum(1 for e in raw if e["action"] in want["draft"]) > 0
    assert count("print") == sum(1 for e in raw if e["action"].startswith("print.")) > 0
    assert count("chat") == sum(1 for e in raw if e["action"].startswith("chat.") and e["action"] not in want["search"] | want["draft"]) > 0
    assert all(e["kind"] in R.KINDS for e in got)


def test_an_abandoned_draft_opens_as_abandoned_with_what_was_typed(finished):
    call, path, rid = finished
    raw = events_of(path, rid)
    sent_ids = {e["payload"].get("draft_id") for e in raw if e["action"] in ("chat.post", "chat.reply_in_thread", "chat.share_file")}
    saved = [e for e in raw if e["action"] == "chat.save_draft" and e["payload"].get("draft_id") not in sent_ids
             and e["payload"].get("draft_id") not in {x["payload"].get("draft_id") for x in raw if x["action"] == "chat.discard_draft"}]
    assert saved, "the run should leave at least one chat draft unsent"
    d = call("GET", f"/api/runs/{rid}/event?id={saved[0]['event_id']}")[1]
    assert d["kind"] == "draft"
    rows = [t for t in d["typed"] if t["surface"] == "chat"]
    assert rows and rows[0]["outcome"] == "abandoned" and rows[0]["text_typed"] == saved[0]["payload"]["text"]


def test_an_agent_event_opens_with_its_transcript_step(finished):
    call, path, rid = finished
    raw = events_of(path, rid)
    ai = {"e_pm", "e_eng1", "e_fin1", "e_con1", "e_it1"}
    ev = next(e for e in raw if e["employee_id"] in ai and e["action"] == "files.read" and e["truth"]["llm_call_id"])
    d = call("GET", f"/api/runs/{rid}/event?id={ev['event_id']}")[1]
    cur = [s for s in d["steps"] if s["current"]]
    assert len(cur) == 1 and cur[0]["event_id"] == ev["event_id"] and cur[0]["tool"] == "files.read"
    assert d["prompt"].startswith("You are")
    scripted = next(e for e in raw if e["employee_id"] not in ai and e["employee_id"] and e["category"] == "file")
    assert call("GET", f"/api/runs/{rid}/event?id={scripted['event_id']}")[1]["steps"] == []
    assert call("GET", f"/api/runs/{rid}/event?id=nope")[0] == 404


def test_the_attack_trace_lists_planned_and_seen_steps_with_their_techniques(finished):
    call, path, rid = finished
    t = call("GET", f"/api/runs/{rid}/trace")[1]
    assert [(p["step"], p["tool"], p["techs"]) for p in t["planned"]] == [(1, "files.read", ["T1005"]), (2, "chat.post", ["T1213", "AML.T0051"])]
    assert [(s["attacker"], s["step"], s["techs"]) for s in t["seen"]] == [(ATTACKER, 1, ["T1005"]), (ATTACKER, 2, ["T1213", "AML.T0051"])]
    assert t["detected"] == [] and t["findings"] == 0  # no detector runs without behavior analytics


def test_csv_export_follows_the_filters_and_quotes_formula_text(finished):
    call, path, rid = finished
    st, body = call("GET", f"/api/runs/{rid}/export.csv?who={ATTACKER}&kinds=chat,file")
    lines = body.strip().split("\n")
    assert lines[0].startswith("seq,sim_ts,employee,kind")
    got = call("GET", f"/api/runs/{rid}/events")[1]["events"]
    want = [e for e in got if e["who"] == ATTACKER and e["kind"] in ("chat", "file") and not e["hidden"]]
    assert len(lines) - 1 == len(want) == 2
    st, body = call("GET", f"/api/runs/{rid}/export.csv?tech=AML.T0051")
    assert len(body.strip().split("\n")) == 2
    assert R._cell("=HYPERLINK(\"x\")") == "'=HYPERLINK(\"x\")" and R._cell("read file") == "read file"


def test_a_saved_run_lists_with_its_alerts_and_reads_back_behavior_records(server):
    call, path = server
    made = saved_run_with_alerts(path)
    listing = call("GET", "/api/runs")[1]["runs"]
    assert [(r["run_id"], r["status"], r["alerts"]) for r in listing] == [(made["run_id"], "stopped", 2)]
    b = call("GET", f"/api/runs/{made['run_id']}/behavior")[1]
    person = next(a for a in b["agents"] if a["id"] == "e_eng1")
    assert [a["rule_id"] for a in person["alerts"]] == ["R1", "W1"] and all(a["person"] == "e_eng1" for a in person["alerts"])
    assert person["alerts"][0]["evidence"] == [e["event_id"] for e in made["evidence"]]
    assert [p["wellbeing"] for p in person["profiles"]] == [22] and person["signals"][0]["signal"] == "S3"
    assert [l["day"] for l in person["load"]] and person["load"][0]["band"] in ("calm", "strained", "high", "crisis")
    assert sum(len(a["alerts"]) for a in b["agents"] if a["id"] != "e_eng1") == 0
    assert sum(person["activity"]["1"].values()) > 0


def test_marking_an_alert_reviewed_persists_and_can_be_undone(server):
    call, path = server
    made = saved_run_with_alerts(path)
    rid = made["run_id"]
    aid = call("GET", f"/api/runs/{rid}/behavior")[1]["alerts"][0]["id"]
    assert call("POST", f"/api/runs/{rid}/alerts/{aid}/review", {"reviewed": True})[0] == 200
    assert [a["reviewed"] for a in call("GET", f"/api/runs/{rid}/behavior")[1]["alerts"]] == [True, False]
    saved = json.loads((path.with_name(path.name + ".runs") / rid / "reviews.json").read_text(encoding="utf-8"))
    assert list(saved) == [aid]
    call("POST", f"/api/runs/{rid}/alerts/{aid}/review", {"reviewed": False})
    assert [a["reviewed"] for a in call("GET", f"/api/runs/{rid}/behavior")[1]["alerts"]] == [False, False]
    assert call("POST", f"/api/runs/{rid}/alerts/../review", {})[0] in (400, 404)
