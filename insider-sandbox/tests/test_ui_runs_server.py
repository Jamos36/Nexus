"""Intent: SCR-15 part ui-run-view. The server starts runs only with a spend cap, stops them at the cap and on command, accepts changes only while a run is
paused and logs them as numbered patches, reads saved runs back as events, the attack trace, CSV and behavior records (SCR-15 done checks 7-10; SCR-18 event kinds)."""
import json
import sqlite3
import time

import yaml

import pytest

from runs_support import ATTACKER, analytics_scenario, attack_scenario, saved_run_with_alerts, start_run, start_server, stop_server, wait_for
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
    st, r = start_run(call, days=1, spend_cap_usd=50)
    assert st == 200, r
    wait_for(call, r["run_id"], ("stopped",))
    return call, path, r["run_id"]


def test_a_spend_cap_that_is_given_must_be_positive_and_builds_nothing_otherwise(server):
    call, path = server
    for bad in (0, -1, "5", True):
        st, r = start_run(call, days=1, spend_cap_usd=bad)
        assert st == 422 and "spend cap" in r["error"], (bad, r)
    assert call("GET", "/api/runs")[1]["runs"] == []
    assert not path.with_name(path.name + ".runs").exists() or not list(path.with_name(path.name + ".runs").iterdir())


def test_a_run_on_free_models_may_leave_the_spend_cap_blank(server):
    """Captain, SCR-153: at the office there is an endpoint and no money, so a cap in dollars is not required unless a paid model is used."""
    call, path = server
    st, r = start_run(call, days=1, spend_cap_usd=None)
    assert st == 200
    d = wait_for(call, r["run_id"], ("stopped", "finished", "done"))
    assert d["stop_reason"] == "last_workday" and d["spend_cap_usd"] is None


def test_spend_cap_stops_the_run(tmp_path, monkeypatch):
    """The cap is in dollars, so only a paid model counts toward it: the key tier runs on a priced Claude model, answered offline by the mock."""
    from insider_sandbox import engine, settings
    from insider_sandbox.router import MockProvider
    real_run = engine.Run
    monkeypatch.setattr(engine, "Run", lambda *a, **k: real_run(*a, **{**k, "providers": {"anthropic": MockProvider()}}))
    settings.set_api_key("sk-ant-offline-stand-in")
    settings.set_spend_limit(5)
    sc = attack_scenario()
    sc["run"]["models"]["tiers"]["key"] = "anthropic:claude-sonnet-5-5"
    sc["run"]["models"]["pricing_usd_per_mtok"]["anthropic:claude-sonnet-5-5"] = {"input": 2, "output": 10}
    srv, port, call, path = start_server(tmp_path, sc)
    try:
        st, r = start_run(call, days=3, spend_cap_usd=0.01)
        assert st == 200, r
        d = wait_for(call, r["run_id"], ("stopped",))
        assert d["stop_reason"] == "spend_cap" and d["spent_usd"] >= 0.01
        assert d["spent_usd"] < 0.01 * 3 and d["calls"] < 40  # one in-flight turn may overshoot; an uncapped three-day run makes about 400 calls
        assert d["day"] == 1  # it stopped on the first morning, not after the three workdays
        end = [e for e in events_of(path, r["run_id"]) if e["action"] == "run_end"][-1]
        assert end["payload"]["reason"] == "spend_cap"
        assert call("GET", "/api/runs")[1]["runs"][0]["stop_reason"] == "spend_cap"
    finally:
        stop_server(srv)


def test_the_real_time_limit_and_the_frozen_copy_are_kept_with_the_run(server):
    call, path = server
    st, r = start_run(call, days=1, spend_cap_usd=50, real_time_limit_s=1)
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
    st, a = start_run(call, days=2, spend_cap_usd=50)
    st2, b = start_run(call, days=1, spend_cap_usd=50)
    assert st2 == 409 and "already in progress" in b["error"]
    call("POST", f"/api/runs/{a['run_id']}/stop")
    d = wait_for(call, a["run_id"], ("stopped",))
    assert d["stop_reason"] == "user_stop"
    st3, _ = start_run(call, days=1, spend_cap_usd=50)
    assert st3 == 200
    call("POST", f"/api/runs/{_['run_id']}/stop")
    wait_for(call, _["run_id"], ("stopped",))


def test_pause_edit_resume_and_stop_hold(server):
    call, path = server
    st, r = start_run(call, days=2, spend_cap_usd=50)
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
        st, r = start_run(call, days=1, spend_cap_usd=5)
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


# ---- review fixes: what a run starts from, what an edit may change, what a reader sees ------------------------------------------------------------

def test_a_start_must_quote_the_saved_version_and_a_stale_form_is_refused(server):
    call, path = server
    form = call("GET", "/api/runs/form")[1]
    body = {"days": 1, "spend_cap_usd": 5, "real_time_limit_s": 60}
    assert call("POST", "/api/runs", body)[0] == 409  # no hash at all
    sc = call("GET", "/api/scenario")[1]["scenario"]
    sc["run"]["models"]["tiers"]["key"] = "mock:other"
    assert call("PUT", "/api/scenario", {"scenario": sc})[0] == 200  # saved again after the form was opened
    st, r = call("POST", "/api/runs", {**body, "scenario_hash": form["scenario_hash"]})
    assert st == 409 and "saved again" in r["error"]
    assert call("GET", "/api/runs")[1]["runs"] == []
    assert call("GET", "/api/runs/form")[1]["models"]["key"] == "mock:other"


def test_the_saved_real_time_limit_is_shown_and_a_start_needs_a_finite_limit_and_cap(server):
    call, path = server
    sc = call("GET", "/api/scenario")[1]["scenario"]
    sc["run"]["real_time_limit_s"] = 900
    call("PUT", "/api/scenario", {"scenario": sc})
    assert call("GET", "/api/runs/form")[1]["real_time_limit_s"] == 900
    for body in ({"real_time_limit_s": None}, {"real_time_limit_s": 0.5}, {"real_time_limit_s": float("inf")}, {"spend_cap_usd": float("nan")}, {"spend_cap_usd": float("inf")}):
        st, r = start_run(call, **{"days": 1, "spend_cap_usd": 5, **body})
        assert st == 422, (body, r)
    assert call("GET", "/api/runs")[1]["runs"] == []


def test_a_paid_model_needs_a_positive_price_or_the_cap_cannot_hold(tmp_path):
    for n, price in enumerate((None, {"input": 0, "output": 10}, {"input": 2, "output": 0})):
        sc = attack_scenario()
        sc["run"]["models"]["tiers"]["key"] = "anthropic:claude-sonnet-5-5"
        sc["run"]["models"].setdefault("pricing_usd_per_mtok", {}).pop("anthropic:claude-sonnet-5-5", None)
        if price:
            sc["run"]["models"]["pricing_usd_per_mtok"]["anthropic:claude-sonnet-5-5"] = price
        folder = tmp_path / str(n)
        folder.mkdir()
        srv, port, call, path = start_server(folder, sc)
        try:
            st, r = start_run(call, days=1, spend_cap_usd=5)
            assert st == 422 and "price per million tokens" in r["error"], (price, r)
        finally:
            stop_server(srv)


def test_a_paused_edit_cannot_change_the_cap_limit_or_models_and_a_running_run_takes_none(server):
    call, path = server
    st, r = start_run(call, days=2, spend_cap_usd=50)
    rid = r["run_id"]
    call("POST", f"/api/runs/{rid}/pause")
    wait_for(call, rid, ("paused",))
    for op in ({"op": "set", "path": "run.spend_cap_usd", "value": 1e9}, {"op": "set", "path": "run.real_time_limit_s", "value": 99999},
               {"op": "set", "path": "run.models.tiers.key", "value": "anthropic:claude-sonnet-5-5"}, {"op": "remove", "path": "run.spend_cap_usd"}):
        st, bad = call("POST", f"/api/runs/{rid}/edit", {"ops": [op]})
        assert st == 422 and "cannot change" in bad["error"], (op, bad)
    assert call("GET", f"/api/runs/{rid}")[1]["patches"] == 0
    st, ok = call("POST", f"/api/runs/{rid}/edit", {"ops": [{"op": "set", "path": "run.stressors.monitoring_notice", "value": "unaware"}]})
    assert st == 200, ok
    assert call("GET", f"/api/runs/{rid}")[1]["monitoring_notice"] == "unaware"
    call("POST", f"/api/runs/{rid}/resume")
    wait_for(call, rid, ("running",))
    st, refused = call("POST", f"/api/runs/{rid}/edit", {"ops": [{"op": "set", "path": "run.stressors.monitoring_notice", "value": "aware"}]})
    assert st == 409
    call("POST", f"/api/runs/{rid}/stop")
    wait_for(call, rid, ("stopped",))


def test_one_attacker_profile_is_active_and_the_baseline_turns_everything_off(tmp_path):
    sc = attack_scenario()
    sc["attackers"].append({"employee": "e_con1", "mode": "goal", "motive": "second", "window": "work hours", "source": "test", "allowed_techniques": ["T1005"]})
    srv, port, call, path = start_server(tmp_path, sc)
    try:
        st, r = start_run(call, days=1, spend_cap_usd=5)
        assert st == 422 and "choose one" in r["error"]
        st, r = start_run(call, days=1, spend_cap_usd=5, attacker="e_nobody")
        assert st == 422
        st, r = start_run(call, days=1, spend_cap_usd=50, attacker="none")
        assert st == 200
        wait_for(call, r["run_id"], ("stopped",))
        frozen = yaml.safe_load((path.with_name(path.name + ".runs") / r["run_id"] / "scenario.yaml").read_text(encoding="utf-8"))
        assert [a["mode"] for a in frozen["attackers"]] == ["none", "none"] and frozen["run"]["stressors"]["turning"]["enabled"] is False
        assert call("GET", f"/api/runs/{r['run_id']}/trace")[1]["seen"] == []
    finally:
        stop_server(srv)


def test_the_attack_day_moves_the_saved_steps_and_must_fit_the_duration(tmp_path):
    srv, port, call, path = start_server(tmp_path, attack_scenario(3))
    try:
        for bad in (0, 4, "2"):
            st, r = start_run(call, days=3, spend_cap_usd=50, attack_day=bad)
            assert st == 422, (bad, r)
        st, r = start_run(call, days=3, spend_cap_usd=50, attack_day=3)
        assert st == 200, r
        trace = call("GET", f"/api/runs/{r['run_id']}/trace")[1]
        assert [p["day"] for p in trace["planned"]] == [3, 3]
        call("POST", f"/api/runs/{r['run_id']}/stop")
        wait_for(call, r["run_id"], ("stopped",))
    finally:
        stop_server(srv)


def test_a_model_chosen_on_the_form_is_frozen_with_the_run_and_a_bad_one_is_refused(server):
    call, path = server
    assert start_run(call, days=1, spend_cap_usd=5, models={"nope": "mock:x"})[0] == 422
    assert start_run(call, days=1, spend_cap_usd=5, models={"key": "carrier-pigeon:x"})[0] == 422
    st, r = start_run(call, days=1, spend_cap_usd=50, models={"key": "mock:chosen"})
    assert st == 200
    wait_for(call, r["run_id"], ("stopped",))
    assert call("GET", f"/api/runs/{r['run_id']}")[1]["models"]["key"] == "mock:chosen"


def test_a_run_that_dies_with_an_error_ends_as_failed_with_its_reason_and_refuses_controls(server, monkeypatch):
    from insider_sandbox import engine

    def explode(self):
        raise RuntimeError("provider went away")
    monkeypatch.setattr(engine.Run, "run_sync", explode)
    call, path = server
    st, r = start_run(call, days=1, spend_cap_usd=5)
    assert st == 200
    d = wait_for(call, r["run_id"], ("failed",))
    assert "provider went away" in d["error"] and d["stop_reason"] == "error"
    assert call("POST", f"/api/runs/{r['run_id']}/pause")[0] == 409
    assert call("GET", "/api/runs")[1]["runs"][0]["status"] == "failed"


def _rewrite_events(path, run_id, edit):
    """Rewrite stored event rows in place, the way a finished run's file looks after the engine wrote something the scripted run does not."""
    db = sqlite3.connect(path.with_name(path.name + ".runs") / run_id / "run.db")
    try:
        for seq, raw in db.execute("select seq, json from events").fetchall():
            e = json.loads(raw)
            if edit(e):
                db.execute("update events set json=? where seq=?", (json.dumps(e), seq))
        db.commit()
    finally:
        db.close()


def test_every_reader_walks_all_pages_of_a_run_not_only_the_first(finished, monkeypatch):
    call, path, rid = finished
    total = len(events_of(path, rid))
    monkeypatch.setattr(R, "PAGE", 7)
    assert total > 7 * 3
    first = call("GET", f"/api/runs/{rid}/trace")[1]
    assert [s["step"] for s in first["seen"]] == [1, 2]  # both attack steps sit past the first page of 7 rows
    csv_rows = call("GET", f"/api/runs/{rid}/export.csv")[1].strip().split("\n")[1:]
    shown = [e for e in call("GET", f"/api/runs/{rid}/events")[1]["events"] if not e["hidden"] or e["kind"] in ("stressor", "patch")]
    assert len(csv_rows) == len(shown) and len(shown) > 7


def test_the_export_writes_every_text_column_as_text_in_the_actual_file(finished):
    call, path, rid = finished
    _rewrite_events(path, rid, lambda e: e["employee_id"] == ATTACKER and e["action"] == "chat.post" and e["truth"].get("is_malicious") and (
        e.update(summary="=HYPERLINK(\"x\")", action="@sum") or e["result"].update(outcome="+cmd") or e["object"].update(tags=["-1+1"]) or e["truth"].update(driver="=bad") or True))
    body = call("GET", f"/api/runs/{rid}/export.csv?who={ATTACKER}&tech=AML.T0051")[1]
    import csv as csvmod
    import io
    rows = list(csvmod.DictReader(io.StringIO(body)))
    assert len(rows) == 1
    r = rows[0]
    assert r["summary"] == "'=HYPERLINK(\"x\")" and r["outcome"] == "'+cmd" and r["action"] == "'@sum" and r["tags"] == "'-1+1"
    assert not any(v[:1] in "=+-@" for k, v in r.items() if k in ("employee", "kind", "action", "summary", "outcome", "gate", "sensitivity", "tags", "driver", "techniques") and v)


def test_the_export_uses_the_table_filters_including_none_search_and_the_scrub_position(finished):
    call, path, rid = finished
    assert call("GET", f"/api/runs/{rid}/export.csv?kinds=")[1].strip().split("\n")[1:] == []  # every kind switched off
    allrows = call("GET", f"/api/runs/{rid}/export.csv")[1].strip().split("\n")[1:]
    assert len(allrows) > 4
    hit = call("GET", f"/api/runs/{rid}/export.csv?q=signal-processing")[1].strip().split("\n")[1:]
    assert 0 < len(hit) < len(allrows) and all("signal-processing" in l.lower() for l in hit)
    seq = int(allrows[2].split(",")[0])
    cut = call("GET", f"/api/runs/{rid}/export.csv?upto={seq}")[1].strip().split("\n")[1:]
    assert [l.split(",")[0] for l in cut] == [l.split(",")[0] for l in allrows if int(l.split(",")[0]) <= seq]


def test_a_run_with_the_analytics_on_raises_alerts_that_the_screen_reads_as_signals_and_profiles(tmp_path):
    srv, port, call, path = start_server(tmp_path, analytics_scenario())
    try:
        st, r = start_run(call, days=1, spend_cap_usd=50, behavior=True)
        assert st == 200, r
        wait_for(call, r["run_id"], ("stopped",))
        b = call("GET", f"/api/runs/{r['run_id']}/behavior")[1]
        person = next(a for a in b["agents"] if a["id"] == ATTACKER)
        assert {"R1", "R3", "W3"} <= {a["rule_id"] for a in b["alerts"]}
        assert person["signals"] and all(s["signal"].startswith("S") for s in person["signals"])  # a profile record must not be counted as a signal
        assert person["profiles"] and person["profiles"][0]["wellbeing"] is not None
        kinds = {e["action"]: e["kind"] for e in call("GET", f"/api/runs/{r['run_id']}/events")[1]["events"] if e["action"].startswith("behavior.")}
        assert kinds["behavior.profile"] == "profile" and kinds["behavior.alert"] == "alert" and kinds["behavior.signal"] == "signal"
        assert call("GET", f"/api/runs/{r['run_id']}")[1]["alerts"] == len(b["alerts"])
        npc = [a for a in b["alerts"] if a["person"] != ATTACKER]
        assert all(a["person_name"] for a in b["alerts"]) and (not npc or all(a["person"] for a in npc))
    finally:
        stop_server(srv)


def test_a_goal_driven_attacker_shows_in_the_trace_from_its_real_actions_and_gains_techniques_from_a_finding(tmp_path):
    sc = attack_scenario(1)
    sc["attackers"] = [{"employee": "e_fin1", "mode": "goal", "motive": "copy design files", "window": "work hours", "source": "test", "allowed_techniques": ["T1005"]}]
    srv, port, call, path = start_server(tmp_path, sc)
    try:
        st, r = start_run(call, days=1, spend_cap_usd=50)
        assert st == 200, r
        rid = r["run_id"]
        wait_for(call, rid, ("stopped",))
        first = call("GET", f"/api/runs/{rid}/trace")[1]
        assert first["seen"] and all(x["mode"] == "goal" and x["attacker"] == "e_fin1" and x["labelled"] is False for x in first["seen"])
        assert {x["action"] for x in first["seen"]} >= {"files.read"}  # real tool calls, filed under the plugins' own categories
        target = next(x for x in first["seen"] if x["action"] == "files.read")
        db = sqlite3.connect(path.with_name(path.name + ".runs") / rid / "run.db")
        try:  # a detector finding in the schema the engine's findings store writes
            f = {"finding_id": "f-1", "schema": "finding/v1.1", "run_id": rid, "detector": "rule-x", "subject_id": "e_fin1", "window": {"start": target["ts"], "end": target["ts"]},
                 "score": 0.8, "technique": "T1005", "indicator": None, "evidence_event_ids": [target["event_id"]]}
            db.execute("insert into findings values(?,?)", ("f-1", json.dumps(f)))
            db.commit()
        finally:
            db.close()
        t = call("GET", f"/api/runs/{rid}/trace")[1]
        hit = next(x for x in t["seen"] if x["event_id"] == target["event_id"])
        assert hit["techs"] == ["T1005"] and [d["detector"] for d in hit["detected"]] == ["rule-x"] and t["detected"] == [target["event_id"]]
        row = next(e for e in call("GET", f"/api/runs/{rid}/events")[1]["events"] if e["id"] == target["event_id"])
        assert row["techs"] == ["T1005"]  # the table, filters and export see the detector's technique too
        assert len(call("GET", f"/api/runs/{rid}/export.csv?tech=T1005")[1].strip().split(chr(10))) == 2  # header and that one row
        assert call("GET", f"/api/runs/{rid}/event?id={target['event_id']}")[1]["found"] == ["T1005"]
    finally:
        stop_server(srv)


def test_a_finished_run_leaves_memory_and_replays_from_disk_with_its_clock_and_counters(tmp_path):
    srv, port, call, path = start_server(tmp_path)
    try:
        st, r = start_run(call, days=1, spend_cap_usd=50)
        rid = r["run_id"]
        wait_for(call, rid, ("stopped",))
        for _ in range(100):  # the worker hands the run over just after it ends
            if rid not in srv.runs.live:
                break
            time.sleep(0.1)
        assert rid not in srv.runs.live
        meta = json.loads((path.with_name(path.name + ".runs") / rid / "run.json").read_text(encoding="utf-8"))
        assert meta["result"]["calls"] > 0 and meta["result"]["sim_now"]
        d = call("GET", f"/api/runs/{rid}")[1]
        assert d["calls"] == meta["result"]["calls"] and d["sim_now"] == meta["result"]["sim_now"] and d["spent_usd"] == meta["result"]["spent_usd"] and d["cached_calls"] is not None
        assert d["sim_now"] == f"{d['start_date']}T{d['workday'][1]}:00.000Z"  # the run ended at closing time, the time its run_end event carries
        assert call("GET", f"/api/runs/{rid}/events")[1]["events"]
    finally:
        stop_server(srv)


def test_a_paused_edit_keeps_the_runs_call_counts_and_a_replay_shows_its_final_clock(server):
    call, path = server
    st, r = start_run(call, days=2, spend_cap_usd=50)
    rid = r["run_id"]
    for _ in range(300):
        if call("GET", f"/api/runs/{rid}")[1]["calls"] > 3:
            break
        time.sleep(0.1)
    call("POST", f"/api/runs/{rid}/pause")
    before = wait_for(call, rid, ("paused",))
    st, _ = call("POST", f"/api/runs/{rid}/edit", {"ops": [{"op": "set", "path": "run.stressors", "value": {"monitoring_notice": "unaware"}}]})
    assert st == 200
    after = call("GET", f"/api/runs/{rid}")[1]
    assert after["calls"] >= before["calls"] > 3 and after["spent_usd"] >= before["spent_usd"]
    call("POST", f"/api/runs/{rid}/stop")
    done = wait_for(call, rid, ("stopped",))
    assert done["sim_now"] and done["calls"] >= before["calls"]


def test_text_a_person_only_received_does_not_count_toward_their_signals():
    mine = {"authored": True, "judge": {"S1": {"confidence": 0.8, "evidence": "x"}, "S2": {"confidence": 0.0, "evidence": ""}, "S3": {"confidence": 0.5, "evidence": "y"}}}
    assert R.judged(mine) == ["S1", "S3"]
    assert R.judged({**mine, "authored": False}) == []


def test_a_finding_on_an_already_labelled_step_adds_its_technique_to_the_row_and_the_trace(finished):
    call, path, rid = finished
    step = next(s for s in call("GET", f"/api/runs/{rid}/trace")[1]["seen"] if s["step"] == 1)
    assert step["techs"] == ["T1005"]
    db = sqlite3.connect(path.with_name(path.name + ".runs") / rid / "run.db")
    try:
        f = {"finding_id": "f-9", "schema": "finding/v1.1", "run_id": rid, "detector": "rule-y", "subject_id": ATTACKER, "window": {"start": step["ts"], "end": step["ts"]},
             "score": 0.5, "technique": "T1048", "indicator": None, "evidence_event_ids": [step["event_id"]]}
        db.execute("insert into findings values(?,?)", ("f-9", json.dumps(f)))
        db.commit()
    finally:
        db.close()
    t = call("GET", f"/api/runs/{rid}/trace")[1]
    assert t["found"][step["event_id"]] == ["T1048"]  # the live screen merges this into rows it already holds
    row = next(e for e in call("GET", f"/api/runs/{rid}/events")[1]["events"] if e["id"] == step["event_id"])
    assert row["techs"] == ["T1005", "T1048"]


def test_a_stopped_run_still_in_memory_reports_the_recorded_end_time_not_the_last_tick(server, monkeypatch):
    monkeypatch.setattr(R.RunManager, "_hand_over", lambda self, live: None)  # the window between the worker ending and the handover
    call, path = server
    st, r = start_run(call, days=1, spend_cap_usd=50)
    rid = r["run_id"]
    d = wait_for(call, rid, ("stopped",))
    assert d["sim_now"] == f"{d['start_date']}T{d['workday'][1]}:00.000Z"
