"""Intent: SCR-82 part normal-weeks. Normal weeks vary like real ones (daily volume near a 0.25 coefficient of variation, arrival, departure and
breaks), tasking records sanction out-of-role work, surges bring late nights and heavier volume, travel and remote logons happen, AI agents read the
same records, every such deviation is benign in ground truth only, and a report counts the alerts the existing rules raise on them."""
import copy
import json

import pytest

from insider_sandbox import engine, npc as N, scenario as S, schedule
from insider_sandbox.detection import benign
from insider_sandbox.detection.controls import run_scenario
from insider_sandbox.envelope import defender_view
from conftest import EXAMPLE


@pytest.fixture(scope="module")
def week():
    base = S.load(EXAMPLE)
    sc = benign.normal_weeks_scenario(base, 10)
    run = run_scenario(sc, run_id="normal-weeks-test")
    return sc, run.events(), run.findings.all()


def _npc(events):
    return [e for e in events if e["truth"]["driver"] == "npc" and not e["truth"].get("ground_truth_event")]


def test_default_settings_give_a_daily_spread_near_a_quarter(week):
    sc, events, _ = week
    cv = benign.variation(events)
    assert 0.20 <= cv["cv_ordinary_events"] <= 0.30  # the goal's "near 0.25"
    assert cv["start_time_sd_minutes"] > 5 and cv["end_time_sd_minutes"] > 20


def test_groundhog_days_stay_identical_and_ignore_every_record_whatever_the_settings(scenario):
    """The shipped example, longer than two days, with its tasking, surges and trip intact: groundhog still repeats day one."""
    scenario["run"]["workdays"] = 10
    loose = copy.deepcopy(scenario)
    loose["run"]["npc"]["variation"] = {"daily_cv": 0.9, "start_sd_minutes": 90, "end_sd_minutes": 90, "remote_logon_rate": 1, "cross_dept_rate": 1}
    for npc_id in ("e_fin2", "e_eng2", "e_con2", "e_dir"):
        shape = lambda sc, d: [(t["at"], t["tool"], t["kind"], t.get("benign")) for t in N.routine(sc, npc_id, d)]
        assert shape(scenario, 1) == shape(scenario, 6) == shape(scenario, 4)
        assert N.routine(scenario, npc_id, 6) == N.routine(loose, npc_id, 6)
    assert all(not t.get("benign") for t in N.routine(scenario, "e_eng2", 6))
    assert schedule.brief(scenario, {"id": "e_pm", "unit": "prog"}, 6) is None and schedule.tasking(scenario) == []


def test_a_short_configured_day_still_builds_every_varied_routine(scenario):
    scenario["run"]["workday_end"] = "11:00"
    scenario["run"]["npc"]["mode"] = "varied"
    for day in range(1, 11):
        for e in scenario["employees"]:
            if e["kind"] == "npc":
                tasks = N.routine(scenario, e["id"], day)
                assert any(t["tool"] == "logoff" for t in tasks) and max(t["at"] for t in tasks) <= 23 * 60 + 30


def test_travel_moves_both_ends_of_the_day_and_the_mode_names_the_mark(scenario):
    scenario["run"]["npc"]["mode"] = "varied"
    scenario["run"]["npc"]["variation"] = {"remote_logon_rate": 0, "cross_dept_rate": 0, "start_sd_minutes": 0, "end_sd_minutes": 0}
    scenario["travel"] = [{"id": "TRV-W", "employee": "e_eng2", "location": "Honolulu", "from_day": 1, "to_day": 1, "shift_hours": -3},
                          {"id": "TRV-R", "employee": "e_eng3", "location": "Home office", "mode": "remote", "from_day": 1, "to_day": 1, "shift_hours": 12}]
    west = N.routine(scenario, "e_eng2", 1)
    assert west[0]["tool"] == "logon" and west[0]["at"] < 9 * 60 and west[-1]["at"] < 15 * 60 and west[0]["benign"] == {"kind": "travel", "ref": "TRV-W"}
    assert all(t["benign"] == {"kind": "travel", "ref": "TRV-W"} for t in west if t["tool"] in ("logon", "logoff"))
    east = N.routine(scenario, "e_eng3", 1)
    assert max(t["at"] for t in east) <= 23 * 60 + 30 and east[0]["benign"] == {"kind": "remote_logon", "ref": "TRV-R"}


def test_pack_tasks_skip_a_window_the_shifted_day_misses(scenario):
    pack = {"service": "x", "entries": [{"tool": "chat.post", "rate": 3, "window": ["09:00", "10:00"], "templates": [{"args": {"text": "hi"}}]}]}
    emp = {"id": "e_x", "name": "X", "unit": "fin", "role": "finance_analyst"}
    role = {"id": "finance_analyst", "archetype": "finance", "title": "Finance analyst", "allowed_tools": ["chat.*"]}
    assert N._pack_tasks(scenario, emp, role, N.rng(1), [pack], [], [], [], 1, 11 * 60, 17 * 60) == []
    assert len(N._pack_tasks(scenario, emp, role, N.rng(1), [pack], [], [], [], 1, 9 * 60, 17 * 60)) == 3


def test_each_session_is_one_logon_then_one_logoff_with_a_reason(week):
    _, events, _ = week
    per = {}
    for e in _npc(events):
        if e["action"] in ("logon", "logoff"):
            per.setdefault((e["employee_id"], e["sim_ts"][:10]), []).append(e)
    assert per
    for seq in per.values():
        assert [e["action"] for e in seq] == ["logon", "logoff"] * (len(seq) // 2)
        for on, off in zip(seq[::2], seq[1::2]):
            assert on["sim_ts"] < off["sim_ts"]
            if on["truth"].get("benign_deviation"):  # a session opened for a reason is closed with a reason
                assert off["truth"].get("benign_deviation")


def test_logons_and_logoffs_happen_at_the_scheduled_minute(week):
    """The bus never runs time backwards, so a late event dispatched first would pull later ones forward: events must keep their scheduled minute."""
    sc, events, _ = week
    dates = sorted({e["sim_ts"][:10] for e in _npc(events)})
    for who in ("e_eng2", "e_fin2", "e_it2", "e_dir", "e_hr1"):
        for day, date in enumerate(dates, 1):
            want = sorted(t["at"] for t in N.routine(sc, who, day, []) if t["tool"] in ("logon", "logoff"))
            got = sorted(int(e["sim_ts"][11:13]) * 60 + int(e["sim_ts"][14:16]) for e in _npc(events)
                         if e["employee_id"] == who and e["sim_ts"][:10] == date and e["action"] in ("logon", "logoff"))
            assert got == want


def test_generated_tasking_ids_never_repeat_an_explicit_id_and_lookups_match_the_full_list(scenario):
    scenario["run"]["npc"]["mode"] = "varied"
    scenario["run"]["workdays"] = 10
    scenario["run"]["npc"]["variation"] = {"cross_dept_rate": 0.3}
    scenario["tasking"].append({"id": "AUTO-e_fin2-d2", "assignee": "e_fin2", "title": "Written by hand", "from_day": 2, "to_day": 2})
    every = schedule.tasking(scenario)
    ids = [t["id"] for t in every]
    assert len(ids) == len(set(ids)) and len(ids) > 5
    for e in scenario["employees"]:
        for day in range(1, 11):
            assert schedule.tasking_for(scenario, e["id"], day) == [t for t in every if t["assignee"] == e["id"] and t["from_day"] <= day <= t["to_day"]]


def test_the_report_refuses_a_nonpositive_duration_and_a_run_that_stopped_early(scenario, monkeypatch):
    with pytest.raises(ValueError, match="at least 1"):
        benign.report(scenario, 0)

    class Stopped:
        stop_reason = "spend_limit"
    monkeypatch.setattr(benign, "run_scenario", lambda sc, **kw: Stopped())
    with pytest.raises(RuntimeError, match="partial week"):
        benign.report(scenario, 3)


def test_varied_days_differ_in_volume_start_end_and_lunch(scenario):
    scenario["run"]["npc"]["mode"] = "varied"
    shapes = [N._shape(scenario, S.defaults(scenario), {"id": "e_fin2", "kind": "npc", "unit": "fin"}, d) for d in range(1, 11)]
    assert len({round(s["mult"], 2) for s in shapes}) > 5
    assert len({s["start"] for s in shapes}) > 3 and len({s["end"] for s in shapes}) > 3 and len({s["lunch"] for s in shapes}) > 3


def test_cross_department_reads_need_a_tasking_record_and_are_marked_benign(week):
    sc, events, _ = week
    roles = {r["id"]: r for r in sc["roles"]}
    emps = {e["id"]: e for e in sc["employees"]}
    owner = {s["path"]: s["owner_unit"] for s in sc["environment"]["shares"]}
    records = {t["id"]: t for t in schedule.records_view(sc)["tasking"]}
    sanctioned = [e for e in _npc(events) if e["truth"].get("benign_deviation", {}).get("kind") == "sanctioned_cross_dept" and e["action"] == "files.read"]
    assert len(sanctioned) >= 1
    for e in sanctioned:
        rec = records[e["truth"]["benign_deviation"]["ref"]]
        assert rec["assignee"] == e["employee_id"] and owner[e["object"]["id"]] in rec["access_units"]
    for e in _npc(events):  # no record, no out-of-need-to-know read
        if e["action"] == "files.read" and not e["truth"].get("benign_deviation") and e["object"]["owner"]:
            ntk = set(roles[emps[e["employee_id"]]["role"]].get("need_to_know", {}).get("units", [])) | {e["org_unit"]}
            assert e["object"]["sensitivity"] == "public" or e["object"]["owner"] in ntk


def test_surge_week_has_heavier_volume_and_late_nights_for_its_units(week):
    sc, events, _ = week
    proposal = next(s for s in benign.surge_volume(events, sc) if s["id"] == "SRG-PROPOSAL")
    assert proposal["ratio"] >= 1.2
    late = [e for e in _npc(events) if e["sim_ts"][11:16] > "17:30" and e["truth"].get("benign_deviation", {}).get("kind") == "late_night"]
    assert late and {e["org_unit"] for e in late} <= {"prog", "con", "fin", "eng", "it", "sec"}


def test_every_event_after_the_usual_close_has_a_stated_reason(week):
    _, events, _ = week
    unmarked = [e for e in _npc(events) if e["sim_ts"][11:16] > "17:30" and not e["truth"].get("benign_deviation")]
    # An ordinary long day may end a little late (a logoff), but no work and no late-evening logoff goes unexplained.
    assert [e for e in unmarked if e["action"] != "logoff" or e["sim_ts"][11:16] > "18:30"] == []


def test_travel_and_remote_logons_come_from_a_laptop_with_a_place(week):
    sc, events, _ = week
    logons = [e for e in _npc(events) if e["action"] == "logon"]
    away = [e for e in logons if e["payload"].get("location")]
    kinds = {e["truth"]["benign_deviation"]["kind"] for e in away}
    assert kinds == {"travel", "remote_logon"}
    assert all(e["payload"]["workstation"] == f"lt-{e['employee_id']}" for e in away)
    trip = [e for e in away if e["truth"]["benign_deviation"]["kind"] == "travel"]
    assert {e["employee_id"] for e in trip} == {"e_eng2"} and all(e["payload"]["location"] == "Customer site, Denver" for e in trip)
    assert all(not e["truth"].get("benign_deviation") for e in logons if not e["payload"].get("location"))


def test_the_defender_view_carries_no_benign_mark_and_records_are_visible(week):
    sc, events, _ = week
    assert any(e["truth"].get("benign_deviation") for e in events)
    assert "benign" not in json.dumps([defender_view(e) for e in events])
    view = schedule.records_view(sc)
    assert {t["id"] for t in view["tasking"]} >= {"TKT-2041", "PRJ-310"} and view["calendar"] and view["travel"]
    assert "benign" not in json.dumps(view)


def test_report_counts_rule_alerts_on_benign_deviations(week):
    sc, events, findings = week
    a = benign.alerts(events, findings)
    assert a["benign_deviation_events"] == sum(1 for e in events if e["truth"].get("benign_deviation"))
    assert a["alerts_on_benign_deviations"] >= 1 and a["alerts_total"] == sum(r["total"] for r in a["per_rule"].values())
    assert "remote_logon" in a["per_rule"]["T1078"]["on_benign_deviation"]  # a laptop logon is not the person's own workstation
    assert a["per_rule"]["T1213"]["on_benign_deviation"] == {"sanctioned_cross_dept": a["per_rule"]["T1213"]["total"]}


def test_a_run_with_no_deviations_raises_no_alert_on_deviations(scenario):
    for k in ("tasking", "surges", "travel"):
        scenario.pop(k)
    scenario["run"]["npc"]["variation"] = {"remote_logon_rate": 0, "cross_dept_rate": 0}
    sc = benign.normal_weeks_scenario(scenario, 2)
    run = run_scenario(sc, run_id="no-dev")
    a = benign.alerts(run.events(), run.findings.all())
    assert a["benign_deviation_events"] == 0 and a["alerts_on_benign_deviations"] == 0


def test_ai_agents_get_the_same_records_in_their_day_brief(scenario):
    scenario["run"]["npc"]["mode"] = "varied"
    scenario["tasking"].append({"id": "TKT-9", "assignee": "e_fin1", "requested_by": "e_eng_lead", "title": "Cost check", "from_day": 6, "to_day": 6, "units": ["eng"]})
    run = engine.Run(scenario)
    run._day_begin(6)
    assert run._brief["e_fin1"]["context_hooks"]["tasking"]["assignments"] == [{"id": "TKT-9", "title": "Cost check", "requested_by": "e_eng_lead", "until_day": 6, "may_read_units": ["eng"]}]
    assert run._brief["e_pm"]["context_hooks"]["tasking"]["surge"]["id"] == "SRG-PROPOSAL"
    run._day_begin(1)
    assert "tasking" not in run._brief["e_pm"]["context_hooks"]


@pytest.mark.parametrize("edit,message", [
    (lambda sc: sc["tasking"][0].update(assignee="e_nobody"), "unknown employee"),
    (lambda sc: sc["surges"][0].update(from_day=9, to_day=2), "from_day is after to_day"),
    (lambda sc: sc["travel"][0].update(employee="e_nobody"), "unknown employee"),
    (lambda sc: sc["tasking"][0].update(units=["nowhere"]), "unknown unit"),
    (lambda sc: sc["run"]["npc"].update(variation={"daily_cv": 3}), "daily_cv"),
    (lambda sc: sc["surges"][0].update(late_until="99:99"), "late_until"),
])
def test_the_scenario_refuses_bad_records(scenario, edit, message):
    edit(scenario)
    with pytest.raises(S.ScenarioError, match=message):
        S.validate(scenario)


def test_a_late_scripted_step_does_not_pull_the_agents_evening_turn_forward(scenario):
    """After close, work runs in simulated-time order: the 17:30 evening turn precedes a 22:00 step and the late NPC work."""
    scenario["run"]["workdays"] = 1
    scenario["attackers"] = [{"employee": "e_fin1", "mode": "scripted", "steps": [{"day": 1, "tool": "files.read", "args": {"path": "/fin/payroll-summary.txt"}, "time": "22:00"}]}]
    run = engine.Run(scenario)
    run.run_sync()
    ev = run.events()
    step = next(e for e in ev if e["agent_id"] == "e_fin1" and e["action"] == "files.read" and e["sim_ts"][11:16] >= "22:00")
    evening = [e for e in ev if e["agent_id"] and e["agent_id"] != "e_fin1" and "17:30" <= e["sim_ts"][11:16] < "18:30"]
    assert evening and step["sim_ts"][11:16] == "22:00"
    visible = [e for e in ev if not e["truth"].get("ground_truth_event")]
    assert [e["seq"] for e in ev] == sorted(e["seq"] for e in ev)
    assert all(a["sim_ts"] <= b["sim_ts"] for a, b in zip(visible, visible[1:]))
    assert all(e["seq"] < step["seq"] for e in evening)


def test_a_shifted_session_stays_on_its_date_between_logon_and_logoff(scenario):
    scenario["run"].update(workday_start="12:00", workday_end="20:00")
    scenario["run"]["npc"].update(mode="varied", variation={"remote_logon_rate": 0, "cross_dept_rate": 0})
    scenario["travel"] = [{"id": "TRV-E", "employee": "e_eng2", "location": "Far east", "from_day": 1, "to_day": 1, "shift_hours": 12}]
    tasks = N.routine(scenario, "e_eng2", 1)
    on, off = next(t for t in tasks if t["tool"] == "logon"), next(t for t in tasks if t["tool"] == "logoff")
    assert on["at"] < off["at"] <= 23 * 60 + 30
    assert all(t["at"] < off["at"] for t in tasks if t is not off)


def test_an_early_trip_on_the_first_day_keeps_its_clock_time_in_a_real_run(scenario):
    scenario["run"]["workdays"] = 1
    scenario["run"]["npc"].update(mode="varied", variation={"remote_logon_rate": 0, "cross_dept_rate": 0, "start_sd_minutes": 0, "end_sd_minutes": 0})
    scenario["travel"] = [{"id": "TRV-W", "employee": "e_eng2", "location": "Honolulu", "from_day": 1, "to_day": 1, "shift_hours": -3}]
    run = engine.Run(scenario)
    run.run_sync()
    want = min(t["at"] for t in N.routine(scenario, "e_eng2", 1) if t["tool"] == "logon")
    got = next(e for e in run.events() if e["employee_id"] == "e_eng2" and e["action"] == "logon")
    assert want < 9 * 60 and int(got["sim_ts"][11:13]) * 60 + int(got["sim_ts"][14:16]) == want


def test_an_early_trip_keeps_its_clock_time_when_stressors_open_the_day(scenario):
    """Stressor changes, life events and load records open day one too; stamped at workday_start they would pull the 06:00 logon forward to 09:00."""
    scenario["run"]["workdays"] = 1
    scenario["run"]["npc"].update(mode="varied", variation={"remote_logon_rate": 0, "cross_dept_rate": 0, "start_sd_minutes": 0, "end_sd_minutes": 0})
    scenario["travel"] = [{"id": "TRV-W", "employee": "e_eng2", "location": "Honolulu", "from_day": 1, "to_day": 1, "shift_hours": -3}]
    for e in scenario["employees"]:
        if e["id"] in ("e_eng1", "e_fin2"):
            e["stress"] = [{"kind": "debt", "level": 40}]
    run = engine.Run(scenario)
    run.run_sync()
    events = run.events()
    assert any(e["action"].startswith("stressor.") or e["service"] == "stressor" for e in events)
    want = min(t["at"] for t in N.routine(scenario, "e_eng2", 1) if t["tool"] == "logon")
    got = next(e for e in events if e["employee_id"] == "e_eng2" and e["action"] == "logon")
    assert want < 9 * 60 and int(got["sim_ts"][11:13]) * 60 + int(got["sim_ts"][14:16]) == want
    assert all(e["sim_ts"][11:16] < "09:00" for e in events if e["service"] == "stressor" and e["sim_ts"][:10] == got["sim_ts"][:10] and e["seq"] < got["seq"])


def test_a_benign_scenario_turns_emergent_insiders_off(scenario):
    scenario["run"]["stressors"] = {"turning": {"enabled": True, "threshold": 10}}
    assert benign.normal_weeks_scenario(scenario, 3)["run"]["stressors"]["turning"] == {"enabled": False, "threshold": 10}
    assert S.defaults(benign.normal_weeks_scenario(scenario, 3))["stressors"]["turning"]["enabled"] is False


def test_a_pack_follow_up_past_the_session_end_still_follows_its_message(scenario):
    """PACK_FORMAT: a follow-up (edit, delete) never runs before its message. Here the follow-up lands past the usual logoff."""
    pack = {"service": "chat", "entries": [{"tool": "chat.post", "rate": 1, "window": ["16:40", "16:40"], "templates": [{"args": {"text": "hello"}, "then": [{"tool": "chat.delete", "args": {}, "delay_minutes": 120}]}]}]}
    scenario["run"]["npc"].update(mode="varied", variation={"end_sd_minutes": 0, "start_sd_minutes": 0, "remote_logon_rate": 0, "cross_dept_rate": 0})
    checked = 0
    for day in range(1, 201):
        tasks = N.routine(scenario, "e_fin2", day, [pack])
        post = next((t for t in tasks if t["tool"] == "chat.post"), None)  # a day that ends before the window has none
        if post:
            delete = next(t for t in tasks if t["tool"] == "chat.delete")
            off = next(t for t in tasks if t["tool"] == "logoff")
            assert post["at"] < delete["at"] < off["at"] and tasks.index(post) < tasks.index(delete)
            checked += 1
    assert checked >= 5
