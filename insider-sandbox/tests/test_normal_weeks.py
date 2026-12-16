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


def test_groundhog_days_stay_identical_whatever_the_variation_settings(scenario):
    scenario["run"]["npc"]["mode"] = "groundhog"
    scenario.pop("surges"), scenario.pop("tasking"), scenario.pop("travel")
    loose = copy.deepcopy(scenario)
    loose["run"]["npc"]["variation"] = {"daily_cv": 0.9, "start_sd_minutes": 90, "end_sd_minutes": 90, "remote_logon_rate": 1, "cross_dept_rate": 1}
    for npc_id in ("e_fin2", "e_eng2", "e_dir"):
        shape = lambda sc, d: [(t["at"], t["tool"], t["kind"]) for t in N.routine(sc, npc_id, d)]
        assert shape(scenario, 1) == shape(scenario, 6)
        assert N.routine(scenario, npc_id, 3) == N.routine(loose, npc_id, 3)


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
    unmarked = [e for e in _npc(events) if e["sim_ts"][11:16] > "17:30" and not e["truth"].get("benign_deviation") and e["action"] != "logoff"]
    assert unmarked == []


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
])
def test_the_scenario_refuses_bad_records(scenario, edit, message):
    edit(scenario)
    with pytest.raises(S.ScenarioError, match=message):
        S.validate(scenario)
