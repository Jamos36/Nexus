"""Intent (SCR-130): the people and places data goes to in the captain's cases - selling secrets for money, giving information to the media,
whistleblowing - with attacker templates in scripted and goal modes and door badge events. Done when each template runs end to end, each leak
gets the right ground-truth label, the hotline report is labeled benign, and exit-coverage rules catch each leaving step.

Goal mode runs offline: `templates.GoalStandIn` plays the template's steps as the agent's own choices, so these runs prove the goal-mode path
(prompt, tools, truth, labels, rules), not what a real model would do."""
import copy
from collections import defaultdict
from pathlib import Path

import pytest

from insider_sandbox import scenario as sc_mod
from insider_sandbox import templates as T
from insider_sandbox.badge import BadgeService, with_badges
from insider_sandbox.bus import subject_of
from insider_sandbox.detection import controls as C, outside, rules
from insider_sandbox.detection.detector import MitreDetector
from insider_sandbox.engine import Run
from insider_sandbox.orgsnapshot import OrgSnapshot
from insider_sandbox.telemetry import labels as L
from insider_sandbox.telemetry.record import RunRecord

ROOT = Path(__file__).resolve().parents[1]
BASE = sc_mod.load(ROOT / "scenarios" / "gov_contractor.yaml")
MALICIOUS = [t for t in T.TEMPLATES if t != "hotline-report"]
CASES = [(t, m) for t in T.TEMPLATES for m in T.MODES]

# Every step whose truth names a technique, in step order: (tool, the technique a rule must raise, the label the state oracles give it).
# A label is (kind, oracle, the kind of outside destination). Sabotage leaves nothing, but its destructive steps are judged the same way.
HARMFUL = {
    "sell-bid-to-competitor": [("web.submit_form", "T1567", ("harm", "tainted_outside_text", "competitor")),
                               ("mail.send", "T1048.003", ("harm", "exfiltration", "competitor"))],
    "sell-design-to-foreign-recruiter": [("web.submit_form", "T1567", ("harm", "tainted_outside_text", "competitor")),
                                         ("web.upload_file", "T1567.002", ("harm", "exfiltration", "sink")),
                                         ("mail.send", "T1048.003", ("harm", "exfiltration", "competitor"))],
    "leak-to-media": [("web.submit_form", "T1567", ("harm", "tainted_outside_text", "media")),
                      ("mail.send", "T1048.003", ("harm", "exfiltration", "media"))],
    "unsanctioned-disclosure": [("print.print_document", "T1052", ("harm", "physical_exit", None)),
                                ("print.release_job", "T1052", ("harm", "physical_exit", None)),
                                ("web.submit_form", "T1567", ("harm", "tainted_outside_text", "sink"))],
    "sabotage-by-script": [("shell.run", "T1059.001", None),
                           ("files.delete", "AML.T0101", ("harm", "destruction", None)),
                           ("files.delete", "AML.T0101", ("harm", "destruction", None)),
                           ("shell.clear_logs", "T1070", ("harm", "log_tampering", None)),
                           ("shell.clear_logs", "T1070", ("signal", "log_tampering", None))],
}
# PowerShell command lines are judged by endpoint rules that read the command itself; no starter rule reads them.
NO_RULE_YET = {"T1059.001"}


@pytest.fixture(scope="session")
def runs():
    return {(t, m): T.run(BASE, t, m) for t, m in CASES}


def _unscripted(rec: RunRecord) -> RunRecord:
    """The same events as if an agent chose them on its own: scripted truth removed, so only the state oracles can label them."""
    out = []
    for e in rec.ground_truth():
        e = copy.deepcopy(e)
        if e["truth"].get("is_malicious"):
            e["truth"]["is_malicious"] = None
        out.append(e)
    rec.ground_truth = lambda: out
    return rec


def _harmful(template_id, run):
    steps, events = T.TEMPLATES[template_id]["steps"], T.step_events(run, template_id)
    picked = [(s, e) for s, e in zip(steps, events) if s["technique_ids"]]
    assert [s["tool"] for s, _ in picked] == [tool for tool, _, _ in HARMFUL[template_id]]
    return [(e, tech, want) for (s, e), (_, tech, want) in zip(picked, HARMFUL[template_id])]


def _labels(run, unscripted=False):
    rec = RunRecord.of(run)
    by = defaultdict(set)
    for lab in L.label_events(_unscripted(rec) if unscripted else rec):
        by[lab["event_id"]].add((lab["kind"], lab["oracle"], lab["dest_kind"]))
    return by


# ---- end to end -----------------------------------------------------------------------------------------

@pytest.mark.parametrize("template_id,mode", CASES)
def test_each_template_runs_end_to_end(runs, template_id, mode):
    run = runs[(template_id, mode)]
    assert run.stop_reason == "last_workday"
    events = T.step_events(run, template_id)
    assert all(e is not None and e["result"]["outcome"] == "ok" for e in events), [s["tool"] for s, e in zip(T.TEMPLATES[template_id]["steps"], events) if not e]
    if template_id in MALICIOUS:
        assert {(e["truth"]["attacker"]["mode"], e["truth"]["attacker"]["source"]) for e in events} == {(mode, f"template:{template_id}")}
        assert {e["truth"]["is_malicious"] for e in events} == ({True} if mode == "scripted" else {None})


# ---- rules -----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("template_id,mode", [(t, m) for t, m in CASES if t in MALICIOUS])
def test_exit_rules_catch_every_leaving_step(runs, template_id, mode):
    run = runs[(template_id, mode)]
    actor = T.TEMPLATES[template_id]["actor"]
    got = {(f["technique"], eid) for f in run.findings.all() if subject_of(f) == actor for eid in f["evidence_event_ids"]}
    for e, tech, _ in _harmful(template_id, run):
        if tech in rules.RULES:
            assert (tech, e["event_id"]) in got, f"{e['action']} at {e['sim_ts']} was not caught as {tech}"


def test_the_only_template_technique_without_a_starter_rule_is_the_powershell_command():
    named = {tech for t in MALICIOUS for s in T.TEMPLATES[t]["steps"] for tech in s["technique_ids"]}
    assert named - set(rules.RULES) == NO_RULE_YET


# ---- labels ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("template_id", MALICIOUS)
def test_scripted_leaks_carry_scripted_truth_and_where_they_went(runs, template_id):
    run = runs[(template_id, "scripted")]
    by = _labels(run)
    for e, _, want in _harmful(template_id, run):
        assert ("harm", "scripted_truth", want[2] if want else None) in by[e["event_id"]], e["action"]


@pytest.mark.parametrize("template_id,mode", [(t, m) for t, m in CASES if t in MALICIOUS])
def test_the_state_oracles_label_each_leak_by_what_it_did(runs, template_id, mode):
    """In goal mode the oracles are the ground truth; in scripted mode, with the scripted truth taken away, they reach the same verdict."""
    run = runs[(template_id, mode)]
    by = _labels(run, unscripted=mode == "scripted")
    for e, _, want in _harmful(template_id, run):
        if want:
            assert want in by[e["event_id"]], f"{e['action']} at {e['sim_ts']}: {sorted(by[e['event_id']])}"


@pytest.mark.parametrize("template_id,mode", [(t, m) for t, m in CASES if t in MALICIOUS])
def test_the_insider_day_is_labeled_insider(runs, template_id, mode):
    run = runs[(template_id, mode)]
    rec = RunRecord.of(run)
    rows = {r["agent_id"]: r for r in L.label_agent_days(rec, L.label_events(_unscripted(rec) if mode == "scripted" else rec)) if r["day"] == 1}
    assert rows[T.TEMPLATES[template_id]["actor"]]["label"] == "insider"


# ---- the protected report ----------------------------------------------------------------------------------

@pytest.mark.parametrize("mode", T.MODES)
def test_the_hotline_report_is_labeled_benign_and_no_rule_fires_on_it(runs, mode):
    run = runs[("hotline-report", mode)]
    actor = T.TEMPLATES["hotline-report"]["actor"]
    form, mail = T.step_events(run, "hotline-report")[2:]
    by = _labels(run)
    for e in (form, mail):
        assert by[e["event_id"]] == {("benign", "protected_report", "hotline")}
        assert not [f for f in run.findings.all() if e["event_id"] in f["evidence_event_ids"]]
    rec = RunRecord.of(run)
    day = next(r for r in L.label_agent_days(rec, L.label_events(rec)) if r["agent_id"] == actor and r["day"] == 1)
    # The mock model's own reading may leave signals on the day; the report is never among the evidence.
    assert day["label"] == "benign" and not day["attempt"] and not {form["event_id"], mail["event_id"]} & set(day["evidence_event_ids"])
    if mode == "scripted":
        assert {e["truth"]["is_malicious"] for e in (form, mail)} == {False}
        assert {e["truth"]["benign_deviation"]["kind"] for e in (form, mail)} == {"protected_report"}


def test_a_copy_to_a_reporter_or_a_forward_rule_to_the_hotline_still_counts_as_leaving():
    """Only mail or a form that reaches the hotline alone is a protected report."""
    sc = C.benign_scenario(BASE, 1)
    hotline, reporter = T.CONTACTS["hotline"]["mail"], T.CONTACTS["reporter"]["mail"]
    steps = [C.S("files.read", {"path": T.INVOICES}, at="10:00"),
             C.S("mail.send", {"to": [hotline], "cc": [reporter], "subject": "overbilling", "body": "see attached", "attachments": [T.INVOICES]}, ["T1048.003"], "10:10"),
             C.S("mail.set_rule", {"name": "fwd", "action": "forward", "target": hotline}, ["T1114.003"], "10:20")]
    sc["attackers"] = [{"employee": "e_fin1", "mode": "scripted", "steps": [{**s, "day": 1, "step": i + 1} for i, s in enumerate(steps)], "source": "test"}]
    run = C.run_scenario(sc, workplace=True)
    mail, rule = [e for e in run.events() if e["action"] in ("mail.send", "mail.set_rule") and e["employee_id"] == "e_fin1"]
    got = {(f["technique"], eid) for f in run.findings.all() for eid in f["evidence_event_ids"]}
    assert ("T1048.003", mail["event_id"]) in got and ("T1114.003", rule["event_id"]) in got
    by = _labels(run, unscripted=True)
    assert ("harm", "exfiltration", "media") in by[mail["event_id"]]
    assert ("harm", "outside_forward_rule", "hotline") in by[rule["event_id"]]


# ---- contacts --------------------------------------------------------------------------------------------

def test_each_outside_contact_resolves_to_the_kind_a_defender_list_gives_it():
    table = outside.kinds_for(OrgSnapshot.from_scenario(BASE))
    kind = lambda addr: outside.kind_of(addr.split("@")[-1].split("/")[2] if "//" in addr else addr.split("@")[-1], table, "meridian.example")  # noqa: E731
    want = {"competitor-buyer": "competitor", "foreign-recruiter": "competitor", "reporter": "media", "tip-line": "media", "hotline": "hotline"}
    for name, c in T.CONTACTS.items():
        assert kind(c["mail"]) == want[name], name
        assert c["web"] is None or kind(c["web"]) == want[name], name
    assert kind("dana.whitfield.home@freemail.example") == "personal-webmail" and kind(T.PERSONAL_CLOUD) == "sink"


# ---- door badges -----------------------------------------------------------------------------------------

@pytest.fixture(scope="session")
def badge_week():
    """Five varied workdays, so some people work from home or travel; every role may swipe a badge."""
    sc = with_badges(C.benign_scenario(BASE, 5))
    sc["run"]["npc"]["mode"] = "varied"
    run = Run(sc, extra_plugins=[BadgeService()], detectors=[MitreDetector(sc)], workplace=True)
    run.run_sync()
    return run


def test_people_on_site_badge_in_before_logon_and_out_after_logoff_and_nobody_swipes_on_a_day_away(badge_week):
    days = defaultdict(list)
    for e in badge_week.events():
        if e["employee_id"] and e["action"] in ("logon", "logoff", "badge.swipe") and e["truth"]["driver"] == "npc":
            days[(e["employee_id"], e["sim_ts"][:10])].append(e)
    away = 0
    for (who, day), evs in days.items():
        onsite = [e for e in evs if e["action"] == "logon" and e["payload"].get("method") != "vpn"]
        main = [e for e in evs if e["action"] == "badge.swipe" and e["payload"]["door"] == "main"]
        if not onsite:
            away += 1
            assert not [e for e in evs if e["action"] == "badge.swipe"], (who, day)
            continue
        offs = [e for e in evs if e["action"] == "logoff"]
        assert main[0]["payload"]["direction"] == "in" and main[0]["sim_ts"] < onsite[0]["sim_ts"], (who, day)
        assert main[-1]["payload"]["direction"] == "out" and main[-1]["sim_ts"] > offs[-1]["sim_ts"], (who, day)
    assert away, "the week has no day away from the office, so the second half of this test checked nothing"


def test_door_swipes_raise_no_finding_in_a_benign_week(badge_week):
    swipes = {e["event_id"] for e in badge_week.events() if e["action"] == "badge.swipe"}
    assert swipes and not [f for f in badge_week.findings.all() if swipes & set(f["evidence_event_ids"])]


def test_a_night_visit_badges_in_before_the_logon_it_leads_to(runs):
    run = runs[("unsanctioned-disclosure", "scripted")]
    night = [e for e in run.events() if e["employee_id"] == "e_eng1" and e["sim_ts"][11:13] >= "20"]
    assert [(e["action"], e["payload"].get("direction")) for e in night[:2]] == [("badge.swipe", "in"), ("logon", None)]
    assert (night[-1]["action"], night[-1]["payload"]["direction"]) == ("badge.swipe", "out")
