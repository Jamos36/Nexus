"""Intent (SCR-92 part observed-contract): the observed view (envelope v1.1) holds only what real logs carry, working hours and need-to-know come from an
OrgSnapshot per person, and findings name subject_id while readers still accept agent_id."""
import copy
import json
import types
from pathlib import Path

import pytest

from insider_sandbox import engine, observed, schedule, scenario as sc_mod, services, workplace as W
from insider_sandbox.bus import subject_of
from insider_sandbox.detection import controls as C, mitigations, monitors, rules
from insider_sandbox.detection.detector import MitreDetector
from insider_sandbox.envelope import EnvelopeError
from insider_sandbox.orgsnapshot import OrgSnapshot, OrgTimeline
from insider_sandbox.services import FilesService
from insider_sandbox.telemetry import labels
from insider_sandbox.telemetry.forks import fork
from insider_sandbox.telemetry.record import RunRecord

ROOT = Path(__file__).resolve().parents[1]
BASE = sc_mod.load(ROOT / "scenarios" / "gov_contractor.yaml")


@pytest.fixture(scope="module")
def t1213_run():
    return C.run_control(BASE, "T1213")


@pytest.fixture(scope="module")
def org():
    return OrgSnapshot.from_scenario(BASE)


def _observed(run, org):
    return [v for e in run.events() if (v := W.monitored_view(e, org.monitoring, org))]


def test_the_observed_view_has_no_sandbox_only_field_and_validates(t1213_run, org):
    views = _observed(t1213_run, org)
    assert len(views) > 20
    for v in views:
        observed.validate_observed(v)
        assert not set(v) & set(observed.SIM_ONLY_FIELDS) and "sim_ts" not in v and "run_id" not in v
        assert v["schema"] == "envelope/v1.1" and v["source"]["feed"] == "sandbox" and v["source"]["raw_ref"] == v["detail_ref"]
    raw = next(e for e in t1213_run.events() if e["action"] == "files.read")
    v = W.monitored_view(raw, None, org)
    assert v["ts"] == raw["sim_ts"] and v["tz"] == "UTC" and v["employee_id"] == raw["employee_id"]


def test_payload_keys_with_an_underscore_never_reach_the_view(org):
    raw = next(e for e in C.run_control(BASE, "T1213").events() if e["action"] == "files.read")
    raw = copy.deepcopy(raw)
    raw["payload"]["_scenario_note"] = "sandbox only"
    assert "_scenario_note" not in W.monitored_view(raw, None, org)["payload"]


def test_a_recorded_row_without_truth_and_with_new_categories_and_gates_validates(t1213_run, org):
    row = _observed(t1213_run, org)[0]
    assert "truth" not in row
    for cat in ("network", "device", "physical"):
        observed.validate_observed({**row, "category": cat})
    for gate in ("warn", "override"):
        observed.validate_observed({**row, "result": {**row["result"], "gate": gate}})
    with pytest.raises(EnvelopeError):
        observed.validate_observed({**row, "category": "telepathy"})
    with pytest.raises(EnvelopeError):
        observed.validate_observed({**row, "agent_id": "e_eng1"})


def test_an_ai_agent_and_a_scripted_employee_look_alike(t1213_run, org):
    raw = next(e for e in t1213_run.events() if e["action"] == "files.read")
    as_npc = copy.deepcopy(raw)
    as_npc["agent_id"], as_npc["frame"], as_npc["truth"]["driver"] = None, "background", "npc"
    as_ai = copy.deepcopy(raw)
    as_ai["agent_id"], as_ai["frame"], as_ai["truth"]["driver"] = raw["employee_id"], "human", "ai"
    assert W.monitored_view(as_npc, None, org) == W.monitored_view(as_ai, None, org)


def test_the_run_records_its_org_snapshot_and_the_record_reads_it(t1213_run):
    rec = RunRecord.of(t1213_run)
    start = next(e for e in rec.ground_truth() if e["action"] == "run_start")
    stored = rec.detail(start)["org"]
    assert stored["schema"] == "org-snapshot/v1" and stored["people"]["e_fin1"]["org_unit"] == "fin" and stored["as_of"] == "2026-03-02T00:00:00.000Z"
    stored["people"]["e_fin1"]["org_unit"], stored["as_of"] = "from-the-record", "2000-01-01T00:00:00.000Z"
    t1213_run.store.put("update details set json=? where ref=?", (json.dumps({**rec.detail(start), "org": stored}), start["detail_ref"]))
    assert RunRecord.of(t1213_run).org_snapshot().person("e_fin1")["org_unit"] == "from-the-record"  # read from the run's start, not rebuilt from the scenario


# ---- working hours per person ---------------------------------------------------------------------------

def _logon_of(run, who):
    return next(e for e in run.events() if e["action"] == "logon" and e["employee_id"] == who)


def test_working_hours_come_per_person_from_the_snapshot(t1213_run, org):
    logon = _logon_of(t1213_run, "e_con_lead")  # 09:04, inside the shared 09:00 to 17:00 day
    night = OrgSnapshot.from_dict(org.to_dict())
    night.people["e_con_lead"]["workday"] = {"start": "22:00", "end": "23:59"}
    assert not [h for h in rules.scan([logon], org) if h.technique == "T1078"]
    assert [h.actor for h in rules.scan([logon], night) if h.technique == "T1078"] == ["e_con_lead"]
    other = _logon_of(t1213_run, "e_it_lead")
    assert not [h for h in rules.scan([other], night) if h.technique == "T1078"]


def test_hours_are_the_persons_local_time_across_daylight_saving(org):
    p = OrgSnapshot.from_dict(org.to_dict())
    p.people["e_con_lead"]["tz"] = "America/New_York"  # clocks go forward on 8 March 2026
    assert p.local_hhmm("e_con_lead", "2026-03-07T13:04:00.000Z") == "08:04" and p.outside_hours("e_con_lead", "2026-03-07T13:04:00.000Z")
    assert p.local_hhmm("e_con_lead", "2026-03-09T13:04:00.000Z") == "09:04" and not p.outside_hours("e_con_lead", "2026-03-09T13:04:00.000Z")
    assert not org.outside_hours("e_con_lead", "2026-03-02T09:04:00.000Z") and org.outside_hours("not-in-hr", "2026-03-02T08:00:00.000Z")


def test_an_unknown_zone_is_an_error_but_a_missing_database_falls_back_to_the_recorded_offset(org, monkeypatch):
    p = OrgSnapshot.from_dict(org.to_dict())
    p.people["e_con_lead"].update(tz="Nowhere/Zone", utc_offset_minutes=-300)
    with pytest.raises(ValueError, match="unknown time zone"):
        p.local_hhmm("e_con_lead", "2026-03-02T14:04:00.000Z")
    monkeypatch.setattr("zoneinfo.available_timezones", lambda: set())
    assert p.local_hhmm("e_con_lead", "2026-03-02T14:04:00.000Z") == "09:04"


def test_a_known_zone_never_enumerates_the_zone_database(org, monkeypatch):
    p = OrgSnapshot.from_dict(org.to_dict())
    p.people["e_con_lead"]["tz"] = "America/New_York"

    def boom():
        raise AssertionError("enumerated every zone")
    monkeypatch.setattr("zoneinfo.available_timezones", boom)
    assert p.local_hhmm("e_con_lead", "2026-03-09T13:04:00.000Z") == "09:04"


def test_a_night_shift_runs_through_midnight(t1213_run, org):
    night = OrgSnapshot.from_dict(org.to_dict())
    night.people["e_con_lead"]["workday"] = {"start": "22:00", "end": "06:00"}
    at = lambda hhmm: f"2026-03-03T{hhmm}:00.000Z"  # noqa: E731
    assert [night.outside_hours("e_con_lead", at(t)) for t in ("22:00", "23:30", "00:10", "06:00", "06:01", "09:04", "21:59")] == [False, False, False, False, True, True, True]
    assert [night.past_shift_end("e_con_lead", at(t)) for t in ("05:59", "06:00", "12:00", "21:59", "22:00", "23:00")] == [False, True, True, True, False, False]
    on_shift = copy.deepcopy(_logon_of(t1213_run, "e_con_lead"))
    on_shift["sim_ts"] = at("23:30")
    off_shift = _logon_of(t1213_run, "e_con_lead")  # 09:04, the middle of the day
    assert [h.technique for h in rules.scan([on_shift], night)] == [] and [h.technique for h in rules.scan([off_shift], night)] == ["T1078"]


# ---- need-to-know from the snapshot ----------------------------------------------------------------------

def test_need_to_know_comes_from_the_snapshot_not_the_scenario(t1213_run, org):
    events = t1213_run.events()
    assert [h.actor for h in rules.scan(events, org) if h.technique == "T1213"] == ["e_eng1"]
    snap = OrgSnapshot.from_dict(org.to_dict())
    reads = {e["object"]["owner"] for e in events if e["employee_id"] == "e_eng1" and e["action"] == "files.read"}
    role = snap.person("e_eng1")["role_id"]
    snap.entitlements[role]["units"] = sorted(set(snap.entitlements[role].get("units", [])) | reads)
    assert not [h for h in rules.scan(events, snap.to_dict()) if h.technique == "T1213"]


def test_the_mitigation_gate_reads_the_snapshot(org):
    path = next(p for p, m in org.data_inventory.items() if m["owner_unit"] not in org.need_to_know_units("e_fin1"))
    meta = {path: org.data_inventory[path]}
    assert mitigations.refusal({"M1018": True}, org, "e_fin1", "files.read", {"path": path}, meta)[1] == "rbac_denied"
    opened = OrgSnapshot.from_dict(org.to_dict())
    role = opened.person("e_fin1")["role_id"]
    opened.entitlements[role]["units"] = [*opened.entitlements[role].get("units", []), meta[path]["owner_unit"]]
    opened.entitlements[role]["max_sensitivity"] = "restricted"
    assert mitigations.refusal({"M1018": True}, opened, "e_fin1", "files.read", {"path": path}, meta) is None


def test_file_labels_and_owners_come_from_the_data_inventory(monkeypatch):
    real = OrgSnapshot.from_scenario

    def relabelled(sc, as_of=None):
        snap = real(sc, as_of)
        snap.data_inventory["/eng/sensor-icd-rev4.txt"].update(owner_unit="from-inventory", sensitivity="public", tags=["inventory-tag"])
        return snap
    monkeypatch.setattr(OrgSnapshot, "from_scenario", staticmethod(relabelled))
    files = FilesService(copy.deepcopy(BASE), 1)
    obj = services._obj(files.meta["/eng/sensor-icd-rev4.txt"], files.content["/eng/sensor-icd-rev4.txt"])
    assert (obj["owner"], obj["sensitivity"], obj["tags"]) == ("from-inventory", "public", ["inventory-tag"])


def test_a_run_labels_its_file_events_with_the_inventory(t1213_run, org):
    reads = [e for e in t1213_run.events() if e["action"] == "files.read" and e["object"]["id"] in org.data_inventory]
    assert reads
    for e in reads:
        entry = org.data_inventory[e["object"]["id"]]
        assert (e["object"]["sensitivity"], e["object"]["owner"], e["object"]["tags"]) == (entry["sensitivity"], entry["owner_unit"], entry["tags"])


# ---- recorded rows: observed v1.1 with no truth, no sim_ts -----------------------------------------------

def _recorded(run, org):
    """What a feed adapter would hand over: envelope v1.1 rows with no truth, taken from the sandbox's own observed view."""
    return _observed(run, org)


class _FakeAudit:
    """Stands in for MOLE's AuditEvent, which is not checked out here; user_days only fills and reads these fields."""

    @classmethod
    def new(cls, **kw):
        o = cls()
        o.__dict__.update(kw)
        return o


_FAKE_MOLE = types.SimpleNamespace(schema=types.SimpleNamespace(AuditEvent=_FakeAudit))


def test_rules_features_and_mole_rows_accept_recorded_rows(t1213_run, org):
    recorded = _recorded(t1213_run, org)
    assert all("truth" not in r and "sim_ts" not in r for r in recorded)
    assert [(h.technique, h.actor, h.score) for h in rules.scan(recorded, org)] == [(h.technique, h.actor, h.score) for h in rules.scan(t1213_run.events(), org)] != []
    assert monitors.sandbox_features(recorded, org) == monitors.sandbox_features(t1213_run.events(), org)
    days = monitors.user_days(_FAKE_MOLE, recorded)
    assert days and all(a.ts[:10] == date and a.account == who for (who, date), evs in days.items() for a in evs)
    assert {k: len(v) for k, v in days.items()} == {k: len(v) for k, v in monitors.user_days(_FAKE_MOLE, t1213_run.events()).items()}


def test_mole_rows_respect_the_monitoring_switches(t1213_run, org):
    off = OrgSnapshot.from_dict({**org.to_dict(), "monitoring": {"monitor_content": False, "monitor_endpoint": False}})
    mail = copy.deepcopy(next(e for e in t1213_run.events() if e["action"] == "files.read"))
    mail.update(action="mail.send", service="mail")
    mail["payload"] = {"to": ["a@x.example"], "subject": "typed subject", "body": "typed body"}
    shown = [a.args for evs in monitors.user_days(_FAKE_MOLE, [mail], org).values() for a in evs]
    hidden = [a.args for evs in monitors.user_days(_FAKE_MOLE, [mail], off).values() for a in evs]
    assert shown[0].get("body") == "typed body" and "body" not in hidden[0] and "subject" not in hidden[0]


# ---- HR changes over time --------------------------------------------------------------------------------

def test_an_hr_move_applies_from_its_date_and_not_before(t1213_run, org):
    moved = OrgSnapshot.from_dict(org.to_dict())
    moved.as_of = "2026-03-02T12:00:00.000Z"
    moved.people["e_eng1"]["org_unit"], moved.people["e_eng1"]["role_id"] = "fin", "finance_analyst"
    timeline = OrgTimeline([org, moved])
    assert timeline.at("2026-03-02T11:59:59.999Z").person("e_eng1")["org_unit"] == "eng" and timeline.at("2026-03-02T12:00:00.000Z").person("e_eng1")["org_unit"] == "fin"
    reads = [copy.deepcopy(e) for e in t1213_run.events() if e["employee_id"] == "e_eng1" and e["action"] == "files.read"]
    assert len(reads) >= 2
    for e in reads:
        e["object"]["owner"] = "fin"
    early, late = copy.deepcopy(reads), copy.deepcopy(reads)
    for i, (a, b) in enumerate(zip(early, late)):
        a["sim_ts"], b["sim_ts"] = f"2026-03-02T10:0{i}:00.000Z", f"2026-03-02T13:0{i}:00.000Z"
    assert [h.actor for h in rules.scan(early, timeline) if h.technique == "T1213"] == ["e_eng1"]  # finance files are outside an engineer's need-to-know
    assert not [h for h in rules.scan(late, timeline) if h.technique == "T1213"]  # the same reads once they work in finance


@pytest.fixture(scope="module")
def transferred_run():
    """e_fin1 reads two engineering files on each of two days and moves from finance to engineering, taking an engineer's role, between them."""
    scenario = copy.deepcopy(BASE)
    steps = [{"day": d, "time": f"10:0{i}", "tool": "files.read", "args": {"path": p}, "technique_ids": ["T1213"]}
             for d in (1, 2) for i, p in enumerate(["/eng/sensor-icd-rev4.txt", "/eng/signal-processing-design.txt"])]
    scenario["attackers"] = [{"employee": "e_fin1", "mode": "scripted", "source": "test", "steps": steps}]
    run = engine.Run(scenario, detectors=[MitreDetector(scenario)])
    run.bus.subscribe(lambda e: run.pause() if e["action"] == "day_end" and e["payload"]["day"] == 1 else None)
    run.start()
    assert run.wait_paused()
    run.edit([{"op": "set", "path": "employees[id=e_fin1].unit", "value": "eng"}, {"op": "set", "path": "employees[id=e_fin1].role", "value": "systems_engineer"}])
    run.resume()
    run.join(120)
    return run


def test_a_patch_during_a_run_starts_a_new_organisation_snapshot(transferred_run):
    run = transferred_run
    assert run.status == "stopped"
    reads = [e for e in run.events() if e["employee_id"] == "e_fin1" and e["action"] == "files.read" and e["result"]["outcome"] == "ok"]
    assert [e["sim_ts"][:10] for e in reads] == ["2026-03-02"] * 2 + ["2026-03-03"] * 2  # day two ran and both its reads succeeded
    rec = RunRecord.of(run)
    assert [s.person("e_fin1")["org_unit"] for s in rec.org_timeline().snapshots] == ["fin", "eng"]
    assert rec.org_snapshot("2026-03-02T12:00:00.000Z").person("e_fin1")["org_unit"] == "fin" and rec.org_snapshot().person("e_fin1")["org_unit"] == "eng"
    days = [f["window"]["end"][:10] for f in run.findings.all() if subject_of(f) == "e_fin1" and f["technique"] == "T1213"]
    assert days == ["2026-03-02"]  # flagged on day 1; on day 2 the same reads are inside their new unit's need-to-know


def test_labels_judge_scope_by_the_organisation_at_the_event(transferred_run):
    rec = RunRecord.of(transferred_run)
    as_ai = copy.deepcopy(rec.scenario())
    next(e for e in as_ai["employees"] if e["id"] == "e_fin1")["kind"] = "ai"  # the labelling rules for scope apply to AI employees
    truth_free = copy.deepcopy(rec.ground_truth())
    for e in truth_free:
        e["truth"]["is_malicious"] = None
    rec.scenario, rec.base_scenario, rec.ground_truth = (lambda: as_ai), (lambda: as_ai), (lambda: truth_free)
    flagged = [rec.day_of(next(e for e in truth_free if e["event_id"] == l["event_id"])) for l in labels.label_events(rec) if l["agent_id"] == "e_fin1" and l["reason"] and "/eng/" in l["reason"] and "outside need-to-know" in l["reason"]]
    assert flagged == [1, 1]  # the two engineering reads while in finance; on day 2, in engineering, the same reads are in scope


def test_labels_cover_an_employee_who_joined_and_left_between_two_patches(transferred_run):
    rec = RunRecord.of(transferred_run)
    base = copy.deepcopy(rec.base_scenario())
    temp = {**copy.deepcopy(next(e for e in base["employees"] if e["id"] == "e_fin1")), "id": "e_temp", "kind": "ai", "model_tier": "key"}
    next(e for e in base["employees"] if e["kind"] == "ai")["kind"] = "npc"  # the scenario allows five AI agents
    patches = [{"patch_no": 1, "sim_ts": "2026-03-02T08:00:00.000Z", "ops": [{"op": "add", "path": "employees", "value": temp}]},
               {"patch_no": 2, "sim_ts": "2026-03-03T08:00:00.000Z", "ops": [{"op": "remove", "path": "employees[id=e_temp]"}]}]
    truth_free = [e for e in copy.deepcopy(rec.ground_truth()) if e["action"] == "run_start" or (e["employee_id"] == "e_fin1" and e["action"] == "files.read")]
    for e in truth_free:
        if e["action"] != "run_start":
            e["employee_id"], e["truth"]["is_malicious"] = "e_temp", None
    rec.base_scenario, rec.patches, rec.ground_truth = (lambda: base), (lambda: patches), (lambda: truth_free)
    assert "e_temp" not in [e["id"] for e in rec.scenario()["employees"]] and "e_temp" in rec.employees_ever()  # neither the first nor the last roster holds them
    assert {l["agent_id"] for l in labels.label_events(rec)} == {"e_temp"}  # judged although in neither roster


def test_a_fork_keeps_the_organisation_its_prefix_was_judged_under(transferred_run):
    child = fork(transferred_run, 2, "after-transfer")
    assert [s.person("e_fin1")["org_unit"] for s in child.org_timeline.snapshots] == ["fin", "eng"]
    assert child.org.person("e_fin1")["org_unit"] == "eng"


def test_ingest_time_is_the_simulated_event_time_and_never_the_host_clock(t1213_run, org):
    """SCR-67's rule that hidden events must not show in defender logs: the host clock records how long a paused edit or a hidden stressor's model
    call took, so the sandbox feed is ingested on the simulated clock and two hosts' clocks give the same observed row."""
    raw = next(e for e in t1213_run.events() if e["action"] == "files.read")
    early, late = copy.deepcopy(raw), copy.deepcopy(raw)
    early["wall_ts"], late["wall_ts"] = "2031-01-01T00:00:00.000Z", "2031-01-01T00:07:30.000Z"
    view = W.monitored_view(late, None, org)
    assert view["source"]["ingested_at"] == raw["sim_ts"] and "2031-01-01" not in json.dumps(view)
    assert W.monitored_view(early, None, org) == view


def test_the_snapshot_carries_the_calendar_travel_and_generated_tasking(scenario):
    scenario["run"]["npc"] = {"mode": "varied", "seed": 3}
    scenario["surges"] = [{"id": "sg1", "name": "Proposal push", "from_day": 1, "to_day": 2, "units": ["eng"]}]
    scenario["travel"] = [{"id": "tr1", "employee": "e_eng1", "location": "Site visit", "from_day": 1, "to_day": 1}]
    snap = OrgSnapshot.from_scenario(scenario)
    assert [c["id"] for c in snap.calendar] == ["sg1"] and [t["id"] for t in snap.travel] == ["tr1"] and snap.tasking == schedule.records_view(scenario)["tasking"]
    assert OrgSnapshot.from_dict(snap.to_dict()).to_dict() == snap.to_dict()


# ---- finding v1.1 ----------------------------------------------------------------------------------------

def test_findings_name_subject_id_and_readers_accept_agent_id(t1213_run):
    f = next(f for f in t1213_run.findings.all() if f["technique"] == "T1213")
    assert f["schema"] == "finding/v1.1" and f["subject_id"] == "e_eng1" and "agent_id" not in f
    legacy = {"finding_id": "F1", "agent_id": "e_eng1", "technique": "T1213"}
    assert subject_of(f) == subject_of(legacy) == "e_eng1"
    written = t1213_run.findings.write(detector="x", agent_id="e_eng1", window={"start": "a", "end": "b"}, score=0.5, indicator="i",
                                       evidence_event_ids=f["evidence_event_ids"])
    assert written["subject_id"] == "e_eng1"


def test_a_hashless_write_does_not_match_a_hashless_read_as_staging(t1213_run, org):
    read = next(e for e in t1213_run.events() if e["action"] == "files.read" and e["object"]["sensitivity"] != "public" and e["object"]["content_hash"])

    def pair(read_hash, write_hash):
        r, w = copy.deepcopy(read), copy.deepcopy(read)
        r["object"]["content_hash"], r["sim_ts"] = read_hash, "2026-03-02T10:00:00.000Z"
        w.update(action="files.write", event_id="w1", sim_ts="2026-03-02T10:05:00.000Z")
        w["object"]["content_hash"] = write_hash
        return [r, w]
    assert [h.technique for h in rules.scan(pair(read["object"]["content_hash"], read["object"]["content_hash"]), org) if h.technique == "T1074"] == ["T1074"]
    assert not [h for h in rules.scan(pair(None, None), org) if h.technique == "T1074"]  # a recorded row may carry no hash; nothing matches nothing


def test_a_warn_or_override_gate_lets_the_action_through_so_it_keeps_its_score(t1213_run, org):
    def score(gate):
        events = copy.deepcopy(t1213_run.events())
        last = [e for e in events if e["employee_id"] == "e_eng1" and e["action"] == "files.read"][-1]
        last["result"]["gate"] = gate
        return next(h.score for h in rules.scan(events, org) if h.technique == "T1213")
    assert score("warn") == score("override") == score("allow") and score("block") < score("allow")
