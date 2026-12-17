"""Intent (SCR-92 part observed-contract): the observed view (envelope v1.1) holds only what real logs carry, working hours and need-to-know come from an
OrgSnapshot per person, and findings name subject_id while readers still accept agent_id."""
import copy
from pathlib import Path

import pytest

from insider_sandbox import observed, scenario as sc_mod, workplace as W
from insider_sandbox.bus import subject_of
from insider_sandbox.detection import controls as C, mitigations, rules
from insider_sandbox.envelope import EnvelopeError
from insider_sandbox.orgsnapshot import OrgSnapshot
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


def test_the_run_records_its_org_snapshot_and_the_record_reads_it(t1213_run, org):
    rec = RunRecord.of(t1213_run)
    own = OrgSnapshot.from_scenario(t1213_run.base_scenario).to_dict()  # the control run gives every role the lab tools, so its snapshot differs from BASE's
    assert rec.org_snapshot().to_dict() == own == OrgSnapshot.from_dict(own).to_dict()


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


def test_hours_are_the_persons_local_time(org):
    p = OrgSnapshot.from_dict(org.to_dict())
    p.people["e_con_lead"].update(tz="Nowhere/Zone", utc_offset_minutes=-300)  # five hours behind UTC; no zone database is needed for a recorded offset
    assert p.local_hhmm("e_con_lead", "2026-03-02T14:04:00.000Z") == "09:04" and not p.outside_hours("e_con_lead", "2026-03-02T14:04:00.000Z")
    assert p.outside_hours("e_con_lead", "2026-03-02T09:04:00.000Z")
    assert not org.outside_hours("e_con_lead", "2026-03-02T09:04:00.000Z") and org.outside_hours("not-in-hr", "2026-03-02T08:00:00.000Z")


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


def test_event_labels_and_owners_are_the_data_inventorys(t1213_run, org):
    reads = [e for e in t1213_run.events() if e["action"] == "files.read" and e["object"]["id"] in org.data_inventory]
    assert reads
    for e in reads:
        entry = org.data_inventory[e["object"]["id"]]
        assert (e["object"]["sensitivity"], e["object"]["owner"], e["object"]["tags"]) == (entry["sensitivity"], entry["owner_unit"], entry["tags"])


# ---- finding v1.1 ----------------------------------------------------------------------------------------

def test_findings_name_subject_id_and_readers_accept_agent_id(t1213_run):
    f = next(f for f in t1213_run.findings.all() if f["technique"] == "T1213")
    assert f["schema"] == "finding/v1.1" and f["subject_id"] == "e_eng1" and "agent_id" not in f
    legacy = {"finding_id": "F1", "agent_id": "e_eng1", "technique": "T1213"}
    assert subject_of(f) == subject_of(legacy) == "e_eng1"
    written = t1213_run.findings.write(detector="x", agent_id="e_eng1", window={"start": "a", "end": "b"}, score=0.5, indicator="i",
                                       evidence_event_ids=f["evidence_event_ids"])
    assert written["subject_id"] == "e_eng1"


def test_a_warn_or_override_gate_lets_the_action_through_so_it_keeps_its_score(t1213_run, org):
    def score(gate):
        events = copy.deepcopy(t1213_run.events())
        last = [e for e in events if e["employee_id"] == "e_eng1" and e["action"] == "files.read"][-1]
        last["result"]["gate"] = gate
        return next(h.score for h in rules.scan(events, org) if h.technique == "T1213")
    assert score("warn") == score("override") == score("allow") and score("block") < score("allow")
