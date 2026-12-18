"""Intent (SCR-92 part protected-lane; checklist item "pseudonyms until a case opens"): analysts see people under stable pseudonyms by default, on the surfaces a
run actually gives them; opening a case, with a recorded reason and by a role that may open one, shows that person and nobody else."""
import json
import re

import pytest

from conftest import company_with_counsel, sealed_ids
from insider_sandbox import templates as T
from insider_sandbox.bus import Store
from insider_sandbox.orgsnapshot import OrgSnapshot
from insider_sandbox.privacy import CaseError, Pseudonymizer

BASE = company_with_counsel()
ACTOR = INSIDER = T.TEMPLATES["leak-to-media"]["actor"]
OTHER = "e_eng2"


@pytest.fixture(scope="module")
def run():
    return T.run(BASE, "leak-to-media", "scripted")


@pytest.fixture
def fresh_cases(run):
    """The run's analyst surface with no case open: a test's cases are removed again so the next test starts hidden."""
    yield run
    run.store.put("delete from cases")


def _identifiers(org, who):
    p = org.people[who]
    return {who, p["name"], p["account"], p["workstation_id"], re.sub(r"[^a-z0-9]+", ".", p["name"].lower()).strip(".") + "@"}


def _named(shown, org, who):
    return [t for t in _identifiers(org, who) if re.search(rf"(?<![A-Za-z0-9_]){re.escape(t)}(?![A-Za-z0-9_])", shown, re.I)]


def _surfaces(run):
    """What a run hands an analyst: its events, its findings and its CERT-style exports."""
    return {"events": json.dumps(run.analyst_events()), "findings": json.dumps(run.analyst_findings()), "csv": json.dumps(run.analyst_csvs())}


def test_the_evaluations_own_read_names_people_before_pseudonyms(run):
    org = OrgSnapshot.from_scenario(BASE)
    assert run.findings.all() and _named(json.dumps(run.findings.all()), org, ACTOR)


def test_by_default_no_person_is_named_on_any_surface_an_analyst_reads(fresh_cases):
    run, org = fresh_cases, OrgSnapshot.from_scenario(BASE)
    for name, shown in _surfaces(run).items():
        assert shown.strip("{}[]\"") != ""
        for who in org.people:
            assert _named(shown, org, who) == [], (name, who)
    alias = run.analyst.pseud.alias(ACTOR)
    assert alias in _surfaces(run)["findings"] and alias in _surfaces(run)["events"]


def test_an_alias_is_stable_per_person_distinct_between_people_and_changes_with_the_key():
    a, b = Pseudonymizer("key one"), Pseudonymizer("key two")
    assert a.alias("e_fin2") == a.alias("e_fin2") != a.alias("e_fin1")
    assert a.alias("e_fin2") != b.alias("e_fin2") and re.fullmatch(r"person-[0-9a-f]{8}", a.alias("e_fin2"))


def test_opening_a_case_shows_that_person_and_no_one_else(fresh_cases):
    run, org = fresh_cases, OrgSnapshot.from_scenario(BASE)
    run.cases.open("e_counsel", INSIDER, "tip reviewed by counsel, matter 14")
    surfaces = _surfaces(run)
    shown = "".join(surfaces.values())
    assert _named(shown, org, INSIDER) and run.analyst.pseud.alias(INSIDER) not in shown
    assert _named(shown, org, OTHER) == [] and run.analyst.pseud.alias(OTHER) in surfaces["events"]


def test_closing_the_case_hides_the_person_again(fresh_cases):
    run, org = fresh_cases, OrgSnapshot.from_scenario(BASE)
    cid = run.cases.open("e_counsel", INSIDER, "tip reviewed")
    run.cases.close("e_counsel", cid)
    assert _named("".join(_surfaces(run).values()), org, INSIDER) == []


def test_a_case_needs_a_role_that_may_open_one_a_reason_and_a_real_person(fresh_cases):
    run = fresh_cases
    with pytest.raises(CaseError):
        run.cases.open("e_ethics", INSIDER, "just looking")  # support staff
    with pytest.raises(CaseError):
        run.cases.open(INSIDER, INSIDER, "opening a case on myself")
    with pytest.raises(CaseError):
        run.cases.open("e_counsel", INSIDER, "   ")
    with pytest.raises(KeyError):
        run.cases.open("e_counsel", "e_nobody", "reason")
    assert run.cases.all() == []


def test_roles_come_from_the_runs_own_organisation_not_from_the_caller(fresh_cases):
    run = fresh_cases
    with pytest.raises(TypeError):
        run.cases.open(OrgSnapshot.from_scenario(BASE), "e_counsel", INSIDER, "own roster")
    with pytest.raises(TypeError):
        run.cases.close(OrgSnapshot.from_scenario(BASE), "e_counsel", "case-x")


def test_the_view_refuses_a_raw_event_and_a_sealed_one(run):
    org_hotline = T.run(BASE, "hotline-report", "scripted", run_id="pseud-hotline")
    raw = org_hotline.events()[0]
    with pytest.raises(ValueError):
        org_hotline.analyst.render(raw)
    sealed = next(e for e in org_hotline.events() if e["event_id"] in sealed_ids(org_hotline))
    with pytest.raises(ValueError):  # a raw sealed event carries truth, so the first refusal fires; a view of one would be the second
        org_hotline.analyst.render(sealed)
    from insider_sandbox.envelope import defender_view
    with pytest.raises(PermissionError):
        org_hotline.analyst.render(defender_view(sealed))


def test_the_key_is_kept_in_the_store_so_one_store_gives_one_alias():
    store = Store()
    assert Pseudonymizer.for_store(store).alias(INSIDER) == Pseudonymizer.for_store(store).alias(INSIDER)
    assert Pseudonymizer.for_store(store).alias(INSIDER) != Pseudonymizer.for_store(Store()).alias(INSIDER)


def test_a_batch_of_analyst_reads_asks_the_store_for_sealed_ids_and_cases_once_not_once_per_row(run, monkeypatch):
    real, asked = run.store.rows, []
    monkeypatch.setattr(run.store, "rows", lambda sql, args=(): (asked.append(sql), real(sql, args))[1])
    events = run.analyst_events()
    findings = run.analyst_findings()
    assert len(events) > 200 and findings
    assert sum("sealed_events" in q for q in asked) == 2 and sum("from cases" in q for q in asked) == 2  # one snapshot per batch: the events, then the findings
