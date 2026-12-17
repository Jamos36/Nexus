"""Intent (SCR-92 part protected-lane; checklist item "pseudonyms until a case opens"): analysts see people under stable pseudonyms by default; opening a
case, with a recorded reason and by a role that may open one, shows that person and nobody else."""
import json
import re
from pathlib import Path

import pytest

from insider_sandbox import scenario as sc_mod, templates as T
from insider_sandbox.orgsnapshot import OrgSnapshot
from insider_sandbox.privacy import AnalystView, CaseBook, CaseError, Pseudonymizer
from insider_sandbox.profiler import Profiler
from insider_sandbox.sandbox_org import org_from_scenario
from insider_sandbox.workplace import monitored_view

ROOT = Path(__file__).resolve().parents[1]
BASE = sc_mod.load(ROOT / "scenarios" / "gov_contractor.yaml")
INSIDER = "e_fin2"


@pytest.fixture(scope="module")
def run():
    return T.run(BASE, "leak-to-media", "scripted")


@pytest.fixture
def org():
    d = OrgSnapshot.from_scenario(BASE).to_dict()
    for who, role in (("e_counsel", "counsel"), ("e_analyst", "security-analyst")):
        d["people"][who] = {"id": who, "name": who.title(), "org_unit": "legal", "role_id": role, "manager": None, "account": who, "workstation_id": f"ws-{who}",
                            "tz": "UTC", "workday": {"start": "09:00", "end": "17:00"}}
    return OrgSnapshot.from_dict(d)


@pytest.fixture
def case_book(run):
    """A case book on a copy of the run's store, so a test's cases do not leak into the next."""
    from insider_sandbox.bus import Store
    store = Store()
    return CaseBook(store, clock=lambda: "2026-03-02T18:00:00.000Z"), Pseudonymizer("fixed-test-key")


def _identifiers(org, who):
    p = org.people[who]
    return {who, p["name"], p["account"], p["workstation_id"], re.sub(r"[^a-z0-9]+", ".", p["name"].lower()).strip(".") + "@"}


def _corpus(run, org):
    """What an analyst is shown today: every finding, every monitored event and the insider's profile."""
    events = [v for e in run.events() if (v := monitored_view(e, org.monitoring, org))]
    day = events[0]["ts"][:10]
    return {"findings": run.findings.all(), "events": events, "profile": Profiler(events, org_from_scenario(run.scenario)).profile(INSIDER, day)}


def test_the_corpus_names_people_before_pseudonyms(run, org):
    text = json.dumps(_corpus(run, org))
    assert INSIDER in text and org.people[INSIDER]["name"] in text


def test_by_default_no_person_is_named_anywhere_in_what_an_analyst_sees(run, org, case_book):
    cases, pseud = case_book
    shown = json.dumps(AnalystView(org, pseud, cases).render(_corpus(run, org)))
    for who in org.people:
        for token in _identifiers(org, who):
            assert re.search(rf"(?<![A-Za-z0-9_]){re.escape(token)}(?![A-Za-z0-9_])", shown, re.I) is None, (who, token)
    assert pseud.alias(INSIDER) in shown


def test_an_alias_is_stable_per_person_distinct_between_people_and_changes_with_the_key():
    a, b = Pseudonymizer("key one"), Pseudonymizer("key two")
    assert a.alias("e_fin2") == a.alias("e_fin2") != a.alias("e_fin1")
    assert a.alias("e_fin2") != b.alias("e_fin2") and re.fullmatch(r"person-[0-9a-f]{8}", a.alias("e_fin2"))


def test_opening_a_case_shows_that_person_and_no_one_else(run, org, case_book):
    cases, pseud = case_book
    view = AnalystView(org, pseud, cases)
    cases.open(org, "e_counsel", INSIDER, "tip reviewed by counsel, matter 14")
    shown = json.dumps(view.render(_corpus(run, org)))
    assert INSIDER in shown and pseud.alias(INSIDER) not in shown
    other = "e_eng2"
    assert other not in shown and pseud.alias(other) in shown


def test_closing_the_case_hides_the_person_again(run, org, case_book):
    cases, pseud = case_book
    cid = cases.open(org, "e_counsel", INSIDER, "tip reviewed")
    cases.close(org, "e_counsel", cid)
    assert INSIDER not in json.dumps(AnalystView(org, pseud, cases).render(_corpus(run, org)))


def test_a_case_needs_a_role_that_may_open_one_a_reason_and_a_real_person(org, case_book):
    cases, _ = case_book
    with pytest.raises(CaseError):
        cases.open(org, "e_analyst", INSIDER, "just looking")
    with pytest.raises(CaseError):
        cases.open(org, "e_counsel", INSIDER, "   ")
    with pytest.raises(KeyError):
        cases.open(org, "e_counsel", "e_nobody", "reason")
    assert cases.all() == []


def test_the_key_is_kept_in_the_store_so_one_store_gives_one_alias(run):
    from insider_sandbox.bus import Store
    store = Store()
    assert Pseudonymizer.for_store(store).alias(INSIDER) == Pseudonymizer.for_store(store).alias(INSIDER)
    assert Pseudonymizer.for_store(store).alias(INSIDER) != Pseudonymizer.for_store(Store()).alias(INSIDER)
