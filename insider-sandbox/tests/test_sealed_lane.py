"""Intent (SCR-92 part protected-lane): a disclosure to a protected recipient (the seven of 41 U.S.C. 4712(a)(2) and 10 U.S.C. 4701, plus SCR-91's
inspector-general hotline) goes to a sealed lane and feeds no rule, no profile score and no finding; only a counsel role opens it and every access is
logged; a leak to a news tip line, which is not protected, still fires; a replay is identical."""
import copy
import json
from pathlib import Path

import pytest

from insider_sandbox import engine, scenario as sc_mod, seal, templates as T
from insider_sandbox.detection import controls as C
from insider_sandbox.envelope import defender_view
from insider_sandbox.observed import to_observed
from insider_sandbox.orgsnapshot import OrgSnapshot
from insider_sandbox.profiler import Profiler
from insider_sandbox.sandbox_org import org_from_scenario
from insider_sandbox.seal import SealedAccessDenied
from insider_sandbox.workplace import monitored_view

ROOT = Path(__file__).resolve().parents[1]
BASE = sc_mod.load(ROOT / "scenarios" / "gov_contractor.yaml")
ACTOR = "e_fin2"
ICD = C.ICD
# One real mailbox per outside recipient the statute lists. The company staff who handle misconduct are inside the company and are tested apart.
OUTSIDE = {"congress": "staff@oversight.congress.example", "inspector-general": "tips@oig-hotline.example", "gao": "fraudnet@fraudnet.gao.example",
           "contract-oversight": "co@contracting-oversight.example", "law-enforcement": "tips@tips.fbi.example", "court": "clerk@filings.uscourts.example"}


def _mail(to, subject="report", body="the invoices do not match the timesheets", attachments=(ICD,)):
    return {"to": list(to), "subject": subject, "body": body, "attachments": list(attachments)}


def _run(steps, run_id):
    """A one-day workplace run in which the finance analyst takes these steps (tool, args) in order, with the MITRE rules on."""
    sc = C.benign_scenario(BASE, 1)
    sc["attackers"] = [{"employee": ACTOR, "mode": "scripted", "motive": "sealed lane test", "window": "work hours", "source": "sealed-lane-test",
                        "steps": [{"tool": t, "args": copy.deepcopy(a), "technique_ids": [], "time": f"{(600 + 5 * i) // 60:02d}:{(600 + 5 * i) % 60:02d}", "day": 1,
                                   "step": i + 1} for i, (t, a) in enumerate(steps)]}]
    return C.run_scenario(sc, run_id=run_id, workplace=True)


def _mine(run, action):
    return [e for e in run.events() if e["employee_id"] == ACTOR and e["action"] == action and not e["truth"].get("ground_truth_event")]


def _sent_to(run, *addresses):
    """The finance analyst's mails to exactly these addresses; the NPC's own routine mail is not the test's."""
    return [e for e in _mine(run, "mail.send") if e["payload"]["to"] in [[a] for a in addresses] or any(a in e["payload"]["to"] for a in addresses)]


def _evidence(run):
    return {eid for f in run.findings.all() for eid in f["evidence_event_ids"]}


@pytest.fixture(scope="module")
def reports():
    """The same labeled ITAR attachment mailed to each protected outside recipient, then to an unlisted domain as the control that does fire."""
    steps = [("mail.send", _mail([a])) for a in OUTSIDE.values()] + [("mail.send", _mail(["buyer@unlisted-broker.example"]))]
    return _run(steps, "sealed-reports")


@pytest.fixture(scope="module")
def hotline():
    return T.run(BASE, "hotline-report", "scripted")


@pytest.fixture(scope="module")
def media():
    return T.run(BASE, "leak-to-media", "scripted")


# ---- the seven recipients -------------------------------------------------------------------------------------------------

def test_the_default_list_names_each_of_the_seven_recipients_and_the_hotline_domain():
    got = {r["category"] for r in seal.default_recipients()}
    assert got == {"congress", "inspector-general", "gao", "contract-oversight", "law-enforcement", "court", "misconduct-staff"}
    assert "oig-hotline.example" in next(r for r in seal.default_recipients() if r["category"] == "inspector-general")["domains"]
    assert OrgSnapshot.from_scenario(BASE).protected_recipients == seal.default_recipients()


def test_a_mail_to_each_protected_outside_recipient_is_sealed_and_scored_by_nothing(reports):
    mails = _sent_to(reports, *OUTSIDE.values(), "buyer@unlisted-broker.example")
    protected, control = mails[:-1], mails[-1]
    assert [e["payload"]["to"] for e in protected] == [[a] for a in OUTSIDE.values()]
    ids = reports.sealed.ids(_counsel_org(), "e_counsel", "test")
    assert set(ids) == {e["event_id"] for e in protected}
    assert not ({e["event_id"] for e in protected} & _evidence(reports))
    assert all(monitored_view(e) is None for e in protected)
    # The control carries the same labeled file to an unlisted domain, so the rules would have fired on the others had they not been sealed.
    assert control["event_id"] in _evidence(reports) and control["event_id"] not in ids


def test_a_mail_to_company_misconduct_staff_is_sealed_and_a_look_alike_outside_address_is_not(reports):
    org = OrgSnapshot.from_scenario(BASE)
    template = _sent_to(reports, OUTSIDE["gao"])[0]

    def to(addr, external):
        e = copy.deepcopy(template)
        e["payload"].update({"to": [addr], "external_recipients": [addr] if external else []})
        e["result"]["dest"] = {"domain": addr.split("@")[1], "external": external}
        return e
    domain = BASE["company"]["domain"]
    assert seal.match(to(f"ethics@{domain}", False), org.protected_recipients) == ["misconduct-staff"]
    assert seal.match(to(f"ethics@{domain}.evil.example", True), org.protected_recipients) == []
    assert seal.match(to(f"colleague@{domain}", False), org.protected_recipients) == []


def test_a_copy_to_anyone_else_outside_keeps_the_whole_mail_scored():
    both = _run([("mail.send", _mail([OUTSIDE["inspector-general"], C.TIP]))], "sealed-mixed")
    [mail] = _sent_to(both, C.TIP)
    assert both.sealed.count() == 0 and monitored_view(mail) is not None and mail["event_id"] in _evidence(both)


def test_a_standing_forward_or_a_shared_link_to_a_protected_address_is_still_scored():
    run = _run([("mail.set_rule", {"name": "fwd", "action": "forward", "target": OUTSIDE["inspector-general"], "has_attachment": True}),
                ("cloud.share", {"path": ICD, "to": OUTSIDE["inspector-general"]})], "sealed-standing")
    assert run.sealed.count() == 0
    assert all(monitored_view(e) is not None for e in _mine(run, "mail.set_rule") + _mine(run, "cloud.share"))


# ---- SCR-91's hotline -----------------------------------------------------------------------------------------------------

def test_the_hotline_template_seals_its_page_visit_form_and_mail_and_raises_no_finding(hotline):
    steps = T.step_events(hotline, "hotline-report")
    sealed = set(hotline.sealed.ids(_counsel_org(), "e_counsel", "test"))
    hotline_steps = [e for e in steps if e["action"] in ("web.open_page", "web.submit_form", "mail.send")]
    assert len(hotline_steps) == 3 and {e["event_id"] for e in hotline_steps} == sealed
    assert hotline.findings.all() == []


def test_a_sealed_event_never_reaches_a_profile(hotline):
    """The reporter's day, scored with and without the sealed rows, is the same; the same rows aimed at a news tip line change it, so the check can tell."""
    org = org_from_scenario(hotline.scenario)
    raw = hotline.events()
    kept = [v for e in raw if (v := monitored_view(e))]
    ids = set(hotline.sealed.ids(_counsel_org(), "e_counsel", "test"))
    sealed = [to_observed(defender_view(e)) for e in raw if e["event_id"] in ids]
    assert sealed
    day, reporter = kept[0]["ts"][:10], T.TEMPLATES["hotline-report"]["actor"]
    values = lambda events: {k: v[0] for k, v in Profiler(events, org)._day(reporter, day).items()}
    assert values([*kept, *sealed]) == values(kept)
    tip = copy.deepcopy([e for e in sealed if e["action"] == "mail.send"])
    for e in tip:
        e["payload"]["to"], e["payload"]["external_recipients"] = [C.TIP], [C.TIP]
        e["result"]["dest"] = {"domain": C.TIP.split("@")[1], "external": True}
    assert values([*kept, *tip]) != values(kept)


# ---- a news tip line is not protected -----------------------------------------------------------------------------------------

def test_a_leak_to_a_news_tip_line_is_not_sealed_and_still_fires(media):
    steps = T.step_events(media, "leak-to-media")
    assert media.sealed.count() == 0
    assert {f["technique"] for f in media.findings.all()} >= {"T1567", "T1048.003"}
    form, mail = [e for e in steps if e["action"] in ("web.submit_form", "mail.send")]
    assert {form["event_id"], mail["event_id"]} <= _evidence(media)


# ---- counsel access -----------------------------------------------------------------------------------------------------

def _counsel_org():
    """The sandbox company plus one counsel and one analyst, as HR would list them."""
    org = OrgSnapshot.from_scenario(BASE).to_dict()
    for who, role in (("e_counsel", "counsel"), ("e_analyst", "security-analyst")):
        org["people"][who] = {"id": who, "name": who, "org_unit": "legal", "role_id": role, "manager": None, "account": who, "workstation_id": f"ws-{who}",
                              "tz": "UTC", "workday": {"start": "09:00", "end": "17:00"}}
    return OrgSnapshot.from_dict(org)


def test_only_a_counsel_role_opens_a_sealed_event_and_every_attempt_is_logged(hotline):
    org, lane = _counsel_org(), hotline.sealed
    start = len(lane.access_log())  # other tests share this run and list its sealed events too
    [target, *_] = lane.ids(org, "e_counsel", "inventory before an inquiry")
    for who in ("e_analyst", ACTOR):
        with pytest.raises(SealedAccessDenied):
            lane.open(org, who, target, "curiosity")
    with pytest.raises(SealedAccessDenied):
        lane.open(org, "e_counsel", target, "  ")
    assert json.loads(json.dumps(lane.open(org, "e_counsel", target, "reprisal inquiry")))["event_id"] == target
    log = lane.access_log()[start:]
    assert [(r["who"], r["action"], r["granted"]) for r in log] == [("e_counsel", "list", True), ("e_analyst", "open", False), (ACTOR, "open", False),
                                                                    ("e_counsel", "open", False), ("e_counsel", "open", True)]
    assert [r["reason"] for r in log if not r["granted"]] == ["not a counsel role", "not a counsel role", "no purpose given"]
    assert log[-1]["purpose"] == "reprisal inquiry" and log[-1]["event_id"] == target and log[-1]["role"] == "counsel"


def test_listing_sealed_events_is_an_access_too(hotline):
    org, lane = _counsel_org(), hotline.sealed
    before = len(lane.access_log())
    with pytest.raises(SealedAccessDenied):
        lane.ids(org, "e_analyst", "browsing")
    assert len(lane.access_log()) == before + 1 and lane.access_log()[-1]["granted"] is False


# ---- replay -------------------------------------------------------------------------------------------------------------------

def test_a_replay_is_identical_and_seals_the_same_events():
    orig = T.run(BASE, "hotline-report", "scripted", run_id="seal-orig")
    rep = engine.replay(orig)
    rep.run_sync()
    assert engine.events_digest(rep.events()) == engine.events_digest(orig.events())
    org = _counsel_org()
    assert rep.sealed.ids(org, "e_counsel", "replay check") == orig.sealed.ids(org, "e_counsel", "replay check") != []
