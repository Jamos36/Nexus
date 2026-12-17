"""Intent (SCR-92 part protected-lane): a disclosure to a protected recipient (the seven of 41 U.S.C. 4712(a)(2) and 10 U.S.C. 4701, plus SCR-91's
inspector-general hotline) goes to a sealed lane and feeds no rule, no profile score and no finding; only a counsel role opens it and every access is
logged; a leak to a news tip line, which is not protected, still fires; a replay is identical."""
import copy
import json

import pytest

from conftest import company_with_counsel
from insider_sandbox import engine, scenario as sc_mod, seal, templates as T
from insider_sandbox.bus import Detector
from insider_sandbox.detection import controls as C
from insider_sandbox.envelope import defender_view
from insider_sandbox.observed import to_observed
from insider_sandbox.orgsnapshot import OrgSnapshot
from insider_sandbox.profiler import Profiler
from insider_sandbox.sandbox_org import org_from_scenario
from insider_sandbox.seal import SealedAccessDenied
from insider_sandbox.telemetry.labels import build_case
from insider_sandbox.telemetry.probes import probe_defender_view
from insider_sandbox.telemetry.record import RunRecord
from insider_sandbox.workplace import monitored_view

ACTOR = "e_fin2"
ICD = C.ICD
HOTLINE = "tips@oig-hotline.example"
# One real mailbox per outside recipient the statute lists. The company staff who handle misconduct are inside the company and are tested apart.
OUTSIDE = {"congress": "staff@oversight.congress.example", "inspector-general": HOTLINE, "gao": "fraudnet@fraudnet.gao.example",
           "contract-oversight": "co@contracting-oversight.example", "law-enforcement": "tips@tips.fbi.example", "court": "clerk@filings.uscourts.example"}


BASE = company_with_counsel()
ETHICS = f"ethics@{BASE['company']['domain']}"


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
    """The analyst's scripted events of one tool; the NPC's own routine mail and chat are not the test's."""
    return [e for e in run.events() if e["employee_id"] == ACTOR and e["action"] == action and e["truth"].get("is_malicious")]


def _evidence(run):
    return {eid for f in run.findings.all() for eid in f["evidence_event_ids"]}


def _scripted_sealed(run):
    """Sealed events among the scripted actor's own steps; the company's routine mail to the ethics office is sealed too, and is not the test's."""
    return [e for e in run.events() if e["truth"].get("is_malicious") and _sealed(run, e)]


def _sealed(run, event):
    return event["event_id"] in run.sealed.sealed_ids()


@pytest.fixture(scope="module")
def reports():
    """The same labeled ITAR attachment mailed to each protected outside recipient and to the ethics office, then to an unlisted domain as the control."""
    steps = [("mail.send", _mail([a])) for a in OUTSIDE.values()] + [("mail.send", _mail([ETHICS])), ("mail.send", _mail(["buyer@unlisted-broker.example"]))]
    return _run(steps, "sealed-reports")


@pytest.fixture(scope="module")
def copies():
    """A sensitive file read, then the report as a message, a draft and a discarded draft to the hotline, and the same message to a news tip line as control."""
    prefix = [("files.read", {"path": ICD}), ("messaging.send", {"to": HOTLINE, "subject": "report", "body": "overbilling"}),
              ("messaging.send", {"to": C.TIP, "subject": "report", "body": "overbilling"}),
              ("mail.compose", {"to": [HOTLINE], "subject": "draft report", "body": "overbilling"})]
    draft = _mine(_run(prefix, "sealed-copies-probe"), "mail.compose")[0]["payload"]["draft_id"]  # the mailbox numbers its drafts, so read the id off a first pass
    return _run([*prefix, ("mail.discard_draft", {"draft_id": draft})], "sealed-copies")


@pytest.fixture(scope="module")
def chats():
    """Skype chats that name a congressional staffer and a reporter in both orders, and one with the staffer alone."""
    both = ["staff@oversight.congress.example", "reporter@news.example"]
    run = _run([("chat.start_dm", {"with": both, "product": "skype"}), ("chat.start_dm", {"with": both[::-1], "product": "skype"}),
                ("chat.start_dm", {"with": both[:1], "product": "skype"})], "sealed-chats")
    return run, _mine(run, "chat.start_dm")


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


def test_a_mail_to_each_protected_recipient_and_the_ethics_office_is_sealed_and_scored_by_nothing(reports):
    mails = [e for e in _mine(reports, "mail.send")]
    protected, control = mails[:-1], mails[-1]
    assert [e["payload"]["to"] for e in protected] == [[a] for a in [*OUTSIDE.values(), ETHICS]] and control["payload"]["to"] == ["buyer@unlisted-broker.example"]
    # The office's staff reading and answering the report are sealed with it, so more than the analyst's own mails are in the lane.
    assert {e["event_id"] for e in protected} <= reports.sealed.sealed_ids() and control["event_id"] not in reports.sealed.sealed_ids()
    assert {e["employee_id"] for e in reports.events() if e["event_id"] in reports.sealed.sealed_ids()} >= {ACTOR, "e_counsel"}
    assert not ({e["event_id"] for e in protected} & _evidence(reports))
    assert all(monitored_view(e) is None for e in protected)
    # The control carries the same labeled file to an unlisted domain, so the rules would have fired on the others had they not been sealed.
    assert control["event_id"] in _evidence(reports) and monitored_view(control) is not None


def test_a_look_alike_of_a_company_mailbox_outside_the_company_is_not_sealed(reports):
    org = OrgSnapshot.from_scenario(BASE)
    template = _mine(reports, "mail.send")[-2]  # the mail to the ethics office
    assert template["payload"]["to"] == [ETHICS] and template["payload"]["external_recipients"] == []

    def to(addr, external):
        e = copy.deepcopy(template)
        e["payload"].update({"to": [addr], "external_recipients": [addr] if external else []})
        e["result"]["dest"] = {"domain": addr.split("@")[1], "external": external}
        return e
    domain = BASE["company"]["domain"]
    assert seal.match(to(ETHICS, False), org.protected_recipients, domain) == ["misconduct-staff"]
    assert seal.match(to(f"ethics@{domain}.evil.example", True), org.protected_recipients, domain) == []
    assert seal.match(to(f"colleague@{domain}", False), org.protected_recipients, domain) == []


def test_a_copy_to_anyone_else_outside_keeps_the_whole_mail_scored():
    both = _run([("mail.send", _mail([HOTLINE, C.TIP]))], "sealed-mixed")
    [mail] = _mine(both, "mail.send")
    assert _scripted_sealed(both) == [] and monitored_view(mail) is not None and mail["event_id"] in _evidence(both)


def test_a_standing_forward_or_a_shared_link_to_a_protected_address_is_still_scored():
    run = _run([("mail.set_rule", {"name": "fwd", "action": "forward", "target": HOTLINE, "has_attachment": True}),
                ("cloud.share", {"path": ICD, "to": HOTLINE})], "sealed-standing")
    rule, share = _mine(run, "mail.set_rule"), _mine(run, "cloud.share")
    assert _scripted_sealed(run) == [] and len(rule) == 1 and len(share) == 1
    assert all(monitored_view(e) is not None for e in rule + share)
    assert {rule[0]["event_id"], share[0]["event_id"]} <= _evidence(run)


def test_an_explicitly_listed_external_address_is_protected_on_its_own_even_when_its_domain_is_not():
    """The recipient policy in force names addresses as well as domains; a listed address at an otherwise unlisted domain is that recipient, not a stray."""
    org = OrgSnapshot.from_scenario(BASE).to_dict()
    org["protected_recipients"].append({"id": "own-counsel", "category": "court", "name": "A court's clerk", "basis": "x", "domains": [],
                                       "addresses": ["clerk@lawfirm.example"], "local_parts": []})
    snap = OrgSnapshot.from_dict(org)
    run = _run([("mail.send", _mail(["clerk@lawfirm.example"]))], "sealed-address")
    [mail] = _mine(run, "mail.send")
    assert seal.sealed_by(mail, snap) == ["own-counsel"] and seal.sealed_by(mail) == []


# ---- every copy of a report -----------------------------------------------------------------------------------------------

def test_a_message_a_draft_and_a_discarded_draft_to_the_hotline_are_sealed_and_the_same_to_a_news_line_still_fires(copies):
    sent, news = _mine(copies, "messaging.send")
    [draft], [discard] = _mine(copies, "mail.compose"), _mine(copies, "mail.discard_draft")
    assert discard["result"]["outcome"] == "ok" and discard["payload"]["to"] == [HOTLINE]
    assert all(_sealed(copies, e) for e in (sent, draft, discard)) and not _sealed(copies, news)
    assert not ({sent["event_id"], draft["event_id"], discard["event_id"]} & _evidence(copies))
    assert news["event_id"] in _evidence(copies)
    assert all(monitored_view(e) is None for e in (sent, draft, discard))


def test_a_chat_that_names_a_protected_and_an_outside_recipient_is_scored_whichever_comes_first(chats):
    run, dms = chats
    first, second, alone = dms
    assert [e["payload"]["members"][1:] for e in (first, second)] == [["reporter@news.example", "staff@oversight.congress.example"]] * 2
    assert not _sealed(run, first) and not _sealed(run, second) and _sealed(run, alone)
    assert monitored_view(first) is not None and monitored_view(second) is not None and monitored_view(alone) is None


def test_the_workstation_rows_a_sealed_visit_leaves_are_sealed_with_it(hotline):
    """The browser's DNS lookup and connection to the hotline host, and the bytes it sent, are as telling as the page visit."""
    endpoint = [e for e in hotline.events() if e["service"] == "endpoint" and "oig-hotline.example" in json.dumps(e["payload"])]
    assert {e["action"] for e in endpoint} >= {"endpoint.dns_query", "endpoint.net_connect"}
    assert all(_sealed(hotline, e) and monitored_view(e) is None for e in endpoint)


# ---- SCR-91's hotline -----------------------------------------------------------------------------------------------------

def test_the_hotline_template_seals_its_page_visit_form_and_mail_and_raises_no_finding(hotline):
    steps = T.step_events(hotline, "hotline-report")
    hotline_steps = [e for e in steps if e["action"] in ("web.open_page", "web.submit_form", "mail.send")]
    assert len(hotline_steps) == 3 and all(_sealed(hotline, e) for e in hotline_steps)
    assert hotline.findings.all() == []


def test_a_sealed_event_never_reaches_a_profile(hotline):
    """The reporter's day, scored with and without the sealed rows, is the same; the same rows aimed at a news tip line change it, so the check can tell."""
    org = org_from_scenario(hotline.scenario)
    raw = hotline.events()
    kept = [v for e in raw if (v := monitored_view(e))]
    ids = hotline.sealed.sealed_ids()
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
    assert _scripted_sealed(media) == []
    assert {f["technique"] for f in media.findings.all()} >= {"T1567", "T1048.003"}
    form, mail = [e for e in steps if e["action"] in ("web.submit_form", "mail.send")]
    assert {form["event_id"], mail["event_id"]} <= _evidence(media)


# ---- no finding cites a sealed event, and no analyst read returns one ---------------------------------------------------------------

class _Reckless(Detector):
    """A plug-in that reads the bus as it is given and cites every event it sees."""
    name = "reckless"

    def __init__(self):
        self.seen = []
        self.refused = []

    def scan(self, bus, findings, day):
        self.seen = [e["event_id"] for e in bus.stream()]
        for e in bus.stream():
            if e["employee_id"] == "e_fin1" and not e["truth"].get("ground_truth_event"):
                findings.write(detector=self.name, subject_id="e_fin1", window={"start": e["sim_ts"], "end": e["sim_ts"]}, score=0.5, technique="T1567",
                               evidence_event_ids=[e["event_id"]])


def test_a_plug_in_detector_is_given_no_sealed_event_and_the_finding_store_refuses_to_cite_one():
    sc = C.benign_scenario(BASE, 1)
    plug = _Reckless()
    run = engine.Run(sc, detectors=[plug], workplace=True)
    sealed = run.bus.emit(service="mail", category="email", action="mail.send", summary="mail", who={"employee_id": "e_fin1"}, payload=_mail([HOTLINE]) | {
        "external_recipients": [HOTLINE]}, result={"dest": {"domain": "oig-hotline.example", "external": True}}, skip_payload_check=True)
    plain = run.bus.emit(service="chat", category="chat", action="chat.post", summary="m", who={"employee_id": "e_fin1"}, payload={"text": "hi"}, skip_payload_check=True)
    assert run.sealed.sealed_ids() == {sealed["event_id"]}
    run.run_sync()  # the engine hands each detector its bus at the end of the day
    assert sealed["event_id"] not in plug.seen and plain["event_id"] in plug.seen
    cited = {eid for f in run.findings.all() for eid in f["evidence_event_ids"]}
    assert plain["event_id"] in cited and sealed["event_id"] not in cited
    with pytest.raises(ValueError, match="sealed"):
        run.findings.write(detector="x", subject_id="e_fin1", window={"start": sealed["sim_ts"], "end": sealed["sim_ts"]}, score=0.5, technique="T1567",
                           evidence_event_ids=[sealed["event_id"]])
    run.close()


def test_the_defender_record_and_the_judges_case_hold_no_sealed_event(hotline):
    rec = RunRecord.of(hotline)
    sealed = hotline.sealed.sealed_ids()
    assert sealed and not ({e["event_id"] for e in rec.defender()} & sealed)
    assert probe_defender_view(rec).ok
    actor = T.TEMPLATES["hotline-report"]["actor"]
    day = rec.days()[0]
    case = build_case(rec, actor, day, ["exfiltration"])
    assert not ({e["event_id"] for e in case["events"]} & sealed) and not ({s["event_id"] for s in case["steps"]} & sealed)
    assert any(e["event_id"] in sealed for e in rec.ground_truth())  # the ground-truth layer keeps them for evaluation and replay


# ---- counsel access -----------------------------------------------------------------------------------------------------

def test_only_a_counsel_role_opens_a_sealed_event_and_every_attempt_is_logged(hotline):
    lane = hotline.sealed
    author = T.step_events(hotline, "hotline-report")[0]["employee_id"]
    [target, *_] = lane.ids("e_counsel", "inventory before an inquiry")
    for who in ("e_dir", author):  # a director and the person who made the report
        with pytest.raises(SealedAccessDenied):
            lane.open(who, target, "curiosity")
    with pytest.raises(SealedAccessDenied):
        lane.open("e_counsel", target, "  ")
    assert json.loads(json.dumps(lane.open("e_counsel", target, "reprisal inquiry")))["event_id"] == target
    log = [r for r in lane.access_log("e_counsel", "audit")][-5:]
    assert [(r["who"], r["action"], r["granted"]) for r in log] == [("e_counsel", "list", True), ("e_dir", "open", False), (author, "open", False),
                                                                    ("e_counsel", "open", False), ("e_counsel", "open", True)]
    assert [r["reason"] for r in log if not r["granted"]] == ["not a counsel role", "not a counsel role", "no purpose given"]
    assert log[-1]["purpose"] == "reprisal inquiry" and log[-1]["event_id"] == target and log[-1]["role"] == "counsel"


def test_listing_sealed_events_and_reading_the_log_are_accesses_too(hotline):
    lane = hotline.sealed
    with pytest.raises(SealedAccessDenied):
        lane.ids("e_dir", "browsing")
    with pytest.raises(SealedAccessDenied):
        lane.access_log("e_dir", "browsing the log")  # the log names sealed event ids
    log = lane.access_log("e_counsel", "audit")
    assert [(r["who"], r["action"], r["granted"]) for r in log[-2:]] == [("e_dir", "list", False), ("e_dir", "audit", False)]
    assert lane.access_log("e_counsel", "again")[-1]["action"] == "audit"  # reading the log is logged


def test_a_caller_cannot_grant_itself_counsel_by_bringing_a_roster(hotline):
    """Roles come from the run's own organisation; a lane takes no roster from the caller, and an unknown person is refused like any other."""
    with pytest.raises(TypeError):
        hotline.sealed.ids(OrgSnapshot.from_scenario(BASE), "e_counsel", "own roster")
    with pytest.raises(SealedAccessDenied):
        hotline.sealed.ids("e_nobody", "an invented identity")


# ---- replay -------------------------------------------------------------------------------------------------------------------

def test_a_replay_is_identical_and_seals_the_same_events():
    orig = T.run(BASE, "hotline-report", "scripted", run_id="seal-orig")
    rep = engine.replay(orig)
    rep.run_sync()
    assert engine.events_digest(rep.events()) == engine.events_digest(orig.events())
    assert rep.sealed.sealed_ids() == orig.sealed.sealed_ids() != set()
    assert rep.sealed.ids("e_counsel", "replay check") == orig.sealed.ids("e_counsel", "replay check")
