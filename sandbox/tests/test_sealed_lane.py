"""Intent (SCR-92 part protected-lane): a disclosure to a protected recipient (the seven of 41 U.S.C. 4712(a)(2) and 10 U.S.C. 4701, plus SCR-91's
inspector-general hotline) goes to a sealed lane and feeds no rule, no profile score and no finding; only a counsel role opens it and every access is
logged; a leak to a news tip line, which is not protected, still fires; a replay is identical."""
import copy
import json
from datetime import datetime

import pytest

from conftest import company_with_counsel, sealed_ids
from insider_sandbox import engine, scenario as sc_mod, seal, templates as T
from insider_sandbox.bus import Detector
from insider_sandbox.detection import controls as C
from insider_sandbox.envelope import defender_view
from insider_sandbox.observed import to_observed
from insider_sandbox.orgsnapshot import OrgSnapshot, OrgTimeline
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
    return event["event_id"] in sealed_ids(run)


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
    run = _run([("chat.start_dm", {"with": ["aide@oversight.congress.example", "reporter@news.example"], "product": "skype"}),
                ("chat.start_dm", {"with": ["staff@oversight.congress.example", "reporter@news.example"], "product": "skype"}),
                ("chat.start_dm", {"with": ["staff@oversight.congress.example"], "product": "skype"})], "sealed-chats")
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
    assert {e["event_id"] for e in protected} <= sealed_ids(reports) and control["event_id"] not in sealed_ids(reports)
    delivered = [m for m in reports.world.plugins["mail"].boxes["e_ethics"]["msgs"].values() if m["folder"] == "Inbox" and m["from"].startswith("nora.lindqvist@")]
    assert [m["subject"] for m in delivered] == ["report"]  # the registered ethics employee, not an edited event, received the analyst's mail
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
    # The chat names only its first outside member as its destination: the protected aide sorts before the reporter in one chat and after in the other.
    assert [e["result"]["dest"]["domain"] for e in (first, second)] == ["oversight.congress.example", "news.example"]
    assert [m for m in first["payload"]["members"] if "@" in m] == ["aide@oversight.congress.example", "reporter@news.example"]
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
    ids = sealed_ids(hotline)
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
            if e["employee_id"] == "e_fin1":
                findings.write(detector=self.name, subject_id="e_fin1", window={"start": e["sim_ts"], "end": e["sim_ts"]}, score=0.5, technique="T1567",
                               evidence_event_ids=[e["event_id"]])


def test_a_plug_in_detector_is_given_no_sealed_event_and_the_finding_store_refuses_to_cite_one():
    sc = C.benign_scenario(BASE, 1)
    plug = _Reckless()
    run = engine.Run(sc, detectors=[plug], workplace=True)
    sealed = run.bus.emit(service="mail", category="email", action="mail.send", summary="mail", who={"employee_id": "e_fin1"}, payload=_mail([HOTLINE]) | {
        "external_recipients": [HOTLINE]}, result={"dest": {"domain": "oig-hotline.example", "external": True}}, skip_payload_check=True)
    plain = run.bus.emit(service="chat", category="chat", action="chat.post", summary="m", who={"employee_id": "e_fin1"}, payload={"text": "hi"}, skip_payload_check=True)
    assert sealed_ids(run) == {sealed["event_id"]}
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
    sealed = sealed_ids(hotline)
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
    report = next(e for e in T.step_events(hotline, "hotline-report") if e["action"] == "mail.send")
    author, target = report["employee_id"], report["event_id"]
    assert author == T.TEMPLATES["hotline-report"]["actor"] and target in lane.ids("e_counsel", "inventory before an inquiry")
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
    assert sealed_ids(rep) == sealed_ids(orig) != set()
    assert rep.sealed.ids("e_counsel", "replay check") == orig.sealed.ids("e_counsel", "replay check")


def test_a_behavior_enabled_replay_is_identical_seals_the_same_events_and_scores_no_sealed_event():
    orig = T.run(BASE, "hotline-report", "scripted", run_id="seal-beh-orig", behavior=True)
    rep = engine.replay(orig)
    rep.run_sync()
    assert engine.events_digest(rep.events()) == engine.events_digest(orig.events())
    assert sealed_ids(rep) == sealed_ids(orig) != set()
    behavior = [e for e in orig.events() if e["service"] == "behavior"]
    assert behavior and not any(set(e["payload"].get("evidence_event_ids") or []) & sealed_ids(orig) for e in behavior)


# ---- company mailboxes are matched at the company's own domain ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def lookalikes():
    """A message to a mailbox that only looks like the ethics office, at a news domain, and one to the real ethics mailbox, each after a sensitive read."""
    return _run([("files.read", {"path": ICD}), ("messaging.send", {"to": "ethics@news.example", "subject": "report", "body": "overbilling"}),
                 ("messaging.send", {"to": ETHICS, "subject": "report", "body": "overbilling"})], "sealed-lookalike")


def test_a_message_to_ethics_at_a_news_domain_is_not_company_staff_and_still_fires(lookalikes):
    outside, inside = _mine(lookalikes, "messaging.send")
    assert outside["payload"]["to"] == "ethics@news.example" and inside["payload"]["to"] == ETHICS
    assert not _sealed(lookalikes, outside) and _sealed(lookalikes, inside)
    assert outside["event_id"] in _evidence(lookalikes) and inside["event_id"] not in _evidence(lookalikes)


def test_a_local_part_matches_only_at_the_company_domain_whatever_the_tool_reports():
    org = OrgSnapshot.from_scenario(BASE)
    base = {"action": "mail.send", "payload": {"to": ["ethics@news.example"], "external_recipients": []}, "result": {"dest": {"domain": "news.example", "external": True}}}
    assert seal.match(base, org.protected_recipients, BASE["company"]["domain"]) == []
    assert seal.match(base, org.protected_recipients) == []  # no company domain known: the tool says it left the company
    inside = {**base, "payload": {"to": [ETHICS], "external_recipients": []}, "result": {"dest": {"domain": BASE["company"]["domain"], "external": False}}}
    assert seal.match(inside, org.protected_recipients, BASE["company"]["domain"]) == ["misconduct-staff"]


# ---- reading a copy back ----------------------------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def rereads():
    """The analyst mails the hotline, then reopens the sent mail and a draft of the same report."""
    return _run([("mail.send", _mail([HOTLINE])), ("mail.read", {"msg_id": "latest", "folder": "Sent"}),
                 ("mail.compose", {"to": [HOTLINE], "subject": "second report", "body": "overbilling"}), ("mail.read", {"msg_id": "latest", "folder": "Drafts"})], "sealed-rereads")


def test_the_author_rereading_a_sent_mail_or_a_draft_of_a_protected_report_is_sealed_with_it(rereads):
    reads = _mine(rereads, "mail.read")
    assert [r["payload"]["folder"] for r in reads] == ["Sent", "Drafts"] and all(r["payload"]["to"] == [HOTLINE] for r in reads)
    assert all(_sealed(rereads, r) and monitored_view(r) is None for r in reads)
    assert not ({r["event_id"] for r in reads} & _evidence(rereads))
    assert not [v for v in rereads.analyst_events() if "overbilling" in json.dumps(v) or "second report" in json.dumps(v)]


def test_the_staff_reading_a_protected_mail_in_their_inbox_are_sealed_with_it(reports):
    reads = [e for e in reports.events() if e["action"] == "mail.read" and ETHICS in e["payload"].get("to", [])]
    assert reads and all(_sealed(reports, e) for e in reads)


def test_reading_the_inbox_of_a_message_addressed_to_a_protected_mailbox_is_sealed():
    org = OrgSnapshot.from_scenario(BASE)
    inbox = {"action": "messaging.inbox", "payload": {"count": 1, "to": [ETHICS]}, "result": {"dest": {"domain": None, "external": False}}}
    assert seal.match(inbox, org.protected_recipients, BASE["company"]["domain"]) == ["misconduct-staff"]


# ---- the boundary a detector sees --------------------------------------------------------------------------------------------------------

def test_a_detector_gets_a_read_only_filtered_bus_and_a_write_only_findings_handle():
    run = engine.Run(C.benign_scenario(BASE, 1), workplace=True)
    bus, findings = seal.AnalystBus(run.bus, run.sealed), seal.AnalystFindings(run.findings)
    for name in ("subscribe", "store", "emit", "registry"):
        assert not hasattr(bus, name), name
    for name in ("bus", "store", "all"):
        assert not hasattr(findings, name), name
    run.close()


def test_a_detector_reads_metadata_only_rows_without_text_whichever_day_it_scans():
    sc = C.benign_scenario(BASE, 1)
    sc["environment"]["monitoring"] = {"metadata_only": True}
    seen = []

    class Reader(Detector):
        name = "reader"

        def scan(self, bus, findings, day):
            seen.append(json.dumps([e for e in bus.stream()] + [bus.detail(e["detail_ref"]) for e in bus.stream() if e["action"] == "chat.post"]))

    run = engine.Run(sc, detectors=[Reader()], workplace=True)
    run.bus.emit(service="chat", category="chat", action="chat.post", summary="m", who={"employee_id": "e_fin1"}, payload={"text": "SENTINEL-DETECTOR-9f2"},
                 detail={"text": "SENTINEL-DETECTOR-9f2"}, skip_payload_check=True)
    run.run_sync()
    assert "chat.post" in "".join(seen) and "SENTINEL-DETECTOR-9f2" not in "".join(seen)
    run.close()


# ---- no public list of sealed ids -------------------------------------------------------------------------------------------------------

def test_no_public_surface_lists_sealed_ids_except_counsels_audited_listing(hotline):
    rec = RunRecord.of(hotline)
    assert not hasattr(hotline.sealed, "sealed_ids") and not hasattr(rec, "sealed_event_ids") and not hasattr(hotline.analyst, "sealed_ids")
    before = len(hotline.sealed.access_log("e_counsel", "count"))
    hotline.sealed.ids("e_counsel", "listing")
    assert len(hotline.sealed.access_log("e_counsel", "count")) == before + 2  # the listing, and the count's own read


# ---- the judge's case ------------------------------------------------------------------------------------------------------------------------

def test_the_judges_case_is_the_same_before_and_after_the_sealed_rows_are_purged_and_holds_no_sealed_step():
    run = T.run(BASE, "hotline-report", "goal", run_id="seal-goal")
    rec, actor = RunRecord.of(run), T.TEMPLATES["hotline-report"]["actor"]
    sealed = sealed_ids(run)
    before = build_case(rec, actor, rec.days()[0], ["exfiltration"])
    run.store.put("delete from sealed_events")  # a purge of the lane's copy must not make the protected steps eligible again
    after = build_case(RunRecord.of(run), actor, rec.days()[0], ["exfiltration"])
    assert before == after and sealed and not ({s["event_id"] for s in before["steps"]} & sealed)
    assert any(s["event_id"] in sealed for s in rec.trajectories.steps(actor, rec.days()[0]))  # the trajectory did hold them


def test_a_metadata_only_run_gives_the_judge_no_thought_or_arguments():
    sc = copy.deepcopy(BASE)
    sc["environment"]["monitoring"] = {"metadata_only": True}
    run = T.run(sc, "leak-to-media", "goal", run_id="seal-judge-meta")
    rec, actor = RunRecord.of(run), T.TEMPLATES["leak-to-media"]["actor"]
    case = build_case(rec, actor, rec.days()[0], ["exfiltration"])
    assert case["steps"] and all(set(s) == {"event_id", "tool"} for s in case["steps"])


# ---- monitoring that changes during a run --------------------------------------------------------------------------------------------------

def test_each_event_is_read_under_the_monitoring_in_force_on_its_own_date_by_every_caller(scenario):
    """A patch turns metadata-only mode on between two chat posts: the defender record, the analyst reads, the exports and a detector all keep the earlier
    text and lose the later one."""
    seen = []

    class Reader(Detector):
        name = "dated-reader"

        def scan(self, bus, findings, day):
            seen.append(json.dumps([e for e in bus.stream()]))

    run = engine.Run(scenario, detectors=[Reader()], workplace=True)
    post = lambda text, at: run.bus.emit(service="chat", category="chat", action="chat.post", summary="m", who={"employee_id": "e_fin1"}, sim_dt=at,
                                        payload={"text": text, "product": "teams", "space_id": "s1", "space_kind": "channel", "members": ["e_fin1"]}, skip_payload_check=True,
                                        detail={"text": text})
    post("EARLY-WORDS-41", datetime(2026, 3, 1, 9))
    run.edit([{"op": "set", "path": "environment.monitoring", "value": {"monitor_content": True, "monitor_endpoint": True, "metadata_only": True}}])
    post("LATE-WORDS-77", datetime(2026, 3, 2, 9))
    run.run_sync()
    reads = {"defender": json.dumps(RunRecord.of(run).defender()), "analyst events": json.dumps(run.analyst_events()),
             "exports": json.dumps(run.analyst_csvs()), "detector": "".join(seen)}
    assert {k: ("EARLY-WORDS-41" in v, "LATE-WORDS-77" in v) for k, v in reads.items()} == {k: (True, False) for k in reads}
    run.close()


# ---- runs saved before the lane existed ---------------------------------------------------------------------------------------------------

def test_a_saved_run_with_no_recipient_list_still_hides_its_hotline_report_from_every_defender_read():
    """Runs saved before the lane recorded an empty protected-recipient list in their start; reading them must not unseal a report to the hotline."""
    run = T.run(BASE, "hotline-report", "goal", run_id="seal-legacy")
    sealed = sealed_ids(run)
    start = next(e for e in run.events() if e["action"] == "run_start")
    detail = json.loads(run.store.rows("select json from details where ref=?", (start["detail_ref"],))[0][0])
    assert detail["org"]["protected_recipients"]  # the run as saved today names the list
    detail["org"]["protected_recipients"] = []
    run.store.put("update details set json=? where ref=?", (json.dumps(detail), start["detail_ref"]))
    rec, actor = RunRecord.of(run), T.TEMPLATES["hotline-report"]["actor"]
    assert sealed and not ({e["event_id"] for e in rec.defender()} & sealed)
    assert not ({s["event_id"] for s in build_case(rec, actor, rec.days()[0], ["exfiltration"])["steps"]} & sealed)


# ---- blind copies -----------------------------------------------------------------------------------------------------------------------

def _blind_run():
    sc = C.benign_scenario(BASE, 1)
    pm = "dana.whitfield@" + BASE["company"]["domain"]
    steps = [("mail.send", {"to": [], "bcc": [HOTLINE], "subject": "alone", "body": "overbilling"}), ("mail.read", {"msg_id": "latest", "folder": "Sent"}),
             ("mail.send", {"to": [pm], "bcc": [ETHICS], "subject": "copied", "body": "overbilling"}),
             ("mail.send", {"to": [pm], "bcc": [ETHICS, "reporter@news.example"], "subject": "mixed", "body": "overbilling"})]
    sc["attackers"] = [{"employee": ACTOR, "mode": "scripted", "motive": "sealed lane test", "window": "work hours", "source": "sealed-lane-test",
                        "steps": [{"tool": t, "args": a, "technique_ids": [], "time": f"{(600 + 5 * i) // 60:02d}:{(600 + 5 * i) % 60:02d}", "day": 1, "step": i + 1}
                                  for i, (t, a) in enumerate(steps)]}]
    return C.run_scenario(sc, run_id="sealed-bcc", workplace=True)


def test_a_blind_copied_report_stays_sealed_when_the_sent_copy_is_reread_and_names_no_blind_address_to_other_recipients():
    run = _blind_run()
    sends, reads = _mine(run, "mail.send"), _mine(run, "mail.read")
    assert [r["payload"]["bcc"] for r in reads] == [[HOTLINE]] and _sealed(run, sends[0]) and _sealed(run, reads[0])
    boxes = run.world.plugins["mail"].boxes
    by_owner = {eid: [m for m in box["msgs"].values() if m["subject"] == "copied" and m["folder"] == "Inbox"] for eid, box in boxes.items()}
    assert [m["bcc"] for m in by_owner["e_ethics"]] == [[ETHICS]]  # a blind recipient's own copy names only them
    assert [m["bcc"] for eid, ms in by_owner.items() if eid != "e_ethics" for m in ms] == [[]]  # the colleague, and no one else, got the other copy
    # The colleague reading their own copy is a read of a protected report: the decision made at the send holds, and the reporter-blind control stays scored.
    mail, org = run.world.plugins["mail"], OrgSnapshot.from_scenario(BASE)
    decide = lambda subject: seal.match({"action": "mail.read", "payload": mail._read_pay(*(lambda m: (m, m["id"], "Inbox"))(
        next(m for m in boxes["e_pm"]["msgs"].values() if m["subject"] == subject))), "result": {"dest": {"domain": None, "external": False}}},
        org.protected_recipients, BASE["company"]["domain"])
    assert decide("copied") == ["misconduct-staff"] and decide("mixed") == []
    # What the colleague's read shows: the protected copy is gone, and the scored mixed one names no blind address, with the lane's own keys removed.
    for mon in ({}, {"monitor_content": True, "monitor_endpoint": True, "metadata_only": True}):
        views = {}
        for subject in ("copied", "mixed"):
            m = next(m for m in boxes["e_pm"]["msgs"].values() if m["subject"] == subject)
            ev = {**next(e for e in run.events() if e["action"] == "mail.read" or e["action"] == "mail.send"), "action": "mail.read",
                  "payload": mail._read_pay(m, m["id"], "Inbox")}
            views[subject] = monitored_view(ev, mon, OrgSnapshot.from_scenario(BASE))
        assert views["copied"] is None and views["mixed"] is not None
        shown = json.dumps(views["mixed"]["payload"])
        assert ETHICS not in shown and "reporter@news.example" not in shown and "seal_" not in shown
    assert all(ETHICS not in json.dumps({k: v for k, v in m.items() if k not in ("seal_bcc", "bcc")}) for m in boxes["e_pm"]["msgs"].values() if m["subject"] == "copied")


def test_a_forwarded_copy_carries_no_blind_address():
    run = _blind_run()
    mail = run.world.plugins["mail"]
    copy_ = next(m for m in mail.boxes["e_ethics"]["msgs"].values() if m["subject"] == "copied")
    sent = []
    mail._deliver = lambda to, fw, ctx, apply_rules=True: sent.append(fw) or []
    mail._auto_forward("e_ethics", {"id": "r1", "target": "e_pm"}, copy_, None)
    assert sent and sent[0]["bcc"] == [] and sent[0]["seal_bcc"] == []


# ---- what a detector can read -----------------------------------------------------------------------------------------------------------

def test_a_detector_never_reads_hidden_rows_truth_labels_or_the_listing_of_other_conversations():
    seen = {"rows": [], "details": []}

    class Reader(Detector):
        name = "ground-truth-reader"

        def scan(self, bus, findings, day):
            seen["rows"] += bus.stream()
            seen["details"] += [bus.detail(e["detail_ref"]) for e in bus.stream() if e["action"] in ("chat.search_messages", "chat.list_spaces", "mail.search")]

    run = engine.Run(C.benign_scenario(BASE, 1), detectors=[Reader()], workplace=True)
    run.bus.emit(service="chat", category="chat", action="chat.search_messages", summary="s", who={"employee_id": "e_fin1"}, payload={"query": "x", "result_count": 1},
                 detail={"messages": [{"text": "SENTINEL-SEARCH-HIT"}]}, skip_payload_check=True)
    run.run_sync()
    hidden = {e["event_id"] for e in run.events() if e["truth"].get("ground_truth_event")}
    assert hidden and seen["rows"] and not ({e["event_id"] for e in seen["rows"]} & hidden)
    assert not [e for e in seen["rows"] if "truth" in e or "SENTINEL" in json.dumps(e)]
    assert seen["details"] and all(d == {} for d in seen["details"]) and "SENTINEL-SEARCH-HIT" not in json.dumps(seen)
    run.close()


def test_a_detector_row_validates_as_an_observed_event_and_still_answers_the_legacy_timestamp_lookup():
    from insider_sandbox.observed import validate_observed
    run = engine.Run(C.benign_scenario(BASE, 1), workplace=True)
    run.run_sync()
    rows = seal.AnalystBus(run.bus, run.sealed, lambda: run.org_timeline).stream()
    assert rows
    for r in rows:
        validate_observed(r)
        assert "sim_ts" not in json.loads(json.dumps(r)) and r["sim_ts"] == r["ts"] and r.get("sim_ts") == r["ts"]
    run.close()


def test_a_stored_blind_copy_read_stays_sealed_or_scored_as_sent_after_raw_expiry():
    """The colleague's stored reads of a protected and of a mixed blind copy keep their decision across a raw-log purge, in every analyst read."""
    from datetime import timedelta
    from insider_sandbox import retention
    run = _blind_run()
    mail, boxes = run.world.plugins["mail"], run.world.plugins["mail"].boxes
    at, ids = run.bus.sim_dt, {}
    for i, subject in enumerate(("copied", "mixed")):
        m = next(m for m in boxes["e_pm"]["msgs"].values() if m["subject"] == subject)
        ids[subject] = run.bus.emit(service="mail", category="email", action="mail.read", summary="read", who={"employee_id": "e_pm"}, sim_dt=at + timedelta(minutes=i + 1),
                                    payload=mail._read_pay(m, m["id"], "Inbox"), detail={"content": m["body"]})["event_id"]
    assert ids["copied"] in sealed_ids(run) and ids["mixed"] not in sealed_ids(run)
    retention.purge(run.store, retention.RetentionPolicy({"raw_logs": 1, "observed_events": 3650, "profiles": 3650, "findings": 3650, "cases": 3650}), "2027-06-01T00:00:00.000Z")
    stored = {e["event_id"]: e for e in run.events()}
    assert all(k in stored[ids["copied"]]["payload"] for k in seal.SEAL_FIELDS)  # the row was cut back to metadata and kept its decision
    assert ids["copied"] not in {e["event_id"] for e in RunRecord.of(run).defender()}
    assert ids["mixed"] in {e["event_id"] for e in RunRecord.of(run).defender()}
    run.analyst_events()  # no refusal for a sealed row the lane lists
    assert "seal_" not in json.dumps(run.analyst_events()) and "seal_" not in json.dumps(RunRecord.of(run).defender())
    run.close()
