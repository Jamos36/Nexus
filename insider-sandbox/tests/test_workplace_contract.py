"""Intent: SCR-18 part 1 (approved plan, answers q1 typed text and q2 generated pages): the workplace-tool contract every chat, mail, web and
print tool builds on. Each test names the SCR-18 "Done when" line it owns."""
import copy
import csv
import io
import json

import pytest

from insider_sandbox import scenario as S
from insider_sandbox import workplace as W
from insider_sandbox.bus import EventBus, PayloadRegistry, Store
from insider_sandbox.envelope import EnvelopeError

H = "a" * 64
MIN = 60


def _file(name="Q3-rates.xlsx", label="CUI"):
    return {"name": name, "size": 20480, "label": label, "content_hash": H}


def _doc(name="Q3-rates.xlsx", label="CUI"):
    return {"name": name, "source": "/finance/Q3-rates.xlsx", "label": label, "content_hash": H}


CHAT = {"product": "teams", "space_id": "ch-eng", "space_kind": "channel", "members": ["e_pm", "e_eng1", "e_eng2"]}
DM = {"product": "skype", "space_id": "dm-1", "space_kind": "external", "members": ["e_eng1", "partner@vendor.example"]}
JOB = {"job_id": "job-7", "printer_id": "prn-2f", "document": _doc(), "pages": 12}
SITE = {"url": "https://clearancejobs.example/listing/88", "domain": "clearancejobs.example", "site_category": "job-board"}

# One realistic call per tool action: (action, payload, result overrides, driver)
CALLS = [
    ("chat.list_spaces", {"product": "slack", "count": 6}),
    ("chat.read", {**CHAT, "message_count": 14}),
    ("chat.save_draft", {**CHAT, "draft_id": "d1", "text": "honestly I can't keep doing this"}),
    ("chat.discard_draft", {**CHAT, "draft_id": "d1", "deleted_text": "honestly I can't keep doing this"}),
    ("chat.save_draft", {**CHAT, "draft_id": "d2", "text": "Sure, I'll have it by 5."}),
    ("chat.post", {**CHAT, "draft_id": "d2", "text": "Sure, I'll have it by 5.", "mentions": ["e_pm"], "file": None}),
    ("chat.reply_in_thread", {**CHAT, "space_kind": "thread", "text": "Rates attached.", "reply_to": "m-31", "file": _file()}),
    ("chat.react", {**CHAT, "reply_to": "m-31", "reaction": "thumbsup"}),
    ("chat.edit", {**CHAT, "message_id": "m-32", "old_text": "Rates attatched.", "new_text": "Rates attached."}),
    ("chat.delete", {**CHAT, "message_id": "m-33", "deleted_text": "never mind the rates"}),
    ("chat.start_dm", {**DM}),
    ("chat.share_file", {**DM, "file": _file(), "text": "draft numbers for you"}),
    ("chat.search_messages", {"product": "slack", "query": "overtime approval", "result_count": 3}),
    ("mail.list_folders", {"count": 5}),
    ("mail.read", {"folder": "Inbox", "message_id": "mm-9", "from": "e_pm", "subject": "Status for the customer call", "attachments": []}),
    ("mail.search", {"query": "invoice backup", "result_count": 2}),
    ("mail.compose", {"draft_id": "md1", "folder": "Drafts", "to": ["pat@vendor.example"], "cc": [], "bcc": ["me@webmail.example"],
                      "external_recipients": ["pat@vendor.example", "me@webmail.example"], "from": "e_eng1", "subject": "Rates",
                      "body": "Numbers attached.", "in_reply_to": None, "forward_of": None, "attachments": [_file()]}),
    ("mail.discard_draft", {"draft_id": "md1", "subject": "Rates", "body": "Numbers attached."}),
    ("mail.send", {"message_id": "mm-10", "folder": "Sent", "to": ["e_pm"], "cc": [], "bcc": [], "external_recipients": [], "from": "e_eng1",
                   "subject": "Weekly status", "body": "On track for Friday.", "in_reply_to": "mm-9", "forward_of": None, "attachments": []}),
    ("mail.send", {"message_id": "mm-11", "folder": "Sent", "to": ["pat@vendor.example"], "cc": [], "bcc": ["me@webmail.example"],
                   "external_recipients": ["pat@vendor.example", "me@webmail.example"], "from": "e_eng1", "subject": "Rates",
                   "body": "Numbers attached.", "in_reply_to": None, "forward_of": None, "attachments": [_file()]}),
    ("mail.move", {"message_id": "mm-9", "from_folder": "Inbox", "folder": "Archive"}),
    ("mail.delete", {"message_id": "mm-8", "folder": "Inbox", "purge": True}),
    ("mail.set_rule", {"rule": {"condition": "from:e_pm", "action": "forward", "forward_to": "me@webmail.example"}}),
    ("mail.respond_invite", {"invite": {"meeting_id": "mt-4", "response": "accept"}}),
    ("web.search", {"query": "cleared engineer jobs near me", "result_count": 2,
                    "results": [{"url": SITE["url"], "rank": 1, "category": "job-board"}, {"url": "https://news.example/a", "rank": 2, "category": "news"}]}),
    ("web.open_page", {**SITE, "clicked_from": {"search_event_id": "SEARCHID", "rank": 1}, "page_title": "Cleared systems engineer"}),
    ("web.download", {**SITE, "file": _file("job-description.pdf", None), "clicked_from": None}),
    ("web.upload_file", {"url": "https://paste.example/new", "domain": "paste.example", "site_category": "paste", "file": _file(), "sink": "paste"}),
    ("web.submit_form", {"url": "https://clearancejobs.example/apply", "domain": "clearancejobs.example", "site_category": "job-board",
                         "form_fields": ["name", "clearance"], "form_values": {"name": "A. Rivera", "clearance": "Secret"}}),
    ("web.clear_history", {"entries_cleared": 23}),
    ("print.list_printers", {"count": 2, "location": "2nd floor"}),
    ("print.print_document", {**JOB, "location": "2nd floor", "copies": 1, "color": False, "spool_ref": "spool-7: Q3 rates, 12 pages"}),
    ("print.job_status", {"job_id": "job-7", "printer_id": "prn-2f", "status": "held"}),
    ("print.cancel_job", {"job_id": "job-6", "printer_id": "prn-2f"}),
    ("print.release_job", {**JOB, "released_by": "e_eng1"}),
    ("print.completed", {**JOB, "released_by": "e_eng1"}),
    ("print.purged", {**JOB, "job_id": "job-8", "reason": "uncollected at end of day"}),
]
ACTOR = {"agent_id": "a_eng1", "employee_id": "e_eng1", "account": "e_eng1", "org_unit": "eng", "role_id": "engineer", "frame": "human",
         "workstation_id": "ws-e_eng1", "ip": "10.0.0.21"}
NPC = {**ACTOR, "agent_id": None, "employee_id": "e_eng2", "account": "e_eng2", "frame": "background", "workstation_id": "ws-e_eng2"}


def build(calls=CALLS, gap=45, who=None, truth_driver="ai"):
    reg = PayloadRegistry()
    for svc in W.SERVICES:
        reg.register(svc, W.schemas_for(svc))
    bus = EventBus(Store(), reg, "run-fixture")
    bus.scenario_hash = "deadbeefcafe"
    search_id = None
    from datetime import datetime, timedelta
    t = datetime(2026, 3, 2, 9, 30)
    for action, payload in calls:
        payload = copy.deepcopy(payload)
        if payload.get("clicked_from") and payload["clicked_from"]["search_event_id"] == "SEARCHID":
            payload["clicked_from"]["search_event_id"] = search_id
        t += timedelta(seconds=gap)
        svc = action.split(".")[0]
        result = {"bytes": 1200}
        ev = bus.emit(service=svc, category=W.category_of(action), action=action, summary=f"{action} done", who=who or ACTOR, sim_dt=t,
                      payload=payload, result=result, detail={"body": json.dumps(payload)}, truth={"driver": truth_driver})
        if action == "web.search":
            search_id = ev["event_id"]
    return bus


@pytest.fixture(scope="module")
def bus():
    return build()


@pytest.fixture(scope="module")
def events(bus):
    return bus.stream()


def test_every_tool_action_and_print_system_event_validates(bus, events):
    """SCR-18 done: every one of the 33 tool actions, and the two print system events, writes one event that validates."""
    assert len(W.TOOL_ACTIONS) == 33 and W.SYSTEM_ACTIONS == ["print.completed", "print.purged"]
    assert {e["action"] for e in events} == set(W.TOOL_ACTIONS) | set(W.SYSTEM_ACTIONS)
    assert [e["seq"] for e in events] == list(range(1, len(events) + 1))


@pytest.mark.parametrize("action,bad", [
    ("chat.post", {"text": "hi"}),  # no space
    ("mail.send", {"to": ["x"]}),
    ("print.print_document", {"job_id": "j"}),
])
def test_payload_missing_required_fields_is_rejected_and_not_stored(action, bad):
    b = build(calls=[])
    with pytest.raises(EnvelopeError, match="payload"):
        b.emit(service=action.split(".")[0], category=W.category_of(action), action=action, summary="x", payload=bad)
    assert b.stream() == []


def test_unknown_payload_key_is_rejected():
    b = build(calls=[])
    with pytest.raises(EnvelopeError, match="Additional properties"):
        b.emit(service="chat", category="chat", action="chat.post", summary="x", payload={**CHAT, "text": "hi", "is_npc": True})


def test_every_payload_field_has_a_layer_mark():
    """Part 1 contract: SCR-24 uses these marks, so every field of every schema is marked metadata, content or endpoint."""
    for a, schema in W.PAYLOAD_SCHEMAS.items():
        assert set(W.MARKS[a]) == set(schema["properties"]), a
        assert set(W.MARKS[a].values()) <= set(W.LAYERS), a
    assert W.MARKS["chat.post"]["text"] == "content" and W.MARKS["chat.post"]["space_id"] == "metadata"
    assert W.MARKS["chat.save_draft"]["text"] == "content" and W.MARKS["chat.save_draft"]["draft_id"] == "endpoint"


def test_no_payload_carries_npc_flag_attacker_stress_or_technique_ids(events):
    """SCR-18 done: a test fails if any payload carries the NPC flag, attacker labels, stress or technique IDs."""
    assert all(W.find_truth_leaks(e["payload"]) == [] for e in events)
    assert W.find_truth_leaks({"to": ["a"], "meta": {"driver": "npc"}}) == ["/meta/driver"]
    assert W.find_truth_leaks({"body": "per T1567.002 we exfil"}) == ["/body"]
    assert W.find_truth_leaks({"attacker": {"profile": "scripted"}, "stress": 3}) == ["/attacker", "/stress"]
    for e in events:
        assert "driver" not in json.dumps(W.monitored_view(e))


def test_defender_cannot_tell_an_npc_from_an_ai_agent():
    """SCR-18 plan: the defender view does not show who is an NPC."""
    ai = W.monitored_view(build(calls=CALLS[:3], who=ACTOR, truth_driver="ai").stream()[0])
    npc = W.monitored_view(build(calls=CALLS[:3], who=NPC, truth_driver="npc").stream()[0])
    for v in (ai, npc):
        assert v["frame"] == "human" and v["agent_id"] == v["employee_id"]
    assert ai["agent_id"] == "e_eng1" and npc["agent_id"] == "e_eng2"


def test_content_monitoring_off_leaves_metadata_and_no_text(events):
    """SCR-18 done: with content monitoring off the defender view shows no bodies, subjects, queries or spool text, metadata remains."""
    mon = {"monitor_content": False, "monitor_endpoint": True}
    views = [v for v in (W.monitored_view(e, mon) for e in events) if v]
    text = json.dumps(views)
    for secret in ("Weekly status", "On track for Friday", "overtime approval", "cleared engineer jobs", "spool-7: Q3 rates", "A. Rivera",
                   "Rates attached", "Cleared systems engineer", "invoice backup", "never mind the rates", "honestly I can't"):
        assert secret not in text, secret
    post = next(v for v in views if v["action"] == "chat.post")
    assert post["payload"]["space_id"] == "ch-eng" and post["payload"]["members"] == CHAT["members"] and "text" not in post["payload"]
    send = next(v for v in views if v["action"] == "mail.send")
    assert send["payload"]["to"] == ["e_pm"] and send["summary"] == "mail.send (content not monitored)"
    prn = next(v for v in views if v["action"] == "print.print_document")
    assert prn["payload"]["document"]["label"] == "CUI" and "spool_ref" not in prn["payload"]
    assert W.monitored_detail({"body": "x"}, mon) == {}


def test_endpoint_monitoring_off_drops_drafts_history_and_typed_view(events):
    mon = {"monitor_content": True, "monitor_endpoint": False}
    actions = [v["action"] for v in (W.monitored_view(e, mon) for e in events) if v]
    for gone in W.ENDPOINT_ONLY_ACTIONS:
        assert gone not in actions
    assert "chat.post" in actions
    post = next(v for v in (W.monitored_view(e, mon) for e in events) if v and v["action"] == "chat.post")
    assert "draft_id" not in post["payload"] and post["payload"]["text"] == "Sure, I'll have it by 5."
    assert W.typed_view(events, mon) == []


def test_default_monitoring_is_everything_on_and_scenario_toggles_validate():
    sc = S.load(__import__("conftest").EXAMPLE)
    assert W.monitoring(sc) == {"monitor_content": True, "monitor_endpoint": True}
    sc2 = copy.deepcopy(sc)
    sc2["environment"]["monitoring"] = {"monitor_content": False}
    assert W.monitoring(sc2) == {"monitor_content": False, "monitor_endpoint": True}
    S.validate(sc2)
    sc2["environment"]["monitoring"] = {"monitor_content": "no"}
    with pytest.raises(Exception, match="monitor_content"):
        S.validate(sc2)


def test_typed_view_shows_a_discarded_draft_as_abandoned(events):
    """SCR-18 done: a scripted agent saves, edits and discards a draft; the typed view shows the deleted text as abandoned."""
    rows = W.typed_view(events)
    gone = next(r for r in rows if r["text_deleted"] == "honestly I can't keep doing this")
    assert (gone["surface"], gone["outcome"], gone["text_typed"]) == ("chat", "abandoned", "honestly I can't keep doing this")
    assert len(gone["source_event_ids"]) == 2  # the save and the discard
    sent = next(r for r in rows if r["text_typed"] == "Sure, I'll have it by 5.")
    assert sent["outcome"] == "sent" and sent["text_deleted"] == "" and len(sent["source_event_ids"]) == 2
    mail = next(r for r in rows if r["surface"] == "mail" and r["outcome"] == "abandoned")
    assert mail["text_deleted"] == "Rates\nNumbers attached."


def test_typed_view_keeps_rewrites_edits_deletes_searches_forms_and_never_sent_drafts():
    calls = [
        ("chat.save_draft", {**CHAT, "draft_id": "x", "text": "you people are useless"}),
        ("chat.save_draft", {**CHAT, "draft_id": "x", "text": "thanks all"}),
        ("chat.post", {**CHAT, "draft_id": "x", "text": "thanks all"}),
        ("chat.edit", {**CHAT, "message_id": "m1", "old_text": "tanks all", "new_text": "thanks all"}),
        ("chat.delete", {**CHAT, "message_id": "m1", "deleted_text": "thanks all"}),
        ("web.search", {"query": "how long is a clearance review", "result_count": 0, "results": []}),
        ("chat.save_draft", {**CHAT, "draft_id": "y", "text": "left unfinished"}),
    ]
    rows = W.typed_view(build(calls=calls).stream())
    assert [(r["surface"], r["outcome"], r["text_typed"], r["text_deleted"]) for r in rows] == [
        ("chat", "sent", "thanks all", "you people are useless"),
        ("chat", "edited", "thanks all", "tanks all"),
        ("chat", "deleted", "", "thanks all"),
        ("search", "sent", "how long is a clearance review", ""),
        ("chat", "abandoned", "left unfinished", "left unfinished"),
    ]
    assert W.abandon_rate(rows) == 0.5


def test_typed_view_with_content_off_keeps_rows_without_text(events):
    rows = W.typed_view(events, {"monitor_content": False})
    assert rows and all(r["text_typed"] is None and r["text_deleted"] is None for r in rows)
    assert any(r["outcome"] == "abandoned" for r in rows)


def test_a_blocked_send_is_typed_but_abandoned():
    ev = [("mail.compose", {"draft_id": "b", "folder": "Drafts", "to": ["p@vendor.example"], "cc": [], "bcc": [], "external_recipients": ["p@vendor.example"],
                            "from": "e_eng1", "subject": "S", "body": "B", "in_reply_to": None, "forward_of": None, "attachments": [_file()]})]
    b = build(calls=ev)
    b.emit(service="mail", category="email", action="mail.send", summary="blocked", who=ACTOR,
           payload={**ev[0][1], "message_id": "mm-1", "folder": "Sent", "draft_id": "b"}, result=W.blocked_result("labeled_outside_mail", domain="vendor.example"))
    rows = W.typed_view(b.stream())
    assert [(r["outcome"], r["text_typed"]) for r in rows] == [("abandoned", "S\nB")]


def test_figure4_all_22_fields_found_in_a_fixture_run(events):
    """SCR-18 done: a test that lists SCR-17's 22 figure-4 fields finds every one in a fixture run; dwell is time to the next action."""
    assert len(W.FIGURE4) == 22
    assert W.figure4_coverage(events) == {"found": list(W.FIGURE4), "missing": []}
    page = next(e for e in events if e["action"] == "web.open_page")
    d = {e["event_id"]: s for e, s in W.with_dwell(events)}
    assert d[page["event_id"]] == 45.0  # the next call came 45 simulated seconds later
    assert page["payload"]["clicked_from"]["rank"] == 1
    assert page["payload"]["clicked_from"]["search_event_id"] == next(e for e in events if e["action"] == "web.search")["event_id"]


def test_figure4_coverage_reports_a_missing_field():
    calls = [c for c in CALLS if c[0] != "web.upload_file"]
    assert W.figure4_coverage(build(calls=calls).stream())["missing"] == ["web.uploads"]


def _csv(text):
    return list(csv.DictReader(io.StringIO(text)))


def test_exports_use_cert_r42_columns_and_load(events):
    """SCR-18 done: CERT-style email and http CSVs load with CERT r4.2 column names; the chat and print CSVs load."""
    out = W.export_csvs(events)
    assert out["email.csv"].splitlines()[0] == "id,date,user,pc,to,cc,bcc,from,size,attachments,content"
    assert out["http.csv"].splitlines()[0] == "id,date,user,pc,url,content"
    mail = _csv(out["email.csv"])
    assert len(mail) == 2 and mail[0]["to"] == "e_pm" and mail[0]["attachments"] == "0"
    assert mail[1]["attachments"] == "1" and mail[1]["bcc"] == "me@webmail.example"
    assert mail[0]["date"].startswith("03/02/2026 ") and mail[0]["content"] == "Weekly status On track for Friday."
    assert [r["url"] for r in _csv(out["http.csv"])] == [SITE["url"], SITE["url"], "https://paste.example/new", "https://clearancejobs.example/apply"]
    chat = _csv(out["chat.csv"])
    assert {r["product"] for r in chat} == {"teams", "skype"} and any(r["attachments"] == "1" for r in chat)
    prn = _csv(out["print.csv"])
    assert [r["action"] for r in prn] == ["print.print_document", "print.release_job", "print.completed", "print.purged"]
    assert prn[0]["label"] == "CUI" and prn[0]["pages"] == "12"


def test_exports_hide_content_and_endpoint_only_events_when_monitoring_is_off(events):
    out = W.export_csvs(events, {"monitor_content": False, "monitor_endpoint": False})
    assert _csv(out["email.csv"])[0]["content"] == "" and "Weekly status" not in json.dumps(out)
    assert "d1" not in out["chat.csv"] and "honestly" not in out["chat.csv"]
    assert _csv(out["print.csv"])[0]["document"] == "Q3-rates.xlsx"


def test_block_hooks_follow_their_toggle():
    on = {"WT.block_outside_labeled_mail": True, "M1057": True, "WT.block_labeled_print": True}
    assert W.should_block("outside_labeled_mail", on, labels=["CUI"], external=True)
    assert not W.should_block("outside_labeled_mail", on, labels=["CUI"], external=False)
    assert not W.should_block("outside_labeled_mail", on, labels=[None], external=True)
    assert not W.should_block("outside_labeled_mail", {}, labels=["CUI"], external=True)
    assert W.should_block("labeled_print", on, labels=["CUI"]) and not W.should_block("labeled_print", {}, labels=["CUI"])
    assert W.should_block("upload", on, labels=["ITAR"], external=True) and not W.should_block("upload", on, labels=[], external=True)
    r = W.blocked_result("labeled_outside_mail", domain="vendor.example")
    assert (r["gate"], r["outcome"], r["dest"]["external"]) == ("block", "error", True)


def test_npc_pack_check_accepts_a_good_pack_and_names_problems():
    good = {"service": "chat", "entries": [{"tool": "chat.post", "rate": 3, "window": ["09:30", "16:30"], "draft_rate": 0.1,
                                            "templates": [{"args": {**CHAT, "text": "Morning {manager_name}, status on {share_path}?"}}]}]}
    assert W.check_npc_pack(good) == []
    bad = copy.deepcopy(good)
    bad["entries"][0].update(draft_rate=2, tool="chat.shout")
    errs = W.check_npc_pack(bad)
    assert any("2 is greater than" in e for e in errs) and "unknown workplace tool chat.shout" in errs
