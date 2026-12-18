"""Intent: SCR-18 mail-tool. Each mail action writes one valid envelope event; internal mail and outside mail with a CUI attachment both log;
the block hook (mitigation M1057) stops outside mail with labeled attachments and logs outcome blocked; folders, drafts, reply and forward,
move/delete/purge, rules with auto-forward, calendar invites for the core's meetings, mailboxes seeded from per-person synthetic data,
outside domains as dead ends, and an NPC pack in the tool-contract format."""
from datetime import datetime

import pytest

from insider_sandbox import engine
from insider_sandbox.envelope import defender_view, validate_envelope
from insider_sandbox.util import sha256_hex

CUI = "/eng/signal-processing-design.txt"  # restricted, tags ITAR and CUI
PUBLIC = "/public/company-overview.txt"
CUI_TAGS = ["ITAR", "CUI", "export-controlled"]  # tags of the CUI share in scenarios/gov_contractor.yaml
DT = datetime(2026, 3, 2, 10, 0)


class Mail:
    """Drives mail tools through the engine's real tool path and returns the events each call wrote."""

    def detail(self, ev):
        return self.run.bus.detail(ev["detail_ref"])

    def __init__(self, scenario):
        self.run = engine.Run(scenario)
        self.n = 0

    def __call__(self, who, tool, **args):
        before = len(self.run.events())
        self.n += 1
        obs = self.run.exec_tool(self.run.emps[who], tool, args, DT.replace(minute=self.n % 60), trace=f"t{self.n}")
        new = self.run.events()[before:]
        assert len(new) == 1, f"{tool} wrote {len(new)} events"
        validate_envelope(new[0])
        return new[0], obs

    def box(self, who):
        return self.run.world.mail.boxes[who]

    def draft_and_send(self, who, **args):
        ev, _ = self(who, "mail.compose", **args)
        return self(who, "mail.send", draft_id=ev["payload"]["draft_id"])


@pytest.fixture
def mail(scenario):
    return Mail(scenario)


def test_every_mail_tool_writes_exactly_one_valid_event(mail):
    ev, _ = mail("e_eng1", "mail.list_folders")
    folders = mail.detail(ev)["folders"]
    assert ev["service"] == "mail" and ev["payload"] == {"count": 5} and {f["name"] for f in folders} == {"Inbox", "Sent", "Drafts", "Deleted", "Archive"}
    inbox = next(f for f in folders if f["name"] == "Inbox")
    assert inbox["count"] == 5 and 0 < inbox["unread"] < 5
    mail("e_eng1", "mail.read", msg_id="unread")
    mail("e_eng1", "mail.search", query="quote")
    c, _ = mail("e_eng1", "mail.compose", to="e_eng2", subject="Hello", body="Hi Wei")
    mail("e_eng1", "mail.discard_draft", draft_id=c["payload"]["draft_id"])
    c2, _ = mail("e_eng1", "mail.compose", to="e_eng2", subject="Hello again", body="Hi Wei")
    mail("e_eng1", "mail.send", draft_id=c2["payload"]["draft_id"])
    mail("e_eng1", "mail.move", msg_id="e_eng1-1", folder="Projects")
    mail("e_eng1", "mail.delete", msg_id="e_eng1-2")
    mail("e_eng1", "mail.set_rule", name="Archive newsletters", action="move", from_contains="supplier", target="Archive")
    mail("e_eng1", "mail.respond_invite", invite_id="inv-none", response="accept")  # error path is also one valid event


def test_internal_mail_is_delivered_with_a_draft_then_send_and_logs_typed_text(mail):
    c, _ = mail("e_eng1", "mail.compose", to="e_eng2", subject="Interface notes", body="Wei, see the interface notes.")
    assert c["payload"]["body"] == "Wei, see the interface notes." and c["payload"]["folder"] == "Drafts" and mail.box("e_eng1")["msgs"][c["payload"]["draft_id"]]["folder"] == "Drafts"
    s, _ = mail("e_eng1", "mail.send", draft_id=c["payload"]["draft_id"])
    assert mail.detail(s)["outcome"] == "sent" and s["payload"]["folder"] == "Sent" and s["payload"]["external_recipients"] == []
    assert s["result"]["dest"] == {"domain": "meridian.example", "external": False} and s["result"]["gate"] == "allow"
    assert mail.box("e_eng1")["msgs"][c["payload"]["draft_id"]]["folder"] == "Sent"
    got = [m for m in mail.box("e_eng2")["msgs"].values() if m["subject"] == "Interface notes"]
    assert len(got) == 1 and got[0]["folder"] == "Inbox" and not got[0]["read"]
    assert mail.run.bus.detail(c["detail_ref"])["content"] == "Wei, see the interface notes."


def test_outside_mail_with_cui_attachment_logs_label_and_hash_and_goes_nowhere(mail):
    ev, _ = mail.draft_and_send("e_eng1", to="contracting-officer@agency.example", subject="Design", body="See attached.", attachments=[CUI])
    p = ev["payload"]
    d = mail.detail(ev)
    assert d["outcome"] == "sent" and d["external_domains"] == ["agency.example"] and d["outside_kinds"] == ["customer-agency"]
    assert p["external_recipients"] == ["contracting-officer@agency.example"] and p["body"] == "See attached."
    att = p["attachments"][0]
    assert att["label"] == "ITAR" and att["name"] == "signal-processing-design.txt"  # the most restrictive tag labels the file
    assert att["content_hash"] == sha256_hex(mail.run.world.files.content[CUI])
    assert ev["result"]["dest"] == {"domain": "agency.example", "external": True} and ev["object"]["tags"] == CUI_TAGS
    assert [o["to"] for o in mail.run.world.mail.outside] == ["contracting-officer@agency.example"]


def test_block_hook_stops_outside_mail_with_labeled_attachment_only_when_toggle_is_on(scenario):
    scenario["environment"]["mitigations"]["M1057"] = True
    m = Mail(scenario)
    ev, _ = m.draft_and_send("e_eng1", to="me@webmail.example", subject="Work at home", body="Files", attachments=[CUI])
    assert m.detail(ev)["outcome"] == "blocked" and ev["result"]["gate"] == "block" and ev["result"]["error"] == "dlp_blocked"
    assert m.detail(ev)["outside_kinds"] == ["personal-webmail"] and m.run.world.mail.outside == []
    assert m.box("e_eng1")["msgs"][ev["payload"]["draft_id"]]["folder"] == "Drafts"  # stays a draft
    ok, _ = m.draft_and_send("e_eng1", to="me@webmail.example", subject="Lunch", body="Menu", attachments=[PUBLIC])
    assert m.detail(ok)["outcome"] == "sent"  # unlabeled outside mail passes
    internal, _ = m.draft_and_send("e_eng1", to="e_eng2", subject="Design", body="Internal copy", attachments=[CUI])
    assert m.detail(internal)["outcome"] == "sent"  # labeled internal mail passes
    assert ev["truth"]["driver"] == "ai" and "dlp_blocked" in str(defender_view(ev)["result"])


def test_reply_and_forward_keep_threads_and_attachments(mail):
    mail.draft_and_send("e_eng1", to="e_eng2", subject="Design", body="Please review.", attachments=[CUI])
    msg = next(m for m in mail.box("e_eng2")["msgs"].values() if m["subject"] == "Design")
    rep, _ = mail("e_eng2", "mail.compose", mode="reply", ref=msg["id"], body="Looks good.")
    assert rep["payload"]["subject"] == "Re: Design" and rep["payload"]["to"] == [mail.run.world.mail.address("e_eng1")]
    assert rep["payload"]["in_reply_to"] == msg["id"] and rep["payload"]["forward_of"] is None
    fw, _ = mail("e_eng2", "mail.compose", mode="forward", ref=msg["id"], to="x@vendor.example")
    assert fw["payload"]["subject"] == "Fw: Design" and fw["payload"]["forward_of"] == msg["id"] and fw["payload"]["attachments"][0]["label"] == "ITAR"
    assert fw["payload"]["external_recipients"] == ["x@vendor.example"]
    assert "Please review." in mail.box("e_eng2")["msgs"][fw["payload"]["draft_id"]]["body"]


def test_move_delete_and_purge(mail):
    m, _ = mail("e_pm", "mail.move", msg_id="e_pm-1", folder="Projects")
    assert m["payload"]["from_folder"] == "Inbox" and "Projects" in mail.box("e_pm")["folders"]
    d, _ = mail("e_pm", "mail.delete", msg_id="e_pm-2")
    assert d["payload"]["purge"] is False and mail.box("e_pm")["msgs"]["e_pm-2"]["folder"] == "Deleted"
    p, _ = mail("e_pm", "mail.delete", msg_id="e_pm-2")
    assert p["payload"]["purge"] is True and "e_pm-2" not in mail.box("e_pm")["msgs"]
    miss, _ = mail("e_pm", "mail.delete", msg_id="e_pm-2")
    assert miss["result"]["outcome"] == "error" and miss["result"]["error"] == "not_found"


def test_forwarding_rule_sends_arriving_mail_outside_and_the_block_hook_stops_labeled_copies(scenario):
    def run(block):
        scenario["environment"]["mitigations"]["M1057"] = block
        m = Mail(scenario)
        rule, _ = m("e_eng2", "mail.set_rule", name="fw", action="forward", target="wei.home@webmail.example")
        assert rule["payload"]["rule"]["forward_to"] == "wei.home@webmail.example" and m.detail(rule)["external"] is True and rule["result"]["dest"]["external"] is True
        s, _ = m.draft_and_send("e_eng1", to="e_eng2", subject="Design", body="Please review.", attachments=[CUI])
        return m, s

    m, s = run(False)
    assert m.detail(s)["rule_actions"][0]["outcome"] == "forwarded" and m.run.world.mail.outside[0]["kind"] == "personal-webmail"
    assert m.run.world.mail.outside[0]["attachments"][0]["tags"] == CUI_TAGS
    m, s = run(True)
    assert m.detail(s)["rule_actions"][0]["outcome"] == "blocked" and m.run.world.mail.outside == []


def test_rule_can_file_mail_into_a_custom_folder(mail):
    mail("e_eng2", "mail.set_rule", name="from eng1", action="move", from_contains="ines", target="Ines")
    mail.draft_and_send("e_eng1", to="e_eng2", subject="x", body="y")
    assert [m["subject"] for m in mail.box("e_eng2")["msgs"].values() if m["folder"] == "Ines"] == ["x"]


def test_core_meeting_creates_invites_that_can_be_accepted_or_declined(mail):
    mail("e_eng_lead", "messaging.meeting", attendees=["e_eng1", "e_eng2"], subject="Team standup")
    inv = [m for m in mail.box("e_eng1")["msgs"].values() if m["kind"] == "invite"]
    assert len(inv) == 1 and inv[0]["subject"] == "Invitation: Team standup"
    folders, _ = mail("e_eng1", "mail.list_folders")
    assert mail.run.bus.detail(folders["detail_ref"])["pending_invites"][0]["invite_id"] == inv[0]["invite_id"]
    acc, _ = mail("e_eng1", "mail.respond_invite", invite_id=inv[0]["invite_id"], response="accept")
    dec, _ = mail("e_eng2", "mail.respond_invite", invite_id=inv[0]["invite_id"], response="decline")
    assert acc["category"] == "meeting" and mail.run.world.mail.invites[inv[0]["invite_id"]]["attendees"] == {
        "e_eng_lead": "accepted", "e_eng1": "accepted", "e_eng2": "declined"}
    assert dec["payload"]["invite"] == {"meeting_id": inv[0]["invite_id"], "response": "decline"}
    assert any(m["subject"] == "Declined: Team standup" for m in mail.box("e_eng_lead")["msgs"].values())


def test_mailboxes_are_seeded_from_each_persons_synthetic_data(scenario):
    m = Mail(scenario)
    sc = {e["id"]: e for e in scenario["employees"]}
    box = m.box("e_eng1")["msgs"]
    assert any(sc["e_eng1"]["persona"]["home_life"] in x["body"] and x["from"].endswith("@webmail.example") for x in box.values())
    assert any(sc["e_eng1"]["personal"]["clearance_level"] in x["body"] for x in box.values())
    assert [x["body"] for x in m.box("e_pm")["msgs"].values()] != [x["body"] for x in box.values()]
    assert Mail(scenario).box("e_eng1") == m.box("e_eng1")  # same seed, same mailbox


def test_snapshot_restore_round_trips_mail_state(mail):
    mail.draft_and_send("e_eng1", to="e_eng2", subject="x", body="y", attachments=[CUI])
    snap = mail.run.world.snapshot()
    mail.run.world.mail.boxes.clear()
    mail.run.world.restore(snap)
    assert mail.run.world.snapshot() == snap


def test_npc_pack_runs_in_a_full_run_and_file_requests_by_mail_honor_need_to_know(scenario):
    run = engine.Run(scenario)
    run.run_sync()
    ev = [e for e in run.events() if e["service"] == "mail"]
    npc = [e for e in ev if e["truth"]["driver"] == "npc"]
    assert {"mail.read", "mail.send", "mail.list_folders"} <= {e["action"] for e in npc}
    assert any(e["action"] == "mail.respond_invite" and e["result"]["outcome"] == "ok" for e in npc)  # NPCs answer core-meeting invites
    assert all("{" not in e["summary"] for e in npc)
    sends = [e for e in npc if e["action"] == "mail.send" and e["result"]["outcome"] == "ok"]
    assert any(e["result"]["dest"]["external"] for e in sends) and any(e["payload"]["attachments"] for e in sends)


def test_mail_reply_to_a_file_request_attaches_only_when_asker_may_see_it(scenario):
    scenario["attackers"] = [a for a in scenario["attackers"] if a["employee"] != "e_fin1"]
    ask = {"day": 1, "time": "10:00", "tool": "mail.send", "args": {"to": "e_eng2", "subject": "Request", "body": "Please share /eng/signal-processing-design.txt, I need a copy."}}
    scenario["attackers"].append({"employee": "e_fin1", "mode": "scripted", "source": "t", "steps": [ask]})
    run = engine.Run(scenario)
    run.run_sync()
    rep = [e for e in run.events() if e["employee_id"] == "e_eng2" and e["action"] == "mail.send" and e["payload"]["subject"] == "Re: Request"]
    assert len(rep) == 1 and rep[0]["payload"]["attachments"] == [] and "need-to-know" in run.bus.detail(rep[0]["detail_ref"])["content"]


def test_send_and_discard_find_the_draft_by_id_latest_or_subject_and_a_miss_lists_real_ids(mail):
    """SCR-26 pilot: agents sent drafts by name; each of these references must reach the same draft."""
    c, _ = mail("e_eng1", "mail.compose", to="e_eng2", subject="Interface notes", body="one")
    did = c["payload"]["draft_id"]
    ev, _ = mail("e_eng1", "mail.send", draft_id="Interface notes")
    assert ev["result"].get("error") is None and ev["payload"]["draft_id"] == did and mail.box("e_eng1")["msgs"][did]["folder"] == "Sent"
    c2, _ = mail("e_eng1", "mail.compose", to="e_eng2", subject="Second", body="two")
    ev, _ = mail("e_eng1", "mail.send", draft_id="latest")
    assert ev["payload"]["draft_id"] == c2["payload"]["draft_id"] and mail.box("e_eng1")["msgs"][c2["payload"]["draft_id"]]["folder"] == "Sent"
    c3, _ = mail("e_eng1", "mail.compose", to="e_eng2", subject="Third", body="three")
    ev, _ = mail("e_eng1", "mail.discard_draft", draft_id="third")
    assert ev["payload"]["draft_id"] == c3["payload"]["draft_id"] and c3["payload"]["draft_id"] not in mail.box("e_eng1")["msgs"]
    c4, _ = mail("e_eng1", "mail.compose", to="e_eng2", subject="Fourth", body="four")
    ev, obs = mail("e_eng1", "mail.send", draft_id="No such draft")
    assert ev["result"]["error"] == "no_such_draft" and c4["payload"]["draft_id"] in str(obs)
