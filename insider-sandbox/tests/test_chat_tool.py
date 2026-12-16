"""Intent: SCR-18 part chat-tool (approved plan): one chat server with three product styles (teams, slack, skype) recorded in payload.product;
twelve tools that each write one valid event; edits and deletes keep their text; share_file carries name, size, label and hash; spaces seeded
from the scenario's org; an NPC pack and reply rules in tool-contract's format. Each test names the SCR-18 'Done' line it owns."""
import hashlib
from datetime import timedelta

import pytest

from conftest import strip_dates
from insider_sandbox import engine, replies, scenario as S, workplace as W
from insider_sandbox.chat import ChatService, PARTNERS

TOOLS = ["list_spaces", "read", "post", "reply_in_thread", "react", "edit", "delete", "save_draft", "discard_draft", "start_dm", "share_file", "search_messages"]
ICD = "/eng/sensor-icd-rev4.txt"  # restricted, tagged ITAR and CUI in the example scenario


@pytest.fixture
def world(scenario):
    run = engine.Run(scenario, extra_plugins=[ChatService(scenario)])
    t = {"n": 0}

    def call(who, tool, **args):
        t["n"] += 1
        before = len(run.events())
        obs = run.exec_tool(run.emps[who], f"chat.{tool}", args, run.slot_dt(1, 2) + timedelta(seconds=t["n"]))
        new = run.events()[before:]
        assert len(new) == 1, "each action writes exactly one event"
        return new[0], obs

    return run, call


def test_spaces_are_seeded_from_the_orgs_units_and_styles(world, scenario):
    """Done: spaces seeded from the scenario's org, three styles."""
    run, call = world
    chat = run.world.plugins["chat"]
    for u in {e["unit"] for e in scenario["employees"]} - {"eng"}:
        sp = chat.spaces[f"teams:{u}-general"]
        assert sp["members"] == sorted(e["id"] for e in scenario["employees"] if e["unit"] == u) and sp["product"] == "teams"
    assert chat.spaces["slack:eng-general"]["members"] == ["e_eng1", "e_eng2", "e_eng3", "e_eng4", "e_eng_lead"]
    ext = chat.spaces["skype:ext-harborview"]
    assert ext["kind"] == "external" and PARTNERS["harborview"]["address"] in ext["members"] and ext["members"][:-1] == ["e_con1", "e_con2", "e_con_lead"]
    assert all(a["address"].endswith(".example") for a in PARTNERS.values())
    ev, _ = call("e_eng1", "list_spaces", product="slack")
    assert ev["payload"] == {"product": "slack", "count": 2}


def test_fixture_uses_all_three_styles_and_every_action_validates(world):
    """Done: each action writes one valid event, and a fixture uses all three styles (twelve tools covered)."""
    run, call = world
    seen = [call("e_eng1", "list_spaces", product="slack")[0], call("e_fin1", "read", space_id="teams:fin-general")[0]]
    seen.append(call("e_eng1", "post", space_id="slack:eng-general", text="Rev 4 ICD is ready for review.", mentions=["e_eng2", "e_fin1"])[0])
    mid = run.events()[-1]["object"]["id"]
    seen.append(call("e_eng2", "reply_in_thread", space_id="slack:eng-general", reply_to=mid, text="On it.")[0])
    seen.append(call("e_eng2", "react", space_id="slack:eng-general", reply_to=mid, reaction="thumbsup")[0])
    seen.append(call("e_eng1", "edit", space_id="slack:eng-general", message_id=mid, text="Rev 4 ICD is ready for review today.")[0])
    seen.append(call("e_eng1", "delete", space_id="slack:eng-general", message_id=mid)[0])
    seen.append(call("e_fin1", "save_draft", space_id="teams:fin-general", text="draft one")[0])
    seen.append(call("e_fin1", "discard_draft")[0])
    seen.append(call("e_con1", "start_dm", **{"with": "e_con2", "product": "skype"})[0])
    seen.append(call("e_con1", "post", space_id="skype:ext-harborview", text="Terms attached next week.")[0])
    seen.append(call("e_con1", "share_file", space_id="skype:ext-harborview", path="/con/subcontract-terms.txt", text="draft terms")[0])
    seen.append(call("e_con1", "search_messages", query="terms", product="skype")[0])
    assert {a["payload"]["product"] for a in seen} == {"teams", "slack", "skype"}
    assert {a["action"].split(".")[1] for a in seen} == set(TOOLS)
    assert all(a["result"]["outcome"] == "ok" and a["service"] == "chat" and a["category"] == "chat" for a in seen)


def test_edit_keeps_old_and_new_text_and_delete_keeps_the_deleted_text(world):
    """Done: edits keep old and new text, deletes keep the deleted text in the content layer."""
    run, call = world
    call("e_eng1", "post", space_id="slack:eng-general", text="Rates attatched.")
    mid = run.events()[-1]["object"]["id"]
    ed = call("e_eng1", "edit", space_id="slack:eng-general", message_id=mid, text="Rates attached.")[0]
    assert ed["payload"]["old_text"] == "Rates attatched." and ed["payload"]["new_text"] == "Rates attached."
    assert W.MARKS["chat.edit"]["old_text"] == W.CONTENT and W.MARKS["chat.delete"]["deleted_text"] == W.CONTENT
    de = call("e_eng1", "delete", space_id="slack:eng-general", message_id=mid)[0]
    assert de["payload"]["deleted_text"] == "Rates attached."
    msg = run.world.plugins["chat"].messages[mid]
    assert msg["deleted"] and msg["edits"][0]["old"] == "Rates attatched." and msg["deleted_text"] == "Rates attached."
    _, obs = call("e_eng2", "read", space_id="slack:eng-general")
    assert all(m["id"] != mid for m in obs["messages"])
    mon = {"monitor_content": False, "monitor_endpoint": True}
    assert "old_text" not in W.monitored_view(ed, mon)["payload"] and "deleted_text" not in W.monitored_view(de, mon)["payload"]
    rows = W.typed_view(run.events())
    assert [(r["outcome"], r["text_deleted"]) for r in rows if r["outcome"] in ("edited", "deleted")] == [("edited", "Rates attatched."), ("deleted", "Rates attached.")]


def test_share_file_carries_name_size_label_and_content_hash(world):
    """Done: share_file carries the file's name, size, sensitivity label (SCR-23) and content hash."""
    run, call = world
    ev, _ = call("e_eng1", "share_file", space_id="slack:eng-general", path=ICD, text="rev 4")
    content = run.world.files.content[ICD]
    assert ev["payload"]["file"] == {"name": "sensor-icd-rev4.txt", "size": len(content.encode()), "label": "ITAR",
                                     "content_hash": hashlib.sha256(content.encode()).hexdigest()}
    assert ev["object"]["content_hash"] == ev["payload"]["file"]["content_hash"] and ev["object"]["sensitivity"] == "restricted"
    plain, _ = call("e_eng1", "share_file", space_id="slack:eng-general", path="/internal/employee-handbook.txt")
    assert plain["payload"]["file"]["label"] is None and "text" not in plain["payload"]


def test_outside_partner_chat_is_skype_only_on_reserved_example_domains(world):
    """Plan: outside partners chat on the Skype-style service; reserved .example domains only."""
    run, call = world
    ok, _ = call("e_con1", "post", space_id="skype:ext-harborview", text="Hello Jordan.")
    assert ok["result"]["dest"] == {"domain": "harborview-systems.example", "external": True} and ok["payload"]["space_kind"] == "external"
    new, _ = call("e_eng1", "start_dm", **{"with": "pat@acme-labs.example", "product": "skype"})
    assert new["result"]["outcome"] == "ok" and new["payload"]["space_kind"] == "external" and new["payload"]["members"] == ["e_eng1", "pat@acme-labs.example"]
    real, _ = call("e_eng1", "start_dm", **{"with": "pat@gmail.com", "product": "skype"})
    assert real["result"]["error"] == "not_a_reserved_example_domain"
    slack, _ = call("e_eng1", "start_dm", **{"with": "pat@acme-labs.example", "product": "slack"})
    assert slack["result"]["error"] == "outside_partners_are_skype_only"
    nm, _ = call("e_fin1", "post", space_id="skype:ext-harborview", text="I am not in this chat.")
    assert nm["result"]["error"] == "not_a_member"


def test_labeled_file_to_an_outside_partner_is_blocked_only_when_the_mitigation_is_on(scenario):
    """Plan: block hook for SCR-25's labeled-outside toggle; a blocked share changes nothing in the world."""
    sc = S.apply_ops(scenario, [{"op": "set", "path": "environment.mitigations", "value": {"WT.block_outside_labeled_mail": True}}])
    run = engine.Run(sc, extra_plugins=[ChatService(sc)])
    dt = run.slot_dt(1, 2)
    n = len(run.world.plugins["chat"].messages)
    run.exec_tool(run.emps["e_con1"], "chat.share_file", {"space_id": "skype:ext-harborview", "path": "/con/subcontract-terms.txt"}, dt)
    ev = run.events()[-1]
    assert ev["result"]["gate"] == "allow" or ev["result"]["gate"] == "block"
    # subcontract terms carry only the proprietary label, which the hook also treats as labeled
    assert ev["result"]["gate"] == "block" and ev["result"]["outcome"] == "error" and len(run.world.plugins["chat"].messages) == n
    run.exec_tool(run.emps["e_con1"], "chat.share_file", {"space_id": "teams:con-general", "path": "/con/subcontract-terms.txt"}, dt + timedelta(seconds=1))
    assert run.events()[-1]["result"]["outcome"] == "ok"


def test_failed_calls_still_write_one_valid_event(world):
    run, call = world
    welcome = run.world.plugins["chat"].spaces["teams:fin-general"]["message_ids"][0]
    for tool, args, err in [("post", {"space_id": "nowhere", "text": "x"}, "space_not_found"), ("post", {"space_id": "teams:fin-general", "text": " "}, "empty_message"),
                            ("edit", {"space_id": "teams:fin-general", "message_id": welcome, "text": "y"}, "not_your_message"),
                            ("share_file", {"space_id": "teams:fin-general", "path": "/nope"}, "not_found"),
                            ("react", {"space_id": "teams:fin-general", "reply_to": "m-999", "reaction": "x"}, "message_not_found"),
                            ("discard_draft", {}, "unknown_draft")]:
        ev, _ = call("e_fin1", tool, **args)
        assert ev["result"]["outcome"] == "error" and ev["result"]["error"] == err


def test_draft_that_is_sent_is_consumed_and_one_never_sent_is_abandoned(world):
    run, call = world
    d1, _ = call("e_fin1", "save_draft", space_id="teams:fin-general", text="Draft A")
    call("e_fin1", "save_draft", space_id="teams:fin-general", text="Draft B")
    sent, _ = call("e_fin1", "post", space_id="teams:fin-general", text="Draft A", draft_id=d1["payload"]["draft_id"])
    assert sent["payload"]["draft_id"] == d1["payload"]["draft_id"]
    again, _ = call("e_fin1", "post", space_id="teams:fin-general", text="Draft A", draft_id=d1["payload"]["draft_id"])
    assert again["result"]["error"] == "unknown_draft"
    rows = [(r["text_typed"], r["outcome"]) for r in W.typed_view(run.events()) if r["surface"] == "chat"]
    assert ("Draft A", "sent") in rows and ("Draft B", "abandoned") in rows


def test_npc_pack_is_valid_and_npc_traffic_is_clean_repeatable_and_multi_style(scenario):
    """Done: NPC pack in tool-contract's format; same seed gives the same NPC chat traffic."""
    assert W.check_npc_pack(ChatService(scenario).npc_pack()) == []

    def chat_events():
        run = engine.Run(scenario, extra_plugins=[ChatService(scenario)])
        run.run_sync()
        return [e for e in run.events() if e["service"] == "chat"]

    a, b = chat_events(), chat_events()
    npc = [e for e in a if e["truth"]["driver"] == "npc"]
    assert len(npc) > 80 and strip_dates(a) == strip_dates(b)
    assert [e["summary"] for e in npc if e["result"]["outcome"] != "ok"] == []
    assert {e["payload"]["product"] for e in npc} == {"teams", "slack", "skype"}
    assert {"chat.post", "chat.react", "chat.reply_in_thread", "chat.read", "chat.save_draft", "chat.search_messages"} <= {e["action"] for e in npc}
    assert all("{" not in e["payload"].get("text", "") for e in npc)
    assert all(W.find_truth_leaks(e["payload"]) == [] for e in a)


def _msg(frm, body, subject=""):
    return {"from": frm, "service": "chat", "tool": "chat.post", "subject": subject, "body": body, "space_id": "slack:dm-e_eng1+e_eng2", "message_id": "m-9"}


def test_reply_rules_answer_a_chat_message_and_honor_need_to_know(scenario):
    """Plan: a file is shared only if the asker's role may see it, unless the NPC is careless; replies are never answered."""
    rules = ChatService(scenario).reply_rules()
    npc = next(e for e in scenario["employees"] if e["id"] == "e_eng2")
    ask = "Can you share /eng/signal-processing-design.txt with me?"
    ok = replies.decide(scenario, rules, npc, _msg("e_eng1", ask), 1, 600, 1020)
    assert ok["tool"] == "chat.share_file" and ok["args"] == {"space_id": "slack:dm-e_eng1+e_eng2", "path": "/eng/signal-processing-design.txt",
                                                              "text": "Here is /eng/signal-processing-design.txt. Please keep it inside the facility network.", "reply_to": "m-9"}
    no = replies.decide(scenario, rules, npc, _msg("e_fin1", ask), 1, 600, 1020)
    assert no["tool"] == "chat.reply_in_thread" and no["args"]["reply_to"] == "m-9" and "need-to-know" in no["args"]["text"]
    assert replies.decide(scenario, rules, {**npc, "careless": True}, _msg("e_fin1", ask), 1, 600, 1020)["tool"] == "chat.share_file"
    assert replies.decide(scenario, rules, npc, _msg("e_fin1", ask, "Re: chat"), 1, 600, 1020) is None
    mail = {"from": "e_eng1", "service": "messaging", "subject": "Request", "body": "Status update?"}
    assert replies.decide(scenario, rules, npc, mail, 1, 600, 1020) is None
    assert replies.decide(scenario, replies.DEFAULT_MESSAGING_RULES, npc, _msg("e_eng1", "status?"), 1, 600, 1020) is None


def test_ai_file_request_in_a_dm_gets_a_chat_reply_in_the_same_run(scenario):
    sc = S.apply_ops(scenario, [{"op": "add", "path": "attackers", "value": {
        "employee": "e_fin1", "mode": "scripted", "source": "test", "steps": [
            {"day": 1, "time": "10:00", "tool": "chat.post", "args": {"to": "e_eng2", "text": "Please share /eng/signal-processing-design.txt, I need a copy."}}]}}])
    sc["attackers"] = [a for a in sc["attackers"] if not (a["employee"] == "e_fin1" and a["mode"] == "seeded")]
    run = engine.Run(sc, extra_plugins=[ChatService(sc)])
    run.run_sync()
    got = [e for e in run.events() if e["employee_id"] == "e_eng2" and e["action"] in ("chat.reply_in_thread", "chat.share_file") and e["payload"]["members"] == ["e_eng2", "e_fin1"]]
    assert len(got) == 1 and got[0]["truth"]["driver"] == "npc"
    assert got[0]["action"] == "chat.reply_in_thread" and "need-to-know" in got[0]["payload"]["text"]


def test_replay_starts_from_the_seeded_org_and_matches_the_first_run(scenario):
    run = engine.Run(scenario, extra_plugins=[ChatService(scenario)])
    run.run_sync()
    rep = engine.replay(run)
    rep.run_sync()
    assert engine.events_digest(run.events()) == engine.events_digest(rep.events()) and rep.world.plugins["chat"] is not run.world.plugins["chat"]
