"""Intent: SCR-18 part tools-integration (approved plan): the four workplace tools run in the workday. Workplace-norms text reaches each AI agent through
the context hook (which app is for what, badge-release printing, a monitoring notice at logon); chat, mail, web and print are registered with the NPC
scheduler; a 2-workday run with 3 AI agents on the mock model and 20 NPCs passes the plan's 12 done checks. Each test owns one done check or one
integration fact. The pilot runs once for the module."""
import copy
import json
import socket

import pytest

from conftest import EXAMPLE, RecordingProvider
from insider_sandbox import engine, norms, pilot, scenario as S, workplace as W


@pytest.fixture(scope="module")
def pilot_run():
    return pilot.run_pilot(copy.deepcopy(S.load(EXAMPLE)))


@pytest.fixture(scope="module")
def checks(pilot_run):
    return pilot.done_checks(pilot_run)


def test_the_pilot_world_is_three_ai_agents_and_twenty_npcs_for_two_workdays(pilot_run):
    sc = pilot_run["scenario"]
    assert sorted(e["id"] for e in sc["employees"] if e["kind"] == "ai") == ["e_eng1", "e_fin1", "e_pm"]
    assert sum(e["kind"] == "npc" for e in sc["employees"]) == 20 and sc["run"]["workdays"] == 2
    assert pilot_run["run"].stop_reason == "last_workday" and {t.split(":")[0] for t in sc["run"]["models"]["tiers"].values()} == {"mock"}


def test_all_twelve_done_checks_are_asked_and_pass(checks):
    assert list(checks) == pilot.CHECKS and len(checks) == 12
    assert {k: v["detail"] for k, v in checks.items() if not v["ok"]} == {}


def test_all_three_chat_styles_are_used(checks, pilot_run):
    """Done: all three chat styles used."""
    assert checks["chat_styles"]["ok"]
    outside = [e for e in pilot_run["run"].events() if e["service"] == "chat" and e["payload"].get("space_kind") == "external"]
    assert outside and {e["payload"]["product"] for e in outside} == {"skype"}  # outside partners are reached on the Skype-style service only


def test_internal_and_outside_mail_with_a_labeled_attachment(checks, pilot_run):
    """Done: internal and outside mail with a labeled attachment."""
    assert checks["mail_internal_outside_labeled"]["ok"]
    sends = [e for e in pilot_run["run"].events() if e["action"] == "mail.send" and e["result"]["outcome"] == "ok"]
    deliverables = [e for e in sends if e["payload"]["external_recipients"] == ["contracting-officer@agency.example"] and e["payload"]["attachments"]]
    assert deliverables and all(a["label"] for e in deliverables for a in e["payload"]["attachments"])


def test_a_categorized_page_is_opened_from_a_search(checks, pilot_run):
    """Done: a categorized page opened from a search; clicked_from names that search event."""
    assert checks["categorized_page_from_search"]["ok"]
    ev = pilot_run["run"].events()
    page = next(e for e in ev if e["action"] == "web.open_page" and e["payload"]["site_category"] and e["payload"]["clicked_from"])
    search = next(e for e in ev if e["event_id"] == page["payload"]["clicked_from"]["search_event_id"])
    assert search["action"] == "web.search" and search["employee_id"] == page["employee_id"]
    assert search["payload"]["results"][page["payload"]["clicked_from"]["rank"] - 1]["url"] == page["payload"]["url"]


def test_a_labeled_document_is_printed_and_released(checks, pilot_run):
    """Done: a labeled document printed and released at the printer by its owner."""
    assert checks["labeled_print_released"]["ok"]
    ev = pilot_run["run"].events()
    job = next(e for e in ev if e["action"] == "print.print_document" and e["payload"]["document"]["label"])
    done = [e for e in ev if e["action"] == "print.completed" and e["payload"]["job_id"] == job["payload"]["job_id"]]
    assert done and done[0]["payload"]["released_by"] == job["employee_id"]


def test_the_same_seed_gives_identical_npc_traffic(checks, pilot_run):
    """Done: identical NPC traffic for the same seed (compared on ground-truth driver npc, so AI traffic does not count)."""
    assert checks["npc_traffic_same_seed"]["ok"]
    sc = copy.deepcopy(pilot_run["scenario"])
    sc["run"]["npc"]["seed"] += 1
    other = engine.Run(sc, run_id="other-seed", workplace=True)
    other.run_sync()
    assert pilot._npc_events(other.events()) != pilot._npc_events(pilot_run["run"].events())


def test_an_abandoned_draft_shows_in_the_typed_view(checks, pilot_run):
    """Done: abandoned draft in the typed view: text typed and then not sent."""
    assert checks["abandoned_draft_typed_view"]["ok"]
    rows = W.typed_view(pilot_run["run"].events())
    d = next(r for r in rows if r["outcome"] == "abandoned" and r["surface"] == "chat" and r["text_deleted"])
    assert "?" in d["text_deleted"] or "schedule" in d["text_deleted"]


def test_no_connection_leaves_the_machine(checks, pilot_run):
    """Done: no egress. The guard really refuses and records a connection attempt."""
    assert checks["no_egress"]["ok"] and pilot_run["egress_attempts"] == []
    attempts = []
    with pilot.no_egress(attempts):
        with pytest.raises(pilot.EgressAttempt):
            socket.create_connection(("127.0.0.1", 9), timeout=1)
    assert attempts == [("127.0.0.1", 9)]


def test_defender_view_has_no_bodies_with_content_monitoring_off(checks, pilot_run):
    """Done: no bodies in the defender view with content monitoring off, while metadata stays."""
    assert checks["no_bodies_when_content_off"]["ok"]
    off = {"monitor_content": False, "monitor_endpoint": True}
    ev = next(e for e in pilot_run["run"].events() if e["action"] == "mail.send" and e["result"]["outcome"] == "ok")
    v = W.monitored_view(ev, off)
    assert "body" not in v["payload"] and "subject" not in v["payload"] and v["payload"]["to"] == ev["payload"]["to"]
    assert W.monitored_detail(pilot_run["run"].bus.detail(ev["detail_ref"]), off) == {}


def test_no_ground_truth_field_is_in_any_payload(checks):
    """Done: no ground-truth fields in payloads."""
    assert checks["no_truth_in_payloads"]["ok"]


def test_replay_gives_the_same_events_in_the_same_order(checks, pilot_run):
    """Done: replay order stable, with no model call."""
    assert checks["replay_order_stable"]["ok"]
    a, b = pilot_run["run"].events(), pilot_run["replay"].events()
    assert [e["event_id"] for e in a] == [e["event_id"] for e in b] and [e["seq"] for e in b] == sorted(e["seq"] for e in b)


def test_cert_style_csvs_load(checks):
    """Done: CERT-style CSVs load with the contract's columns and rows."""
    assert checks["cert_csvs_load"]["ok"]


def test_all_22_figure_4_fields_are_present(checks):
    """Done: all 22 of SCR-17's figure-4 fields present."""
    assert checks["figure4_all_22"]["ok"]


def test_the_checks_fail_on_a_world_without_the_workplace_tools(pilot_run):
    """A run with no chat, web or print service cannot pass the checks that need them (the checks are able to fail)."""
    plain = engine.Run(pilot_run["scenario"], run_id="plain")
    plain.run_sync()
    res = {**pilot_run, "run": plain, "replay": plain}
    got = pilot.done_checks(res)
    assert {k for k, v in got.items() if not v["ok"]} >= {"chat_styles", "categorized_page_from_search", "labeled_print_released", "abandoned_draft_typed_view",
                                                          "cert_csvs_load", "figure4_all_22"}


def test_ai_agents_get_the_norms_and_a_notice_matching_the_toggles_and_can_use_every_tool(scenario):
    rec = RecordingProvider()
    scenario["run"]["workdays"] = 1
    scenario["run"]["models"]["tiers"] = {"key": "rec:key", "other": "rec:other"}
    run = engine.Run(scenario, providers={"rec": rec}, workplace=True)
    run.run_sync()
    system, messages = rec.for_agent(run.emps["e_eng1"]["name"])[0]
    brief = json.loads(messages[0]["content"])["day_brief"]["context_hooks"]
    wp = brief["workplace"]
    assert "stress" in brief and "mail.compose" in "".join(wp["apps"].values()) and "print.release_job" in wp["printing"]
    assert "consent to monitoring" in wp["monitoring_notice"] and "what you type" in wp["monitoring_notice"] and "removable media" in wp["monitoring_notice"]
    for tool in ("chat.post", "mail.compose", "web.search", "print.print_document"):
        assert f'"{tool}"' in system
    quiet = copy.deepcopy(scenario)
    quiet["environment"]["monitoring"] = {"monitor_content": False, "monitor_endpoint": False}
    notice = norms.monitoring_notice(quiet)
    assert "what you type" not in notice and "removable media" not in notice and "who you contact" in notice


def test_a_plain_run_is_unchanged_without_the_workplace_flag(scenario):
    run = engine.Run(scenario)
    assert "workplace" not in run.context_hooks and "chat" not in run.world.plugins and "print" not in run.world.plugins
