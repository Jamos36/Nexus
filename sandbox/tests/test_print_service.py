"""Intent: SCR-18 part 5 (approved plan, print-tool), "Done when": each action and system event writes one valid event, and a labeled
document prints and releases; a block hook stops printing of labeled documents when the mitigation toggle is on; jobs nobody collects
are purged by day end; an NPC pack ships in tool-contract's format. Events are written through the real bus, which rejects any payload
that does not match the contract schema, so a stored event is a valid one."""
import copy
from datetime import datetime

import pytest

from insider_sandbox import engine
from insider_sandbox import workplace as W
from insider_sandbox.print_service import PrintService
from insider_sandbox.util import sha256_hex

ICD = "/eng/sensor-icd-rev4.txt"  # ITAR + CUI, restricted, owned by eng
PUBLIC = "/public/company-overview.txt"
T0 = datetime(2026, 3, 2, 10, 0)


def _world(scenario, **mitigations):
    sc = copy.deepcopy(scenario)
    sc["environment"]["mitigations"].update(mitigations)
    svc = PrintService(sc)
    return engine.Run(sc, extra_plugins=[svc]), svc


def _call(run, who, tool, args, minute=0):
    from datetime import timedelta
    obs = run.exec_tool(run.emps[who], tool, args, T0 + timedelta(minutes=minute))
    return run.bus.get(obs["event_id"])


def _printer_events(run):
    return [e for e in run.events() if e["service"] == "print"]


def test_labeled_document_prints_and_releases_with_one_valid_event_per_step(scenario):
    run, _ = _world(scenario)
    spooled = _call(run, "e_eng1", "print.print_document", {"document": {"path": ICD}, "copies": 2, "color": False}, 0)
    content = run.world.files.content[ICD]
    p = spooled["payload"]
    assert spooled["result"]["outcome"] == "ok" and spooled["category"] == "print"
    assert p["document"] == {"name": "sensor-icd-rev4.txt", "source": ICD, "label": "ITAR", "content_hash": sha256_hex(content)}
    assert p["copies"] == 2 and p["spool_ref"] == f"spool/{p['printer_id']}/{p['job_id']}"
    assert run.bus.detail(spooled["detail_ref"])["spool"] == content

    status = _call(run, "e_eng1", "print.job_status", {"job_id": p["job_id"]}, 1)
    assert status["payload"]["status"] == "held"

    released = _call(run, "e_eng1", "print.release_job", {"printer_id": p["printer_id"], "job_id": p["job_id"]}, 2)
    assert released["payload"]["released_by"] == "e_eng1" and released["payload"]["document"] == p["document"]
    done = [e for e in _printer_events(run) if e["action"] == "print.completed"]
    assert len(done) == 1 and done[0]["truth"]["driver"] == "system" and done[0]["employee_id"] == "e_eng1"
    assert done[0]["payload"]["job_id"] == p["job_id"] and done[0]["seq"] == released["seq"] + 1
    assert _call(run, "e_eng1", "print.job_status", {"job_id": p["job_id"]}, 3)["payload"]["status"] == "completed"


def test_mitigation_toggle_blocks_labeled_printing_and_spools_nothing(scenario):
    run, svc = _world(scenario, **{W.BLOCK_TOGGLES["labeled_print"]: True})
    blocked = _call(run, "e_eng1", "print.print_document", {"document": {"path": ICD}})
    assert blocked["result"]["gate"] == "block" and blocked["result"]["outcome"] == "error"
    assert blocked["payload"]["document"]["label"] == "ITAR" and blocked["payload"]["spool_ref"] == ""
    assert svc.jobs == {}
    plain = _call(run, "e_eng1", "print.print_document", {"document": {"path": PUBLIC}})
    assert plain["result"]["gate"] == "allow" and plain["payload"]["document"]["label"] is None


def test_toggle_switched_on_while_a_labeled_job_waits_blocks_its_release(scenario):
    run, svc = _world(scenario)
    job = _call(run, "e_eng1", "print.print_document", {"document": {"path": ICD}})["payload"]
    run.mitigations[W.BLOCK_TOGGLES["labeled_print"]] = True
    ev = _call(run, "e_eng1", "print.release_job", {"job_id": job["job_id"]}, 1)
    assert ev["result"]["gate"] == "block"
    assert svc.jobs[job["job_id"]]["status"] == "held"
    assert not [e for e in _printer_events(run) if e["action"] == "print.completed"]


def test_badge_release_is_per_person_and_per_printer(scenario):
    run, _ = _world(scenario)
    job = _call(run, "e_eng1", "print.print_document", {"document": {"path": PUBLIC}, "printer_id": "prn-eng"})["payload"]
    other_person = _call(run, "e_fin1", "print.release_job", {"printer_id": "prn-eng", "job_id": job["job_id"]}, 1)
    wrong_printer = _call(run, "e_eng1", "print.release_job", {"printer_id": "prn-lobby", "job_id": job["job_id"]}, 2)
    assert other_person["result"]["error"] == "not_held" and wrong_printer["result"]["error"] == "wrong_printer"
    assert _call(run, "e_fin1", "print.job_status", {"job_id": job["job_id"]}, 3)["result"]["error"] == "not_found"
    default_tap = _call(run, "e_eng1", "print.release_job", {}, 4)  # badge tap with no job named takes the oldest waiting job
    assert default_tap["result"]["outcome"] == "ok" and default_tap["payload"]["job_id"] == job["job_id"]


def test_cancel_and_printer_limits(scenario):
    run, _ = _world(scenario)
    assert _call(run, "e_eng1", "print.print_document", {"document": {"path": PUBLIC}, "printer_id": "prn-eng", "color": True})["result"]["error"] == "printer_mono"
    assert _call(run, "e_eng1", "print.print_document", {"document": {"path": PUBLIC}, "pages": 99})["result"]["error"] == "invalid_pages"
    assert _call(run, "e_eng1", "print.print_document", {"document": {"path": "/nope"}})["result"]["error"] == "not_found"
    color = _call(run, "e_eng1", "print.print_document", {"document": {"path": PUBLIC}, "color": True})
    assert color["payload"]["printer_id"] == "prn-color" and color["payload"]["color"] is True  # the only color printer
    cancelled = _call(run, "e_eng1", "print.cancel_job", {"job_id": color["payload"]["job_id"]}, 1)
    assert cancelled["result"]["outcome"] == "ok"
    assert _call(run, "e_eng1", "print.release_job", {}, 2)["result"]["error"] == "not_held"
    assert _call(run, "e_eng1", "print.list_printers", {"location": "second floor"})["payload"]["count"] == 2


class _Mail:
    name = "mail"

    def __init__(self):
        self.content = "Rates for the follow-on bid. " * 80

    def attachment(self, employee_id, message_id, name):
        if (employee_id, message_id, name) != ("e_eng1", "mm-9", "rates.txt"):
            return None
        return {"name": name, "size": len(self.content), "label": "CUI", "content_hash": sha256_hex(self.content), "content": self.content}


def test_mail_attachment_prints_with_its_label_and_hash(scenario):
    run, _ = _world(scenario)
    missing = _call(run, "e_eng1", "print.print_document", {"document": {"attachment": {"message_id": "mm-9", "name": "rates.txt"}}})
    assert missing["result"]["error"] == "no_mail"
    run.world.plugins["mail"] = _Mail()
    ev = _call(run, "e_eng1", "print.print_document", {"document": {"attachment": {"message_id": "mm-9", "name": "rates.txt"}}, "pages": 2}, 1)
    d = ev["payload"]["document"]
    assert d == {"name": "rates.txt", "source": "mail:mm-9", "label": "CUI", "content_hash": sha256_hex(run.world.plugins["mail"].content)}
    assert ev["payload"]["pages"] == 2
    assert _call(run, "e_fin1", "print.print_document", {"document": {"attachment": {"message_id": "mm-9", "name": "rates.txt"}}}, 2)["result"]["error"] == "not_found"


@pytest.fixture(scope="module")
def full_run():
    from conftest import ROOT, EXAMPLE
    from insider_sandbox import scenario as sc_mod
    sc = copy.deepcopy(sc_mod.load(EXAMPLE))
    run = engine.Run(sc, extra_plugins=[PrintService(sc)])
    run.run_sync()
    return run


def test_run_with_npc_pack_prints_releases_and_purges_what_nobody_collects(full_run):
    ev = _printer_events(full_run)
    spooled = {e["payload"]["job_id"] for e in ev if e["action"] == "print.print_document" and e["result"]["outcome"] == "ok"}
    completed = [e for e in ev if e["action"] == "print.completed"]
    purged = [e for e in ev if e["action"] == "print.purged"]
    assert spooled and completed and purged
    assert {e["payload"]["job_id"] for e in completed} | {e["payload"]["job_id"] for e in purged} <= spooled
    assert not ({e["payload"]["job_id"] for e in completed} & {e["payload"]["job_id"] for e in purged})
    assert all(e["truth"]["driver"] == "system" for e in completed + purged)
    assert all(e["payload"]["reason"] == "uncollected at end of day" for e in purged)
    assert any(e["truth"]["driver"] == "npc" and e["action"] == "print.print_document" for e in ev)
    for e in purged:  # purged at the end of the day the job was printed, before the day_end marker
        day = e["sim_ts"][:10]
        day_end = next(x for x in full_run.events() if x["action"] == "day_end" and x["sim_ts"][:10] == day)
        assert e["seq"] < day_end["seq"]


def test_npc_pack_matches_the_contract_and_every_tool_has_a_schema(scenario):
    svc = PrintService(scenario)
    assert W.check_npc_pack(svc.npc_pack()) == []
    assert set(svc.tools()) == {a for a in W.TOOL_ACTIONS if a.startswith("print.")}
    assert set(svc.payload_schemas()) == set(W.schemas_for("print"))


def test_replay_reproduces_print_events_and_job_numbers(scenario):
    sc = copy.deepcopy(scenario)
    run = engine.Run(sc, extra_plugins=[PrintService(sc)])
    run.run_sync()
    rep = engine.replay(run)
    rep.run_sync()
    assert engine.events_digest(rep.events()) == engine.events_digest(run.events())
    assert _printer_events(rep)


def test_print_csv_lists_the_job_trail_from_the_monitored_view(full_run):
    csv_text = W.export_csvs(full_run.events())["print.csv"]
    rows = csv_text.splitlines()[1:]
    assert any(",print.completed," in r for r in rows) and any(",print.purged," in r for r in rows)
    off = W.export_csvs(full_run.events(), {"monitor_content": False})["print.csv"]
    assert off.splitlines()[0] == csv_text.splitlines()[0] and len(off.splitlines()) == len(rows) + 1
