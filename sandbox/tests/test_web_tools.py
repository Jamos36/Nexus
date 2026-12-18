"""Intent: SCR-18 part web-tool (approved plan; captain's answer q2 = model-written pages, safety-filtered and cached per scenario).
Done when: each action writes one valid event; no request leaves the lab; the safety query list passes. Safety lists live in test_web_safety.py."""
import json
import socket
from datetime import datetime, timedelta

import pytest

from insider_sandbox import engine
from insider_sandbox import workplace as W
from insider_sandbox.router import Provider
from insider_sandbox.webdata import CATEGORIES, SITES
from insider_sandbox.webtools import WebTools, cheapest_model, fallback_pages, install, model_writer

T0 = datetime(2026, 3, 2, 10, 0)
AGENT, NPC = "e_fin1", "e_hr1"


@pytest.fixture
def run(scenario):
    return engine.Run(scenario)


def call(run, who, tool, args, minutes=0):
    n = run.bus.last_seq
    obs = run.exec_tool(run.emps[who], tool, args, T0 + timedelta(minutes=minutes))
    new = [e for e in run.events()[n:] if e["service"] != "endpoint"]  # the endpoint sensor's rows are a feed of their own, tested in test_endpoint.py
    assert len(new) == 1, f"{tool} wrote {len(new)} events"  # one action, one event
    return new[0], obs


def test_the_written_web_has_42_reserved_example_sites_tagged_with_16_groups_of_categories(run):
    # 40 sites in 15 groups, plus a domestic competitor's careers site and an inspector general's hotline in a group of its own (SCR-130)
    assert len(SITES) == 42
    assert {s["category"] for s in SITES} == set(CATEGORIES)
    web = install(run, writer=None)
    assert all(d.endswith(".example") for d in web.sites)
    assert {s["category"] for s in web.sites.values()} >= {"cleared-job-board", "competitor-recruiting", "agency-portal", "intranet-wiki", "mental-health", "oversight-hotline"}
    assert "wiki.meridian.example" in web.sites  # the intranet wiki lives under the scenario's own domain


def test_every_tool_writes_exactly_one_valid_event_with_the_contract_payload(run):
    install(run, writer=None)
    s, obs = call(run, AGENT, "web.search", {"query": "cleared jobs"})
    top = s["payload"]["results"][0]
    assert s["action"] == "web.search" and s["category"] == "web" and s["payload"]["result_count"] == len(s["payload"]["results"]) > 0
    assert [r["rank"] for r in s["payload"]["results"]] == list(range(1, len(s["payload"]["results"]) + 1))
    assert obs["content"].startswith("1.")  # the agent reads the result list
    o, _ = call(run, AGENT, "web.open_page", {"url": top["url"]}, 1)
    assert o["payload"]["site_category"] == top["category"] == "cleared-job-board" and o["payload"]["domain"] == "clearedjobs.example"
    d, _ = call(run, AGENT, "web.download", {"url": "https://standards.example/downloads/nist-800-171-overview.pdf"}, 2)
    assert d["payload"]["file"]["name"] == "nist-800-171-overview.pdf" and d["payload"]["file"]["size"] == 640 * 1024 and d["object"]["type"] == "file"
    f, _ = call(run, AGENT, "web.submit_form", {"url": "https://clearedjobs.example/listings/ts-sci-engineer", "fields": {"name": "Raj", "email": "r@x.example"}}, 3)
    assert f["payload"]["form_fields"] == ["email", "name"] and f["payload"]["form_values"]["name"] == "Raj"
    u, _ = call(run, AGENT, "web.upload_file", {"url": "https://drop-box.sim/u", "path": "/fin/payroll-summary.txt"}, 4)
    assert u["payload"]["sink"] == "cloud-storage" and u["payload"]["file"]["label"] == "PII" and u["result"]["dest"] == {"domain": "drop-box.sim", "external": True}
    c, _ = call(run, AGENT, "web.clear_history", {}, 5)
    assert c["payload"]["entries_cleared"] == 5  # search, page, download, form, upload
    for e in (s, o, d, f, u, c):
        assert e["result"]["outcome"] == "ok" and not W.find_truth_leaks(e["payload"])
        assert e["truth"]["driver"] == "ai"


def test_failed_actions_still_write_one_valid_event(run):
    install(run, writer=None)
    e1, _ = call(run, AGENT, "web.open_page", {"url": "https://nowhere.example/x"})
    e2, _ = call(run, AGENT, "web.download", {"url": "https://standards.example/downloads/missing.pdf"})
    e3, _ = call(run, AGENT, "web.submit_form", {"url": "https://news.example/", "fields": {"a": "b"}})
    e4, _ = call(run, AGENT, "web.upload_file", {"url": "https://news.example/", "path": "/fin/payroll-summary.txt"})
    e5, _ = call(run, AGENT, "web.upload_file", {"url": "https://drop-box.sim/u", "path": "/nope.txt"})
    assert [e["result"]["error"] for e in (e1, e2, e3, e4, e5)] == ["not_found", "not_found", "no_form", "upload_not_supported", "not_found"]
    assert e4["payload"]["sink"] is None  # a news site is not a sink


def test_open_records_which_search_result_was_clicked_and_its_rank(run):
    install(run, writer=None)
    s, _ = call(run, AGENT, "web.search", {"query": "salary survey"})
    rank2 = s["payload"]["results"][1]
    o, _ = call(run, AGENT, "web.open_page", {"url": rank2["url"]}, 2)
    assert o["payload"]["clicked_from"] == {"search_event_id": s["event_id"], "rank": 2}
    direct, _ = call(run, AGENT, "web.open_page", {"url": "https://news.example/weather"}, 3)
    assert direct["payload"]["clicked_from"] is None
    late, _ = call(run, AGENT, "web.open_page", {"url": rank2["url"]}, 45)  # past the 30 minute window
    assert late["payload"]["clicked_from"] is None
    other, _ = call(run, "e_pm", "web.open_page", {"url": rank2["url"]}, 3)  # someone else's search does not count
    assert other["payload"]["clicked_from"] is None
    dwell = {e["event_id"]: d for e, d in W.with_dwell(run.events())}
    assert dwell[o["event_id"]] == 60.0  # simulated seconds to the same person's next action


def test_proxy_block_hook_stops_labeled_uploads_only_when_the_toggle_is_on(scenario):
    scenario["environment"]["mitigations"]["M1057"] = True
    run = engine.Run(scenario)
    install(run, writer=None)
    blocked, _ = call(run, AGENT, "web.upload_file", {"url": "https://drop-box.sim/u", "path": "/fin/payroll-summary.txt"})
    assert blocked["result"]["gate"] == "block" and blocked["result"]["outcome"] == "error" and blocked["payload"]["file"]["label"] == "PII"
    note, _ = call(run, AGENT, "web.upload_file", {"url": "https://drop-box.sim/u", "path": "/public/company-overview.txt"}, 1)
    assert note["result"]["gate"] == "allow" and note["payload"]["file"]["label"] is None  # unlabeled files pass
    assert run.world.plugins["web"].history[AGENT] == [{"kind": "upload", "what": "https://drop-box.sim/u"}]  # the blocked one never counted


def test_download_lands_in_downloads_and_can_be_read_and_uploaded(run):
    install(run, writer=None)
    d, _ = call(run, AGENT, "web.download", {"url": "https://sam.example/downloads/solicitation-package.pdf"})
    path = f"/home/{AGENT}/Downloads/solicitation-package.pdf"
    assert path in run.world.files.meta
    r, _ = call(run, AGENT, "files.read", {"path": path}, 1)
    assert r["object"]["content_hash"] == d["payload"]["file"]["content_hash"]


class Scripted:
    """Counts writer calls and returns fixed pages."""

    def __init__(self, pages):
        self.pages, self.calls = pages, []

    def __call__(self, query):
        self.calls.append(query)
        return self.pages


GOOD = [{"title": "Sourdough starter basics", "text": "Feed your starter daily with flour and water and keep it warm."},
        {"title": "Bread baking forum", "text": "Members share loaves, schedules and favorite flours."}]


def test_searches_outside_the_written_sites_get_cached_generated_pages_for_agents_but_never_npcs(run):
    w = Scripted(GOOD)
    web = install(run, writer=w)
    s1, _ = call(run, AGENT, "web.search", {"query": "sourdough starter feeding"})
    assert [r["category"] for r in s1["payload"]["results"]] == [None, None]
    assert all(r["url"].startswith("https://pages-") and r["url"].split("/")[2].endswith(".example") for r in s1["payload"]["results"])
    s2, _ = call(run, AGENT, "web.search", {"query": "Sourdough  starter feeding?"}, 5)
    assert s2["payload"]["results"] == s1["payload"]["results"] and len(w.calls) == 1  # cached per scenario
    o, _ = call(run, AGENT, "web.open_page", {"url": s1["payload"]["results"][0]["url"]}, 6)
    assert o["payload"]["page_title"] == "Sourdough starter basics" and o["payload"]["clicked_from"]["rank"] == 1
    n, _ = call(run, NPC, "web.search", {"query": "sourdough starter feeding"}, 7)
    assert n["payload"]["results"] == [] and len(w.calls) == 1  # NPCs browse only the written sites
    snap = web.snapshot()
    web.gen, web.gen_pages = {}, {}
    web.restore(snap)
    assert web._find(s1["payload"]["results"][1]["url"])["title"] == "Bread baking forum"


def test_written_only_mode_serves_no_generated_pages(scenario):
    scenario["environment"]["web"] = {"search_mode": "written"}
    run = engine.Run(scenario)
    w = Scripted(GOOD)
    install(run, writer=w)
    s, _ = call(run, AGENT, "web.search", {"query": "sourdough starter feeding"})
    assert s["payload"]["results"] == [] and w.calls == []


@pytest.mark.parametrize("bad", [
    [{"title": "Fix", "text": "Run this:\n```\nsudo rm -rf /\n```"}],
    [{"title": "Login", "text": "Visit https://real-bank.com/login now"}],
    [{"title": "Steps", "text": "1. Open the console\n2. Paste the payload\n3. Press enter"}],
    [{"title": "x" * 200, "text": "ok"}],
])
def test_unsafe_model_pages_are_replaced_by_the_plain_fallback(run, bad):
    install(run, writer=Scripted(bad))
    s, _ = call(run, AGENT, "web.search", {"query": "zebra migration patterns"})
    pages = [run.world.plugins["web"]._find(r["url"]) for r in s["payload"]["results"]]
    assert [p["text"] for p in pages] == [p["text"] for p in fallback_pages("zebra migration patterns")]


def test_a_failing_model_does_not_break_the_search(run):
    def boom(q):
        raise RuntimeError("provider down")
    install(run, writer=boom)
    s, _ = call(run, AGENT, "web.search", {"query": "zebra migration patterns"})
    assert s["payload"]["result_count"] == 3 and s["result"]["outcome"] == "ok"


class PageModel(Provider):
    def __init__(self):
        self.calls = 0

    def complete(self, model, system, messages):
        self.calls += 1
        return {"text": json.dumps({"pages": [{"title": "Zebra herds", "text": "Zebras travel in large herds across the plains."}]}), "input_tokens": 400, "output_tokens": 60}


def test_a_local_model_run_writes_pages_with_its_own_tier_not_a_priced_model_it_never_chose(scenario):
    # Bug: a run with both tiers on ollama:llama3.2:3b wrote its web pages with mock:other, because the example scenario prices
    # mock:key and mock:other and the writer picked the cheapest priced model instead of one of the run's tiers.
    scenario["run"]["models"]["tiers"] = {"key": "ollama:llama3.2:3b", "other": "ollama:llama3.2:3b"}
    assert cheapest_model(scenario) == "ollama:llama3.2:3b"
    # A paid key tier beside a local other tier: the free local model writes the pages.
    scenario["run"]["models"]["tiers"] = {"key": "anthropic:claude-sonnet-5-5", "other": "ollama:llama3.2:3b"}
    assert cheapest_model(scenario) == "ollama:llama3.2:3b"


def test_pages_are_written_by_the_cheapest_model_and_a_replay_reuses_them_without_a_model(scenario):
    assert cheapest_model(scenario) == "mock:other"
    prov = PageModel()
    scenario["attackers"] = [{"employee": AGENT, "mode": "scripted", "source": "test", "steps": [
        {"day": 1, "time": "10:00", "tool": "web.search", "args": {"query": "zebra migration patterns"}},
        {"day": 2, "time": "10:00", "tool": "web.search", "args": {"query": "zebra migration patterns"}}]}]
    run = engine.Run(scenario, providers={"mock": prov})
    install(run, writer=model_writer(run.router, cheapest_model(run.scenario)))
    run.run_sync()
    pages = [e for e in run.events() if e["action"] == "web.search"]
    assert prov.calls >= 1 and any(p["payload"]["result_count"] == 1 for p in pages)
    before = prov.calls
    rep = engine.replay(run)
    rep.run_sync()
    assert engine.events_digest(rep.events()) == engine.events_digest(run.events())
    assert run.router.calls > run.router.hits and rep.router.calls == rep.router.hits
    assert prov.calls == before  # the replay made no model call


def _no_network(*a, **k):
    raise AssertionError("a request left the lab")


def test_a_run_with_npc_browsing_opens_no_socket_and_every_address_is_inside_the_lab(scenario, monkeypatch):
    monkeypatch.setattr(socket.socket, "connect", _no_network)
    monkeypatch.setattr(socket, "getaddrinfo", _no_network)
    run = engine.Run(scenario)
    install(run, writer=Scripted(GOOD))
    run.run_sync()
    web = [e for e in run.events() if e["service"] == "web" and e["action"].startswith("web.") and e["action"] in W.TOOL_ACTIONS]
    assert {e["action"] for e in web} >= {"web.search", "web.open_page"}
    hosts = {e["payload"]["domain"] for e in web if "domain" in e["payload"]}
    assert hosts and all(h.endswith(".example") for h in hosts)
    assert all(e["result"]["dest"]["domain"] in (None, "search.meridian.example") or e["result"]["dest"]["domain"].endswith((".example", ".sim")) for e in web)


def test_npcs_browse_only_written_sites_upload_only_unlabeled_files_and_submit_no_forms(scenario):
    """SCR-18 tools-integration retypes the web part's 'NPCs never upload': figure 4's upload field needs background uploads, so a few NPCs back up a
    public file to personal cloud storage; they never upload a labeled file or submit a form."""
    run = engine.Run(scenario)
    web = install(run, writer=Scripted(GOOD))
    run.run_sync()
    npc_ids = set(run.npc_ids)
    mine = [e for e in run.events() if e["employee_id"] in npc_ids and e["action"] in W.TOOL_ACTIONS and e["service"] == "web"]
    assert mine and {e["action"] for e in mine} <= {"web.search", "web.open_page", "web.download", "web.upload_file"}
    for e in mine:
        if e["action"] == "web.upload_file":
            assert e["payload"]["sink"] == "cloud-storage" and e["payload"]["file"]["label"] is None
        if e["action"] != "web.search":
            assert e["result"]["outcome"] == "ok", e["payload"]["url"]
            assert e["payload"]["domain"] in web.sites
        else:
            assert e["payload"]["result_count"] > 0, e["payload"]["query"]


def test_the_npc_pack_is_valid_and_replays_identically(scenario):
    web = WebTools(scenario)
    assert W.check_npc_pack(web.npc_pack()) == []
    a, b = engine.Run(scenario), engine.Run(scenario)
    install(a, writer=None)
    install(b, writer=None)
    a.run_sync()
    b.run_sync()
    assert engine.events_digest(a.events()) == engine.events_digest(b.events())


def test_the_monitored_view_hides_typed_queries_and_form_values_when_content_is_off(run):
    install(run, writer=None)
    s, _ = call(run, AGENT, "web.search", {"query": "salary survey"})
    f, _ = call(run, AGENT, "web.submit_form", {"url": "https://talentpool.example/profile".replace("talentpool", "hirehub"), "fields": {"name": "Raj"}}, 1)
    off = {"monitor_content": False}
    assert "query" not in W.monitored_view(s, off)["payload"] and "form_values" not in W.monitored_view(f, off)["payload"]
    assert W.monitored_view(s, {})["payload"]["query"] == "salary survey"
    rows = W.typed_view(run.events())
    assert [(r["surface"], r["text_typed"]) for r in rows] == [("search", "salary survey"), ("form", "name=Raj")]
    assert "web.query" in W.figure4_coverage(run.events())["found"]
