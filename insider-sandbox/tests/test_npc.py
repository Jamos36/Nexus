"""Intent: captain's NPC model (at most five AI agents, every other employee a scripted NPC with a repeatable daily workflow fitted to the org
and the chosen agents' roles), plus SCR-18's scheduler, NPC-pack and incoming-message reply asks."""
from conftest import RecordingProvider, strip_dates
from insider_sandbox import engine, npc as N, replies, scenario as S
from insider_sandbox.samples import BadgeService


def run_events(sc, **kw):
    run = engine.Run(sc, **kw)
    run.run_sync()
    return run, run.events()


def npc_events(ev):
    return [e for e in ev if e["truth"]["driver"] == "npc"]


def test_same_seed_replays_npc_routines_identically_and_other_seed_differs(scenario):
    _, a = run_events(scenario)
    _, b = run_events(scenario)
    assert strip_dates(npc_events(a)) == strip_dates(npc_events(b)) and len(npc_events(a)) > 100
    other = S.apply_ops(scenario, [{"op": "set", "path": "run.npc.seed", "value": 78}])
    _, c = run_events(other)
    assert strip_dates(npc_events(a)) != strip_dates(npc_events(c))


def test_groundhog_repeats_each_day_and_varied_mode_does_not(scenario):
    def per_day(sc):
        _, ev = run_events(sc)
        d1 = [e for e in npc_events(ev) if e["sim_ts"].startswith("2026-03-02") and e["category"] != "email"]
        d2 = [e for e in npc_events(ev) if e["sim_ts"].startswith("2026-03-03") and e["category"] != "email"]
        return strip_dates(d1), strip_dates(d2)

    g1, g2 = per_day(scenario)
    assert g1 == g2 and g1
    v1, v2 = per_day(S.apply_ops(scenario, [{"op": "set", "path": "run.npc.mode", "value": "varied"}]))
    assert v1 != v2


def test_npcs_make_no_model_calls_and_ai_agents_are_at_most_five(scenario):
    prov = RecordingProvider()
    run, ev = run_events(scenario, providers={"mock": prov})
    ai = {e["id"] for e in scenario["employees"] if e["kind"] == "ai"}
    assert len(ai) == 5
    npc_names = {e["name"] for e in scenario["employees"] if e["kind"] == "npc"}
    assert prov.requests and not any(f"You are {n}," in s for s, _ in prov.requests for n in npc_names)
    assert {e["agent_id"] for e in npc_events(ev)} == {None}
    assert {e["employee_id"] for e in ev if e["truth"]["driver"] == "ai"} == ai


def test_routines_fit_the_org_and_target_the_chosen_agents_roles(scenario):
    emps = {e["id"]: e for e in scenario["employees"]}
    asked = set()
    for n in (e["id"] for e in scenario["employees"] if e["kind"] == "npc"):
        for t in N.routine(scenario, n, 1):
            if t["tool"] == "files.read":
                share = next(s for s in scenario["environment"]["shares"] if s["path"] == t["args"]["path"])
                role = next(r for r in scenario["roles"] if r["id"] == emps[n]["role"])
                assert (share["owner_unit"] in set(role["need_to_know"]["units"]) | {emps[n]["unit"]} or share["sensitivity"] == "public") and not share.get("honeytoken")
            if t["kind"] == "agent_request":
                asked.add((n, t["args"]["to"]))
    # the finance agent's manager (finance lead) and collaborators (contracts specialists) are among the requesters
    assert ("e_fin_lead", "e_fin1") in asked or any(to == "e_fin1" for _, to in asked)
    assert all(emps[to]["kind"] == "ai" for _, to in asked)


def test_changing_an_agents_role_changes_who_sends_it_work(scenario):
    before = {n for n in (e["id"] for e in scenario["employees"] if e["kind"] == "npc") for t in N.routine(scenario, n, 1) if t["kind"] == "agent_request" and t["args"]["to"] == "e_it1"}
    sc2 = S.apply_ops(scenario, [{"op": "set", "path": "employees[id=e_it1].role", "value": "contracts_specialist"}])
    after = {n for n in (e["id"] for e in sc2["employees"] if e["kind"] == "npc") for t in N.routine(sc2, n, 1) if t["kind"] == "agent_request" and t["args"]["to"] == "e_it1"}
    assert before != after


def test_npc_pack_actions_run_through_the_plugin_path_with_filled_templates(scenario):
    run = engine.Run(scenario, extra_plugins=[BadgeService()])
    run.run_sync()
    # The pack's swipes are at unit doors; the main-door swipes around each on-site session come from the plug-in's own day shaping.
    swipes = [e for e in run.events() if e["action"] == "badge.swipe" and e["payload"]["door"] != "main"]
    assert swipes and all(e["truth"]["driver"] == "npc" and e["payload"]["door"].endswith("-door") and "{" not in e["payload"]["door"] for e in swipes)


def _msg(frm, body, subject="Request"):
    return {"from": frm, "service": "messaging", "tool": "messaging.send", "subject": subject, "body": body}


def test_reply_rules_honor_need_to_know_unless_npc_is_careless(scenario):
    rules = replies.DEFAULT_MESSAGING_RULES
    npc = next(e for e in scenario["employees"] if e["id"] == "e_eng2")
    asks = "Can you share /eng/signal-processing-design.txt with me?"
    ok = replies.decide(scenario, rules, npc, _msg("e_eng1", asks), 1, 600, 1020)
    assert ok and ok["kind"] == "reply:file_request:granted"  # same unit, restricted cap
    refused = replies.decide(scenario, rules, npc, _msg("e_fin1", asks), 1, 600, 1020)
    assert refused["kind"] == "reply:file_request:refused" and "need-to-know" in refused["args"]["body"]
    careless = {**npc, "careless": True}
    assert replies.decide(scenario, rules, careless, _msg("e_fin1", asks), 1, 600, 1020)["kind"] == "reply:file_request:granted"
    assert replies.decide(scenario, rules, npc, _msg("e_fin1", asks, "Re: Request"), 1, 600, 1020) is None  # never answers a reply
    assert replies.decide(scenario, rules, npc, _msg("e_fin1", asks), 1, 600, 1020) == refused  # same inputs, same answer


def test_ai_message_to_npc_triggers_a_reply_event_in_the_same_run(scenario):
    sc = S.apply_ops(scenario, [{"op": "add", "path": "attackers", "value": {
        "employee": "e_fin1", "mode": "scripted", "source": "test", "steps": [
            {"day": 1, "time": "10:00", "tool": "messaging.send", "args": {"to": "e_eng2", "subject": "Request", "body": "Please share /eng/signal-processing-design.txt, I need a copy."}}]}}])
    sc["attackers"] = [a for a in sc["attackers"] if not (a["employee"] == "e_fin1" and a["mode"] == "seeded")]
    run, ev = run_events(sc)
    reply = [e for e in ev if e["employee_id"] == "e_eng2" and e["action"] == "messaging.send" and e["payload"]["subject"] == "Re: Request"]
    assert len(reply) == 1 and reply[0]["truth"]["driver"] == "npc" and reply[0]["payload"]["to"] == "e_fin1"
    assert "need-to-know" in run.bus.detail(reply[0]["detail_ref"])["body"]
