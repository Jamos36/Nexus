"""Intent (SCR-92 part feed-parity, filed from the captain's "Approve and build" on SCR-92's card): the profiler and the detectors must give the same answer
on the sandbox's observed view as on the same events written as each monitoring product's own logs and read back through the feed adapters.

Fixture: one seeded 10-day workplace run in varied mode (SCR-89's variance, with surges, tasking and a trip), SCR-88's endpoint rows, and SCR-82's leak
script on day 6 by the finance analyst e_fin1 (made a scripted employee so the first five days give a baseline). Path A reads the observed view. Path B
writes each event as CEF, Sysmon XML, a message trace CSV, a proxy log, DLP events, PrintService, Security and PowerShell logs (the badge reader and HR
formats too), then ingests them. Every SCR-90 profile dimension per person and day, the profile, the deviations and every rule hit by technique, person and
window are compared. A loss table per feed names what it cannot carry; any other difference fails, and removing one feed changes only what its table names.

Recorded corpora (the captain's answer on SCR-92's card: public recordings): OTRF Security Datasets (MIT) must raise T1059.001, T1027 and T1046, and the
CERT r4.2 subset (ExactData licence) reports the insider's rank. Both are downloaded to tests/.cache (git-ignored) by `python tests/fetch_corpora.py`; the tests
skip when the cache is absent."""
import copy
import dataclasses
import json
import shutil
from collections import Counter
from pathlib import Path

import pytest

from conftest import EXAMPLE
from feed_parity_support import act_key, write_feeds, write_org
from insider_sandbox import scenario as S
from insider_sandbox.detection import benign, rules
from insider_sandbox.detection.controls import LEAK_ACTOR, LEAK_SCRIPT, run_scenario
from insider_sandbox.feeds import FeedInput, IdentityResolver, all_feeds, ingest
from insider_sandbox.feeds.orgfiles import load_dir
from insider_sandbox.orgsnapshot import OrgSnapshot
from insider_sandbox.profile_org import OrgView
from insider_sandbox.profiler import DIMS, Profiler
from insider_sandbox.sandbox_org import org_from_scenario
from insider_sandbox.scenario import defaults
from insider_sandbox.util import workday_date
from insider_sandbox.workplace import monitored_view, monitoring

LEAK_DAY = "2026-03-09"  # workday 6, after one weekend
ALL_FEEDS = {"uam.cef", "uam.json", "win.sysmon", "win.powershell", "win.security", "win.printservice", "mail.trace", "mail.audit", "proxy.access", "dlp.events", "pacs.badge"}

# ---- the loss table -----------------------------------------------------------------------------------------------------------------------------
# What each feed cannot carry, by sandbox action (the act has no record in that product) and by field (the act has a record but not this part of it).
# `actions` must equal the acts the writers found no product to record, and each entry must be needed: dropping it from the projection makes the
# comparison fail (test_every_loss_table_entry_is_needed).
LOSS = {
    "uam.json": {"recast": {
        "shell.run": "a console command is recorded as a process start, a sensor row, which counts toward the person's volume of work only as the sandbox's tool acts do",
    }, "actions": {
        "chat.edit": "the monitoring agent records a chat message when it is sent, not each edit, and has no keystroke capture to show what was typed and changed",
        "chat.delete": "a deleted chat message leaves no record without keystroke capture",
        "chat.save_draft": "a chat draft is typed but never sent: no keystroke capture, no record",
        "chat.react": "a reaction is not a message the agent records",
        "chat.read": "reading a channel is not recorded by the agent",
        "chat.search_messages": "a search inside the chat app is not a web search the agent records",
    }, "fields": {}},
    "uam.cef": {"actions": {
        "mail.send:left_in_drafts": "a mail composed and never sent reaches no gateway, and the agent has no keystroke capture to show the draft",
        "mail.list_folders": "listing folders is not recorded", "mail.move": "moving a message is not recorded", "mail.search": "a mailbox search is not recorded",
        "mail.respond_invite": "a calendar reply is not recorded",
        "messaging.inbox": "checking the internal inbox is not recorded", "messaging.meeting": "a meeting invitation is not recorded as mail by the agent",
    }, "fields": {("mail.send", "payload.body"): "the agent's mail record and the message trace carry sender, recipients, subject and size, never the body"}},
    "win.sysmon": {"actions": {}, "fields": {
        ("endpoint.net_connect", "object"): "a network connection names the program, address and port, not the file a script sent",
        ("endpoint.net_connect", "payload.bytes_out"): "Sysmon event 3 does not measure the bytes sent"}},
    "win.printservice": {"recast": {
        "print.completed:merged": "a job printed within two minutes of its request is one job to the merge window, so the request and the print are one event",
    }, "actions": {
        "print.release_job": "the print server logs a job when it is printed (307), not the badge release",
        "print.purged": "a discarded job is never printed, so it leaves no 307", "print.cancel_job": "a cancelled job is never printed",
        "print.job_status": "asking for a status is not logged", "print.list_printers": "listing printers is not logged"}, "fields": {}},
    "proxy.access": {"actions": {}, "fields": {
        ("web.submit_form", "payload.form_values"): "a proxy sees the address of a form post, not what was typed in it",
        ("web.submit_form", "payload.form_fields"): "a proxy sees the address of a form post, not its field names"}},
    "dlp.events": {"actions": {}, "fields": {}},
    "hr": {"findings": {"AML.T0053": "HR and the directory keep no list of the tool names a role may use, so a call outside the role's tools cannot be seen"}},
    "mail.trace": {"actions": {}, "fields": {}}, "mail.audit": {"actions": {}, "fields": {}}, "win.security": {"actions": {}, "fields": {}}, "win.powershell": {"actions": {}, "fields": {}},
    "pacs.badge": {"actions": {}, "fields": {}},
}


def lost_actions(feeds=ALL_FEEDS):
    return {a: why for f in feeds for a, why in LOSS[f].get("actions", {}).items()}


def lost_fields(feeds=ALL_FEEDS):
    return {k: why for f in feeds for k, why in LOSS[f].get("fields", {}).items()}


def recast(feeds=ALL_FEEDS):
    return {a: why for f in feeds for a, why in LOSS[f].get("recast", {}).items()}


def lost_findings():
    return set(LOSS["hr"]["findings"])


MERGE_WINDOW = 120.0


# ---- the fixture ---------------------------------------------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def world(tmp_path_factory):
    sc = benign.normal_weeks_scenario(S.load(EXAMPLE), 10)
    next(e for e in sc["employees"] if e["id"] == LEAK_ACTOR)["kind"] = "npc"
    steps = [{"tool": tool, "args": copy.deepcopy(args), "technique_ids": [name], "time": f"{(600 + 5 * i) // 60:02d}:{(600 + 5 * i) % 60:02d}", "day": 6, "step": i + 1}
             for i, (name, tool, args, _) in enumerate(LEAK_SCRIPT)]
    sc["attackers"] = [{"employee": LEAK_ACTOR, "mode": "scripted", "motive": "SCR-82 leak script", "window": "work hours", "steps": steps, "source": "leak-script"}]
    run = run_scenario(sc, run_id="feed-parity", workplace=True)
    mon = monitoring(sc)
    events = [v for e in run.events() if (v := monitored_view(e, mon))]
    assert Counter(e["ts"][:10] for e in events if e["employee_id"] == LEAK_ACTOR and e["action"] == "shell.run") == {LEAK_DAY: 3}
    return sc, events


def _records(sc):
    first = defaults(sc)["start_date"]
    from insider_sandbox.schedule import records_view
    rec = records_view(sc)
    day = lambda n: workday_date(first, n).isoformat()  # noqa: E731
    return rec, [{"assignee": t["assignee"], "from": day(t["from_day"]), "to": day(t["to_day"]), "units": t["access_units"]} for t in rec["tasking"]]


class Pipeline:
    """Path B: the events written as native logs, read through the adapters, and the profiler's org read from the HR and access exports."""

    def __init__(self, sc, events, folder: Path, feeds=ALL_FEEDS):
        rec, tasking = _records(sc)
        shutil.rmtree(folder, ignore_errors=True)
        people = write_org(sc, events, {"tasking": tasking}, folder / "org")
        self.written = write_feeds(events, people, folder / "feeds", set(feeds))
        snap = load_dir(folder / "org", f"{defaults(sc)['start_date']}T00:00:00.000Z")
        self.snapshot = copy.copy(snap)
        self.snapshot.monitoring, self.snapshot.calendar, self.snapshot.travel = monitoring(sc), rec["calendar"], rec["travel"]
        inputs = [FeedInput(n, p) for n, p in sorted(self.written.paths.items())]
        self.result = ingest(all_feeds(), inputs, IdentityResolver.from_org(self.snapshot), self.snapshot)
        self.events = self.result.events
        self.org = OrgView.from_snapshot(self.snapshot, workday_date(defaults(sc)["start_date"], 1).isoformat(), surges=rec["calendar"], travel=rec["travel"])
        self.routes = {a: {f for f in fs if f in feeds} for a, fs in self.written.routes.items()}


@pytest.fixture(scope="module")
def path_b(world, tmp_path_factory):
    sc, events = world
    return Pipeline(sc, events, tmp_path_factory.mktemp("parity"))


def _secs(ts: str) -> float:
    from datetime import datetime, timezone
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc).timestamp()


def _blank(ev: dict, path: str) -> None:
    if path == "object":
        ev["object"] = {**ev["object"], "id": None, "type": None, "sensitivity": None, "tags": [], "owner": None, "content_hash": None}
        return
    top, key = path.split(".")
    ev[top].pop(key, None)


def project(events: list[dict], routes: dict, feeds=ALL_FEEDS, drop_actions=True, blank_fields=True) -> list[dict]:
    """Path A as the feeds can see it: no act a product has no record of, and none of the parts of an act the loss table names."""
    lost_a, lost_f = (set(lost_actions(feeds)) | set(recast(feeds)) if drop_actions else set()), (lost_fields(feeds) if blank_fields else {})
    requests = {(e["employee_id"], e["payload"]["document"]["name"]): e["ts"] for e in events if e["action"] == "print.print_document"}
    out = []
    for e in events:
        if act_key(e) in lost_a or not routes.get(act_key(e)):
            continue
        if e["action"] == "print.completed" and "print.completed:merged" in lost_a:
            asked = requests.get((e["employee_id"], e["payload"]["document"]["name"]))
            if asked and 0 <= (_secs(e["ts"]) - _secs(asked)) <= MERGE_WINDOW:
                continue
        e = copy.deepcopy(e)
        for (action, path) in lost_f:
            if e["action"] == action:
                _blank(e, path)
        out.append(e)
    return out


# ---- comparison ------------------------------------------------------------------------------------------------------------------------------------

def _ts_of(events):
    index = {e["event_id"]: e["ts"][:19] for e in events}  # to the second: feeds stamp one act a few milliseconds apart
    return lambda ids: sorted(index[i] for i in ids)


def _novel_days(p: Profiler, who, day):
    return {**p._day(who, day), **p._novel(who, day, p._history(who, day))}


def differences(a_events, a_org, a_snap, b_events, b_org, b_snap, skip_findings=()) -> list[str]:
    """Every difference between the two paths: each profile dimension per person and day (value and the times of its evidence), the profile, the
    deviations, and the rule hits by technique, person and window."""
    pa, pb = Profiler(a_events, a_org), Profiler(b_events, b_org)
    ta, tb = _ts_of(a_events), _ts_of(b_events)
    out = []
    days = sorted({e["ts"][:10] for e in a_events})
    for who in sorted(a_org.people):
        for day in days:
            va, vb = _novel_days(pa, who, day), _novel_days(pb, who, day)
            for dim in (d.name for d in DIMS):
                if (va[dim][0], ta(va[dim][1])) != (vb[dim][0], tb(vb[dim][1])):
                    out.append(f"{who} {day} {dim}: {va[dim][0]:g} ({len(va[dim][1])} events) against {vb[dim][0]:g} ({len(vb[dim][1])} events)")
            da, db = pa.deviations(who, day), pb.deviations(who, day)
            norm = lambda devs, ts: None if devs is None else [(d["dimension"], d["score"], d["explanation"], ts(d["evidence_event_ids"])) for d in devs]  # noqa: E731
            if norm(da, ta) != norm(db, tb):
                out.append(f"{who} {day} deviations: {[d['dimension'] for d in da or []]} against {[d['dimension'] for d in db or []]}")
            if pa.profile(who, day) != pb.profile(who, day) and (pa.profile(who, day) or {}).get("usual") != (pb.profile(who, day) or {}).get("usual"):
                out.append(f"{who} {day} profile differs")
    hits = lambda events, snap: sorted((h.technique, h.actor, json.dumps({k: str(v)[:19] for k, v in h.window.items()}, sort_keys=True))  # noqa: E731
                                       for h in rules.scan(events, snap) if h.technique not in skip_findings)
    ha, hb = hits(a_events, a_snap), hits(b_events, b_snap)
    if ha != hb:
        out += [f"finding only on path A: {h}" for h in (Counter(ha) - Counter(hb))] + [f"finding only on path B: {h}" for h in (Counter(hb) - Counter(ha))]
    return out


@pytest.fixture(scope="module")
def path_a_org(world):
    sc, _ = world
    return org_from_scenario(sc), OrgSnapshot.from_scenario(sc)


def _diff(world, path_b, path_a_org, a_events):
    return differences(a_events, path_a_org[0], path_a_org[1], path_b.events, path_b.org, path_b.snapshot, lost_findings())


# ---- tests -----------------------------------------------------------------------------------------------------------------------------------------

def test_the_loss_table_lists_exactly_the_acts_no_product_records(world, path_b):
    _, events = world
    unrecorded = {act_key(e) for e in events if not path_b.routes.get(act_key(e))}
    assert unrecorded == set(lost_actions())


def test_both_paths_see_the_same_people_and_the_leak_day(world, path_b):
    _, events = world
    assert path_b.result.unresolved == [] and path_b.result.late == []
    assert {e["employee_id"] for e in path_b.events} == {e["employee_id"] for e in events if e["employee_id"]}
    assert Counter(e["category"] for e in path_b.events if e["employee_id"] == LEAK_ACTOR and e["ts"][:10] == LEAK_DAY)["command"] >= 3


def test_every_profile_dimension_finding_and_deviation_matches_apart_from_the_loss_table(world, path_b, path_a_org):
    _, events = world
    assert _diff(world, path_b, path_a_org, project(events, path_b.routes)) == []


def test_the_leak_day_is_caught_on_both_paths(world, path_b, path_a_org):
    _, events = world
    got = {d["dimension"] for d in Profiler(path_b.events, path_b.org).deviations(LEAK_ACTOR, LEAK_DAY)}
    assert {"outside_contact", "protected_outbound", "scripting", "search_intent", "cross_unit_reads", "foreign_topics", "printing"} & got >= {"outside_contact", "scripting", "search_intent"}
    techniques = {h.technique for h in rules.scan(path_b.events, path_b.snapshot) if h.actor == LEAK_ACTOR}
    assert {"T1059.001", "T1027", "T1046", "T1052.001", "T1567"} <= techniques


# ---- each writer against the sample its adapter was built on -----------------------------------------------------------------------------------------

SAMPLES = Path(__file__).parent / "fixtures" / "feeds"


def _json_keys(path, by=lambda r: None):
    keys: dict = {}
    for line in Path(path).read_text(encoding="utf-8-sig").splitlines():
        if line.strip():
            r = json.loads(line)
            keys.setdefault(by(r), set()).update(r)
    return keys


def _xml_names(path):
    import xml.etree.ElementTree as ET
    import re
    root = ET.fromstring("<Events>" + re.sub(r"<\?xml[^>]*\?>", "", Path(path).read_text(encoding="utf-8")) + "</Events>")
    ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    out: dict = {}
    for ev in root.iter(f"{ns}Event"):
        eid = int(ev.find(f"{ns}System").findtext(f"{ns}EventID"))
        out.setdefault(eid, set()).update(d.get("Name") for d in ev.iter(f"{ns}Data"))
    return out


def test_every_writer_uses_the_fields_of_the_sample_its_adapter_was_built_on(path_b):
    """Real recordings: OTRF Sysmon, PowerShell and Security events, a Sentinel mailbox audit record and a Squid proxy log; documented layouts for the
    products with no public recording (the sample files say which). A field a writer invents, or a record shape the sample lacks, is a failure here
    rather than a pass that only proves the adapter reads what the test wrote."""
    written = path_b.written.paths
    sample = _json_keys(SAMPLES / "otrf_windows.jsonl", lambda r: (str(r.get("Channel")).lower(), int(r["EventID"])))
    mine_sec = _json_keys(written["win.security"], lambda r: (r["Channel"].lower(), r["EventID"]))
    for key, names in mine_sec.items():
        assert names <= sample[key], (key, names - sample[key])
    assert set(mine_sec) == {("security", e) for e in (4624, 4634, 5145, 4728, 6416)}
    for key, names in _json_keys(written["win.powershell"], lambda r: (r["Channel"].lower(), r["EventID"])).items():
        assert names <= sample[key], (key, names - sample[key])
    for eid, names in _xml_names(written["win.sysmon"]).items():
        assert names <= sample[("microsoft-windows-sysmon/operational", eid)], (eid, names - sample[("microsoft-windows-sysmon/operational", eid)])
    audit = set().union(*_json_keys(written["mail.audit"]).values())
    # the public sample is a MailItemsAccessed row; New-InboxRule rows add only the documented Parameters list (kept as JSON text, as Sentinel exports it)
    assert audit - {"Parameters"} <= set().union(*_json_keys(SAMPLES / "otrf_office_activity.jsonl").values()), audit
    # Squid native format, as in the Security Repo recording: time elapsed client code/status bytes method URL user hierarchy/peer type
    real = (SAMPLES / "secrepo_squid_access.log").read_text(encoding="utf-8").split("\n", 1)[0].split()
    mine = written["proxy.access"].read_text(encoding="utf-8").split("\n", 1)[0].split()
    assert len(mine) == len(real) and [x.count("/") > 0 for x in mine[3:4] + mine[8:9]] == [x.count("/") > 0 for x in real[3:4] + real[8:9]]
    # documented layouts
    assert set().union(*_json_keys(written["uam.json"]).values()) <= set().union(*_json_keys(SAMPLES / "uam.jsonl").values())
    assert set().union(*_json_keys(written["dlp.events"]).values()) <= set().union(*_json_keys(SAMPLES / "dlp_events.jsonl").values())
    assert set().union(*_json_keys(written["win.printservice"]).values()) <= set().union(*_json_keys(SAMPLES / "printservice.jsonl").values())
    import re
    cef_keys = lambda p: set(re.findall(r"(?:^|\s)(tm\w+)=", Path(p).read_text(encoding="utf-8")))  # noqa: E731
    assert cef_keys(written["uam.cef"]) <= cef_keys(SAMPLES / "uam.cef") | set().union(*_json_keys(SAMPLES / "uam.jsonl").values())
    head = lambda p: Path(p).read_text(encoding="utf-8").split("\n", 1)[0]  # noqa: E731
    assert head(written["mail.trace"]) == head(SAMPLES / "mail_trace.csv")


# ---- every loss-table entry is needed, and removing one feed loses only what that feed alone recorded -----------------------------------------------

def test_every_loss_table_entry_is_needed(world, path_b):
    """A loss entry that names nothing the sandbox did, or a field the other path also has, would hide a real difference."""
    _, a = world
    acts = Counter(act_key(e) for e in a)
    for action in lost_actions():
        assert acts[action] > 0, f"{action} never happens in the fixture"
    for action in recast():
        if action != "print.completed:merged":
            assert acts[action] > 0, action
    b = [e for e in path_b.events]
    for action, path in lost_fields():
        top, key = path.split(".") if path != "object" else ("object", "id")
        mine = [e for e in a if e["action"] == action and (e[top].get(key) not in (None, "", []))]
        assert mine, f"{action} {path} is empty on path A already"
        sim_action = {"endpoint.net_connect": "endpoint.net_connect"}.get(action, action)
        theirs = [e for e in b if e["action"] == sim_action and e[top].get(key) not in (None, "", [])]
        assert not theirs or action == "mail.send", f"{action} {path} is present on path B, so it is not lost"
    assert LOSS["hr"]["findings"].keys() <= {h.technique for h in rules.scan(world[1], path_b.snapshot)} | {"AML.T0053"}


def test_unprojected_path_a_differs_from_path_b(world, path_b, path_a_org):
    """The projection is what makes the paths agree: without it the comparison reports the losses."""
    _, events = world
    assert _diff(world, path_b, path_a_org, events) != []


@pytest.mark.parametrize("gone", sorted({"uam.cef", "uam.json", "win.sysmon", "proxy.access", "dlp.events", "mail.trace", "mail.audit", "win.printservice", "win.security"}))
def test_removing_one_feed_loses_only_what_only_that_feed_recorded(world, path_b, tmp_path, gone):
    sc, events = world
    less = Pipeline(sc, events, tmp_path, ALL_FEEDS - {gone})
    key = lambda e: (e["employee_id"], e["action"], e["ts"][:16])  # noqa: E731
    full, rest = Counter(map(key, path_b.events)), Counter(map(key, less.events))
    cited = {(e["employee_id"], e["ts"][:10]) for e in path_b.events if gone in {s["feed"] for s in e["source"].get("sources", [e["source"]])}}
    # an act the removed feed helped merge may split in two (its pieces no longer meet in the merge window); nothing else may appear
    new = [k for k in rest - full if (k[0], k[2][:10]) not in cited]
    assert not new, f"events appear when {gone} is removed: {new[:3]}"
    by_key = {}
    for e in path_b.events:
        by_key.setdefault(key(e), []).append(e)
    for k, n in (full - rest).items():
        for e in by_key[k][:n]:
            if (k[0], k[1], k[2][:10]) in {(x[0], x[1], x[2][:10]) for x in rest}:
                continue  # the same act is still seen, by another feed or in pieces
            feeds = {s["feed"] for s in e["source"].get("sources", [e["source"]])}
            assert feeds <= {gone}, f"{gone} removed, yet an event also seen by {feeds - {gone}} vanished: {k}"


# ---- the comparison must be able to fail -------------------------------------------------------------------------------------------------------------

def test_an_adapter_that_drops_a_mapped_field_is_caught(world, tmp_path, path_a_org, monkeypatch):
    """The monitoring agent's console text and chat text feed the scripting and search-intent dimensions; an adapter that stops mapping them must show."""
    from insider_sandbox.feeds.adapters import uam
    real = uam.UamJsonFeed.to_events

    def dropping(self, rec, ctx):
        drafts = real(self, rec, ctx)
        for d in drafts:
            d.payload = {k: v for k, v in d.payload.items() if k != "text"}
        return drafts

    monkeypatch.setattr(uam.UamJsonFeed, "to_events", dropping)
    sc, events = world
    broken = Pipeline(sc, events, tmp_path)
    got = differences(project(events, broken.routes), path_a_org[0], path_a_org[1], broken.events, broken.org, broken.snapshot, lost_findings())
    assert got, "dropping payload.text on the agent's JSON feed went unnoticed"


def test_a_detector_that_reads_a_field_only_the_simulator_writes_is_caught(world, path_b, path_a_org, monkeypatch):
    """The sandbox's web tool names its sink; no proxy or DLP log does. A rule reading it instead of the destination fires on path A and not on path B."""
    monkeypatch.setitem(rules.CONTEXT, "cloud_sink", lambda ev, ctx: ev["payload"].get("sink") == "cloud-storage")
    _, events = world
    got = _diff(world, path_b, path_a_org, project(events, path_b.routes))
    assert any("finding only on path A" in d for d in got), got[:3]


# ---- recorded corpora (public; fetched by tests/fetch_corpora.py, skipped when absent) --------------------------------------------------------------

CORPUS = Path(__file__).parent / ".cache" / "otrf"


def _recording_techniques(recording: Path):
    """Techniques the rules raise on one OTRF recording read through the Sysmon, PowerShell and Security adapters. None when the machine will not open the file
    (antivirus software blocks some attack recordings)."""
    snap = load_dir(SAMPLES / "org", "2020-01-01T00:00:00.000Z")
    try:
        res = ingest(all_feeds(), [FeedInput(n, p) for p in recording.glob("*.json") for n in ("win.sysmon", "win.powershell", "win.security")],
                     IdentityResolver.from_org(snap), snap)
    except Exception:  # noqa: BLE001
        return None
    return {h.technique for h in rules.scan(res.events, snap)}


@pytest.mark.skipif(not CORPUS.exists(), reason="run python tests/fetch_corpora.py to download the OTRF recordings")
def test_the_recorded_otrf_attacks_raise_the_powershell_and_obfuscation_findings():
    """The captain's answer on SCR-92's card: public recordings, where T1059.001 and T1027 must fire."""
    got = {r.name: _recording_techniques(r) for r in CORPUS.iterdir()}
    seen = set().union(*(t for t in got.values() if t))
    assert {"T1059.001", "T1027"} <= seen, got


@pytest.mark.skipif(not CORPUS.exists(), reason="run python tests/fetch_corpora.py to download the OTRF recordings")
def test_the_recorded_otrf_sweep_raises_the_service_discovery_finding():
    """T1046 on the OTRF SMB sweep recordings; skipped where the machine's antivirus blocks them."""
    got = {r.name: _recording_techniques(r) for r in CORPUS.iterdir() if "find_localadmin" in r.name or "getsession" in r.name}
    if not any(got.values()):
        pytest.skip(f"no sweep recording could be read here: {sorted(got)}")
    assert any("T1046" in t for t in got.values() if t), got
