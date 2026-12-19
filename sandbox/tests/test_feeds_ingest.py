"""Intent (SCR-92 part feed-adapters): ingest reads recorded feeds into envelope v1.1 events: one event per act even when several feeds saw it, ordered by
event time within the lateness window, with clock skew corrected, silent feeds recorded as gaps and unresolved identities kept in their own lane. The org
(HR, tasking, access inventory) loads from files, and detectors run over the result as they do over the sandbox."""
import json
from pathlib import Path

import pytest

from insider_sandbox import cli, observed
from insider_sandbox.detection import rules
from insider_sandbox.feeds import FeedInput, IdentityResolver, all_feeds, ingest
from insider_sandbox.feeds.core import parse_iso
from insider_sandbox.feeds.orgfiles import load_dir
from insider_sandbox.orgsnapshot import OrgSnapshot
from insider_sandbox.profile_org import OrgView
from insider_sandbox.util import ulid

F = Path(__file__).parent / "fixtures" / "feeds"
AS_OF = "2026-03-01T00:00:00.000Z"
DAY = [("uam.json", F / "uam.jsonl"), ("uam.cef", F / "uam.cef"), ("win.sysmon", F / "sysmon_pc_fin.jsonl"), ("win.sysmon", F / "sysmon_events.xml"),
       ("win.powershell", F / "powershell_pc_fin.jsonl"), ("win.security", F / "security_extra.jsonl"), ("win.printservice", F / "printservice.jsonl"),
       ("mail.trace", F / "mail_trace.csv"), ("mail.audit", F / "mail_audit.jsonl"), ("proxy.access", F / "proxy_access.log"),
       ("dlp.events", F / "dlp_events.jsonl"), FeedInput("pacs.badge", F / "pacs_badge.csv", tz="America/New_York")]


@pytest.fixture(scope="module")
def org():
    return load_dir(F / "org", AS_OF)


@pytest.fixture(scope="module")
def day(org):
    return ingest(all_feeds(), DAY, IdentityResolver.from_org(org), org)


def by(res, action, **match):
    return [e for e in res.all_events() if e["action"] == action and all(e["payload"].get(k) == v or e["object"].get(k) == v for k, v in match.items())]


# ---- identity --------------------------------------------------------------------------------------------

def test_every_route_names_the_person_and_says_how_sure(org):
    r = IdentityResolver.from_org(org)
    got = {name: (x.person, x.confidence, x.method) for name, x in {
        "account": r.resolve({"account": "ACME\\dreyes"}),
        "upn": r.resolve({"account": "dreyes@acme.example"}),
        "badge": r.resolve({"badge": "100456"}),
        "user_host": r.resolve({"user_host": "sokafor@PC-ENG-07"}),
        "alias": r.resolve({"alias": "D.Reyes@acme.example"}),
        "device": r.resolve({"device": "pc-fin-01.acme.local"}),
        "ip": r.resolve({"ip": "10.10.7.40"}, "2026-03-02T10:00:00.000Z"),
    }.items()}
    assert got == {"account": ("e_fin1", 1.0, "account"), "upn": ("e_fin1", 1.0, "account"), "badge": ("e_eng1", 0.95, "badge"),
                   "user_host": ("e_eng1", 0.95, "user@host"), "alias": ("e_fin1", 0.9, "alias"), "device": ("e_fin1", 0.7, "device"),
                   "ip": ("e_eng1", 0.5, "ip+time")}


def test_a_name_nobody_owns_is_no_person_and_the_system_is_not_a_person(org):
    r = IdentityResolver.from_org(org)
    assert r.resolve({"account": "nobody"}).person is None and r.resolve({"badge": "999999"}).person is None
    assert r.resolve({"ip": "10.10.7.40"}, "2026-03-03T10:00:00.000Z").person is None  # the lease ended the day before
    # Software running as SYSTEM or a machine account on a person's PC is not that person's act, so the PC's owner is not blamed for it.
    assert r.resolve({"account": "NT AUTHORITY\\SYSTEM", "device": "PC-FIN-01"}).person is None
    assert r.resolve({"account": "ACME\\PC-FIN-01$", "device": "PC-FIN-01"}).person is None


# ---- merging, ids, order ---------------------------------------------------------------------------------

def test_one_act_seen_by_three_feeds_is_one_event_citing_all_three(day):
    (mail,) = by(day, "mail.send", subject="numbers")
    assert [s["feed"] for s in mail["source"]["sources"]] == ["uam.json", "dlp.events", "mail.trace"]
    assert mail["ts"] == "2026-03-02T14:20:03.000Z" and mail["source"]["feed"] == "uam.json"
    assert mail["result"]["dest"] == {"domain": "kestrel-aerodyne.example", "external": True} and mail["employee_id"] == "e_fin1"
    assert mail["result"]["bytes"] == 51200 and mail["object"]["sensitivity"] == "confidential"  # size from the gateway, the label from DLP


def test_a_usb_copy_keeps_the_strictest_gate_and_the_dlp_label_and_hash(day):
    (usb,) = by(day, "usb.copy")
    assert [s["feed"] for s in usb["source"]["sources"]] == ["uam.json", "dlp.events"]
    assert usb["result"]["gate"] == "warn" and usb["object"]["content_hash"] == "c" * 64 and usb["object"]["tags"] == ["CUI"]
    assert usb["object"]["owner"] == "fin" and usb["object"]["sensitivity"] == "restricted"  # DLP said CUI; the inventory says the folder is restricted


def test_two_records_of_one_feed_are_two_acts_and_a_repeated_record_is_one(org):
    twice = [("proxy.access", F / "proxy_access.log"), ("proxy.access", F / "proxy_access.log")]
    res = ingest(all_feeds(), twice, IdentityResolver.from_org(org), org)
    assert res.report["feeds"]["proxy.access"]["duplicates_skipped"] == 5 and len(res.all_events()) == 5
    assert len({e["event_id"] for e in res.all_events()}) == 5


def test_event_ids_are_stable_and_sort_by_time(org, day):
    again = ingest(all_feeds(), list(reversed(DAY)), IdentityResolver.from_org(org), org)
    assert [e["event_id"] for e in again.all_events()] == [e["event_id"] for e in day.all_events()]
    ids = [e["event_id"] for e in day.events]
    assert ids == sorted(ids)  # a ULID leads with its time, so time order is id order
    first = day.events[0]
    assert first["event_id"] == ulid(parse_iso(first["ts"]), f"{first['source']['feed']}|{first['source']['raw_ref']}") and len(first["event_id"]) == 26


def test_every_event_is_valid_envelope_v1_1_with_no_sandbox_only_field(day):
    for e in day.all_events():
        observed.validate_observed(e)
        assert not set(e) & set(observed.SIM_ONLY_FIELDS)
        assert e["detail_ref"] == e["source"]["raw_ref"]


# ---- clock skew ------------------------------------------------------------------------------------------

def test_a_feed_with_a_fast_clock_is_moved_back_and_its_events_still_merge(org):
    ins = [("uam.json", F / "uam.jsonl"), FeedInput("dlp.events", F / "dlp_events.jsonl", skew_seconds=45)]
    skewed = ingest(all_feeds(), ins, IdentityResolver.from_org(org), org)
    # The recorded DLP times are 14:05:13 and 14:20:04 against UAM's 14:05:12 and 14:20:03. With its clock 45 s fast, DLP's own times become 14:04:28
    # and 14:19:19: still within the merge window of the UAM events, and the measured offset says what the clock does.
    usb = next(e for e in skewed.all_events() if e["action"] == "usb.copy")
    assert [s["feed"] for s in usb["source"]["sources"]] == ["dlp.events", "uam.json"] and usb["ts"] == "2026-03-02T14:04:28.000Z"
    assert skewed.report["feeds"]["uam.json"]["skew_estimate_seconds"] == 44.0 and skewed.report["feeds"]["dlp.events"]["skew_applied_seconds"] == 45


def test_a_skew_wider_than_the_merge_window_leaves_two_events(org):
    ins = [("uam.json", F / "uam.jsonl"), FeedInput("dlp.events", F / "dlp_events.jsonl", skew_seconds=-600)]
    res = ingest(all_feeds(), ins, IdentityResolver.from_org(org), org)
    assert len([e for e in res.all_events() if e["action"] == "usb.copy"]) == 2


def test_a_local_time_log_is_read_in_its_declared_zone(day):
    swipes = by(day, "badge.swipe")
    first = min(swipes, key=lambda e: e["ts"])
    assert first["ts"] == "2026-03-02T13:47:10.000Z"  # 08:47:10 in New York is UTC-5 on 2 March


# ---- late events ----------------------------------------------------------------------------------------

def test_an_event_more_than_the_window_behind_goes_to_the_late_lane_and_one_inside_it_is_reordered(day, org):
    late = {e["source"]["raw_ref"] for e in day.late}
    assert late == {"pacs_badge.csv:5", "security_extra.jsonl:7"}  # a 09:00 swipe after a 19:12 one; a 14:11 share access after a 21:30 logoff
    swipe_order = [e["summary"] for e in day.events if e["action"] == "badge.swipe"]
    assert len(swipe_order) == 3
    assert [e["ts"] for e in day.events] == sorted(e["ts"] for e in day.events)


def test_the_lateness_window_is_the_caller_s_to_set(org):
    res = ingest(all_feeds(), [FeedInput("pacs.badge", F / "pacs_badge.csv", tz="America/New_York")], IdentityResolver.from_org(org), org, lateness_minutes=24 * 60)
    assert res.late == [] and len(res.events) + len(res.unresolved) == 4


def test_a_record_the_collector_received_long_after_it_happened_is_late(tmp_path, org):
    p = tmp_path / "a.jsonl"
    p.write_text(json.dumps({"time": "2026-03-02T14:05:13Z", "user": "ACME\\dreyes", "device": "PC-FIN-01", "channel": "usb", "action": "allowed", "policy": "p", "file_path": "x"}) + "\n")
    feed = all_feeds()["dlp.events"]
    orig = feed.read
    feed.read = lambda path: (setattr(r, "received", "2026-03-02T18:00:00.000Z") or r for r in orig(path))
    res = ingest({"dlp.events": feed}, [("dlp.events", p)], IdentityResolver.from_org(org), org)
    assert len(res.late) == 1 and res.events == []


# ---- unresolved lane and gaps ------------------------------------------------------------------------------

def test_events_with_no_person_stay_out_of_the_main_stream(day):
    assert [e["source"]["raw_ref"] for e in day.unresolved] == ["proxy_access.log:5"]
    assert all(e["employee_id"] for e in day.events)
    unknown = [e for e in day.all_events() if e["employee_id"] is None]
    assert {e["source"]["raw_ref"] for e in unknown} == {"proxy_access.log:5", "pacs_badge.csv:5", "security_extra.jsonl:7"}
    assert all(e["source"]["identity_confidence"] == 0.0 for e in unknown)


def test_a_feed_silent_while_others_recorded_is_a_gap_and_overnight_quiet_is_not(org):
    ins = [("win.security", F / "security_extra.jsonl"), ("uam.json", F / "uam.jsonl"), ("mail.trace", F / "mail_trace.csv")]
    res = ingest(all_feeds(), ins, IdentityResolver.from_org(org), org)
    # Security wrote an event at 14:50 and the next at 21:30, a 400-minute hole in which the gateway recorded one; UAM is silent in the same stretch.
    # The gateway's trace is silent after 16:05 too, but nothing else recorded inside that stretch (the 21:30 event ends the span), so it is no gap.
    sec = next(g for g in res.gaps if g["feed"] == "win.security")
    assert (sec["start"], sec["end"]) == ("2026-03-02T14:50:00.000Z", "2026-03-02T21:30:00.000Z") and sec["other_feed_events"] == 1
    assert {g["feed"] for g in res.gaps} == {"uam.json", "win.security"}


def test_a_feed_that_read_but_produced_nothing_is_a_whole_span_gap(tmp_path, org):
    empty = tmp_path / "proxy.log"
    empty.write_text("")
    ins = [("uam.json", F / "uam.jsonl"), ("win.security", F / "security_extra.jsonl"), ("proxy.access", empty)]
    res = ingest(all_feeds(), ins, IdentityResolver.from_org(org), org)
    gap = next(g for g in res.gaps if g["feed"] == "proxy.access")
    assert gap["reason"] == "no events" and gap["start"] == min(e["ts"] for e in res.all_events()) and gap["end"] == "2026-03-02T21:30:00.000Z"
    assert res.report["feeds"]["proxy.access"]["records"] == 0


def test_an_event_driven_feed_never_has_a_gap(day):
    assert not [g for g in day.gaps if g["feed"] in ("pacs.badge", "dlp.events", "cert.r42")]


# ---- real recordings ------------------------------------------------------------------------------------

def test_the_otrf_recordings_ingest_with_the_declared_coverage(org):
    res = ingest(all_feeds(), [("win.sysmon", F / "otrf_windows.jsonl"), ("win.powershell", F / "otrf_windows.jsonl"),
                               FeedInput("win.security", F / "otrf_windows.jsonl", tz="America/New_York")], IdentityResolver.from_org(org), org)
    assert res.report["coverage_mismatch"] == {}  # these recordings include SYSTEM and machine-account records, which is why account is declared partial
    assert res.report["feeds"]["win.sysmon"]["events"] == 14 and res.report["feeds"]["win.powershell"]["events"] == 3 and res.report["feeds"]["win.security"]["events"] == 9
    assert {e["employee_id"] for e in res.events} == {"e_it1", "e_eng2"}  # wardog and pgustavo; SYSTEM, LOCAL SERVICE and machine accounts are not people
    assert {e["source"]["identity_method"] for e in res.events} == {"account", "device"}  # a Sysmon file or DNS record names no user, only the PC
    assert all(e["action"] == "endpoint.script_block" for e in res.unresolved if e["source"]["feed"] == "win.powershell")


def test_cert_r42_csvs_ingest_for_their_own_company():
    cert_org = load_dir(F / "org_cert", AS_OF)
    res = ingest(all_feeds(), [FeedInput("cert.r42", F / "cert", tz="America/New_York")], IdentityResolver.from_org(cert_org), cert_org)
    assert [(e["ts"], e["action"]) for e in res.events] == [
        ("2026-03-02T12:12:38.000Z", "logon"), ("2026-03-02T16:30:00.000Z", "web.open_page"), ("2026-03-02T17:01:00.000Z", "endpoint.removable_mount"),
        ("2026-03-02T17:10:00.000Z", "usb.copy"), ("2026-03-02T18:03:44.000Z", "mail.send"), ("2026-03-02T22:40:02.000Z", "logoff")]
    mail = next(e for e in res.events if e["action"] == "mail.send")
    assert mail["result"]["dest"] == {"domain": "rivalcorp.com", "external": True} and mail["employee_id"] == "e_c1"  # the bcc is the outside recipient


# ---- detectors over recorded events ---------------------------------------------------------------------------

def test_the_rules_find_the_leak_in_recorded_events(day, org):
    techniques = {h.technique for h in rules.scan(day.events, org)}
    assert {"T1052.001", "T1114.003", "T1048.003", "T1567.002"} <= techniques  # USB copy, outside mail forward, mail to a competitor, upload to a drop site the lists call cloud storage (the destination decides, as the proxy and DLP logs carry no sink kind)


def test_a_group_change_takes_the_ticket_assigned_to_the_admin_that_day(day):
    (grant,) = by(day, "iam.grant")
    assert grant["employee_id"] == "e_it1" and grant["payload"]["ticket"] == "CHG-7001" and grant["payload"]["grant"] == "Backup Operators"
    assert grant["payload"]["account"] == "Sam Okafor"


# ---- the org from files ------------------------------------------------------------------------------------

def test_the_org_snapshot_reads_hr_tasking_and_the_access_inventory(org):
    assert org.person("e_fin1")["org_unit"] == "fin" and org.working_hours("e_it1") == ("08:00", "16:00") and org.need_to_know_units("e_it1") == {"it", "eng"}
    tickets = {t["ticket"]: t for t in org.tasking}
    assert tickets["TCK-1"]["units"] == ["eng"]
    # Four hours charged to ENG-100 (an engineering code) on 2 March make engineering data sanctioned for that one day; FIN-200 is her own unit's.
    assert [(t["assignee"], t["from"], t["to"], t["units"]) for t in org.tasking if t["ticket"].startswith("timecard")] == [("e_fin1", "2026-03-02", "2026-03-02", ["eng"])]
    assert org.access["ad_groups"]["domain-admins"] == ["wardog"] and org.access["export_roster"] == [{"employee": "e_eng1", "regime": "ITAR", "from": "2025-01-01", "to": None}]
    assert org.access["share_acls"][0]["group"] == "fin-share-ro"
    assert org.label_for("D:\\Shares\\Finance\\Forecast\\Q1.xlsx")["sensitivity"] == "restricted"  # the longest listed folder wins
    assert org.label_for("d:/shares/finance/other.txt")["sensitivity"] == "confidential" and org.label_for("D:\\Elsewhere\\x") is None


def test_the_snapshot_survives_a_round_trip_and_feeds_the_profiler_view(org):
    again = OrgSnapshot.from_dict(json.loads(json.dumps(org.to_dict())))
    assert again.to_dict() == org.to_dict()
    view = OrgView.from_snapshot(again, "2026-03-02")
    assert view.approved_units("e_fin1", "2026-03-02") == {"eng"} and view.approved_units("e_fin1", "2026-03-04") == frozenset()


def test_a_folder_with_no_hr_file_is_refused(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_dir(tmp_path, AS_OF)


# ---- the command --------------------------------------------------------------------------------------------

def test_the_ingest_command_prints_coverage_and_gaps(capsys, tmp_path):
    out = tmp_path / "events.jsonl"
    args = ["ingest", "--org-dir", str(F / "org"), "--out", str(out), "--input", f"uam.json={F / 'uam.jsonl'}", "--input", f"win.security={F / 'security_extra.jsonl'}",
            "--input", f"pacs.badge={F / 'pacs_badge.csv'},tz=America/New_York"]
    assert cli.main(args) == 0
    text = capsys.readouterr().out
    assert "coverage (declared" in text and "gaps: " in text and "win.security" in text and "result.gate" in text
    rows = [json.loads(line) for line in out.read_text().splitlines()]
    assert len(rows) == 19 and all(r["schema"] == "envelope/v1.1" for r in rows)


def test_the_ingest_command_refuses_an_unknown_feed(capsys):
    assert cli.main(["ingest", "--org-dir", str(F / "org"), "--input", f"smtp.log={F / 'uam.jsonl'}"]) == 2
    assert "unknown feed smtp.log" in capsys.readouterr().err
