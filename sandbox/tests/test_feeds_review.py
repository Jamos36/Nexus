"""Intent (SCR-92 part feed-adapters, review of its first build): recorded feeds must not blame the wrong person, invent an approval, drop a destination or a
part of a script, hide content the monitoring switches hide, or fail with a traceback. Each test below is one defect the review found, with the recorded
case that shows it; the sources are the fixtures in tests/fixtures/feeds (OTRF recordings and files written to each product's layout) and small files
written beside them for the one case under test."""
import calendar
import copy
import json
import shutil
import time
from pathlib import Path

import pytest

from insider_sandbox import cli, workplace
from insider_sandbox.detection import outside, rules
from insider_sandbox.feeds import FeedInput, IdentityResolver, MapContext, all_feeds, ingest
from insider_sandbox.feeds.ingest import FeedError, _Group, _profile, _same_act
from insider_sandbox.feeds import measure_coverage
from insider_sandbox.feeds.core import COVERAGE_FIELDS, Draft, RawRecord
from insider_sandbox.feeds.orgfiles import load_dir
from insider_sandbox.feeds.resolver import SYSTEM, Resolution
from insider_sandbox.orgsnapshot import OrgSnapshot, OrgTimeline

F = Path(__file__).parent / "fixtures" / "feeds"
AS_OF = "2026-03-01T00:00:00.000Z"
UAM_HEAD = {"tmAgent": "dreyes@PC-FIN-01", "tmComputer": "PC-FIN-01", "tmAgentIp": "10.10.5.21"}


@pytest.fixture(scope="module")
def org():
    return load_dir(F / "org", AS_OF)


def run(feed_inputs, org, **kw):
    return ingest(all_feeds(), feed_inputs, IdentityResolver.from_org(org), org, **kw)


def drafts(feed, path, tz="UTC", company="acme.example"):
    f = all_feeds()[feed]
    return [d for rec in f.read(path) for d in f.to_events(rec, MapContext(tz=tz, company_domain=company))]


def write(tmp_path, name, lines):
    p = tmp_path / name
    p.write_text("\n".join(json.dumps(x) if isinstance(x, dict) else x for x in lines) + "\n", encoding="utf-8")
    return p


# ---- identity ------------------------------------------------------------------------------------------------------

def test_a_pc_reassigned_later_names_its_owner_at_the_time_of_the_event(org):
    before, after = org.to_dict(), copy.deepcopy(org.to_dict())
    after["as_of"] = "2026-03-10T00:00:00.000Z"
    after["people"]["e_fin1"]["workstation_id"], after["people"]["e_eng1"]["workstation_id"] = "PC-FIN-09", "PC-FIN-01"
    r = IdentityResolver.from_org(OrgTimeline([OrgSnapshot.from_dict(before), OrgSnapshot.from_dict(after)]))
    assert r.resolve({"device": "PC-FIN-01"}, "2026-03-05T10:00:00.000Z").person == "e_fin1"
    assert r.resolve({"device": "PC-FIN-01"}, "2026-03-12T10:00:00.000Z").person == "e_eng1"


def test_a_name_two_people_share_names_nobody():
    people = {"a": {"account": "a1", "email": "x@co.example", "workstation_id": "PC-1", "badge": "7"},
              "b": {"account": "b1", "email": "X@co.example", "workstation_id": "pc-1.co.local", "badge": "7"}}
    r = IdentityResolver(people)
    assert [r.resolve(h).person for h in ({"alias": "x@co.example"}, {"device": "PC-1"}, {"badge": "7"})] == [None, None, None]
    assert r.resolve({"account": "a1"}).person == "a"


def test_an_account_hr_does_not_know_is_not_replaced_by_the_pc_or_the_address():
    people = {"a": {"account": "a1", "workstation_id": "PC-1"}}
    leases = [{"ip": "10.0.0.5", "host": "PC-1", "start": "2026-03-02T00:00:00.000Z", "end": "2026-03-02T23:00:00.000Z"}]
    r = IdentityResolver(people, leases)
    assert r.resolve({"account": "contractor9", "device": "PC-1", "ip": "10.0.0.5"}, "2026-03-02T10:00:00.000Z").person is None
    assert r.resolve({"user_host": "contractor9@PC-1", "device": "PC-1"}).person is None
    assert r.resolve({"ip": "10.0.0.5"}, "2026-03-02T10:00:00.000Z").person == "a"  # with no account named the lease still answers


def test_two_leases_of_one_address_in_one_hour_are_not_guessed_between():
    people = {"a": {"account": "a1", "workstation_id": "PC-1"}, "b": {"account": "b1", "workstation_id": "PC-2"}}
    leases = [{"ip": "10.0.0.5", "host": h, "start": "2026-03-02T00:00:00.000Z", "end": "2026-03-02T23:00:00.000Z"} for h in ("PC-1", "PC-2")]
    assert IdentityResolver(people, leases).resolve({"ip": "10.0.0.5"}, "2026-03-02T10:00:00.000Z").person is None


def test_a_system_process_stays_the_systems_across_every_record_of_its_guid(org):
    res = run([("win.sysmon", F / "otrf_windows.jsonl")], org)
    # Line 4 is a process started by SYSTEM; lines 6 and 10-12 name no user but carry its ProcessGuid, and the PC belongs to wardog.
    by_ref = {e["source"]["raw_ref"]: e for e in res.all_events()}
    assert {by_ref[f"otrf_windows.jsonl:{n}"]["employee_id"] for n in (4, 6, 10, 11, 12)} == {None}
    assert by_ref["otrf_windows.jsonl:3"]["employee_id"] == "e_it1"


def test_a_record_of_the_system_never_joins_a_persons_act():
    mine = Draft(ts="2026-03-02T14:30:00.000Z", action="a", category="command", service="s", summary="x", feed="uam.json", raw_ref="1")
    system = Draft(ts="2026-03-02T14:30:01.000Z", action="a", category="command", service="s", summary="x", feed="win.sysmon", raw_ref="2")
    group = _Group("k", [mine], [Resolution("e_fin1", 1.0, "account")], False)
    seen = _profile(group.drafts, group.people)
    assert _same_act(seen, _profile([system], [SYSTEM])) is False
    assert _same_act(seen, _profile([system], [Resolution("e_fin1", 1.0, "account")])) is True


# ---- monitoring switches --------------------------------------------------------------------------------------------

def test_text_a_feed_records_is_hidden_when_content_monitoring_is_off(org, tmp_path):
    uam = write(tmp_path, "u.jsonl", [{**UAM_HEAD, "wTime": "2026-03-02T14:35:00Z", "tmType": "Clipboard", "tmText": "confidential budget", "tmApp": "excel.exe"},
                                      {**UAM_HEAD, "wTime": "2026-03-02T14:36:00Z", "tmType": "Web", "tmUrl": "https://intranet.acme.example/x", "tmTitle": "Salary bands"}])
    sysmon = write(tmp_path, "s.jsonl", [{"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", "Hostname": "PC-FIN-01.acme.local", "UtcTime": "2026-03-02 14:37:00.000",
                                          "User": "ACME\\dreyes", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd /c dir", "ParentImage": "C:\\Windows\\explorer.exe",
                                          "ParentCommandLine": "explorer.exe /secret-project-name", "ProcessGuid": "{1}"}])
    ev = {e["action"]: e for e in run([("uam.json", uam), ("win.sysmon", sysmon)], org).events}
    off = {"monitor_content": False}
    clip, page, proc = (workplace.monitored_view(ev[a], off, org) for a in ("endpoint.clipboard", "web.open_page", "endpoint.process_start"))
    assert "text" not in clip["payload"] and "content not monitored" in clip["summary"]
    assert "page_title" not in page["payload"] and "command_line" not in proc["payload"] and "parent_command_line" not in proc["payload"]
    assert workplace.monitored_view(ev["endpoint.clipboard"], {"monitor_endpoint": False}, org) is None


# ---- approvals and roles --------------------------------------------------------------------------------------------

def test_an_unrelated_open_ticket_is_not_the_approval_of_a_group_change(org):
    other = org.to_dict()
    for t in other["tasking"]:
        t["grants"] = [{"member": "Someone Else", "group": "Domain Admins"}] if t["ticket"] == "CHG-7001" else []
    res = run([("win.security", F / "security_extra.jsonl")], OrgSnapshot.from_dict(other))
    (grant,) = [e for e in res.events if e["action"] == "iam.grant"]
    assert grant["payload"]["ticket"] == ""
    assert "T1098" in {h.technique for h in rules.scan(res.events, OrgSnapshot.from_dict(other))}


def test_a_roles_file_left_out_does_not_forbid_every_tool(tmp_path):
    d = tmp_path / "org"
    shutil.copytree(F / "org", d)
    (d / "roles.csv").unlink()
    bare = load_dir(d, AS_OF)
    assert bare.role("finance_analyst")["allowed_tools"] == ["*"]
    (d / "roles.csv").write_text("role_id,title,allowed_tools,units,max_sensitivity\nfinance_analyst,Finance analyst,,fin,confidential\n"
                                 "systems_engineer,Systems engineer,mail.send;files.*,eng,restricted\n")
    listed = load_dir(d, AS_OF)  # an empty cell records no policy; a filled one is a real restriction
    assert listed.role("finance_analyst")["allowed_tools"] == ["*"] and listed.role("systems_engineer")["allowed_tools"] == ["mail.send", "files.*"]
    res = run([("uam.json", F / "uam.jsonl")], bare)
    assert "AML.T0053" not in {h.technique for h in rules.scan(res.events, bare)}


def test_the_access_inventory_answers_for_the_person_and_the_day(org):
    assert org.groups_of("e_fin1") == {"fin-share-ro"}
    assert org.rights_to("e_fin1", "D:\\Shares\\Finance\\Forecast\\Q1.xlsx") == {"read"}
    assert org.rights_to("e_fin1", "D:\\Shares\\Engineering\\bom.xlsx") == set() and org.rights_to("e_eng1", "D:\\Shares\\Finance\\x") == set()
    assert org.export_cleared("e_eng1", "itar", "2026-03-02") and not org.export_cleared("e_eng1", "ITAR", "2024-12-31")
    assert not org.export_cleared("e_fin1", "ITAR", "2026-03-02")
    assert org.person("e_fin1")["status"] == "active"


# ---- one act, every source --------------------------------------------------------------------------------------------

def test_two_folders_that_hold_the_same_file_name_keep_both_files_rows(org, tmp_path):
    a, b = tmp_path / "2026-03-02", tmp_path / "2026-03-03"
    a.mkdir(), b.mkdir()
    row = "{t} 312 10.10.5.21 TCP_MISS/200 5120 GET https://news.example/{p} dreyes HIER_DIRECT/203.0.113.50 text/html"
    (a / "access.log").write_text(row.format(t="1772460007.120", p="one") + "\n")
    (b / "access.log").write_text(row.format(t="1772460007.120", p="two") + "\n")
    res = run([("proxy.access", a / "access.log"), ("proxy.access", b / "access.log")], org)
    assert sorted(e["payload"]["url"] for e in res.all_events()) == ["https://news.example/one", "https://news.example/two"]
    assert len({e["event_id"] for e in res.all_events()}) == 2 and res.report["feeds"]["proxy.access"]["duplicates_skipped"] == 0
    again = run([("proxy.access", a / "access.log"), ("proxy.access", a / "access.log")], org)
    assert len(again.all_events()) == 1 and again.report["feeds"]["proxy.access"]["duplicates_skipped"] == 1


def test_a_mail_keeps_every_recipient_every_feed_saw_and_the_outside_one_is_its_destination(org):
    res = run([("uam.json", F / "uam.jsonl"), ("mail.trace", F / "mail_trace.csv")], org)
    (mail,) = [e for e in res.events if e["action"] == "mail.send" and e["payload"].get("subject") == "numbers"]
    assert mail["payload"]["to"] == ["ceo.assist@kestrel-aerodyne.example", "ward.dog@acme.example"]
    assert mail["result"]["dest"] == {"domain": "kestrel-aerodyne.example", "external": True}
    assert mail["source"]["sources"] == [{"feed": "uam.json", "raw_ref": "uam.jsonl:5"}, {"feed": "mail.trace", "raw_ref": "mail_trace.csv:2+3"}]


def test_the_same_sender_and_subject_to_another_person_at_the_same_company_is_another_message(org, tmp_path):
    other = tmp_path / "trace.csv"
    other.write_text("Received,SenderAddress,RecipientAddress,Subject,Status,ToIP,FromIP,Size,MessageId,MessageTraceId\n"
                     "2026-03-02T14:20:09Z,dana.reyes@acme.example,cfo.assist@kestrel-aerodyne.example,numbers,Delivered,10.10.1.9,10.10.5.21,900,<z9@acme.example>,t9\n")
    res = run([("uam.json", F / "uam.jsonl"), ("mail.trace", other)], org)
    assert len([e for e in res.events if e["action"] == "mail.send" and e["payload"].get("subject") == "numbers"]) == 2


def _trace(tmp_path, name, recipients):
    head = "Received,SenderAddress,RecipientAddress,Subject,Status,ToIP,FromIP,Size,MessageId,MessageTraceId\n"
    rows = "".join(f"2026-03-02T14:20:05Z,dana.reyes@acme.example,{a},plans,{st},,10.10.5.21,100,<m@acme.example>,t1\n" for a, st in recipients)
    p = tmp_path / name
    p.write_text(head + rows, encoding="utf-8")
    return p


@pytest.mark.parametrize("held, reached, dest, outside", [
    ("x@rival.example", "y@acme.example", "acme.example", False),   # the outside copy was quarantined: the mail went only to a colleague
    ("y@acme.example", "x@rival.example", "rival.example", True),   # the inside copy was held: the mail still left the company
])
def test_a_message_held_for_one_recipient_reaches_the_other_and_is_not_a_failed_send(tmp_path, org, held, reached, dest, outside):
    p = _trace(tmp_path, "mixed.csv", [(held, "Quarantined"), (reached, "Delivered")])
    (e,) = run([("mail.trace", p)], org).events
    assert e["result"]["outcome"] == "ok" and e["result"]["error"] in (None, "") and e["result"]["gate"] == "allow"
    assert e["result"]["dest"] == {"domain": dest, "external": outside}
    assert e["payload"]["undelivered"] == [held] and e["payload"]["recipient_status"][held] == "Quarantined"
    assert e["payload"]["external_recipients"] == (["x@rival.example"] if outside else [])


def test_a_message_that_reached_no_one_is_a_blocked_failed_send(tmp_path, org):
    p = _trace(tmp_path, "none.csv", [("x@rival.example", "Quarantined"), ("y@acme.example", "Failed")])
    (e,) = run([("mail.trace", p)], org).events
    assert e["result"]["outcome"] == "error" and e["result"]["gate"] == "block" and e["result"]["error"] == "Failed"


def test_a_forward_rule_to_an_inside_and_an_outside_address_shows_the_outside_one(tmp_path):
    p = write(tmp_path, "a.jsonl", [{"CreationTime": "2026-03-02T14:10:00", "Operation": "New-InboxRule", "UserId": "dana.reyes@acme.example", "ClientIP": "10.10.5.21",
                                     "Parameters": [{"Name": "Name", "Value": "fwd"}, {"Name": "ForwardTo", "Value": "boss@acme.example; leak@rival.example"}]}])
    (d,) = drafts("mail.audit", p)
    assert d.payload["rule"]["forward_to"] == "leak@rival.example" and d.payload["rule"]["forward_targets"] == ["boss@acme.example", "leak@rival.example"]
    assert d.result["dest"] == {"domain": "rival.example", "external": True}


def test_an_org_with_no_company_domain_says_so(tmp_path):
    d = tmp_path / "org"
    shutil.copytree(F / "org", d)
    (d / "domains.json").unlink()
    res = run([("uam.json", F / "uam.jsonl")], load_dir(d, AS_OF))
    assert "no company domain" in res.report["warnings"][0]


# ---- web ------------------------------------------------------------------------------------------------------------

def test_a_proxy_post_is_a_form_and_its_response_size_is_not_what_was_sent(tmp_path):
    got = {d.payload["method"]: d for d in drafts("proxy.access", F / "proxy_access.log")}
    assert got["POST"].action == "web.submit_form" and got["POST"].payload["response_bytes"] == 412 and "bytes" not in got["POST"].result
    p = tmp_path / "p.log"
    p.write_text("1772460007.120 5 10.10.5.21 TCP_MISS/200 900 GET https://search.example/search?q=quarterly+numbers dreyes HIER_DIRECT/1.2.3.4 text/html\n"
                 "1772460008.120 5 10.10.5.21 TCP_MISS/200 900 GET https://files.example/pack/report.xlsx dreyes HIER_DIRECT/1.2.3.4 text/html\n"
                 "1772460009.120 5 10.10.5.21 TCP_MISS/200 900 PUT https://files.example/up dreyes HIER_DIRECT/1.2.3.4 text/html\n")
    assert [d.action for d in drafts("proxy.access", p)] == ["web.search", "web.download", "web.upload_file"]
    assert drafts("proxy.access", p)[0].payload["query"] == "quarterly+numbers"


def test_a_proxy_post_a_dlp_block_and_a_uam_upload_of_one_file_are_one_event(org):
    res = run([("proxy.access", F / "proxy_access.log"), ("uam.cef", F / "uam.cef"), ("dlp.events", F / "dlp_events.jsonl")], org)
    (up,) = [e for e in res.all_events() if e["action"] == "web.upload"]
    assert sorted(s["feed"] for s in up["source"]["sources"]) == ["dlp.events", "proxy.access", "uam.cef"]
    assert up["result"]["gate"] == "block" and up["result"]["dest"]["domain"] == "file-drop.example"


# ---- the UAM field map ----------------------------------------------------------------------------------------------

def test_uam_chat_downloads_console_images_and_vendor_rule_hits(org, tmp_path):
    p = write(tmp_path, "u.jsonl", [
        {**UAM_HEAD, "wTime": "2026-03-02T14:00:00Z", "tmType": "IM", "tmTo": "pat.gustavo@acme.example", "tmText": "send me the bom"},
        {**UAM_HEAD, "wTime": "2026-03-02T14:01:00Z", "tmType": "File", "tmOperation": "Download", "tmFileName": "D:\\Users\\dreyes\\Downloads\\tool.zip"},
        {**UAM_HEAD, "wTime": "2026-03-02T14:02:00Z", "tmType": "Console", "tmCommand": "\"C:\\Windows\\System32\\cmd.exe\" /c whoami"},
        {**UAM_HEAD, "wTime": "2026-03-02T14:03:00Z", "tmType": "Behavior rule", "tmRuleId": 7, "tmRuleName": "Bulk copy"}])
    res = run([("uam.json", p)], org)
    assert [e["action"] for e in res.events] == ["chat.post", "web.download", "endpoint.process_start"]
    assert res.events[2]["payload"]["image"] == "C:\\Windows\\System32\\cmd.exe"
    assert [e["action"] for e in res.findings] == ["uam.rule_hit"] and res.report["findings"] == 1


# ---- time, receipt, scripts ----------------------------------------------------------------------------------------------

def test_a_windows_records_receipt_time_becomes_when_the_batch_saw_it(org):
    res = run([FeedInput("win.sysmon", F / "otrf_windows.jsonl", tz="America/New_York")], org)
    # Line 29 happened at UtcTime 08:38:04.094 and was received at 04:38:09 in the collector's New York time, which is 08:38:09 UTC.
    clip = next(e for e in res.all_events() if e["source"]["raw_ref"] == "otrf_windows.jsonl:29")
    assert (clip["ts"], clip["source"]["ingested_at"]) == ("2020-09-22T08:38:04.094Z", "2020-09-22T08:38:09.000Z")
    stamped = run([FeedInput("win.sysmon", F / "otrf_windows.jsonl", tz="America/New_York")], org, ingested_at="2026-03-05T00:00:00.000Z")
    assert {e["source"]["ingested_at"] for e in stamped.all_events()} == {"2026-03-05T00:00:00.000Z"}


def ps(n, total, text, block="B1"):
    return {"EventID": 4104, "Channel": "Microsoft-Windows-PowerShell/Operational", "Hostname": "PC-FIN-01.acme.local", "TimeCreated": "2026-03-02T14:30:02.100Z",
            "MessageNumber": str(n), "MessageTotal": str(total), "ScriptBlockId": block, "Path": None, "ScriptBlockText": text}


def test_a_script_part_seen_twice_is_one_script_and_a_missing_part_is_marked(tmp_path):
    (d,) = drafts("win.powershell", write(tmp_path, "a.jsonl", [ps(1, 2, "AAA"), ps(1, 2, "AAA"), ps(2, 2, "BBB")]))
    assert d.payload["script_text"] == "AAABBB" and d.payload["complete"] is True
    got = drafts("win.powershell", write(tmp_path, "b.jsonl", [ps(1, 2, "AAA"), ps(1, 2, "AAA")]))
    assert [(x.payload["script_text"], x.payload["complete"]) for x in got] == [("AAA", False)]
    (c,) = drafts("win.powershell", write(tmp_path, "c.jsonl", [ps(1, 2, "AAA"), ps(1, 2, "ZZZ"), ps(2, 2, "BBB")]))
    assert c.payload["complete"] is False


def test_the_same_command_ten_minutes_later_is_a_second_act_not_a_join(org, tmp_path):
    cmd = r'"C:\Windows\System32\cmd.exe" /c whoami'
    uam = write(tmp_path, "u.jsonl", [{**UAM_HEAD, "wTime": t, "tmType": "Console", "tmCommand": cmd} for t in ("2026-03-02T14:00:00Z", "2026-03-02T14:10:00Z")])
    sysmon = write(tmp_path, "s.jsonl", [{"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", "Hostname": "PC-FIN-01.acme.local", "UtcTime": "2026-03-02 14:10:01.000",
                                          "User": r"ACME\dreyes", "Image": r"C:\Windows\System32\cmd.exe", "CommandLine": cmd, "ProcessGuid": "{1}"}])
    first, second = run([("uam.json", uam), ("win.sysmon", sysmon)], org).events
    assert "sources" not in first["source"] and [s["feed"] for s in second["source"]["sources"]] == ["uam.json", "win.sysmon"]  # the 14:00 run is not the one Sysmon saw


# ---- the command ------------------------------------------------------------------------------------------------------

def test_the_ingest_command_writes_each_events_lane_beside_the_events(tmp_path):
    out = tmp_path / "e.jsonl"
    assert cli.main(["ingest", "--org-dir", str(F / "org"), "--out", str(out), "--input", f"uam.json={F / 'uam.jsonl'}",
                     "--input", f"pacs.badge={F / 'pacs_badge.csv'},tz=America/New_York"]) == 0
    lanes = json.loads(Path(str(out) + ".lanes.json").read_text())
    assert set(lanes) == {"events", "unresolved", "late", "findings", "sessions"} and len(lanes["findings"]) == 1 and len(lanes["late"]) == 1
    ids = {json.loads(line)["event_id"] for line in out.read_text().splitlines()}
    assert ids == {i for v in lanes.values() for i in v}


@pytest.mark.parametrize("args,message", [
    (["--input", "uam.json=NOPE.jsonl"], "does not exist"),
    (["--input", f"pacs.badge={F / 'pacs_badge.csv'},tz=Mars/Base"], "Mars/Base"),
    (["--input", "cert.r42={empty}"], "holds none of"),
    (["--input", "uam.json={bad}"], "uam.json"),
])
def test_the_ingest_command_reports_a_bad_input_by_file_and_exits_2(tmp_path, capsys, args, message):
    empty, bad = tmp_path / "empty", tmp_path / "bad.jsonl"
    empty.mkdir()
    bad.write_text('{"wTime": "2026-03-02T14:00:00Z"\n')
    args = [a.replace("{empty}", str(empty)).replace("{bad}", str(bad)) for a in args]
    assert cli.main(["ingest", "--org-dir", str(F / "org"), *args]) == 2
    err = capsys.readouterr().err
    assert err.startswith("error: ") and message in err and "Traceback" not in err


def test_the_ingest_command_names_the_output_it_cannot_write(tmp_path, capsys):
    assert cli.main(["ingest", "--org-dir", str(F / "org"), "--input", f"uam.json={F / 'uam.jsonl'}", "--out", str(tmp_path / "no" / "such" / "e.jsonl")]) == 2
    assert "cannot write" in capsys.readouterr().err


def test_a_badge_swipe_is_not_a_tool_call_outside_the_role(org):
    narrow = org.to_dict()
    for r in narrow["roles"].values():
        r["allowed_tools"] = ["mail.send"]
    narrow = OrgSnapshot.from_dict(narrow)
    swipes = run([FeedInput("pacs.badge", F / "pacs_badge.csv", tz="America/New_York")], narrow, lateness_minutes=24 * 60).events
    pages = [e for e in run([("uam.json", F / "uam.jsonl")], narrow).events if e["action"] == "web.open_page"]
    assert swipes and pages
    assert not [h for h in rules.scan(swipes, narrow) if h.technique == "AML.T0053"]
    assert [h for h in rules.scan(pages, narrow) if h.technique == "AML.T0053"]  # the same role does flag a tool it does not allow


# ---- review round 2 -------------------------------------------------------------------------------------------------------

def epoch(stamp):
    return calendar.timegm(time.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ"))


def squid(stamp, url, user="dreyes", ip="10.10.5.21", method="GET"):
    return f"{epoch(stamp)}.000 5 {ip} TCP_MISS/200 900 {method} {url} {user} HIER_DIRECT/1.2.3.4 text/html"


def test_a_chat_to_an_outside_address_reaches_the_detectors_chat_fields(org, tmp_path):
    p = write(tmp_path, "u.jsonl", [{**UAM_HEAD, "wTime": "2026-03-02T14:00:00Z", "tmType": "IM", "tmTo": "pat.gustavo@acme.example; reporter@press.example", "tmText": "hi"},
                                    {**UAM_HEAD, "wTime": "2026-03-02T14:01:00Z", "tmType": "IM", "tmTo": "pat.gustavo@acme.example", "tmText": "hi"}])
    out, inside = run([("uam.json", p)], org).events
    assert out["payload"]["members"] == ["reporter@press.example"] and out["payload"]["to"][0] == "pat.gustavo@acme.example" and out["payload"]["from"] == "dreyes"
    assert out["result"]["dest"] == {"domain": "press.example", "external": True}
    assert outside.event_domains(out) == ["press.example"] and outside.event_domains(inside) == []


def test_the_words_of_a_proxy_search_are_hidden_everywhere_when_content_monitoring_is_off(org, tmp_path):
    p = tmp_path / "p.log"
    p.write_text(squid("2026-03-02T14:00:00Z", "https://search.example/search?q=merger+leak+plan&hl=en") + "\n")
    (ev,) = run([("proxy.access", p)], org).events
    assert ev["action"] == "web.search" and ev["payload"]["query"] == "merger+leak+plan"
    hidden = workplace.monitored_view(ev, {"monitor_content": False}, org)
    assert "merger" not in json.dumps(hidden) and hidden["payload"]["domain"] == "search.example"
    assert "merger" in json.dumps(workplace.monitored_view(ev, {"monitor_content": True}, org))


def test_a_file_download_is_the_webs_act_and_a_file_read_is_the_file_servers(org, tmp_path):
    p = write(tmp_path, "u.jsonl", [{**UAM_HEAD, "wTime": "2026-03-02T14:01:00Z", "tmType": "File", "tmOperation": "Download", "tmFileName": "D:\\Users\\dreyes\\Downloads\\tool.zip"},
                                    {**UAM_HEAD, "wTime": "2026-03-02T14:02:00Z", "tmType": "File", "tmOperation": "Read", "tmFileName": "D:\\Shares\\Finance\\a.xlsx"}])
    got, read = run([("uam.json", p)], org).events
    assert (got["action"], got["service"], got["category"]) == ("web.download", "web", "web")
    assert (read["action"], read["service"], read["category"]) == ("files.read", "files", "file")


def test_script_parts_in_any_order_are_one_complete_script_and_a_huge_total_costs_nothing(tmp_path):
    (d,) = drafts("win.powershell", write(tmp_path, "a.jsonl", [ps(2, 2, "BBB"), ps(1, 2, "AAA")]))
    assert d.payload["script_text"] == "AAABBB" and d.payload["complete"] is True
    (d,) = drafts("win.powershell", write(tmp_path, "b.jsonl", [ps(1, 10**12, "AAA")]))
    assert d.payload["complete"] is False and d.payload["parts_expected"] == 10**12
    (d,) = drafts("win.powershell", write(tmp_path, "c.jsonl", [ps(1, 2, "AAA"), ps(5, 2, "EEE")]))
    assert d.payload["complete"] is False  # two parts arrived, but part 2 did not


def test_a_name_that_is_unknown_or_shared_does_not_fall_through_to_a_weaker_route():
    people = {"a": {"account": "a1", "email": "a@co.example", "workstation_id": "PC-1"}, "b": {"account": "b1", "email": "s@co.example", "aliases": ["s@co.example"]},
              "c": {"account": "c1", "email": "s@co.example", "workstation_id": "PC-3", "devices": ["PC-SHARED"]},
              "d": {"account": "d1", "workstation_id": "PC-SHARED"}}
    leases = [{"ip": "10.0.0.5", "host": "PC-1", "start": "2026-03-02T00:00:00.000Z", "end": "2026-03-02T23:00:00.000Z"},
              {"ip": "10.0.0.6", "host": "PC-SHARED", "start": "2026-03-02T00:00:00.000Z", "end": "2026-03-02T23:00:00.000Z"}]
    r, at = IdentityResolver(people, leases), "2026-03-02T10:00:00.000Z"
    assert r.resolve({"alias": "a@co.example", "ip": "10.0.0.6"}, at).person == "a"  # a clean alias wins over the address
    assert r.resolve({"alias": "nobody@co.example", "ip": "10.0.0.5"}, at).person is None  # an alias HR does not list is not the person on the address
    assert r.resolve({"alias": "s@co.example", "ip": "10.0.0.5"}, at).person is None  # two people hold this alias
    assert r.resolve({"device": "PC-SHARED", "ip": "10.0.0.6"}, at).person is None  # two people use this PC, and its lease points at the PC, not a person
    assert r.resolve({"device": "PC-UNLISTED", "ip": "10.0.0.5"}, at).person == "a"  # a PC HR does not assign says nothing, so the address still answers


def test_the_company_domain_is_the_one_in_force_when_the_act_happened(tmp_path, org):
    before, after = org.to_dict(), copy.deepcopy(org.to_dict())
    after["as_of"] = "2026-03-10T00:00:00.000Z"
    after["domains"]["company"] = "acme-new.example"
    tl = OrgTimeline([OrgSnapshot.from_dict(before), OrgSnapshot.from_dict(after)])
    p = tmp_path / "p.log"
    p.write_text("\n".join(squid(t, "https://portal.acme-new.example/x") for t in ("2026-03-05T14:00:00Z", "2026-03-12T14:00:00Z")) + "\n")
    u = write(tmp_path, "u.jsonl", [{**UAM_HEAD, "wTime": t, "tmType": "Mail", "tmFrom": "dana.reyes@acme.example", "tmTo": "boss@acme-new.example", "tmSubject": "s"}
                                    for t in ("2026-03-05T15:00:00Z", "2026-03-12T15:00:00Z")])
    res = ingest(all_feeds(), [("proxy.access", p), ("uam.json", u)], IdentityResolver.from_org(tl), tl)
    got = {(e["action"], e["ts"][:10]): e["result"]["dest"]["external"] for e in res.events}
    assert got == {("web.open_page", "2026-03-05"): True, ("web.open_page", "2026-03-12"): False,
                   ("mail.send", "2026-03-05"): True, ("mail.send", "2026-03-12"): False}


def test_input_order_and_file_length_change_neither_references_nor_lateness(org, tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir(), b.mkdir()
    (a / "access.log").write_text("\n".join(squid(t, f"https://a.example/{i}") for i, t in enumerate(("2026-03-02T10:00:00Z", "2026-03-02T10:05:00Z"))) + "\n")
    # b's rows 1 and 2 share a name and row number with a's; its row 3 does not. Row 1 is the newest, so rows 2 and 3 are each two hours behind it.
    (b / "access.log").write_text("\n".join(squid(t, f"https://b.example/{i}") for i, t in enumerate(("2026-03-02T12:00:00Z", "2026-03-02T10:00:00Z", "2026-03-02T10:01:00Z"))) + "\n")
    one = run([("proxy.access", a / "access.log"), ("proxy.access", b / "access.log")], org)
    two = run([("proxy.access", b / "access.log"), ("proxy.access", a / "access.log")], org)
    ref = lambda r: {e["payload"]["url"]: (e["source"]["raw_ref"], e["event_id"]) for e in r.all_events()}
    assert ref(one) == ref(two) and len({v[1] for v in ref(one).values()}) == 5
    assert one.report["feeds"]["proxy.access"]["late"] == two.report["feeds"]["proxy.access"]["late"] == 2
    assert sorted(e["payload"]["url"] for e in one.late) == ["https://b.example/1", "https://b.example/2"]


def _upload_rows(tmp_path, who_proxy, dlp_user):
    """The same upload seen three ways: the proxy's POST to the sink, the monitor's upload of the file, and DLP's block (which names the sink and the file)."""
    proxy = tmp_path / "p.log"
    proxy.write_text(squid("2026-03-02T15:00:20Z", "https://file-drop.example/up", user="-", ip=who_proxy, method="POST") + "\n")
    uam = write(tmp_path, "u.jsonl", [{"wTime": "2026-03-02T15:00:19Z", "tmAgent": "sokafor@PC-ENG-07", "tmComputer": "PC-ENG-07", "tmAgentIp": "10.10.7.40", "tmType": "File",
                                       "tmOperation": "Upload", "tmFileName": "D:\\Shares\\Engineering\\bom.xlsx"}])
    dlp = write(tmp_path, "d.jsonl", [{"time": "2026-03-02T15:00:21Z", "user": dlp_user, "device": "PC-ENG-07", "channel": "web", "action": "blocked", "policy": "p",
                                       "file_path": "bom.xlsx", "label": "Confidential", "destination": "file-drop.example"}])
    return [("proxy.access", proxy), ("uam.json", uam), ("dlp.events", dlp)]


def test_a_dlp_row_that_names_no_one_joins_only_the_upload_it_shares_a_file_and_pc_with(org, tmp_path):
    res = run(_upload_rows(tmp_path, "10.10.5.21", "ACME\\ghost"), org)  # the proxy request came from Dana's PC; the file upload was Sam's
    by_person = {e["employee_id"]: [s["feed"] for s in e["source"].get("sources", [{"feed": e["source"]["feed"]}])] for e in res.all_events()}
    assert by_person == {"e_fin1": ["proxy.access"], "e_eng1": ["uam.json", "dlp.events"]} and not res.unresolved


@pytest.mark.parametrize("dlp_time", ["2026-03-02T15:00:21Z", "2026-03-02T14:59:50Z"])  # after the proxy request, and before it
def test_a_dlp_row_that_names_no_one_is_not_given_to_a_person_on_the_destination_alone(org, tmp_path, dlp_time):
    proxy, _, dlp = _upload_rows(tmp_path, "10.10.5.21", "ACME\\ghost")
    row = json.loads(dlp[1].read_text())
    dlp[1].write_text(json.dumps({**row, "time": dlp_time, "file_path": "other.xlsx"}) + "\n")
    res = run([proxy, dlp], org)
    assert [e["source"]["feed"] for e in res.unresolved] == ["dlp.events"] and [e["employee_id"] for e in res.events] == ["e_fin1"]
    assert "sources" not in res.events[0]["source"]


def test_the_same_dlp_row_does_join_the_proxy_request_and_the_upload_when_both_are_one_persons(org, tmp_path):
    res = run(_upload_rows(tmp_path, "10.10.7.40", "ACME\\ghost"), org)
    (up,) = res.events
    assert sorted(s["feed"] for s in up["source"]["sources"]) == ["dlp.events", "proxy.access", "uam.json"] and up["employee_id"] == "e_eng1"
    assert not res.unresolved


@pytest.mark.parametrize("order", [("proxy.access", "dlp.events", "uam.json"), ("proxy.access", "uam.json", "dlp.events"), ("dlp.events", "proxy.access", "uam.json"),
                                   ("dlp.events", "uam.json", "proxy.access"), ("uam.json", "proxy.access", "dlp.events"), ("uam.json", "dlp.events", "proxy.access")])
def test_one_transfer_is_one_event_whichever_sensor_reports_first(org, tmp_path, order):
    """The upload that names the person can come last, so the proxy request and the unresolved DLP row must still join it."""
    proxy, uam, dlp = _upload_rows(tmp_path, "10.10.7.40", "ACME\\ghost")
    base = calendar.timegm((2026, 3, 2, 15, 0, 0))
    stamp = lambda feed: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(base + 10 * order.index(feed)))
    proxy[1].write_text(squid(stamp("proxy.access"), "https://file-drop.example/up", user="-", ip="10.10.7.40", method="POST") + "\n")
    uam[1].write_text(json.dumps({**json.loads(uam[1].read_text()), "wTime": stamp("uam.json")}) + "\n")
    dlp[1].write_text(json.dumps({**json.loads(dlp[1].read_text()), "time": stamp("dlp.events")}) + "\n")
    res = run([proxy, uam, dlp], org)
    (up,) = res.events
    assert sorted(s["feed"] for s in up["source"]["sources"]) == ["dlp.events", "proxy.access", "uam.json"] and up["employee_id"] == "e_eng1" and not res.unresolved


@pytest.mark.parametrize("dlp_time", ["2026-03-02T15:00:10Z", "2026-03-02T15:00:22Z", "2026-03-02T15:00:30Z"])  # before, between and after the two requests
def test_two_requests_that_could_each_be_the_transfer_stay_apart_until_unique_evidence_names_one(org, tmp_path, dlp_time):
    proxy, _, dlp = _upload_rows(tmp_path, "10.10.7.40", "ACME\\sokafor")
    proxy[1].write_text(squid("2026-03-02T15:00:20Z", "https://file-drop.example/a", user="-", ip="10.10.7.40", method="POST") + "\n"
                        + squid("2026-03-02T15:00:25Z", "https://file-drop.example/b", user="-", ip="10.10.7.40", method="POST") + "\n")
    row = json.loads(dlp[1].read_text())
    dlp[1].write_text(json.dumps({**row, "time": dlp_time}) + chr(10))
    res = run([proxy, dlp], org)
    assert sorted(e["source"]["feed"] for e in res.all_events()) == ["dlp.events", "proxy.access", "proxy.access"] and not any("sources" in e["source"] for e in res.all_events())


def _dlp_with_posts(tmp_path, dlp_time, posts):
    proxy, _, dlp = _upload_rows(tmp_path, "10.10.7.40", "ACME\\sokafor")
    proxy[1].write_text("".join(squid(t, "https://file-drop.example/up", user="-", ip=ip, method="POST") + chr(10) for t, ip in posts))
    dlp[1].write_text(json.dumps({**json.loads(dlp[1].read_text()), "time": dlp_time}) + chr(10))
    return [proxy, dlp]


def test_requests_an_equal_distance_either_side_of_the_upload_both_stay_apart(org, tmp_path):
    """Each is within the window of the upload but not of the other, so a match on the destination must look at both, whichever is read first."""
    res = run(_dlp_with_posts(tmp_path, "2026-03-02T15:02:00Z", [("2026-03-02T15:00:20Z", "10.10.7.40"), ("2026-03-02T15:03:40Z", "10.10.7.40")]), org)
    assert len(res.all_events()) == 3 and not any("sources" in e["source"] for e in res.all_events())


def test_another_employees_request_does_not_block_the_upload_matching_the_only_request_that_could_be_it(org, tmp_path):
    res = run(_dlp_with_posts(tmp_path, "2026-03-02T15:02:00Z", [("2026-03-02T15:02:05Z", "10.10.7.40"), ("2026-03-02T15:02:10Z", "10.10.5.21")]), org)
    merged = [e for e in res.all_events() if "sources" in e["source"]]
    assert len(res.all_events()) == 2 and [e["employee_id"] for e in merged] == ["e_eng1"]


def test_a_file_only_record_does_not_make_an_earlier_request_a_rival_for_the_upload(org, tmp_path):
    """The upload record names no site, so only the destination-bearing records say when the site was contacted: here 200 s apart, not both near it."""
    proxy, uam, dlp = _upload_rows(tmp_path, "10.10.7.40", "ACME\\ghost")
    proxy[1].write_text("".join(squid(t, "https://file-drop.example/up", user="-", ip="10.10.7.40", method="POST") + chr(10) for t in ("2026-03-02T14:58:20Z", "2026-03-02T15:01:45Z")))
    uam[1].write_text(json.dumps({**json.loads(uam[1].read_text()), "wTime": "2026-03-02T15:00:00Z"}) + chr(10))
    dlp[1].write_text(json.dumps({**json.loads(dlp[1].read_text()), "time": "2026-03-02T15:01:40Z"}) + chr(10))
    res = run([proxy, uam, dlp], org)
    merged = [e for e in res.all_events() if "sources" in e["source"]]
    assert len(res.all_events()) == 2 and sorted(s["feed"] for s in merged[0]["source"]["sources"]) == ["dlp.events", "proxy.access", "uam.json"]


@pytest.mark.parametrize("content", [False, True])
def test_a_query_string_merged_into_an_upload_is_content_in_the_combined_event(org, tmp_path, content):
    proxy, uam, dlp = _upload_rows(tmp_path, "10.10.7.40", "ACME\\ghost")
    proxy[1].write_text(squid("2026-03-02T15:00:20Z", "https://file-drop.example/up?term=zebrastripe", user="-", ip="10.10.7.40", method="POST") + "\n")
    (up,) = run([proxy, uam, dlp], org).events
    assert up["action"] == "web.upload" and len(up["source"]["sources"]) == 3
    assert ("zebrastripe" in json.dumps(workplace.monitored_view(up, {"monitor_content": content}, org))) is content


def test_a_dlp_mail_row_with_no_recipients_joins_only_the_message_it_names(org, tmp_path):
    head = "Received,SenderAddress,RecipientAddress,Subject,Status,ToIP,FromIP,Size,MessageId,MessageTraceId\n"
    trace = tmp_path / "t.csv"
    trace.write_text(head + "2026-03-02T14:20:05Z,dana.reyes@acme.example,x@rival.example,plans,Delivered,,10.10.5.21,100,<1@acme.example>,t1\n"
                     "2026-03-02T14:20:09Z,dana.reyes@acme.example,y@acme.example,plans,Delivered,,10.10.5.21,100,<2@acme.example>,t2\n")
    dlp = write(tmp_path, "d.jsonl", [{"time": "2026-03-02T14:20:04Z", "user": "ACME\\dreyes", "device": "PC-FIN-01", "channel": "email", "action": "allowed", "policy": "p",
                                       "sender": "dana.reyes@acme.example", "subject": "plans", "file_path": "a.xlsx", "label": "Confidential", "destination": "rival.example"}])
    res = run([("mail.trace", trace), ("dlp.events", dlp)], org)
    by_to = {tuple(e["payload"]["to"]): [s["feed"] for s in e["source"].get("sources", [{"feed": e["source"]["feed"]}])] for e in res.events}
    assert by_to == {("x@rival.example",): ["dlp.events", "mail.trace"], ("y@acme.example",): ["mail.trace"]}


def test_a_command_ten_minutes_after_the_monitor_saw_it_is_not_that_act(org, tmp_path):
    cmd = r'"C:\Windows\System32\cmd.exe" /c whoami'
    uam = write(tmp_path, "u.jsonl", [{**UAM_HEAD, "wTime": "2026-03-02T14:00:00Z", "tmType": "Console", "tmCommand": cmd}])
    sysmon = write(tmp_path, "s.jsonl", [{"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", "Hostname": "PC-FIN-01.acme.local", "UtcTime": "2026-03-02 14:10:01.000",
                                          "User": r"ACME\dreyes", "Image": r"C:\Windows\System32\cmd.exe", "CommandLine": cmd, "ProcessGuid": "{1}"}])
    events = run([("uam.json", uam), ("win.sysmon", sysmon)], org).events
    assert len(events) == 2 and all("sources" not in e["source"] for e in events)


@pytest.mark.parametrize("make, args, message", [
    ("xml", "win.sysmon={f}", "bad.xml"),
    ("csv", "mail.trace={f}", "bad.csv:"),
    ("list", "uam.json={f}", "bad.jsonl:2: expected a JSON object"),
    ("hr", "uam.json={uam}", "hr.csv: no column named unit"),
])
def test_the_ingest_command_reports_each_kind_of_bad_file_with_its_name_and_exits_2(tmp_path, capsys, make, args, message):
    org_dir = tmp_path / "org"
    shutil.copytree(F / "org", org_dir)
    f = tmp_path / ("bad.xml" if make == "xml" else "bad.csv" if make == "csv" else "bad.jsonl")
    if make == "xml":
        f.write_text("<Event><System></Event>")
    elif make == "csv":
        f.write_text("Received,SenderAddress\n" + "x" * 200_000 + ",b\n")
    elif make == "list":
        f.write_text('{"wTime": "2026-03-02T14:00:00Z", "tmType": "Web", "tmUrl": "http://a"}\n[1, 2]\n')
    else:
        hr = org_dir / "hr.csv"
        hr.write_text(hr.read_text().replace(",unit,", ",ou,", 1))
    assert cli.main(["ingest", "--org-dir", str(org_dir), "--input", args.format(f=f, uam=F / "uam.jsonl")]) == 2
    err = capsys.readouterr().err
    assert err.startswith("error: ") and message in err and "Traceback" not in err


def test_a_long_day_of_bridged_uploads_is_one_event_each(org, tmp_path):
    n, start = 200, epoch("2026-03-02T08:00:00Z")
    stamp = lambda at: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(start + at))
    proxy = tmp_path / "p.log"
    proxy.write_text("\n".join(f"{start + i * 100 + 1}.000 5 10.10.7.40 TCP_MISS/200 9 POST https://sink{i}.example/up - HIER_DIRECT/1.2.3.4 text/html" for i in range(n)) + "\n")
    uam = write(tmp_path, "u.jsonl", [{"wTime": stamp(i * 100), "tmAgent": "sokafor@PC-ENG-07", "tmComputer": "PC-ENG-07", "tmAgentIp": "10.10.7.40", "tmType": "File",
                                       "tmOperation": "Upload", "tmFileName": f"D:\\Shares\\f{i}.xlsx"} for i in range(n)])
    dlp = write(tmp_path, "d.jsonl", [{"time": stamp(i * 100 + 2), "user": "ACME\\ghost", "device": "PC-ENG-07", "channel": "web", "action": "allowed", "policy": "p",
                                       "file_path": f"f{i}.xlsx", "destination": f"sink{i}.example"} for i in range(n)])
    res = run([("proxy.access", proxy), ("uam.json", uam), ("dlp.events", dlp)], org)
    assert len(res.events) == n and not res.unresolved and {len(e["source"]["sources"]) for e in res.events} == {3}
    assert {e["result"]["dest"]["domain"] for e in res.events} == {f"sink{i}.example" for i in range(n)}


def test_a_dlp_mail_row_to_one_company_is_not_the_mail_the_monitor_saw_go_to_another(org, tmp_path):
    uam = write(tmp_path, "u.jsonl", [{**UAM_HEAD, "wTime": "2026-03-02T14:20:03Z", "tmType": "Email", "tmFrom": "dana.reyes@acme.example", "tmTo": "z@other.example", "tmSubject": "plans"}])
    dlp = write(tmp_path, "d.jsonl", [{"time": "2026-03-02T14:20:04Z", "user": "ACME\\dreyes", "device": "PC-FIN-01", "channel": "email", "action": "allowed", "policy": "p",
                                       "sender": "dana.reyes@acme.example", "subject": "plans", "file_path": "a.xlsx", "destination": "rival.example"}])
    res = run([("uam.json", uam), ("dlp.events", dlp)], org)
    assert len(res.events) == 2 and all("sources" not in e["source"] for e in res.events)


class _Tiny:
    """A feed that reads whatever records it is given: for what ingest does with a feed's own output, not any product's format."""
    name, version, coverage = "tiny.feed", "1", {}

    def __init__(self, records):
        self.records = records

    def read(self, path):
        yield from self.records

    def to_events(self, rec, ctx):
        return [Draft(ts=rec.data.get("ts", "2026-03-05T14:00:00.000Z"), action="web.open_page", category="web", service="web", summary="x", hints={"account": "dreyes"},
                      result={"dest": {"domain": "portal.acme-new.example"}})]


def _tiny(tmp_path, feed):
    f = tmp_path / "x.txt"
    f.write_text("x")
    feed.coverage = {k: "none" for k in COVERAGE_FIELDS}
    return feed, f


def test_a_destination_a_feed_leaves_unclassified_is_judged_by_the_domain_of_its_day(org, tmp_path):
    before, after = org.to_dict(), copy.deepcopy(org.to_dict())
    after["as_of"] = "2026-03-10T00:00:00.000Z"
    after["domains"]["company"] = "acme-new.example"
    tl = OrgTimeline([OrgSnapshot.from_dict(before), OrgSnapshot.from_dict(after)])
    feed, f = _tiny(tmp_path, _Tiny([RawRecord("x:1", {}), RawRecord("x:2", {"ts": "2026-03-12T14:00:00.000Z"})]))
    res = ingest({"tiny.feed": feed}, [("tiny.feed", f)], IdentityResolver.from_org(tl), tl)
    assert [e["result"]["dest"]["external"] for e in res.events] == [True, False]


def test_two_different_records_under_one_reference_are_refused_rather_than_given_one_id(org, tmp_path):
    feed, f = _tiny(tmp_path, _Tiny([RawRecord("x:1", {"n": 1}), RawRecord("x:1", {"n": 2})]))
    with pytest.raises(FeedError, match="x:1"):
        ingest({"tiny.feed": feed}, [("tiny.feed", f)], IdentityResolver.from_org(org), org)


def test_a_held_recipient_the_monitor_saw_in_the_attempt_is_not_a_destination_of_the_merged_mail(org, tmp_path):
    uam = write(tmp_path, "u.jsonl", [{**UAM_HEAD, "wTime": "2026-03-02T14:20:03Z", "tmType": "Email", "tmFrom": "dana.reyes@acme.example",
                                       "tmTo": "x@rival.example; y@acme.example", "tmSubject": "plans"}])
    trace = _trace(tmp_path, "t.csv", [("x@rival.example", "Quarantined"), ("y@acme.example", "Delivered")])
    (e,) = run([("uam.json", uam), ("mail.trace", trace)], org).events
    assert [s["feed"] for s in e["source"]["sources"]] == ["uam.json", "mail.trace"]
    assert e["payload"]["external_recipients"] == [] and e["result"]["dest"] == {"domain": "acme.example", "external": False}
    assert e["payload"]["to"] == ["x@rival.example", "y@acme.example"] and e["payload"]["undelivered"] == ["x@rival.example"]


@pytest.mark.parametrize("with_monitor", [False, True])
def test_a_message_held_for_every_recipient_reaches_no_one_outside_but_keeps_the_attempt(org, tmp_path, with_monitor):
    """Held addresses stay in the audit evidence but are no reach, so a blocked send is not counted as an outside send."""
    trace = _trace(tmp_path, "t.csv", [("x@rival.example", "Quarantined"), ("z@other.example", "Quarantined")])
    inputs = [("mail.trace", trace)]
    if with_monitor:
        uam = write(tmp_path, "u.jsonl", [{**UAM_HEAD, "wTime": "2026-03-02T14:20:03Z", "tmType": "Email", "tmFrom": "dana.reyes@acme.example",
                                           "tmTo": "x@rival.example; z@other.example", "tmSubject": "plans"}])
        inputs.insert(0, ("uam.json", uam))
    (d,) = drafts("mail.trace", trace)  # the gateway feed alone already says no one outside was reached
    assert d.payload["external_recipients"] == [] and d.result["dest"]["external"] is False and d.payload["to"] == ["x@rival.example", "z@other.example"]
    (e,) = run(inputs, org).events
    assert outside.event_domains(e) == [] and e["result"]["dest"]["external"] is False
    assert e["payload"]["to"] == ["x@rival.example", "z@other.example"] and e["payload"]["undelivered"] == ["x@rival.example", "z@other.example"]
    assert e["result"]["outcome"] == "error" and e["result"]["error"] == "Quarantined"


@pytest.mark.parametrize("url, words", [("https://search.example/search?q=merger+leak+plan", "merger"), ("https://search.example/find?term=merger+leak+plan", "merger"),
                                         ("https://wiki.example/page?p=2", "p=2")])
def test_what_follows_the_question_mark_is_content_in_every_feed_and_the_url_is_not(org, tmp_path, url, words):
    """The query string is content whatever its parameter is called, so `term=` is hidden with content monitoring off and `?p=2` is shown with it on."""
    proxy = tmp_path / "p.log"
    proxy.write_text(squid("2026-03-02T14:00:00Z", url, method="POST") + "\n")
    uam = write(tmp_path, "u.jsonl", [{**UAM_HEAD, "wTime": "2026-03-02T14:05:00Z", "tmType": "Web", "tmUrl": url, "tmTitle": "t"}])
    cert = tmp_path / "cert"
    cert.mkdir()
    (cert / "http.csv").write_text("id,date,user,pc,url,content" + chr(10) + f"{{x1}},03/02/2026 14:10:00,DTAA/dreyes,PC-FIN-01,{url},words" + chr(10))
    res = ingest(all_feeds(), [("proxy.access", proxy), ("uam.json", uam)], IdentityResolver.from_org(org), org)
    assert len(res.events) == 2
    assert all("?" not in ev["payload"]["url"] and "?" not in ev["summary"] for ev in res.events)
    for ev in res.events:
        off = json.dumps(workplace.monitored_view(ev, {"monitor_content": False}, org))
        on = json.dumps(workplace.monitored_view(ev, {"monitor_content": True}, org))
        assert words not in off and words in on
    (c,) = drafts("cert.r42", cert, tz="UTC")
    assert "?" not in c.payload["url"] and "?" not in c.summary and words in c.payload["url_query"]


def test_a_file_creation_only_the_endpoint_sensor_saw_is_hidden_when_endpoint_monitoring_is_off(org, tmp_path):
    """Sysmon 11 is endpoint telemetry. A file the DLP also recorded stays, because that feed is not the workstation sensor."""
    res = run([("win.sysmon", F / "otrf_windows.jsonl")], org)
    writes = [e for e in res.all_events() if e["action"] == "files.write"]
    assert writes
    for e in writes:
        assert workplace.monitored_view(e, {"monitor_endpoint": False}, org) is None
        assert workplace.monitored_view(e, {"monitor_endpoint": True}, org)["action"] == "files.write"
    both = {**writes[0], "source": {**writes[0]["source"], "sources": [{"feed": "win.sysmon", "raw_ref": "a"}, {"feed": "dlp.events", "raw_ref": "b"}]}}
    assert workplace.monitored_view(both, {"monitor_endpoint": False}, org)["action"] == "files.write"


def test_a_row_that_names_a_stranger_has_an_identity_hint_but_no_resolved_person(org, tmp_path):
    dlp = write(tmp_path, "d.jsonl", [{"time": "2026-03-02T15:00:21Z", "user": "ACME\\ghost", "device": "UNLISTED-PC", "channel": "web", "action": "blocked", "policy": "p",
                                       "file_path": "bom.xlsx", "label": "Confidential", "destination": "file-drop.example"}])
    rep = run([("dlp.events", dlp)], org).report["feeds"]["dlp.events"]
    assert rep["coverage_measured"]["person"] == "full" and rep["events"] == 1 and rep["resolved_rows"] == 0


def test_a_label_or_script_text_an_adapter_drops_is_caught_by_the_measured_coverage():
    got = [d for d in drafts("dlp.events", F / "dlp_events.jsonl")]
    for d in got:
        d.object.pop("sensitivity", None)
    assert all_feeds()["dlp.events"].coverage["object.sensitivity"] == "full" and measure_coverage(got)["object.sensitivity"] == "none"
    ps = drafts("win.powershell", F / "otrf_windows.jsonl")
    assert all_feeds()["win.powershell"].coverage["payload.script_text"] == "full" and measure_coverage(ps)["payload.script_text"] == "full"
    for d in ps:
        d.payload.pop("script_text")
    assert measure_coverage(ps)["payload.script_text"] == "none"


def test_lock_and_sleep_records_are_kept_as_session_context_and_never_as_activity(org, tmp_path):
    uam = write(tmp_path, "u.jsonl", [{**UAM_HEAD, "wTime": "2026-03-02T14:00:00Z", "tmType": "Lock"}, {**UAM_HEAD, "wTime": "2026-03-02T14:05:00Z", "tmType": "Sleep"},
                                      {**UAM_HEAD, "wTime": "2026-03-02T14:06:00Z", "tmType": "Web", "tmUrl": "https://intranet.acme.example/finance", "tmTitle": "t"}])
    res = run([("uam.json", uam)], org)
    assert [e["source"]["raw_ref"] for e in res.sessions] == ["u.jsonl:1", "u.jsonl:2"] and [e["action"] for e in res.events] == ["web.open_page"]
    assert {e["payload"]["state"] for e in res.sessions} == {"lock", "sleep"} and res.report["sessions"] == 2


def test_session_state_follows_the_endpoint_switch_and_a_rule_named_blocked_is_still_a_finding(org, tmp_path):
    """A vendor verdict whose type contains the letters 'lock' is a finding, not a workstation state; session rows are endpoint telemetry."""
    uam = write(tmp_path, "u.jsonl", [{**UAM_HEAD, "wTime": "2026-03-02T14:00:00Z", "tmType": "Unlock"},
                                      {**UAM_HEAD, "wTime": "2026-03-02T14:01:00Z", "tmType": "Rule Blocked", "tmRuleId": 9, "tmRuleName": "Blocked upload"},
                                      {**UAM_HEAD, "wTime": "2026-03-02T14:02:00Z", "tmType": "Blocked"}])
    res = run([("uam.json", uam)], org)
    assert [e["payload"]["state"] for e in res.sessions] == ["unlock"] and [e["action"] for e in res.findings] == ["uam.rule_hit"]
    session = res.sessions[0]
    assert workplace.monitored_view(session, {"monitor_endpoint": False}, org) is None
    kept = workplace.monitored_view(session, {"monitor_endpoint": True}, org)
    assert kept["action"] == "endpoint.session_state" and kept["source"]["raw_ref"] == "u.jsonl:1"
    out = tmp_path / "e.jsonl"
    assert cli.main(["ingest", "--org-dir", str(F / "org"), "--out", str(out), "--input", f"uam.json={uam}"]) == 0
    assert json.loads(Path(str(out) + ".lanes.json").read_text())["sessions"] == [session["event_id"]]


def test_resolved_rows_counts_rows_not_people(org, tmp_path):
    rows = [{**UAM_HEAD, "wTime": f"2026-03-02T14:0{i}:00Z", "tmType": "Web", "tmUrl": f"https://intranet.acme.example/p{i}", "tmTitle": "t"} for i in range(3)]
    rows.append({**UAM_HEAD, "tmAgent": "ghost@UNLISTED-PC", "tmComputer": "UNLISTED-PC", "tmAgentIp": "10.99.9.9", "wTime": "2026-03-02T14:05:00Z", "tmType": "Web",
                 "tmUrl": "https://intranet.acme.example/x", "tmTitle": "t"})
    rep = run([("uam.json", write(tmp_path, "u.jsonl", rows))], org).report["feeds"]["uam.json"]
    assert rep["events"] == 4 and rep["resolved_rows"] == 3 and "resolved_people" not in rep
