"""Intent (SCR-92 part feed-adapters, review of its first build): recorded feeds must not blame the wrong person, invent an approval, drop a destination or a
part of a script, hide content the monitoring switches hide, or fail with a traceback. Each test below is one defect the review found, with the recorded
case that shows it; the sources are the fixtures in tests/fixtures/feeds (OTRF recordings and files written to each product's layout) and small files
written beside them for the one case under test."""
import copy
import json
import shutil
from pathlib import Path

import pytest

from insider_sandbox import cli, workplace
from insider_sandbox.detection import rules
from insider_sandbox.feeds import FeedInput, IdentityResolver, MapContext, all_feeds, ingest
from insider_sandbox.feeds.ingest import _Group, _compatible
from insider_sandbox.feeds.core import Draft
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
    assert _compatible(group, system, SYSTEM) is False
    assert _compatible(group, system, Resolution("e_fin1", 1.0, "account")) is True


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


def test_the_same_sender_and_subject_to_other_people_is_another_message(org, tmp_path):
    other = tmp_path / "trace.csv"
    other.write_text("Received,SenderAddress,RecipientAddress,Subject,Status,ToIP,FromIP,Size,MessageId,MessageTraceId\n"
                     "2026-03-02T14:20:09Z,dana.reyes@acme.example,pat.gustavo@acme.example,numbers,Delivered,10.10.1.9,10.10.5.21,900,<z9@acme.example>,t9\n")
    res = run([("uam.json", F / "uam.jsonl"), ("mail.trace", other)], org)
    assert len([e for e in res.events if e["action"] == "mail.send" and e["payload"].get("subject") == "numbers"]) == 2


def test_a_message_quarantined_for_one_recipient_is_still_delivered_to_the_other():
    p = F / "mail_trace.csv"
    feed = all_feeds()["mail.trace"]
    rows = [{"Received": "2026-03-02T14:20:05Z", "SenderAddress": "dana.reyes@acme.example", "RecipientAddress": a, "Subject": "s", "Status": st, "ToIP": "", "FromIP": "10.10.5.21",
             "Size": "100", "MessageId": "<m>", "MessageTraceId": "t"} for a, st in (("x@rival.example", "Quarantined"), ("y@acme.example", "Delivered"))]
    ctx = MapContext(tz="UTC", company_domain="acme.example")
    (d,) = feed.to_events(type("R", (), {"data": {"rows": rows}, "raw_ref": "t:2+3"})(), ctx)
    assert d.result["gate"] == "allow" and d.result["error"] == "Quarantined" and "outcome" not in d.result and d.payload["undelivered"] == ["x@rival.example"]
    rows[1]["Status"] = "Failed"
    (d,) = feed.to_events(type("R", (), {"data": {"rows": rows}, "raw_ref": "t:2+3"})(), ctx)
    assert d.result["gate"] == "block" and d.result["outcome"] == "error"
    assert p.exists()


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
    assert set(lanes) == {"events", "unresolved", "late", "findings"} and len(lanes["findings"]) == 1 and len(lanes["late"]) == 1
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
