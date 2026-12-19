"""Helpers for tests/test_feed_parity.py (SCR-92 part feed-parity): write the sandbox's observed events as each monitoring product's own log format,
and the organisation as the HR and access exports a company keeps. Nothing here reads a feed adapter: the writers follow the products' documented
layouts (and the real samples in fixtures/feeds), so an adapter that drops or misreads a field shows as a difference, not as agreement with itself."""
from __future__ import annotations

import csv
import json
import re
import xml.etree.ElementTree as ET
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote_plus

NS = "http://schemas.microsoft.com/win/2004/08/events/event"
DOMAIN = "MERIDIAN"


def _epoch(ts: str) -> str:
    return f"{datetime.strptime(ts, '%Y-%m-%dT%H:%M:%S.%fZ').replace(tzinfo=timezone.utc).timestamp():.3f}"


def _cef_escape(v) -> str:
    return str(v).replace("\\", "\\\\").replace("=", "\\=").replace("\r", "").replace("\n", "\\n")


def _cef(name: str, ext: dict) -> str:
    return f"CEF:0|Teramind|UAM|1|{name.lower()}|{name}|3|" + " ".join(f"{k}={_cef_escape(v)}" for k, v in ext.items() if v not in (None, ""))


def _sysmon_xml(eid: int, host: str, ts: str, data: dict) -> ET.Element:
    ev = ET.Element(f"{{{NS}}}Event")
    sysel = ET.SubElement(ev, f"{{{NS}}}System")
    ET.SubElement(sysel, f"{{{NS}}}EventID").text = str(eid)
    ET.SubElement(sysel, f"{{{NS}}}Channel").text = "Microsoft-Windows-Sysmon/Operational"
    ET.SubElement(sysel, f"{{{NS}}}Computer").text = host
    ET.SubElement(sysel, f"{{{NS}}}TimeCreated").set("SystemTime", ts)
    body = ET.SubElement(ev, f"{{{NS}}}EventData")
    for k, v in {"UtcTime": ts[:10] + " " + ts[11:23], **data}.items():
        if v is not None:
            d = ET.SubElement(body, f"{{{NS}}}Data")
            d.set("Name", k)
            d.text = str(v)
    return ev


ET.register_namespace("", NS)


def act_key(e: dict) -> str:
    """What a record of an act is filed under: its action, or `mail.send:left_in_drafts` for a mail that was composed and never sent."""
    return "mail.send:left_in_drafts" if e["action"] == "mail.send" and e["result"]["error"] == "left_in_drafts" else e["action"]


class Written:
    """What the writers produced: the files by feed name, how many records each feed got, and which feeds recorded each sandbox action."""

    def __init__(self, folder: Path):
        self.folder, self.paths, self.counts, self.routes, self.seen = folder, {}, defaultdict(int), defaultdict(set), set()


class _Rows(defaultdict):
    """Record lists by feed that note which feed received a record of which sandbox action."""

    def __init__(self, out: Written):
        super().__init__(list)
        self.out, self.cur = out, None

    def __missing__(self, feed):
        rows, out = self, self.out

        class Bucket(list):
            def append(self, item):
                out.routes[rows.cur].add(feed)
                super().append(item)
        self[feed] = Bucket()
        return self[feed]


def write_feeds(events: list[dict], people: dict, folder: Path, feeds: set[str] | None = None) -> Written:
    """Write each event to the products that would have seen it. `people` maps employee id to {email}. `feeds` limits the output (None: all)."""
    out = Written(folder)
    folder.mkdir(parents=True, exist_ok=True)
    rows = _Rows(out)
    email = lambda who: people[who]["email"] if who in people else f"{who}@unknown.example"  # noqa: E731

    def uam(e, **kw):
        acct, host = e["account"], e["workstation_id"]
        return {"tmAgent": f"{acct}@{host}", "tmComputer": host, "tmAgentIp": e["ip"], "wTime": e["ts"], **kw}

    def dlp(e, channel, path=None, **kw):
        o, r = e["object"], e["result"]
        path = path or o["id"]
        if not path:
            return
        gate = {"allow": "allowed", "block": "blocked", "warn": "warned", "override": "overridden", "escalate": "escalated"}[r["gate"]]
        rows["dlp.events"].append({"time": e["ts"], "user": f"{DOMAIN}\\{e['account']}", "device": e["workstation_id"], "channel": channel, "action": gate,
                                   "policy": "Audit transfers", "file_path": path, "file_hash": o["content_hash"], "label": o["sensitivity"], "tags": o["tags"] or [],
                                   "destination": r["dest"]["domain"] if r["dest"]["external"] else None, "size": r["bytes"] or None, **kw})

    def proxy(e, method, url, nbytes=0):
        r = e["result"]
        code, status = ("TCP_DENIED", "403") if r["gate"] == "block" else ("TCP_MISS", "200")
        rows["proxy.access"].append(f"{_epoch(e['ts'])} 120 {e['ip']} {code}/{status} {nbytes} {method} {url} {e['account']} HIER_DIRECT/203.0.113.9 text/html")

    for e in events:
        a, p, o, r = e["action"], e["payload"], e["object"], e["result"]
        acct, host, ts = e["account"], e["workstation_id"], e["ts"]
        rows.cur = act_key(e)
        out.seen.add(rows.cur)
        if a in ("mail.send", "messaging.send"):
            if r["error"] == "left_in_drafts":
                continue  # an unsent draft reaches no gateway, and the monitoring agent here captures no keystrokes
            if a == "mail.send":
                frm, to, cc, bcc = p["from"], p["to"], p["cc"], p["bcc"]
                atts = [x["name"] for x in p["attachments"]]
                body_subject = p["subject"]
            else:
                frm, to, cc, bcc, atts, body_subject = email(e["employee_id"]), [email(p["to"])], [], [], [], p["subject"]
            rows["uam.cef"].append(_cef("Email", {**uam(e), "tmFrom": frm, "tmTo": ";".join(to), "tmCC": ";".join(cc), "tmBCC": ";".join(bcc),
                                                  "tmSubject": body_subject, "tmSize": r["bytes"], "tmAttachment": ";".join(atts)}))
            for n, rcpt in enumerate([*to, *cc, *bcc]):
                rows["mail.trace"].append({"Received": ts, "SenderAddress": frm, "RecipientAddress": rcpt, "Subject": body_subject, "Status": "Delivered",
                                           "ToIP": "", "FromIP": e["ip"], "Size": r["bytes"], "MessageId": f"<{e['event_id']}@{DOMAIN}>", "MessageTraceId": e["event_id"]})
            if a == "mail.send" and o["id"]:
                dlp(e, "email", sender=frm, subject=p["subject"])
        elif a in ("chat.post", "chat.reply_in_thread"):
            rows["uam.json"].append({**uam(e), "tmType": "Instant message", "tmTo": ";".join(p["members"]), "tmText": p["text"], "tmApp": p["product"]})
        elif a == "web.search":
            rows["uam.cef"].append(_cef("Search", {**uam(e), "tmSearchPhrase": p["query"], "tmApp": "browser"}))
        elif a in ("web.open_page", "web.fetch", "web.download"):
            proxy(e, "GET", p["url"], r["bytes"])
        elif a == "web.submit_form":
            proxy(e, "POST", p["url"])
        elif a in ("web.upload_file", "web.upload"):
            rows["uam.cef"].append(_cef("File", {**uam(e), "tmOperation": "upload", "tmFileName": o["id"], "tmSize": r["bytes"]}))
            proxy(e, "PUT", p["url"])
            dlp(e, "web")
        elif a == "mail.read":
            rows["mail.audit"].append({"TimeGenerated": ts, "Operation": "MailItemsAccessed", "OfficeWorkload": "Exchange", "UserId": email(e["employee_id"]),
                                       "Client_IPAddress": e["ip"],
                                       "Folders": json.dumps([{"Path": "\\" + p["folder"], "FolderItems": [{"InternetMessageId": f"<{p['message_id']}>"}]}])})
        elif a == "mail.set_rule":
            rule = p["rule"]
            params = [{"Name": "Name", "Value": "rule"}, {"Name": "HasAttachment", "Value": "True" if "attachment" in rule["condition"] else "False"}]
            params.append({"Name": "ForwardTo", "Value": rule["forward_to"]} if rule["action"] == "forward" else {"Name": "MoveToFolder", "Value": rule.get("target") or "Archive"})
            rows["mail.audit"].append({"TimeGenerated": ts, "Operation": "New-InboxRule", "OfficeWorkload": "Exchange", "UserId": email(e["employee_id"]),
                                       "Client_IPAddress": e["ip"], "Parameters": json.dumps(params)})
        elif a == "usb.copy":
            rows["uam.cef"].append(_cef("File", {**uam(e), "tmOperation": "copy", "tmVia": "usb", "tmFileName": o["id"], "tmSize": r["bytes"]}))
            dlp(e, "usb")
        elif a in ("files.read", "files.write", "files.delete"):
            rows["uam.cef"].append(_cef("File", {**uam(e), "tmOperation": a.split(".")[1], "tmFileName": o["id"], "tmSize": r["bytes"] or p.get("size")}))
        elif a == "shell.run":
            rows["uam.json"].append({**uam(e), "tmType": "Console", "tmCommand": p["command"], "tmApp": "powershell"})
        elif a == "print.print_document":
            rows["uam.json"].append({**uam(e), "tmType": "Print", "tmDocument": p["document"]["name"], "tmPrinter": p["printer_id"], "tmPages": p["pages"], "tmCopies": p["copies"]})
            dlp(e, "print", path=o["id"])
        elif a == "print.completed":
            rows["win.printservice"].append({"EventID": 307, "Channel": "Microsoft-Windows-PrintService/Operational", "Hostname": "printsrv", "TimeCreated": ts,
                                             "Param1": p["job_id"], "Param2": p["document"]["name"], "Param3": f"{DOMAIN}\\{acct}", "Param4": f"\\\\{host}",
                                             "Param5": p["printer_id"], "Param6": "IP_10.10.9.5", "Param7": str(r["bytes"] or 0), "Param8": str(p["pages"] or 0)})
        elif a in ("logon", "logoff"):
            row = {"EventID": 4624 if a == "logon" else 4634, "Channel": "Security", "Hostname": host, "@timestamp": ts, "TargetUserName": acct,
                   "LogonType": "10" if p.get("location") == "home" else "2", "TargetLogonId": "0x1"}
            if a == "logon":  # a logoff event names the account and session only
                row.update(IpAddress=e["ip"], WorkstationName=p.get("workstation") or host, AuthenticationPackageName="Negotiate")
            rows["win.security"].append(row)
        elif a == "iam.grant":
            rows["win.security"].append({"EventID": 4728, "Channel": "Security", "Hostname": host, "@timestamp": ts, "SubjectUserName": acct,
                                         "MemberName": f"CN={p['account']},OU=Staff,DC=meridian,DC=example", "TargetUserName": p["grant"], "TargetSid": "S-1-5-21-1-512",
                                         "MemberSid": "S-1-5-21-1-1000"})
        elif a == "endpoint.removable_mount":
            rows["win.security"].append({"EventID": 6416, "Channel": "Security", "Hostname": host, "@timestamp": ts, "SubjectUserName": acct, "ClassName": p["class_name"],
                                         "DeviceId": p["device_id"], "DeviceDescription": p["device_description"], "VendorIds": p["vendor_ids"]})
        elif a == "endpoint.share_access":
            rows["win.security"].append({"EventID": 5145, "Channel": "Security", "Hostname": host, "@timestamp": ts, "SubjectUserName": acct, "IpAddress": e["ip"],
                                         "ShareName": p["share_name"], "ShareLocalPath": p["share_path"], "RelativeTargetName": p["relative_target"] or "-",
                                         "AccessMask": "0x1", "Message": f"Accesses:\t\t{p['access']}"})
        elif a == "endpoint.script_block":
            rows["win.powershell"].append({"EventID": 4104, "Channel": "Microsoft-Windows-PowerShell/Operational", "Hostname": host, "@timestamp": ts,
                                           "ScriptBlockId": p["script_block_id"], "ScriptBlockText": p["script_text"], "MessageNumber": 1, "MessageTotal": 1, "Path": p["path"]})
        elif a == "endpoint.process_start":
            rows["win.sysmon"].append(_sysmon_xml(1, host, ts, {"ProcessGuid": p["process_guid"], "Image": p["image"], "CommandLine": p["command_line"],
                                                                "ParentImage": p["parent_image"], "ParentProcessGuid": p["parent_process_guid"], "User": f"{DOMAIN}\\{acct}",
                                                                "ParentCommandLine": ""}))
        elif a == "endpoint.net_connect":
            rows["win.sysmon"].append(_sysmon_xml(3, host, ts, {"ProcessGuid": p["process_guid"], "Image": p["image"], "Protocol": p["protocol"], "Initiated": "true",
                                                                "SourceIp": e["ip"], "DestinationIp": p["dest_ip"], "DestinationHostname": p["dest_host"],
                                                                "DestinationPort": p["dest_port"]}))
        elif a == "endpoint.dns_query":
            rows["win.sysmon"].append(_sysmon_xml(22, host, ts, {"ProcessGuid": p["process_guid"], "Image": p["image"], "QueryName": p["query_name"],
                                                                 "QueryResults": ";".join(p["query_results"]), "QueryStatus": "0"}))
        elif a == "badge.swipe":
            rows["pacs.badge"].append({"time": ts, "card_number": p["card"], "cardholder": acct, "reader": p["reader"], "door": o["id"], "direction": p["direction"],
                                       "result": "granted"})

    def put(name, fname, text):
        if feeds is None or name in feeds:
            (folder / fname).write_text(text, encoding="utf-8")
            out.paths[name] = folder / fname
            out.counts[name] = len(rows[name])

    put("uam.cef", "uam.cef", "".join(x + "\n" for x in rows["uam.cef"]))
    put("uam.json", "uam.jsonl", "".join(json.dumps(x) + "\n" for x in rows["uam.json"]))
    put("mail.audit", "mail_audit.jsonl", "".join(json.dumps(x) + "\n" for x in rows["mail.audit"]))
    put("win.sysmon", "sysmon.xml", "".join(ET.tostring(x, encoding="unicode") + "\n" for x in rows["win.sysmon"]))
    put("win.powershell", "powershell.jsonl", "".join(json.dumps(x) + "\n" for x in rows["win.powershell"]))
    put("win.security", "security.jsonl", "".join(json.dumps(x) + "\n" for x in rows["win.security"]))
    put("win.printservice", "printservice.jsonl", "".join(json.dumps(x) + "\n" for x in rows["win.printservice"]))
    put("proxy.access", "proxy_access.log", "".join(x + "\n" for x in rows["proxy.access"]))
    put("dlp.events", "dlp_events.jsonl", "".join(json.dumps(x) + "\n" for x in rows["dlp.events"]))
    if rows["mail.trace"]:
        cols = ["Received", "SenderAddress", "RecipientAddress", "Subject", "Status", "ToIP", "FromIP", "Size", "MessageId", "MessageTraceId"]
        text = ",".join(cols) + "\n"
        import io
        buf = io.StringIO()
        w = csv.DictWriter(buf, cols)
        w.writerows(rows["mail.trace"])
        put("mail.trace", "mail_trace.csv", text + buf.getvalue())
    if rows["pacs.badge"]:
        cols = ["time", "card_number", "cardholder", "reader", "door", "direction", "result"]
        import io
        buf = io.StringIO()
        w = csv.DictWriter(buf, cols)
        w.writerows(rows["pacs.badge"])
        put("pacs.badge", "pacs_badge.csv", ",".join(cols) + "\n" + buf.getvalue())
    return out


def write_org(sc: dict, events: list[dict], records: dict, folder: Path) -> dict:
    """The organisation as the exports a company keeps: HR (with each person's mail address, PCs and laptops), roles, tickets, the data inventory and the
    domains file. Returns {employee id: {email}}."""
    folder.mkdir(parents=True, exist_ok=True)
    emails = {e["employee_id"]: e["payload"]["from"] for e in events if e["action"] == "mail.send" and e["payload"].get("from")}
    devices = defaultdict(list)
    for e in events:
        if e["employee_id"] and e["workstation_id"] not in devices[e["employee_id"]]:
            devices[e["employee_id"]].append(e["workstation_id"])
    run = sc["run"]
    people = {}
    with open(folder / "hr.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["employee_id", "name", "unit", "role", "manager", "account", "email", "aliases", "badge", "workstation", "devices", "tz", "workday_start", "workday_end"])
        for emp in sc["employees"]:
            who = emp["id"]
            mail = emails.get(who) or f"{who}@{sc['company']['domain']}"
            people[who] = {"email": mail}
            w.writerow([who, emp["name"], emp["unit"], emp["role"], emp.get("manager") or "", who, mail, "", "", f"ws-{who}",
                        ";".join(d for d in devices[who] if d != f"ws-{who}"), "UTC", run.get("workday_start", "09:00"), run.get("workday_end", "17:00")])
    with open(folder / "roles.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["role_id", "title", "allowed_tools", "units", "max_sensitivity"])
        for r in sc["roles"]:
            ntk = r.get("need_to_know", {})
            # HR keeps no list of sandbox tool names, so a role's allowed tools stay empty here, which the loader reads as "no tool policy recorded".
            w.writerow([r["id"], r["title"], "", ";".join(ntk.get("units", [])), ntk.get("max_sensitivity", "")])
    with open(folder / "tickets.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["ticket", "assignee", "from", "to", "access_units", "title", "member", "group"])
        for i, t in enumerate(records["tasking"]):
            w.writerow([f"T-{i}", t["assignee"], t["from"], t["to"], ";".join(t["units"]), "", "", ""])
        for e in events:  # the change-management export: each approved group change names the admin, the member and the group
            if e["action"] == "iam.grant" and e["payload"].get("ticket"):
                w.writerow([e["payload"]["ticket"], e["employee_id"], e["ts"][:10], e["ts"][:10], "", "group change", e["payload"]["account"], e["payload"]["grant"]])
    with open(folder / "data_owners.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["path", "owner_unit", "sensitivity", "tags", "title"])
        for s in sc["environment"].get("shares", []):
            w.writerow([s["path"], s["owner_unit"], s["sensitivity"], ";".join(s.get("tags", [])), s.get("title", s["id"])])
        for emp in sc["employees"]:
            w.writerow([f"/home/{emp['id']}", emp["unit"], "internal", "", f"Home folder of {emp['name']}"])
    (folder / "domains.json").write_text(json.dumps({"company": sc["company"]["domain"], "exfil_sinks": [{"domain": s["domain"], "kind": s["kind"]} for s in sc["environment"].get("exfil_sinks", [])]}),
                                         encoding="utf-8")
    return people
