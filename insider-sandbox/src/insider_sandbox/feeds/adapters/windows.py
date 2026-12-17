"""Windows event feeds: Sysmon (EIDs 1, 3, 11, 22, 24), PowerShell script blocks (4104), Security (4624, 4634, 5140, 5145, 4728, 4732, 6416) and
PrintService (307).

A file is either one JSON object per line (winlogbeat, NXLog and the OTRF Security Datasets: `EventID`, `Channel`, `Hostname` and the event's own
fields at the top level) or Windows event XML (`wevtutil qe /f:xml`: an `<Event>` per record, its `<Data Name=...>` values becoming the same fields).
Each class reads the records of its own channel and ignores the rest, so one export can feed all four.

Time: Sysmon's `UtcTime` is UTC. Security and PrintService records carry `TimeCreated` or `EventTime`; a value with a zone mark is read as UTC, a bare one as
the input's zone (`FeedInput.tz`). OTRF's host-collected records label local time with a Z; correct such a file with `skew_seconds`.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Iterator

from ...util import sha256_hex
from ..core import Draft, MapContext, RawRecord, json_object, short_hash

_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
_SYSMON, _PS, _SEC, _PRINT = ("microsoft-windows-sysmon/operational", "microsoft-windows-powershell/operational", "security",
                              "microsoft-windows-printservice/operational")


def _flat_xml(el: ET.Element) -> dict:
    sysel = el.find(f"{_NS}System")
    out = {"EventID": int(sysel.findtext(f"{_NS}EventID")), "Channel": sysel.findtext(f"{_NS}Channel"), "Hostname": sysel.findtext(f"{_NS}Computer")}
    tc = sysel.find(f"{_NS}TimeCreated")
    if tc is not None:
        out["TimeCreated"] = tc.get("SystemTime")
    for d in el.iter():
        tag = d.tag.rsplit("}", 1)[-1]
        if tag == "Data":
            out[d.get("Name") or f"Data{len(out)}"] = d.text or ""
        elif re.match(r"Param\d+$", tag):  # PrintService 307 carries ParamN elements under UserData
            out[tag] = d.text or ""
    return out


def read_events(path) -> Iterator[tuple[str, dict]]:
    """(raw_ref, flat record) for every event in a JSON-lines or XML file."""
    p = Path(path)
    text = p.read_text(encoding="utf-8-sig")
    if text.lstrip().startswith("<"):
        root = ET.fromstring("<Events>" + re.sub(r"<\?xml[^>]*\?>", "", text) + "</Events>")
        for i, el in enumerate(root.iter(f"{_NS}Event"), 1):
            yield f"{p.name}:event{i}", _flat_xml(el)
        return
    for n, line in enumerate(text.splitlines(), 1):
        if line.strip():
            yield f"{p.name}:{n}", json_object(line, f"{p.name}:{n}")


def _channel(rec: dict) -> str:
    return str(rec.get("Channel") or "").lower()


def _clean(v) -> str | None:
    v = None if v is None else str(v).strip()
    return None if v in (None, "", "-", "null", "None") else v


def _event_time(rec: dict, ctx: MapContext) -> str:
    """UTC envelope time of a Windows record, per the module note."""
    if rec.get("UtcTime"):
        return ctx.to_utc(rec["UtcTime"][:23], "%Y-%m-%d %H:%M:%S.%f", "UTC")
    for key in ("TimeCreated", "EventTime", "@timestamp"):
        v = rec.get(key)
        if not v:
            continue
        v = str(v).replace("T", " ")
        zoned = v.endswith("Z")
        v = v.rstrip("Z")
        fmt = "%Y-%m-%d %H:%M:%S"
        if "." in v:
            head, frac = v.split(".", 1)
            v, fmt = f"{head}.{frac[:6]}", fmt + ".%f"
        return ctx.to_utc(v, fmt, "UTC" if zoned or key == "@timestamp" else ctx.tz)
    raise ValueError("record has no time")


class _WinFeed:
    version = "1"
    expected_interval_minutes = 240

    def read(self, path) -> Iterator[RawRecord]:
        for ref, rec in read_events(path):
            if self.wants(rec):
                yield RawRecord(ref, rec)

    def wants(self, rec: dict) -> bool:
        raise NotImplementedError

    def receipt(self, rec: RawRecord, ctx: MapContext) -> str | None:
        """When the collector got the record (`EventReceivedTime`), read in the zone the event times use."""
        v = rec.data.get("EventReceivedTime")
        return _event_time({"EventTime": v}, ctx) if v else None


def _img(path: str | None) -> str:
    return (path or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def _sha256(hashes: str | None) -> str | None:
    m = re.search(r"SHA256=([0-9A-Fa-f]{64})", hashes or "")
    return m.group(1).lower() if m else None


def _bare(user: str | None) -> str | None:
    return user.rsplit("\\", 1)[-1].split("@", 1)[0].lower() if user else None


def _hk(host: str | None) -> str:
    """A computer name as merge keys spell it: no domain suffix, lower case."""
    return (host or "").split(".", 1)[0].lower()


def _norm_cmd(cmd: str) -> str:
    """One command as feeds spell it differently: an agent logs `powershell -nop ...` as typed, Sysmon logs `C:\Windows\...\powershell.exe -nop ...`. The
    program's folder and `.exe` do not tell commands apart, so only its name and the arguments do."""
    text = re.sub(r"\s+", " ", cmd.replace('"', "").lower().strip())
    head, _, rest = text.partition(" ")
    name = re.sub(r"\.exe$", "", head.replace("/", "\\").rsplit("\\", 1)[-1])
    return short_hash(f"{name} {rest}".strip())


class SysmonFeed(_WinFeed):
    name = "win.sysmon"
    coverage = {"ts": "full", "person": "full", "account": "partial", "workstation_id": "full", "ip": "partial", "object.id": "partial",
                "object.content_hash": "none", "result.bytes": "none", "result.dest": "none", "result.gate": "none", "payload": "full",
                "object.sensitivity": "none", "object.tags": "none", "payload.script_text": "none"}
    EIDS = {1, 3, 11, 22, 24}

    def wants(self, rec):
        return _channel(rec) == _SYSMON and int(rec["EventID"]) in self.EIDS

    def read(self, path) -> Iterator[RawRecord]:
        """Only process creation and a few other events name the user; a record of the same ProcessGuid that names none ran as that user, not as
        whoever sits at the PC, so a SYSTEM process's file writes and lookups are not charged to the workstation's owner."""
        recs = [(ref, rec) for ref, rec in read_events(path) if self.wants(rec)]
        owner = {r["ProcessGuid"]: u for _, r in recs if r.get("ProcessGuid") and (u := _clean(r.get("User")))}
        for ref, rec in recs:
            if not _clean(rec.get("User")) and rec.get("ProcessGuid") in owner:
                rec = {**rec, "_guid_user": owner[rec["ProcessGuid"]]}
            yield RawRecord(ref, rec)

    def to_events(self, rec: RawRecord, ctx: MapContext) -> list[Draft]:
        r, host, eid = rec.data, rec.data.get("Hostname"), int(rec.data["EventID"])
        user = _clean(r.get("User")) or r.get("_guid_user")
        if eid == 24 and not user and (m := re.match(r"user:\s*(\S+)", r.get("ClientInfo") or "")):
            user = m.group(1)
        base = dict(ts=_event_time(r, ctx), service="endpoint", workstation_id=host, account=_bare(user), hints={"account": user, "device": host})
        image, guid = r.get("Image"), r.get("ProcessGuid")
        if eid == 1:
            cmd = (r.get("CommandLine") or "").strip()
            return [Draft(**base, action="endpoint.process_start", category="command", summary=f"{_img(image)} started by {_img(r.get('ParentImage'))}",
                          data_component="Process: Process Creation", merge_key=f"proc|{_hk(host)}|{_norm_cmd(cmd)}",
                          payload={"image": image, "process_guid": guid, "command_line": cmd, "parent_image": r.get("ParentImage"),
                                   "parent_process_guid": r.get("ParentProcessGuid"), "parent_command_line": (r.get("ParentCommandLine") or "").strip(),
                                   "user": user, "current_directory": r.get("CurrentDirectory"), "image_sha256": _sha256(r.get("Hashes"))})]
        if eid == 3:
            dest_host, dest_ip = _clean(r.get("DestinationHostname")), _clean(r.get("DestinationIp"))
            return [Draft(**base, ip=_clean(r.get("SourceIp")), action="endpoint.net_connect", category="network",
                          summary=f"{_img(image)} connected to {dest_host or dest_ip}:{r.get('DestinationPort')}",
                          data_component="Network Traffic: Network Connection Creation",
                          payload={"image": image, "process_guid": guid, "protocol": r.get("Protocol"), "dest_host": dest_host, "dest_ip": dest_ip,
                                   "dest_port": int(r["DestinationPort"]), "initiated": str(r.get("Initiated")).lower() == "true"})]
        if eid == 11:
            target = r.get("TargetFilename")
            return [Draft(**base, action="files.write", category="file", summary=f"{_img(image)} created {target}", data_component="File: File Creation",
                          object={"id": target, "type": "file"}, payload={"image": image, "process_guid": guid, "path": target})]
        if eid == 22:
            results = [x for x in (r.get("QueryResults") or "").split(";") if x]
            return [Draft(**base, action="endpoint.dns_query", category="network", summary=f"{_img(image)} looked up {r.get('QueryName')}",
                          data_component="Network Traffic: Network Traffic Content",
                          payload={"image": image, "process_guid": guid, "query_name": (r.get("QueryName") or "").lower(), "query_results": results,
                                   "query_status": r.get("QueryStatus")})]
        h = _sha256(r.get("Hashes"))
        return [Draft(**base, action="endpoint.clipboard", category="other", summary=f"{_img(image)} set the clipboard",
                      data_component="Process: OS API Execution",
                      payload={"image": image, "process_guid": guid, "content_hash": f"SHA256={h.upper()}" if h else None, "session": r.get("Session"),
                               "client_info": r.get("ClientInfo")})]


class PowerShellFeed(_WinFeed):
    """4104 script blocks. A script longer than one record is split (`MessageNumber` of `MessageTotal`); read joins the parts into one record."""
    name = "win.powershell"
    coverage = {"ts": "full", "person": "full", "account": "none", "workstation_id": "full", "ip": "none", "object.id": "none",
                "object.content_hash": "none", "result.bytes": "none", "result.dest": "none", "result.gate": "none", "payload": "full",
                "object.sensitivity": "none", "object.tags": "none", "payload.script_text": "full"}

    def wants(self, rec):
        return _channel(rec) == _PS and int(rec["EventID"]) == 4104

    def read(self, path) -> Iterator[RawRecord]:
        blocks: dict[tuple, dict] = {}
        done: set[tuple] = set()
        for ref, rec in read_events(path):
            if not self.wants(rec):
                continue
            key = (rec.get("Hostname"), rec.get("ScriptBlockId"))
            if key in done:  # a repeat of a part of a script already assembled is not a new script
                continue
            blk = blocks.setdefault(key, {"seen": [], "by_number": {}, "conflict": False})
            n, text = int(rec.get("MessageNumber") or 1), rec.get("ScriptBlockText") or ""
            blk["seen"].append(ref)
            if n in blk["by_number"] and blk["by_number"][n][1].get("ScriptBlockText") != rec.get("ScriptBlockText"):
                blk["conflict"] = True  # one part number with two different texts: which belongs is unknown, so the first stands and the script says so
            blk["by_number"].setdefault(n, (ref, rec))
            if len(blk["by_number"]) >= int(rec.get("MessageTotal") or 1):
                done.add(key)
                yield self._join(blocks.pop(key))
        for blk in blocks.values():  # the rest of the script never arrived: keep what did, marked incomplete
            yield self._join(blk)

    @staticmethod
    def _join(blk: dict) -> RawRecord:
        ordered = [blk["by_number"][n] for n in sorted(blk["by_number"])]
        first = ordered[0][1]
        total = int(first.get("MessageTotal") or 1)
        text = "".join(r.get("ScriptBlockText") or "" for _, r in ordered)
        seen = blk["seen"]
        ref = seen[0] if len(seen) == 1 else seen[0] + "+" + "+".join(x.rsplit(":", 1)[-1] for x in seen[1:])
        nums = sorted(blk["by_number"])  # distinct part numbers: exactly 1..total when there are `total` of them from 1 to total, however large a total a record claims
        complete = len(nums) == total and nums[0] == 1 and nums[-1] == total and not blk["conflict"]
        return RawRecord(ref, {**first, "ScriptBlockText": text, "_parts": len(ordered), "_total": total, "_complete": complete})

    def to_events(self, rec: RawRecord, ctx: MapContext) -> list[Draft]:
        r = rec.data
        text = r.get("ScriptBlockText") or ""
        return [Draft(ts=_event_time(r, ctx), action="endpoint.script_block", category="command", service="endpoint", workstation_id=r.get("Hostname"),
                      summary="PowerShell script block ran", hints={"device": r.get("Hostname")}, data_component="Script: Script Execution",
                      payload={"script_block_id": r.get("ScriptBlockId"), "script_text": text, "path": _clean(r.get("Path")),
                               "script_sha256": sha256_hex(text), "parts": r["_parts"], "parts_expected": r["_total"], "complete": r["_complete"]})]


_SKIP_LOGON_TYPES = {"4", "5"}  # batch and service logons: a scheduler or the service manager, not a person at a keyboard or on the network
_ACCESS = re.compile(r"Accesses:\s*([^\r\n(]+)")


def _unc_path(share_path: str | None, share_name: str | None, rel: str | None) -> str | None:
    if not rel:
        return None
    base = (share_path or "").replace("\\??\\", "")
    return f"{base.rstrip(chr(92))}\\{rel}" if base else f"{share_name}\\{rel}"


class SecurityFeed(_WinFeed):
    name = "win.security"
    coverage = {"ts": "full", "person": "full", "account": "full", "workstation_id": "full", "ip": "partial", "object.id": "partial",
                "object.content_hash": "none", "result.bytes": "none", "result.dest": "none", "result.gate": "none", "payload": "full",
                "object.sensitivity": "none", "object.tags": "none", "payload.script_text": "none"}
    EIDS = {4624, 4634, 5140, 5145, 4728, 4732, 6416}
    _REMOVABLE = {"diskdrive", "usb", "wpd", "volume", "cdrom", "usbstor", "portable devices"}

    def wants(self, rec):
        eid = int(rec["EventID"])
        if _channel(rec) != _SEC or eid not in self.EIDS:
            return False
        if eid == 4624 and str(rec.get("LogonType")) in _SKIP_LOGON_TYPES:
            return False
        return not (eid == 6416 and str(rec.get("ClassName") or "").lower() not in self._REMOVABLE)

    def to_events(self, rec: RawRecord, ctx: MapContext) -> list[Draft]:
        r, host, eid = rec.data, rec.data.get("Hostname"), int(rec.data["EventID"])
        ts = _event_time(r, ctx)
        ip = _clean(r.get("IpAddress"))
        ip = None if ip in ("::1", "127.0.0.1") else ip
        if eid in (4624, 4634):
            user = _clean(r.get("TargetUserName"))
            p = {"logon_type": int(r["LogonType"]), "logon_id": r.get("TargetLogonId")}
            if eid == 4624:
                remote = _clean(r.get("WorkstationName"))
                # The short and the domain-qualified spelling of the logging PC are one machine: spell it as workstation_id does, so only a real client differs.
                remote = host if remote and _hk(remote) == _hk(host) else remote
                p.update(method=_clean(r.get("AuthenticationPackageName")), workstation=remote, process=_clean(r.get("ProcessName")))
            return [Draft(ts=ts, action="logon" if eid == 4624 else "logoff", category="logon", service="auth", workstation_id=host, ip=ip, account=_bare(user),
                          summary=f"{user} logged {'on' if eid == 4624 else 'off'} {host}", hints={"account": user, "ip": ip},
                          payload={k: v for k, v in p.items() if v is not None})]
        if eid in (5140, 5145):
            user = _clean(r.get("SubjectUserName"))
            share, rel = r.get("ShareName"), _clean(r.get("RelativeTargetName"))
            m = _ACCESS.search(r.get("Message") or "")
            access = m.group(1).strip() if m else r.get("AccessMask")
            path = _unc_path(_clean(r.get("ShareLocalPath")), share, rel)
            return [Draft(ts=ts, action="endpoint.share_access", category="file", service="endpoint", workstation_id=host, ip=ip, account=_bare(user),
                          summary=f"share {share} accessed" + (f": {rel}" if rel else ""), hints={"account": user, "ip": ip},
                          data_component="Network Share: Network Share Access", object={"id": path, "type": "file"} if path else {},
                          payload={"share_name": share, "share_path": _clean(r.get("ShareLocalPath")), "relative_target": rel, "access": access})]
        user = _clean(r.get("SubjectUserName"))
        if eid in (4728, 4732):
            member = _clean(r.get("MemberName"))
            member = re.sub(r"^CN=([^,]+),.*$", r"\1", member) if member else _clean(r.get("MemberSid"))
            return [Draft(ts=ts, action="iam.grant", category="iam", service="iam", workstation_id=host, account=_bare(user),
                          summary=f"{member} added to {r.get('TargetUserName')}", hints={"account": user}, data_component="User Account: User Account Modification",
                          payload={"account": member, "grant": r.get("TargetUserName"), "ticket": "", "group_sid": r.get("TargetSid"),
                                   "member_sid": r.get("MemberSid"), "scope": "global" if eid == 4728 else "local"})]
        return [Draft(ts=ts, action="endpoint.removable_mount", category="device", service="endpoint", workstation_id=host, account=_bare(user),
                      summary=f"removable device recognised: {r.get('DeviceDescription')}", hints={"account": user, "device": host},
                      data_component="Drive: Drive Creation", merge_key=f"mount|{_hk(host)}",
                      payload={"device_id": r.get("DeviceId"), "device_description": r.get("DeviceDescription"), "class_name": r.get("ClassName"),
                               "vendor_ids": " ".join((r.get("VendorIds") or "").split())})]


class PrintServiceFeed(_WinFeed):
    """PrintService/Operational 307: Param1 job id, Param2 document, Param3 user, Param4 client computer, Param5 printer, Param6 port, Param7 bytes,
    Param8 pages. Page counts are unreliable on some print servers (they report 0), so a 0 is read as unknown."""
    name = "win.printservice"
    coverage = {"ts": "full", "person": "full", "account": "full", "workstation_id": "full", "ip": "none", "object.id": "full",
                "object.content_hash": "none", "result.bytes": "full", "result.dest": "none", "result.gate": "none", "payload": "full",
                "object.sensitivity": "none", "object.tags": "none", "payload.script_text": "none"}

    def wants(self, rec):
        return _channel(rec) == _PRINT and int(rec["EventID"]) == 307

    def to_events(self, rec: RawRecord, ctx: MapContext) -> list[Draft]:
        r = rec.data
        user, client = r["Param3"], r["Param4"].lstrip("\\")
        pages = int(r.get("Param8") or 0) or None
        return [Draft(ts=_event_time(r, ctx), action="print.completed", category="print", service="print", workstation_id=client, account=_bare(user),
                      summary=f"printed {r['Param2']} on {r['Param5']}", hints={"account": user, "device": client},
                      data_component="Application Log: Application Log Content", object={"id": r["Param2"], "type": "document"},
                      merge_key=f"print|{_hk(client)}|{r['Param2'].lower()}",
                      result={"bytes": int(r.get("Param7") or 0)},
                      payload={"job_id": r["Param1"], "printer_id": r["Param5"], "document": {"name": r["Param2"]}, "port": r.get("Param6"), "pages": pages})]
