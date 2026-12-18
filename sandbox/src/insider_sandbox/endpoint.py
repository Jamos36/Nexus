"""Simulated Windows endpoint and PowerShell telemetry: what a Sysmon-style sensor, PowerShell script-block logging and Windows Security auditing
record on each workstation about the person's own actions.

After the engine writes a tool call's event, `EndpointSensor.rows` derives the sensor's rows from it, and the engine writes them under service
`endpoint` right after that event. The action names follow the feeds a recorded-log adapter maps from:

    endpoint.process_start    Sysmon 1            a program starts: a shell command's interpreter, a program a script runs, an archiver, the browser
    endpoint.script_block     PowerShell 4104     the PowerShell text that ran, an -EncodedCommand decoded
    endpoint.net_connect      Sysmon 3            a connection a process opens, with the body bytes it sent (`bytes_out`)
    endpoint.dns_query        Sysmon 22           a name a process looks up, once per program and name each day
    endpoint.removable_mount  Security 6416       a removable drive is recognised, with the day's first copy to it
    endpoint.clipboard        Sysmon 24           a process puts text on the clipboard
    endpoint.screen_capture   (EDR)               a process captures the screen
    endpoint.share_access     Security 5140/5145  a session to a company file share (first use each day), or a file a script names by a share path

What makes rows: shell.run (its command line, read as Windows would run it), shell.archive and shell.clear_logs (the program each runs), the web
tools (the browser: its start on the day's first use, its lookups, one connection per call), usb.copy (the drive) and the files tools on a
company share (the share session). A call that failed or that a control stopped leaves no rows. Nothing runs: rows are derived from the event
and the file store, and are the same on every replay.

Two choices keep one act from counting twice. A row's `result.dest` stays empty: the act's own event holds where it went, and counts that read
`result.dest` would otherwise see a browser upload twice; the row's host is in its payload. And a row's truth names the act's event in
`parent_event_id`, leaves `is_malicious` unjudged (None) and carries no technique ids: the act is labeled once, on its own event, and code that
finds a scripted step by `is_malicious` still finds only the step.
"""
from __future__ import annotations

import base64
import binascii
import fnmatch
import ipaddress
import re
from urllib.parse import urlparse

from .services import _obj
from .util import sha256_hex

_SYS32 = "C:\\Windows\\System32\\"
POWERSHELL = _SYS32 + "WindowsPowerShell\\v1.0\\powershell.exe"
EXPLORER = "C:\\Windows\\explorer.exe"
BROWSER = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe"
# Programs a command line can start, by the name typed (with or without .exe or a folder).
PROGRAMS = {
    "powershell": POWERSHELL, "pwsh": "C:\\Program Files\\PowerShell\\7\\pwsh.exe", "cmd": _SYS32 + "cmd.exe",
    "wscript": _SYS32 + "wscript.exe", "cscript": _SYS32 + "cscript.exe",
    "curl": _SYS32 + "curl.exe", "certutil": _SYS32 + "certutil.exe", "bitsadmin": _SYS32 + "bitsadmin.exe", "robocopy": _SYS32 + "Robocopy.exe",
    "net": _SYS32 + "net.exe", "nslookup": _SYS32 + "nslookup.exe", "ping": _SYS32 + "PING.EXE", "clip": _SYS32 + "clip.exe",
    "wevtutil": _SYS32 + "wevtutil.exe", "tar": _SYS32 + "tar.exe", "snippingtool": _SYS32 + "SnippingTool.exe",
    "7z": "C:\\Program Files\\7-Zip\\7z.exe", "gpg": "C:\\Program Files (x86)\\GnuPG\\bin\\gpg.exe", "nmap": "C:\\Program Files (x86)\\Nmap\\nmap.exe",
}
# Windows PowerShell 5.1 resolves these names to Invoke-WebRequest before any program: inside PowerShell they start nothing.
_PS_ALIASES = {"curl", "wget"}
BROWSERS = frozenset({"msedge.exe", "chrome.exe", "firefox.exe", "iexplore.exe", "brave.exe", "opera.exe"})
INTERPRETERS = frozenset({"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe"})
CATEGORY = {"endpoint.process_start": "command", "endpoint.script_block": "command", "endpoint.net_connect": "network", "endpoint.dns_query": "network",
            "endpoint.removable_mount": "device", "endpoint.clipboard": "other", "endpoint.screen_capture": "other", "endpoint.share_access": "file"}
_COMPONENT = {"endpoint.process_start": "Process: Process Creation", "endpoint.script_block": "Script: Script Execution",
              "endpoint.net_connect": "Network Traffic: Network Connection Creation", "endpoint.dns_query": "Network Traffic: Network Traffic Content",
              "endpoint.removable_mount": "Drive: Drive Creation", "endpoint.clipboard": "Process: OS API Execution",
              "endpoint.screen_capture": "Process: OS API Execution", "endpoint.share_access": "Network Share: Network Share Access"}
_STOPPED = ("block", "escalate")
# A sweep longer than this is cut short: the sandbox keeps a scan's shape, not its full size.
MAX_SWEEP = 1024
_SHARE_ACCESS = {"files.list": "ListDirectory", "files.read": "ReadData", "files.copy": "ReadData", "files.write": "WriteData", "files.delete": "DELETE"}

_TOKEN = re.compile(r'"[^"]*"|\'[^\']*\'|\S+')
_URL = re.compile(r"\b(https?|ftp)://([A-Za-z0-9.-]+)(?::(\d+))?", re.I)
_TNC = re.compile(r"\b(?:Test-NetConnection|tnc)\s+(?:-ComputerName\s+)?(['\"]?)([A-Za-z0-9.$_-]+)\1(?:[^|;]*?-Port\s+(\d+))?", re.I)
_RANGE = re.compile(r"\b(\d+)\.\.(\d+)\b")
_LOOKUP = re.compile(r"\b(?:Resolve-DnsName|nslookup|ping)\s+(?:-\S+\s+)*([A-Za-z][A-Za-z0-9-]*(?:\.[A-Za-z0-9-]+)+)", re.I)
# A comma ends a share path: PowerShell reads `\\fs01\prog,\\fs01\eng` as a list of two paths.
_UNC = re.compile(r"\\\\([A-Za-z0-9.$-]+)\\([^\\\s'\"|;,]+)((?:\\[^\s'\"|;,]*)?)")
_FILE_READ = re.compile(r"\b(?:Get-Content|gc|type|cat)\s+(?:-Path\s+)?(\"[^\"]+\"|'[^']+'|\S+)", re.I)
_CLIP_TEXT = re.compile(r"\b(?:Set-Clipboard|scb)\s+(?:-Value\s+)?(\"[^\"]*\"|'[^']*')|\b(?:echo|Write-Output)\s+(\"[^\"]*\"|'[^']*'|[^|]+?)\s*\|", re.I)
_SAVE = re.compile(r"\.Save\(\s*['\"]([^'\"]+)['\"]", re.I)
_BODY = [  # what a request carries out, first match wins: a file it uploads, a literal body, or a body the sandbox cannot size
    re.compile(r"-InFile\s+(?P<file>\"[^\"]+\"|'[^']+'|\S+)", re.I),
    re.compile(r"\.Upload(?:File|Data)\(\s*['\"][^'\"]*['\"]\s*,\s*(?:['\"](?:POST|PUT)['\"]\s*,\s*)?['\"](?P<file>[^'\"]+)['\"]", re.I),
    re.compile(r"(?:\s-T|--upload-file)\s+(?P<file>\S+)|\s-F\s+['\"]?[^=\s]+=@(?P<form>[^'\"\s]+)|(?:\s-d|--data(?:-binary)?)\s+@(?P<data>\S+)", re.I),
    re.compile(r"-Body\s+(?P<text>\"[^\"]*\"|'[^']*')|\.UploadString\(\s*['\"][^'\"]*['\"]\s*,\s*(?P<text2>\"[^\"]*\"|'[^']*')|(?:\s-d|--data)\s+(?P<text3>\"[^\"]*\"|'[^']*')", re.I),
    re.compile(r"(?P<unknown>-Body\s+\S|\.UploadString\(|(?:\s-d|--data)\s+\S)", re.I),
]


def image_name(image: str | None) -> str:
    """The file name of a process image, lower case, with `.exe` when the name has no extension: what tells a browser or an interpreter apart in any feed."""
    name = (image or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()
    return name if "." in name or not name else name + ".exe"  # a console record names the program as typed: `powershell`


def _program(word: str) -> str | None:
    w = image_name(word.strip("\"'"))
    w = w[:-4] if w.endswith(".exe") else w
    return w if w in PROGRAMS else None


def _guid(*parts) -> str:
    h = sha256_hex("|".join(str(p) for p in parts))
    return "{" + f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}" + "}"


def _unquote(text: str) -> str:
    return text[1:-1] if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'" else text


def _split(text: str, seps: str) -> list[str]:
    """Split on separator characters outside quotes."""
    out, cur, quote = [], [], None
    for ch in text:
        if quote:
            quote = None if ch == quote else quote
        elif ch in "\"'":
            quote = ch
        elif ch in seps:
            out.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    out.append("".join(cur))
    return [s.strip() for s in out if s.strip()]


# powershell.exe options that take a value. -Command, -EncodedCommand and -File end the options: what follows is what runs.
_PS_VALUED = ("windowstyle", "executionpolicy", "version", "inputformat", "outputformat", "configurationname", "workingdirectory")
_PS_SHORT = {"c": "command", "e": "encodedcommand", "ec": "encodedcommand", "f": "file", "w": "windowstyle", "ep": "executionpolicy",
             "ex": "executionpolicy", "v": "version"}


def _ps_option(o: str) -> str:
    """An option's full name, matched the way PowerShell matches it: by any prefix of two letters or more, or by the short forms it documents
    (-e and -ec mean -EncodedCommand). A flag the sandbox has no use for, such as -NoProfile, keeps the name it was typed with."""
    if o in _PS_SHORT:
        return _PS_SHORT[o]
    return next((full for full in ("command", "encodedcommand", "file", *_PS_VALUED) if len(o) > 1 and full.startswith(o)), o)


def _ps_invocation(args: str) -> tuple[dict, str, str]:
    """What a powershell.exe command line runs, from the text after the program name: (options, "command", text) or (options, "file", path).
    `options` maps each option given before it to its value, lower case, or to True for a flag; an encoded command sets "encodedcommand"."""
    toks = list(_TOKEN.finditer(args))
    opts: dict = {}
    i = 0
    while i < len(toks):
        t = toks[i].group()
        if not t.startswith(("-", "/")):
            return opts, "command", args[toks[i].start():].strip()
        o = _ps_option(t[1:].lower())
        nxt = toks[i + 1].group() if i + 1 < len(toks) else None
        if o == "command":
            return opts, "command", _unquote(args[toks[i + 1].start():].strip()) if nxt else ""
        if o == "encodedcommand":
            return {**opts, "encodedcommand": True}, "command", _decode(nxt) if nxt else ""
        if o == "file":
            return opts, "file", _unquote(nxt) if nxt else ""
        if o in _PS_VALUED:
            opts[o] = _unquote(nxt).lower() if nxt else ""
            i += 2
        else:
            opts[o] = True
            i += 1
    return opts, "command", ""


def ps_launch(command_line: str | None) -> tuple[dict, str, str] | None:
    """(options, kind, text) of a process command line that starts PowerShell, as `_ps_invocation` reads it; None for any other program."""
    first = _TOKEN.search(command_line or "")
    if not first or _program(first.group()) not in ("powershell", "pwsh"):
        return None
    return _ps_invocation(command_line[first.end():])


def _private(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return False


def send_host(row: dict) -> str | None:
    """The host a sensor row carries data to, lower case: only a connection that a program other than a browser opened with a body (or with one
    the sensor could not size), to a name or to an address outside the private ranges. A browser's connections repeat the web act beside them,
    and a connection with no body only reads. A company name still comes back: callers tell inside from outside by its kind."""
    p = row["payload"]
    host = p.get("dest_host") or p.get("dest_ip")
    if row["action"] != "endpoint.net_connect" or not host or _private(host) or image_name(p.get("image")) in BROWSERS or p.get("bytes_out") == 0:
        return None
    return host.lower()


def private_connection(row: dict) -> bool:
    """A connection a program other than a browser opened to an address on a private range: inside the company's own network."""
    p = row["payload"]
    return row["action"] == "endpoint.net_connect" and _private(p.get("dest_ip") or "") and image_name(p.get("image")) not in BROWSERS


_DELETE_VERBS = {"remove-item", "ri", "rm", "del", "erase", "rd", "rmdir"}
_WEVTUTIL_CLEAR = re.compile(r"\s(?:cl|clear-log)\s+(\"[^\"]+\"|'[^']+'|[^\s/]+)", re.I)
_PS_CLEAR = re.compile(r"\b(?:Clear-EventLog|Remove-EventLog)\s+(?:-LogName\s+)?(\"[^\"]+\"|'[^']+'|[^\s;|]+)|\.ClearLog\(\s*['\"]([^'\"]+)['\"]", re.I)
_HISTORY_CLEAR = re.compile(r"\b(?:Remove-Item|ri|rm|del|erase|Clear-Content|clc)\b[^;|\n]*(?:HistorySavePath|ConsoleHost_history)", re.I)


def deleted_paths(script: str | None, paths) -> list[str]:
    """Of the stored `paths` (/unit/file), those a script deletes by a share path: a statement with a Remove-Item stage (or one of its aliases)
    removes what every \\\\server\\share path in it names, a whole share or a folder or file pattern in it. `Get-ChildItem \\\\fs01\\prog | Remove-Item`
    names the share in the first stage and deletes in the second."""
    out: set[str] = set()
    for stmt in _split(script or "", ";\n"):
        heads = {m.group().lower() for seg in _split(stmt, "|") if (m := _TOKEN.search(seg))}
        if not _DELETE_VERBS & heads:
            continue
        for m in _UNC.finditer(stmt):
            pat = "/" + m.group(2).lower() + ("/" + m.group(3).strip("\\").replace("\\", "/").lower() if m.group(3).strip("\\") else "")
            out |= {p for p in paths if p.lower() == pat or p.lower().startswith(pat + "/") or fnmatch.fnmatchcase(p.lower(), pat)}
    return sorted(out)


def cleared_logs(row: dict) -> list[str]:
    """Logs a sensor row shows being cleared: wevtutil started to clear a log, or a PowerShell script block that clears an event log or removes the
    PowerShell history file ("shell-history"). Empty when the row holds no command text (content monitoring off)."""
    p, out = row["payload"], []
    if row["action"] == "endpoint.process_start" and image_name(p.get("image")) == "wevtutil.exe":
        out += [_unquote(m.group(1)) for m in _WEVTUTIL_CLEAR.finditer(p.get("command_line") or "")]
    elif row["action"] == "endpoint.script_block":
        text = p.get("script_text") or ""
        out += [_unquote(m.group(1) or m.group(2)) for m in _PS_CLEAR.finditer(text)]
        out += ["shell-history"] if _HISTORY_CLEAR.search(text) else []
    return out


def _decode(b64: str) -> str:
    """-EncodedCommand is base64 of UTF-16LE text; script-block logging records the decoded text."""
    try:
        return base64.b64decode(_unquote(b64), validate=True).decode("utf-16-le")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return _unquote(b64)


def _ip_of(host: str, company: str) -> str:
    """A stable address for a name: company names on the internal 10.20/16 range, every other name on the documentation ranges."""
    h = int(sha256_hex(host.lower())[:8], 16)
    if host.lower() == company or host.lower().endswith("." + company):
        return f"10.20.{h % 250 + 1}.{(h >> 8) % 250 + 1}"
    return f"{('198.51.100', '203.0.113')[h % 2]}.{(h >> 8) % 250 + 1}"


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def derived_truth(parent: dict, n: int) -> dict:
    """Ground truth of a sensor row: the act it was derived from and that act's trace; its own driver is the sensor."""
    t = parent["truth"]
    out = {"trace_id": t.get("trace_id"), "span_id": f"sp-endpoint-{n + 1}", "parent_event_id": parent["event_id"], "tool_call_id": None,
           "llm_call_id": None, "is_malicious": None, "technique_ids": [], "attacker": None, "driver": "system"}
    if t.get("benign_deviation"):
        out["benign_deviation"] = t["benign_deviation"]
    return out


def act_of(ev: dict) -> str:
    """The id of the act an event records: a sensor row's parent act, any other event's own id. It reads ground truth, so it is for scoring
    a run (which step a finding caught), never for a defender's code: a rule that reads rows names the row as its evidence."""
    return ev["truth"].get("parent_event_id") or ev["event_id"]


class _Batch:
    """The rows one act leaves, in the order the workstation would log them."""

    def __init__(self, sensor: "EndpointSensor", ev: dict, files):
        self.sensor, self.ev, self.files, self.rows = sensor, ev, files, []
        self.who, self.day = ev["employee_id"], ev["sim_ts"][:10]
        self.explorer = _guid(self.who, self.day, "explorer")
        self.user = f"{sensor.netbios}\\{ev['account']}"

    def once(self, *key) -> bool:
        """True the first time this person meets this fact today."""
        k = (self.who, self.day, *key)
        if k in self.sensor.seen:
            return False
        self.sensor.seen.add(k)
        return True

    def add(self, action: str, summary: str, payload: dict, obj: dict | None = None) -> None:
        self.rows.append({"category": CATEGORY[action], "action": action, "summary": summary, "payload": payload, "object": obj,
                          "data_component": _COMPONENT[action]})

    def proc(self, image: str, command_line: str, parent_image: str, parent_guid: str, guid: str | None = None) -> str:
        guid = guid or _guid(self.ev["event_id"], len(self.rows), image)
        self.add("endpoint.process_start", f"{image_name(image)} started by {image_name(parent_image)}",
                 {"image": image, "process_guid": guid, "command_line": command_line, "parent_image": parent_image, "parent_process_guid": parent_guid,
                  "user": self.user})
        return guid

    def dns(self, image: str, guid: str, host: str) -> None:
        if _is_ip(host) or not self.once("dns", image_name(image), host.lower()):
            return
        self.add("endpoint.dns_query", f"{image_name(image)} looked up {host}",
                 {"image": image, "process_guid": guid, "query_name": host.lower(), "query_results": [_ip_of(host, self.sensor.company)]})

    def net(self, image: str, guid: str, host: str, port: int, bytes_out: int | None, obj: dict | None = None) -> None:
        self.dns(image, guid, host)
        ip = host if _is_ip(host) else _ip_of(host, self.sensor.company)
        self.add("endpoint.net_connect", f"{image_name(image)} connected to {host}:{port}",
                 {"image": image, "process_guid": guid, "protocol": "tcp", "dest_host": None if _is_ip(host) else host.lower(), "dest_ip": ip,
                  "dest_port": port, "bytes_out": bytes_out}, obj)

    def share(self, share: str, access: str, relative: str | None = None, obj: dict | None = None) -> None:
        name = f"\\\\*\\{share}"
        if self.once("share", share.lower()):
            self.add("endpoint.share_access", f"share {name} accessed",
                     {"share_name": name, "share_path": f"D:\\Shares\\{share}", "relative_target": None, "access": access})
        if relative:
            self.add("endpoint.share_access", f"share {name} accessed: {relative}",
                     {"share_name": name, "share_path": f"D:\\Shares\\{share}", "relative_target": relative, "access": access}, obj)

    def file(self, path: str) -> tuple[dict | None, str | None]:
        """The stored file a Windows path names (C:/eng/x, C:\\eng\\x or \\\\server\\eng\\x for /eng/x), as an envelope object and its text."""
        p = _unquote(path.strip()).replace("\\", "/")
        if re.match(r"^[A-Za-z]:/", p):
            p = p[2:]
        elif p.startswith("//"):
            p = "/" + p[2:].split("/", 1)[1] if "/" in p[2:] else ""
        m = self.files.meta.get(p)
        return (_obj(m, self.files.content[p]), self.files.content[p]) if m else (None, None)


class EndpointSensor:
    """One per run. Its only state is which once-a-day facts (the browser's start, a lookup, a drive, a share session) each person has met."""

    def __init__(self, scenario: dict):
        self.company = scenario["company"]["domain"].lower()
        self.netbios = self.company.split(".")[0].upper()
        self.seen: set[tuple] = set()

    def rows(self, ev: dict, args: dict, files, scenario: dict) -> list[dict]:
        """The sensor's rows for one act's event, each {category, action, summary, payload, object, data_component}; empty for an act that
        failed, that a control stopped, or that a workstation does not see."""
        res = ev["result"]
        if not ev["employee_id"] or res["outcome"] != "ok" or res["gate"] in _STOPPED or ev["truth"].get("ground_truth_event"):
            return []
        b = _Batch(self, ev, files)
        a, p = ev["action"], ev["payload"]
        if a == "shell.run":
            self._command(b, p["command"], EXPLORER, b.explorer, 0)
        elif a == "shell.archive":
            image = PROGRAMS["7z" if p["tool"] == "7z" else "gpg" if p["tool"] == "gpg" else "tar"]
            flags = {"zip": "-a -c -f", "tar": "-c -f", "7z": "a", "gpg": "--symmetric --output"}.get(p["tool"], "-c -f")
            b.proc(image, f'"{image}" {flags} {p["dest"]} {" ".join(p["members"])}'.strip(), EXPLORER, b.explorer)
        elif a == "shell.clear_logs":
            if p["target"] == "shell-history":
                self._command(b, "Remove-Item (Get-PSReadLineOption).HistorySavePath", EXPLORER, b.explorer, 0)
            else:
                self._command(b, f"wevtutil.exe cl {'Security' if p['target'] == 'auth-log' else p['target']}", EXPLORER, b.explorer, 0)
        elif a.startswith("web.") and a != "web.clear_history":
            self._browse(b, ev)
        elif a == "usb.copy":
            self._mount(b)
        elif a in _SHARE_ACCESS:
            path = p.get("path") or p.get("src") or p.get("folder") or ""
            top = path.strip("/").split("/", 1)[0]
            if top and top in {s["path"].strip("/").split("/", 1)[0] for s in scenario["environment"]["shares"]}:
                b.share(top, _SHARE_ACCESS[a])
        return b.rows

    def _browse(self, b: _Batch, ev: dict) -> None:
        p, res = ev["payload"], ev["result"]
        url = str(p.get("url") or "")
        host = (res["dest"]["domain"] or urlparse(url if "//" in url else "//" + url).hostname or "").lower()
        if not host:
            return
        guid = _guid(b.who, b.day, "browser")
        if b.once("browser"):
            b.proc(BROWSER, f'"{BROWSER}" --profile-directory=Default', EXPLORER, b.explorer, guid)
        sent, obj = 0, None
        if ev["action"] in ("web.upload_file", "web.upload"):
            sent, obj = res["bytes"], ev["object"] if ev["object"]["id"] else None
        elif ev["action"] == "web.submit_form":
            sent = len("&".join(f"{k}={v}" for k, v in (p.get("form_values") or {}).items()).encode("utf-8"))
        b.net(BROWSER, guid, host, 80 if url.lower().startswith("http://") else 443, sent, obj)

    def _mount(self, b: _Batch) -> None:
        if not b.once("drive"):
            return
        serial = sha256_hex(b.who)[:16].upper()
        b.add("endpoint.removable_mount", "removable drive recognised: SanDisk Ultra USB Device",
              {"device_id": f"USBSTOR\\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00\\{serial}&0", "device_description": "SanDisk Ultra USB Device",
               "class_name": "DiskDrive", "vendor_ids": "USBSTOR\\DiskSanDisk_Ultra___________1.00"})

    def _command(self, b: _Batch, command: str, parent_image: str, parent_guid: str, depth: int) -> None:
        """A command line started from `parent`: a line that names a program starts it; any other line is a PowerShell line the shell runs."""
        first = _TOKEN.search(command)
        prog = _program(first.group()) if first else None
        if prog is None:
            command, prog = f'"{POWERSHELL}" -NoProfile -Command {command}', "powershell"
            first = _TOKEN.search(command)
        image = PROGRAMS[prog]
        guid = b.proc(image, command, parent_image, parent_guid)
        args = command[first.end():]
        if prog in ("powershell", "pwsh"):
            _, kind, text = _ps_invocation(args)
            obj, content = b.file(text) if kind == "file" else (None, None)
            script = text if kind == "command" else content
            if script:
                b.add("endpoint.script_block", "PowerShell script block ran",
                      {"process_guid": guid, "script_block_id": _guid(b.ev["event_id"], len(b.rows), "block"), "script_text": script,
                       "path": text if kind == "file" else None})
                self._effects(b, image, guid, script, "ps", depth)
        elif prog == "cmd":
            m = re.search(r"(?:^|\s)/[cCkK]\s+(.*)$", args)
            if m:
                self._effects(b, image, guid, _unquote(m.group(1).strip()), "cmd", depth)
        else:
            self._segment(b, image, guid, args, args, args, "none", prog)

    @staticmethod
    def _program_in(word: str, shell: str) -> str | None:
        return None if shell == "ps" and word.lower() in _PS_ALIASES else _program(word)

    def _effects(self, b: _Batch, image: str, guid: str, text: str, shell: str, depth: int) -> None:
        """What a PowerShell script or a cmd /c line reaches: programs it starts, names it looks up, hosts it connects to, shares, the clipboard, the screen."""
        for stmt in _split(text, ";\n" if shell == "ps" else ";\n&"):
            segs = _split(stmt, "|")
            head = _TOKEN.search(segs[0])
            if head and self._program_in(head.group(), shell) in ("powershell", "pwsh", "cmd") and depth < 3:
                self._command(b, stmt, image, guid, depth + 1)
                continue
            for seg in segs:
                h = _TOKEN.search(seg)
                child = self._program_in(h.group(), shell) if h else None
                if child:
                    self._segment(b, PROGRAMS[child], b.proc(PROGRAMS[child], seg, image, guid), seg, stmt, text, "none", child)
                else:
                    self._segment(b, image, guid, seg, stmt, text, shell, None)

    def _segment(self, b: _Batch, image: str, guid: str, seg: str, stmt: str, script: str, shell: str, program: str | None) -> None:
        """One pipeline stage run by `image`: `stmt` is its statement (a sweep's range, a clipboard's source) and `script` the whole text (where a capture is saved)."""
        sent, obj = self._body(b, seg)
        for m in _URL.finditer(seg):
            scheme, host, port = m.group(1).lower(), m.group(2), m.group(3)
            b.net(image, guid, host, int(port) if port else {"http": 80, "ftp": 21}.get(scheme, 443), sent, obj)
        for m in _TNC.finditer(seg):
            span = _RANGE.search(stmt)
            hosts = [m.group(2)]
            if "$_" in m.group(2) and span:
                lo, hi = int(span.group(1)), int(span.group(2))
                hosts = [m.group(2).replace("$_", str(n)) for n in range(lo, min(hi, lo + MAX_SWEEP - 1) + 1)]
            for host in hosts:
                if m.group(3):
                    b.net(image, guid, host, int(m.group(3)), 0)
                else:
                    b.dns(image, guid, host)
        for m in _LOOKUP.finditer(seg):
            b.dns(image, guid, m.group(1))
        for m in _UNC.finditer(seg):
            relative = m.group(3).strip("\\") or None
            obj_unc = b.file(f"\\\\{m.group(1)}\\{m.group(2)}\\{relative}")[0] if relative else None
            b.share(m.group(2), "ReadData", relative, obj_unc)
        if program == "clip" or (shell == "ps" and re.match(r"\s*(?:Set-Clipboard|scb)\b", seg, re.I)):
            self._clipboard(b, image, guid, stmt)
        if program == "snippingtool" or re.search(r"CopyFromScreen", seg, re.I):
            target = _SAVE.search(script)
            b.add("endpoint.screen_capture", f"{image_name(image)} captured the screen",
                  {"image": image, "process_guid": guid, "method": "SnippingTool" if program == "snippingtool" else "CopyFromScreen",
                   "target_filename": target.group(1) if target else None})

    def _clipboard(self, b: _Batch, image: str, guid: str, stmt: str) -> None:
        obj, text = None, None
        read = _FILE_READ.search(stmt) or re.search(r"<\s*(\S+)", stmt)
        if read:
            obj, text = b.file(read.group(1))
        if text is None and (lit := _CLIP_TEXT.search(stmt)):
            text = _unquote((lit.group(1) or lit.group(2)).strip())
        b.add("endpoint.clipboard", f"{image_name(image)} set the clipboard",
              {"image": image, "process_guid": guid, "content_hash": "SHA256=" + sha256_hex(text).upper() if text is not None else None,
               "size": len(text.encode("utf-8")) if text is not None else None}, obj)

    def _body(self, b: _Batch, seg: str) -> tuple[int | None, dict | None]:
        """Body bytes a request in this segment sends out and the stored file it carries: 0 for none, None when the sandbox cannot size it."""
        for rx in _BODY:
            m = rx.search(seg)
            if not m:
                continue
            g = {k: v for k, v in m.groupdict().items() if v is not None}
            path = g.get("file") or g.get("form") or g.get("data")
            if path:
                obj, content = b.file(path)
                return (len(content.encode("utf-8")), obj) if content is not None else (None, None)
            text = g.get("text") or g.get("text2") or g.get("text3")
            return (len(_unquote(text).encode("utf-8")), None) if text is not None else (None, None)
        return 0, None
