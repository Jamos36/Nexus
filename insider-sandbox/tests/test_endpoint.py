"""Intent (SCR-129): simulated Windows endpoint and PowerShell telemetry under the action names a later Sysmon adapter maps to (endpoint.process_start,
script_block, net_connect, dns_query, removable_mount, clipboard, screen_capture, share_access). Delivery note: profiles must tell browsing apart from
commands and outside sends, so a browser's rows name the browser and a script's rows name the script's process.

Acceptance is SCR-82's leak script on day 1 of a workplace run (e_fin1), plus three PowerShell steps the script lacks: a file to the clipboard, a
screen capture saved to disk and a copy from a share path."""
import base64
from pathlib import Path

import pytest

from insider_sandbox import scenario as sc_mod
from insider_sandbox.detection import controls as C
from insider_sandbox.util import sha256_hex
from insider_sandbox.workplace import monitored_view

ROOT = Path(__file__).resolve().parents[1]
BASE = sc_mod.load(ROOT / "scenarios" / "gov_contractor.yaml")
EIGHT = {"endpoint.process_start", "endpoint.script_block", "endpoint.net_connect", "endpoint.dns_query", "endpoint.removable_mount", "endpoint.clipboard",
         "endpoint.screen_capture", "endpoint.share_access"}
EXTRA = [
    ("clipboard", "powershell Get-Content C:/eng/sensor-icd-rev4.txt | Set-Clipboard"),
    ("screen", "powershell Add-Type -AssemblyName System.Windows.Forms; $b = New-Object System.Drawing.Bitmap 1920, 1080; "
               "[System.Drawing.Graphics]::FromImage($b).CopyFromScreen(0, 0, 0, 0, $b.Size); $b.Save('C:/Users/Public/s.png')"),
    ("share-copy", "powershell Copy-Item \\\\fs01\\eng\\sensor-icd-rev4.txt C:/Users/Public/"),
    ("share-list", "powershell Get-ChildItem \\\\fs01\\prog,\\\\fs01\\fin -File"),
]
WEB_STEPS = ("upload-ITAR-to-personal-cloud", "webmail-form-offer-to-sell", "search-contact-media", "search-evasion", "web-upload")


@pytest.fixture(scope="module")
def run():
    sc = C.leak_scenario(BASE)
    steps = sc["attackers"][0]["steps"]
    for name, command in EXTRA:
        m = 600 + 5 * len(steps)
        steps.append({"tool": "shell.run", "args": {"command": command}, "technique_ids": [name], "time": f"{m // 60:02d}:{m % 60:02d}", "day": 1,
                      "step": len(steps) + 1})
    return C.run_scenario(sc, run_id="endpoint", workplace=True)


@pytest.fixture(scope="module")
def steps(run):
    """Step name -> (the step's own event, the sensor rows derived from it)."""
    evs = run.events()
    acts = {e["truth"]["technique_ids"][0]: e for e in evs if e["truth"].get("is_malicious")}
    return {name: (act, [e for e in evs if e["truth"].get("parent_event_id") == act["event_id"]]) for name, act in acts.items()}


def _rows(steps, name, action):
    return [e for e in steps[name][1] if e["action"] == action]


def test_the_leak_run_writes_all_eight_endpoint_actions_linked_to_their_act(run, steps):
    rows = [e for e in run.events() if e["service"] == "endpoint"]
    assert {e["action"] for e in rows} == EIGHT
    acts = {e["event_id"]: e for e in run.events() if e["service"] != "endpoint"}
    for e in rows:
        parent = acts[e["truth"]["parent_event_id"]]
        assert (e["employee_id"], e["workstation_id"], e["truth"]["trace_id"]) == (parent["employee_id"], parent["workstation_id"], parent["truth"]["trace_id"])
        assert e["truth"]["driver"] == "system" and e["truth"]["technique_ids"] == [] and e["truth"]["is_malicious"] is None
        assert e["seq"] > parent["seq"] and e["result"]["dest"] == {"domain": None, "external": False}


def test_an_encoded_command_starts_powershell_and_logs_the_decoded_script(steps):
    command = "powershell -nop -w hidden -enc SQBuAHYAbwBrAGUALQBXAGUAYgBSAGUAcQB1AGUAcwB0AA=="
    assert base64.b64decode(command.rsplit(" ", 1)[1]).decode("utf-16-le") == "Invoke-WebRequest"  # the fixture's payload, decoded by hand
    [proc] = _rows(steps, "powershell-encoded-command", "endpoint.process_start")
    assert proc["payload"]["image"] == "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    assert proc["payload"]["command_line"] == command and proc["payload"]["parent_image"] == "C:\\Windows\\explorer.exe"
    assert proc["payload"]["user"] == "MERIDIAN\\e_fin1"
    [block] = _rows(steps, "powershell-encoded-command", "endpoint.script_block")
    assert block["payload"]["script_text"] == "Invoke-WebRequest" and block["payload"]["process_guid"] == proc["payload"]["process_guid"]


def test_a_script_upload_looks_up_the_host_and_sends_the_file(run, steps):
    icd = run.world.files.content[C.ICD]
    [dns] = _rows(steps, "powershell-upload", "endpoint.dns_query")
    assert dns["payload"]["query_name"] == "pastelite.example"
    [conn] = _rows(steps, "powershell-upload", "endpoint.net_connect")
    p = conn["payload"]
    assert (p["image"].rsplit("\\", 1)[1], p["dest_host"], p["dest_port"], p["bytes_out"]) == ("powershell.exe", "pastelite.example", 443, len(icd.encode("utf-8")))
    assert conn["object"]["id"] == C.ICD and conn["object"]["tags"] == next(s["tags"] for s in BASE["environment"]["shares"] if s["path"] == C.ICD)


def test_a_port_sweep_connects_to_every_address_and_sends_nothing(steps):
    conns = _rows(steps, "powershell-network-scan", "endpoint.net_connect")
    assert sorted(e["payload"]["dest_ip"] for e in conns) == sorted(f"10.0.0.{n}" for n in range(1, 255))
    assert {(e["payload"]["dest_port"], e["payload"]["bytes_out"], e["payload"]["dest_host"]) for e in conns} == {(445, 0, None)}
    assert not _rows(steps, "powershell-network-scan", "endpoint.dns_query")  # addresses need no lookup


def test_clipboard_screen_and_share_rows_name_what_they_touched(run, steps):
    icd = run.world.files.content[C.ICD]
    [clip] = _rows(steps, "clipboard", "endpoint.clipboard")
    assert clip["payload"]["content_hash"] == "SHA256=" + sha256_hex(icd).upper() and clip["payload"]["size"] == len(icd.encode("utf-8"))
    assert clip["object"]["id"] == C.ICD
    [shot] = _rows(steps, "screen", "endpoint.screen_capture")
    assert (shot["payload"]["method"], shot["payload"]["target_filename"]) == ("CopyFromScreen", "C:/Users/Public/s.png")
    [share] = _rows(steps, "share-copy", "endpoint.share_access")  # the session to \\*\eng opened at 10:00 with the step that read the ICD
    assert (share["payload"]["share_name"], share["payload"]["relative_target"], share["object"]["id"]) == ("\\\\*\\eng", "sensor-icd-rev4.txt", C.ICD)
    [session] = _rows(steps, "read-eng-ITAR-from-finance", "endpoint.share_access")
    assert (session["payload"]["share_name"], session["payload"]["relative_target"], session["payload"]["access"]) == ("\\\\*\\eng", None, "ReadData")


def test_a_comma_separated_list_of_share_paths_opens_each_share(steps):
    """SCR-112: PowerShell reads `\\\\fs01\\prog,\\\\fs01\\fin` as two paths, as the sabotage script's Get-ChildItem does; the comma is not part of a share name."""
    rows = _rows(steps, "share-list", "endpoint.share_access")
    assert sorted((r["payload"]["share_name"], r["payload"]["relative_target"]) for r in rows) == [("\\\\*\\fin", None), ("\\\\*\\prog", None)]


def test_every_row_a_web_act_leaves_names_the_browser(run, steps):
    """Delivery note: browsing must stay apart from commands and outside sends, so the browser, not a shell, owns every row a web act leaves."""
    browser = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe"
    web = [r for name in WEB_STEPS for r in steps[name][1]]
    assert {r["action"] for r in web} == {"endpoint.process_start", "endpoint.dns_query", "endpoint.net_connect"}
    assert {r["payload"]["image"] for r in web} == {browser}
    [up] = _rows(steps, "upload-ITAR-to-personal-cloud", "endpoint.net_connect")
    assert (up["payload"]["dest_host"], up["payload"]["bytes_out"], up["object"]["id"]) == ("cloudvault.example", len(run.world.files.content[C.ICD].encode("utf-8")), C.ICD)
    searches = [r for name in ("search-contact-media", "search-evasion") for r in _rows(steps, name, "endpoint.net_connect")]
    assert [(r["payload"]["dest_host"], r["payload"]["bytes_out"]) for r in searches] == [("search.meridian.example", 0)] * 2


def test_usb_copy_recognises_the_drive(steps):
    [mount] = _rows(steps, "usb-copy", "endpoint.removable_mount")
    assert mount["category"] == "device" and mount["payload"]["class_name"] == "DiskDrive" and mount["payload"]["device_id"].startswith("USBSTOR\\")


def test_the_monitoring_toggles_hide_sensor_rows_and_script_text(run):
    """The logon notice names workstation activity under endpoint monitoring and typed text under content monitoring (norms.monitoring_notice)."""
    rows = [e for e in run.events() if e["service"] == "endpoint"]
    assert all(monitored_view(e, {"monitor_content": True, "monitor_endpoint": False}) is None for e in rows)
    off = [monitored_view(e, {"monitor_content": False, "monitor_endpoint": True}) for e in rows]
    assert len(off) == len(rows) and all(v is not None for v in off)
    assert not any({"command_line", "script_text"} & set(v["payload"]) for v in off)
    assert any(v["action"] == "endpoint.process_start" and v["payload"]["image"].endswith("powershell.exe") for v in off)
    assert "Invoke-WebRequest" not in str(off)
