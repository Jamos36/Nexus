"""OrgSnapshot.from_files: HR, tasking and the access inventory, read from the exports a company keeps.

Every argument is a file path, and every file but `hr` is optional. Columns (a header row names them; lists inside a cell are separated by `;`):

    hr              employee_id, name, unit, role, manager, account, email, aliases, badge, workstation, devices, tz, workday_start, workday_end,
                    site, start_date, status
    roles           role_id, title, allowed_tools (empty: HR records no tool policy, so no tool is out of role), units (the units whose data the role
                    needs), max_sensitivity
    tickets         ticket, assignee, from, to, access_units, title, member, group   dated work that sanctions other units' data; member and group, when
                                                                      filled, make the ticket the approval of that one group change
    timecards       employee_id, date, charge_code, hours                    a charge code owned by another unit sanctions that day
    charge_codes    charge_code, unit
    ad_groups       group, member
    share_acls      share, path, group, rights
    data_owners     path, owner_unit, sensitivity, tags, title               the label and owning unit of a share path; the longest matching path wins
    export_roster   employee_id, regime, from, to                           people cleared for export-controlled data (ITAR, EAR)
    leases          ip, host, start, end                                     DHCP rows, times in UTC (2026-03-02T08:00:00.000Z)
    domains         JSON: {"company": "...", "exfil_sinks": [{"domain", "kind"}], "protected_recipients": [...]}
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

from .. import seal
from ..orgsnapshot import DEFAULT_HOURS, OrgSnapshot

_SEP = ";"


def _rows(path, required: tuple[str, ...] = ()) -> list[dict]:
    """A CSV's rows as dicts. A file that lacks a column the loader needs, or that is not CSV, is a ValueError naming the file (and the line) at fault."""
    if path is None:
        return []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        try:
            rows = [{k.strip(): (v or "").strip() for k, v in row.items() if k} for row in reader]
        except csv.Error as e:
            raise ValueError(f"{path}: line {reader.line_num}: {e}") from e
        have = {(c or "").strip() for c in reader.fieldnames or []}
    missing = [c for c in required if c not in have]
    if missing:
        raise ValueError(f"{path}: no column named {', '.join(missing)}")
    return rows


def _list(cell: str) -> list[str]:
    return [x.strip() for x in cell.split(_SEP) if x.strip()]


def load(*, hr, as_of: str, roles=None, tickets=None, timecards=None, charge_codes=None, ad_groups=None, share_acls=None, data_owners=None,
         export_roster=None, leases=None, domains=None, default_hours: tuple[str, str] = DEFAULT_HOURS) -> OrgSnapshot:
    people = {}
    for r in _rows(hr, ("employee_id", "unit", "role")):
        pid = r["employee_id"]
        people[pid] = {"id": pid, "name": r.get("name") or pid, "org_unit": r["unit"], "role_id": r["role"], "manager": r.get("manager") or None,
                       "account": r.get("account") or pid, "email": r.get("email") or None, "aliases": _list(r.get("aliases", "")),
                       "badge": r.get("badge") or None, "workstation_id": r.get("workstation") or None, "devices": _list(r.get("devices", "")),
                       "tz": r.get("tz") or "UTC", "site": r.get("site") or None, "start_date": r.get("start_date") or None,
                       "status": r.get("status") or "active",
                       "workday": {"start": r.get("workday_start") or default_hours[0], "end": r.get("workday_end") or default_hours[1]}}
    role_rows = _rows(roles, ("role_id",))
    role_map = {r["role_id"]: {"id": r["role_id"], "title": r.get("title") or r["role_id"], "allowed_tools": _list(r.get("allowed_tools", "")) or ["*"]} for r in role_rows}
    for p in people.values():  # a role HR uses but the roles file leaves out has no recorded tool policy: "*" says so, where an empty list would forbid every tool
        role_map.setdefault(p["role_id"], {"id": p["role_id"], "title": p["role_id"], "allowed_tools": ["*"]})
    entitlements = {r["role_id"]: {"units": _list(r.get("units", "")), **({"max_sensitivity": r["max_sensitivity"]} if r.get("max_sensitivity") else {})}
                    for r in role_rows}

    tasking = [{"ticket": t["ticket"], "assignee": t["assignee"], "from": t["from"], "to": t["to"], "units": _list(t.get("access_units", "")),
                "title": t.get("title", ""),
                "grants": [{"member": t["member"], "group": t["group"]}] if t.get("member") and t.get("group") else []} for t in _rows(tickets, ("ticket", "assignee", "from", "to"))]
    owner_of_code = {c["charge_code"]: c["unit"] for c in _rows(charge_codes, ("charge_code", "unit"))}
    for tc in _rows(timecards, ("employee_id", "date", "charge_code")):
        unit = owner_of_code.get(tc["charge_code"])
        if unit and tc["employee_id"] in people and unit != people[tc["employee_id"]]["org_unit"]:
            tasking.append({"ticket": f"timecard:{tc['charge_code']}", "assignee": tc["employee_id"], "from": tc["date"], "to": tc["date"], "units": [unit],
                            "title": f"charged {tc.get('hours', '')}h to {tc['charge_code']}"})

    inventory = {}
    for d in _rows(data_owners, ("path", "owner_unit")):
        inventory[d["path"]] = {"id": d["path"], "path": d["path"], "owner_unit": d["owner_unit"], "sensitivity": d.get("sensitivity") or "internal",
                                "tags": _list(d.get("tags", "")), "title": d.get("title") or d["path"]}
    groups: dict[str, list[str]] = {}
    for g in _rows(ad_groups, ("group", "member")):
        groups.setdefault(g["group"], []).append(g["member"])
    access = {"ad_groups": groups,
              "share_acls": [{"share": a["share"], "path": a["path"], "group": a["group"], "rights": a.get("rights", "")} for a in _rows(share_acls, ("share", "path", "group"))],
              "export_roster": [{"employee": e["employee_id"], "regime": e["regime"], "from": e.get("from") or None, "to": e.get("to") or None}
                                for e in _rows(export_roster, ("employee_id", "regime"))]}
    dom = json.loads(Path(domains).read_text(encoding="utf-8")) if domains else {}
    if not isinstance(dom, dict):
        raise ValueError(f"{domains}: expected a JSON object with company, exfil_sinks and protected_recipients")
    return OrgSnapshot(as_of=as_of, people=people, roles=role_map, entitlements=entitlements, tasking=tasking,
                       domains={"company": dom.get("company", ""), "exfil_sinks": dom.get("exfil_sinks", [])},
                       protected_recipients=dom.get("protected_recipients") or seal.default_recipients(), data_inventory=inventory, default_hours=default_hours,
                       access=access, leases=[{"ip": x["ip"], "host": x["host"], "start": x["start"], "end": x["end"]} for x in _rows(leases, ("ip", "host", "start", "end"))])


def load_dir(path, as_of: str, default_hours: tuple[str, str] = DEFAULT_HOURS) -> OrgSnapshot:
    """A folder holding files named after the arguments above (hr.csv, roles.csv, ..., domains.json); a missing optional file is skipped."""
    d = Path(path)
    names = ("hr", "roles", "tickets", "timecards", "charge_codes", "ad_groups", "share_acls", "data_owners", "export_roster", "leases")
    files = {n: d / f"{n}.csv" for n in names if (d / f"{n}.csv").exists()}
    if "hr" not in files:
        raise FileNotFoundError(f"{d} has no hr.csv")
    if (d / "domains.json").exists():
        files["domains"] = d / "domains.json"
    return load(as_of=as_of, default_hours=default_hours, **files)
