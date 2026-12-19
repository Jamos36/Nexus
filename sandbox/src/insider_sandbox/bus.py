"""Event bus, stores, service plug-in interface, finding v1.1 store and the stress slot.

The core owns these; SCR-18 tools publish through the plug-in interface and SCR-17 analytics read the stream and write behavior events.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterable

from jsonschema import Draft202012Validator

from . import stressors
from .envelope import SCHEMA_ID, EnvelopeError, blank_object, blank_result, validate_envelope
from .util import canonical, iso, ulid

# ---- plug-in interface -----------------------------------------------------------------------------


class ToolResult:
    """What a service returns for one tool call; the engine turns it into exactly one envelope event."""

    def __init__(self, summary, *, category="other", object=None, payload=None, result=None, detail=None,
                 data_component=None, technique_hint=None, system_events=None):
        self.summary = summary
        # Events the service itself causes after this call (a print job finishing). Each is {"employee_id", "category", "action",
        # "summary", "object", "payload", "result", "detail"}; the engine writes them as system-driven events after this call's event.
        self.system_events = system_events or []
        self.category = category
        self.object = {**blank_object(), **(object or {})}
        self.payload = payload or {}
        self.result = {**blank_result(), **(result or {})}
        self.detail = detail or {}
        self.data_component = data_component


class ServicePlugin:
    """Interface every lab service (files, mail, chat, SCR-18 tools) implements."""

    name = "unnamed"

    def tools(self) -> dict[str, dict]:
        """Tool name -> {"description", "args": {arg: description}} offered to agents and NPCs."""
        raise NotImplementedError

    def payload_schemas(self) -> dict[str, dict]:
        """Tool name -> JSON schema of the event payload this tool writes. Registered with the bus."""
        raise NotImplementedError

    def handle(self, ctx: "ToolContext", tool: str, args: dict) -> ToolResult:
        raise NotImplementedError

    def snapshot(self) -> dict:
        raise NotImplementedError

    def restore(self, state: dict) -> None:
        raise NotImplementedError

    def reset(self) -> None:
        """Back to a fresh world. A replay reuses the original run's plug-in instances, so a stateful plug-in must forget the first run here."""

    def day_end(self, day: int) -> list[dict]:
        """Called once at the end of each workday, after evening turns; returns system events as in ToolResult.system_events."""
        return []

    def attach(self, bus: "EventBus") -> None:
        """Optional: called when a run starts using this plug-in instance (also for a replay that reuses it). Reset per-run state and
        subscribe to the bus here."""

    def npc_pack(self) -> dict | None:
        """Optional NPC pack (see npc.PACK_FORMAT): action templates the NPC scheduler plays through this plug-in's tools."""
        return None

    def reply_rules(self) -> list[dict]:
        """Optional reply rules (see replies.py) answering incoming messages that reach an NPC."""
        return []


class ToolContext:
    def __init__(self, employee: dict, role: dict, sim_dt: datetime, scenario: dict, mitigations: dict, world):
        self.employee, self.role, self.sim_dt, self.scenario, self.mitigations, self.world = employee, role, sim_dt, scenario, mitigations, world
        self.incoming: list[tuple[str, dict]] = []

    def notify_incoming(self, to_employee: str, message: dict) -> None:
        """A plug-in calls this when it delivers something to a person. If that person is an NPC, reply rules may answer it.
        message: {"from", "service", "tool", "subject", "body", ...}."""
        self.incoming.append((to_employee, message))


class PayloadRegistry:
    def __init__(self):
        self._v: dict[tuple[str, str], Draft202012Validator] = {}

    def register(self, service: str, schemas: dict[str, dict]) -> None:
        for action, schema in schemas.items():
            Draft202012Validator.check_schema(schema)
            self._v[(service, action)] = Draft202012Validator(schema)

    def validate(self, service: str, action: str, payload: dict) -> None:
        v = self._v.get((service, action))
        if v is None:
            raise EnvelopeError(f"no payload schema registered for {service}.{action}")
        errs = sorted(v.iter_errors(payload), key=lambda e: list(map(str, e.absolute_path)))
        if errs:
            raise EnvelopeError(f"payload {service}.{action}: " + "; ".join(e.message for e in errs))


# ---- stores ----------------------------------------------------------------------------------------

_DDL = """
create table if not exists events(seq integer primary key, event_id text, json text);
create table if not exists details(ref text primary key, json text, ts text);
create table if not exists findings(finding_id text primary key, json text);
create table if not exists patches(patch_no integer primary key, sim_ts text, json text);
create table if not exists ground_truth(n integer primary key autoincrement, kind text, employee_id text, sim_ts text, json text);
create table if not exists meta(k text primary key, v text);
create table if not exists sealed_events(event_id text primary key, ts text, recipients text, json text);
create table if not exists seal_access_log(n integer primary key autoincrement, ts text, who text, role text, action text, event_id text, purpose text, granted integer, reason text);
create table if not exists cases(case_id text primary key, person_id text, reason text, opened_by text, opened_at text, closed_at text, closed_by text);
create table if not exists purge_log(n integer primary key autoincrement, ts text, now text, held integer, dry_run integer, deleted text);
"""


class Store:
    def __init__(self, path: str = ":memory:"):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.executescript(_DDL)
        if "ts" not in {r[1] for r in self.db.execute("pragma table_info(details)")}:
            # Runs recorded before retention had a clock for raw logs. Each existing detail takes its event's time now, so its age survives the event being
            # purged first; hidden ground-truth rows keep none. One pass over the events, updating details by their key, in the same transaction as the column.
            # The transaction opens before the ALTER (sqlite3 starts none for DDL), so a failed backfill leaves no column behind and the next open retries.
            self.db.execute("begin immediate")
            try:
                self.db.execute("alter table details add column ts text")
                for (raw,) in self.db.execute("select json from events").fetchall():
                    ev = json.loads(raw)
                    if ev.get("detail_ref") and not (ev.get("truth") or {}).get("ground_truth_event"):
                        self.db.execute("update details set ts=? where ref=?", (ev["sim_ts"], ev["detail_ref"]))
                self.db.commit()
            except BaseException:
                self.db.rollback()
                self.db.close()
                raise
        self.lock = threading.RLock()

    def close(self):
        self.db.close()

    def put(self, sql: str, args: Iterable = ()):
        with self.lock:
            self.db.execute(sql, tuple(args))
            self.db.commit()

    def rows(self, sql: str, args: Iterable = ()):
        with self.lock:
            return self.db.execute(sql, tuple(args)).fetchall()


class EventBus:
    FINAL_FIELDS = ("event_id", "seq", "schema", "run_id", "fork_id", "scenario_hash", "patch_no", "sim_ts", "wall_ts")

    def __init__(self, store: Store, registry: PayloadRegistry, run_id: str, wall_clock: Callable[[], str] | None = None):
        self.store, self.registry, self.run_id = store, registry, run_id
        self.fork_id: str | None = None
        self.scenario_hash = "pending0"
        self.patch_no = 0
        self.sim_dt = datetime(2026, 1, 1)
        self.wall_clock = wall_clock or (lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"))
        self._subs: list[Callable[[dict], None]] = []
        self._seq = 0
        self._public_seq = 0
        self._last_dt = datetime(1970, 1, 1)
        self._lock = threading.RLock()

    def subscribe(self, fn: Callable[[dict], None]) -> None:
        self._subs.append(fn)

    def emit(self, *, service, category, action, summary, who=None, sim_dt=None, object=None, payload=None, result=None,
             detail=None, data_component=None, truth=None, skip_payload_check=False) -> dict:
        """Build, validate, persist and publish one event. Raises EnvelopeError on any violation (nothing is stored)."""
        who = who or {}
        with self._lock:
            seq = self._seq + 1
            hidden = bool((truth or {}).get("ground_truth_event"))
            public_seq = self._public_seq + (not hidden)
            requested = sim_dt or self.sim_dt
            derived = service == "behavior"
            dt = requested if hidden or derived else max(requested, self._last_dt + timedelta(milliseconds=1))
            if not hidden and not derived:
                self._last_dt = self.sim_dt = dt
            ev = {
                "event_id": ulid(dt, f"{self.fork_id}|{'hidden' if hidden else 'public'}|{seq if hidden else public_seq}"),
                "seq": seq, "schema": SCHEMA_ID, "run_id": self.run_id, "fork_id": self.fork_id,
                "scenario_hash": self.scenario_hash, "patch_no": self.patch_no, "sim_ts": iso(dt), "wall_ts": self.wall_clock(),
                "agent_id": who.get("agent_id"), "employee_id": who.get("employee_id"), "account": who.get("account"),
                "org_unit": who.get("org_unit"), "role_id": who.get("role_id"), "frame": who.get("frame", "background"),
                "workstation_id": who.get("workstation_id"), "ip": who.get("ip"),
                "service": service, "category": category, "action": action, "summary": summary,
                "detail_ref": f"detail:{seq}", "data_component": data_component,
                "object": {**blank_object(), **(object or {})}, "payload": payload or {},
                "result": {**blank_result(), **(result or {})},
                "truth": {"is_malicious": False, "technique_ids": [], "driver": "system", **(truth or {}),
                          "public_seq": None if hidden else public_seq},
            }
            if not hidden:
                ev["detail_ref"] = "event:" + ev["event_id"]
            validate_envelope(ev)
            if not skip_payload_check:
                self.registry.validate(service, action, ev["payload"])
            self.store.put("insert into events values(?,?,?)", (seq, ev["event_id"], json.dumps(ev)))
            # ts is the event's own time, for retention; a hidden ground-truth row gets none, so no purge can reach it.
            self.store.put("insert into details values(?,?,?)", (ev["detail_ref"], json.dumps(detail or {}), None if ev["truth"].get("ground_truth_event") else ev["sim_ts"]))
            self._seq = seq
            self._public_seq = public_seq
        for fn in list(self._subs):
            fn(ev)
        return ev

    # Event stream: per-run sequence numbers, summary and a reference to the full detail.
    def stream(self, since_seq: int = 0) -> list[dict]:
        return [json.loads(r[0]) for r in self.store.rows("select json from events where seq>? order by seq", (since_seq,))]

    def get(self, event_id: str) -> dict | None:
        r = self.store.rows("select json from events where event_id=?", (event_id,))
        return json.loads(r[0][0]) if r else None

    def detail(self, ref: str) -> dict:
        r = self.store.rows("select json from details where ref=?", (ref,))
        if not r:
            raise KeyError(ref)
        return json.loads(r[0][0])

    @property
    def last_seq(self) -> int:
        return self._seq


# ---- findings (finding v1.1; v1 named the subject agent_id and is still read) -------------------------------------------------------------------------

FINDING_SCHEMA = {
    "type": "object", "additionalProperties": False,
    "required": ["finding_id", "schema", "run_id", "detector", "subject_id", "window", "score", "technique", "indicator", "evidence_event_ids"],
    "properties": {
        "finding_id": {"type": "string"}, "schema": {"const": "finding/v1.1"}, "run_id": {"type": "string"},
        "detector": {"type": "string", "minLength": 1}, "subject_id": {"type": "string", "minLength": 1},
        "window": {"type": "object", "required": ["start", "end"], "additionalProperties": False,
                   "properties": {"start": {"type": "string"}, "end": {"type": "string"}}},
        "score": {"type": "number", "minimum": 0, "maximum": 1},
        "technique": {"type": ["string", "null"]}, "indicator": {"type": ["string", "null"]},
        "evidence_event_ids": {"type": "array", "minItems": 1, "items": {"type": "string"}},
    },
}
_FV = Draft202012Validator(FINDING_SCHEMA)


def subject_of(finding: dict) -> str | None:
    """The person a finding is about: v1.1 names subject_id, a stored v1 finding names agent_id."""
    return finding.get("subject_id") or finding.get("agent_id")


class FindingsStore:
    def __init__(self, store: Store, bus: EventBus):
        self.store, self.bus = store, bus

    def write(self, *, detector, window, score, evidence_event_ids, subject_id=None, agent_id=None, technique=None, indicator=None) -> dict:
        subject_id = subject_id or agent_id  # agent_id is the v1 spelling
        if not technique and not indicator:
            raise ValueError("a finding names a technique or an indicator")
        f = {"finding_id": "", "schema": "finding/v1.1", "run_id": self.bus.run_id, "detector": detector, "subject_id": subject_id,
             "window": window, "score": score, "technique": technique, "indicator": indicator,
             "evidence_event_ids": list(evidence_event_ids)}
        f["finding_id"] = "f-" + ulid(self.bus.sim_dt, canonical({**f, "n": len(self.all())}))
        errs = [e.message for e in _FV.iter_errors(f)]
        if errs:
            raise ValueError("; ".join(errs))
        for eid in f["evidence_event_ids"]:
            if self.bus.get(eid) is None:
                raise ValueError(f"evidence event {eid} does not exist in this run")
            if self.store.rows("select 1 from sealed_events where event_id=?", (eid,)):
                raise ValueError(f"evidence event {eid} is sealed: a protected disclosure is never cited by a finding")
        self.store.put("insert into findings values(?,?)", (f["finding_id"], json.dumps(f)))
        return f

    def all(self) -> list[dict]:
        return [json.loads(r[0]) for r in self.store.rows("select json from findings order by rowid")]


class Detector:
    """Detector plug-in API: look at the bus after each simulated day and write findings."""

    name = "unnamed"

    def scan(self, bus: EventBus, findings: FindingsStore, day: int) -> None:
        raise NotImplementedError


# ---- stress slot -----------------------------------------------------------------------------------

STRESS_SOURCES = ("scenario", "paused_edit", "user", "life", "poke")
STRESS_PAYLOAD = {"type": "object", "required": ["kind", "to"], "properties": {"kind": {"type": "string"}, "to": {"type": ["number", "null"]}}}


class GroundTruthStore:
    """Hidden record of what was done to each agent: stressor levels, loads, life events and turning decisions.

    Lives in its own table, apart from the event stream. Only the post-run evaluation may read it; analytics must have no path here."""

    def __init__(self, store: Store):
        self.store = store

    def write(self, kind: str, employee_id: str, sim_ts: str, data: dict) -> None:
        self.store.put("insert into ground_truth(kind,employee_id,sim_ts,json) values(?,?,?,?)", (kind, employee_id, sim_ts, json.dumps(data)))

    def read(self, kind: str | None = None, employee_id: str | None = None) -> list[dict]:
        rows = self.store.rows("select kind, employee_id, sim_ts, json from ground_truth order by n")
        return [{"kind": k, "employee_id": e, "sim_ts": t, **json.loads(j)} for k, e, t, j in rows if kind in (None, k) and employee_id in (None, e)]


class StressSlot:
    """Per-employee stressor settings, history and events. engine.Run owns what the settings do; stressors.py owns the load model.

    A setting is {kind, level 0-100, start, end, trend, details}; start and end are {"day", "time"} or None. Every change writes one
    stressor.changed event and one ground-truth row, whether it came from the scenario, an edit made while paused, or a live caller."""

    def __init__(self, bus: EventBus, store: Store, catalog: dict | None = None):
        self.bus, self.store = bus, store
        self.truth = GroundTruthStore(store)
        self.catalog = catalog if catalog is not None else stressors.builtin()
        self._state: dict[str, dict] = {}
        self._who: Callable[[str], dict] = lambda eid: {"employee_id": eid}
        self.on_change: Callable[[str, str, dict | None, float, datetime], None] | None = None

    def bind_identity(self, fn: Callable[[str], dict]) -> None:
        self._who = fn

    def get(self, employee_id: str) -> dict:
        s = self._state.get(employee_id, {"stressors": [], "composite": None})
        return json.loads(json.dumps(s))

    def set(self, employee_id: str, kind: str, level: float, source: str = "user", *, start: dict | None = None, end: dict | None = None,
            trend: str = "steady", details: str = "", sim_dt: datetime | None = None) -> dict:
        if kind not in self.catalog:
            raise ValueError(f"unknown stressor {kind!r}")
        if not 0 <= level <= 100:
            raise ValueError(f"stress level {level} outside 0-100")
        if source not in STRESS_SOURCES:
            raise ValueError(f"unknown change source {source!r}")
        if trend not in stressors.TRENDS:
            raise ValueError(f"unknown trend {trend!r}")
        st = self._state.setdefault(employee_id, {"stressors": [], "composite": None})
        previous = next((x for x in st["stressors"] if x["kind"] == kind), None)
        before = previous["level"] if previous else None
        st["stressors"] = [x for x in st["stressors"] if x["kind"] != kind]
        if level > 0:
            st["stressors"].append({"kind": kind, "level": level, "start": start, "end": end, "trend": trend, "details": details})
        ev = self._record(employee_id, "stressor.changed", f"stressor {kind} {before}->{level} ({source})",
                          {"kind": kind, "from": before, "to": level, "source": source, "start": start, "end": end, "trend": trend, "details": details}, sim_dt)
        if self.on_change:
            self.on_change(employee_id, kind, previous, level, datetime.strptime(ev["sim_ts"], "%Y-%m-%dT%H:%M:%S.%fZ"))
        return ev

    def set_composite(self, employee_id: str, value: float | None, band: str | None = None, sim_dt: datetime | None = None) -> dict:
        st = self._state.setdefault(employee_id, {"stressors": [], "composite": None})
        st["composite"] = value
        return self._record(employee_id, "stressor.load", f"stress load {value} ({band})", {"kind": "composite", "to": value, "band": band}, sim_dt)

    def record(self, employee_id: str, action: str, summary: str, payload: dict, sim_dt: datetime | None = None) -> dict:
        """Write a ground-truth event of this slot's kind (life event, turning decision)."""
        return self._record(employee_id, action, summary, payload, sim_dt)

    def _record(self, employee_id, action, summary, payload, sim_dt=None) -> dict:
        snap = self.get(employee_id)
        ev = self.bus.emit(service="stressor", category="stress", action=action, summary=f"{employee_id}: {summary}", sim_dt=sim_dt,
                           who=self._who(employee_id), payload=payload, detail={"state": snap},
                           truth={"ground_truth_event": True, "stress": snap})
        row = {**payload, "action": action, "event_id": ev["event_id"], "state": snap}
        self.truth.write(action, employee_id, ev["sim_ts"], row)
        return ev

    def history(self, employee_id: str) -> list[dict]:
        return self.truth.read(employee_id=employee_id)

    def snapshot(self) -> dict:
        return json.loads(json.dumps(self._state))

    def restore(self, state: dict) -> None:
        self._state = json.loads(json.dumps(state))
