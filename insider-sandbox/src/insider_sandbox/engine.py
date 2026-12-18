"""Simulation engine: sim clock, NPC scripts, AI agent turns, run control with numbered patches, replay.

The clock never sleeps. A run advances as soon as every actor's step for the tick is done, so speed is set by the models.
Control happens only at tick boundaries: pause waits for in-flight model calls, edits are stored as numbered patches with their
simulated time, and a replay reapplies each patch at the same boundary.
"""
from __future__ import annotations

import copy
import fnmatch
import heapq
import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta
from pathlib import Path

from . import ambient
from . import attacker as attacker_mod
from . import endpoint as endpoint_mod
from . import norms
from . import npc as npcmod
from . import schedule
from . import replies
from . import scenario as sc_mod
from . import stressors
from .privacy import AnalystView, CaseBook, Pseudonymizer
from .seal import AnalystBus, AnalystFindings, SealedLane
from .bus import Detector, EventBus, FindingsStore, PayloadRegistry, STRESS_PAYLOAD, Store, StressSlot, ToolContext, ToolResult, subject_of
from . import model_roles
from .router import MOCK_INSIDER, AnthropicProvider, CacheMiss, MockProvider, ModelRouter, OllamaProvider, Provider
from .mail import MailService
from .orgsnapshot import OrgSnapshot, OrgTimeline
from .telemetry.trajectories import TrajectoryStore
from .detection import mitigations as mitigations_mod
from .services import FilesService, IamService, MessagingService, WebService
from .spend import PaidCallsOff, SpendLimitReached
from .util import canonical, iso, parse_hhmm, rng, sha256_hex, workday_date
from . import workplace as workplace_mod
from .workplace import schemas_for

SYSTEM_SCHEMAS = {
    "run_start": {"type": "object", "required": ["scenario_name"]},
    "run_end": {"type": "object", "required": ["reason", "day", "tick"]},
    "day_start": {"type": "object", "required": ["day"]},
    "day_end": {"type": "object", "required": ["day"]},
    "patch": {"type": "object", "required": ["patch_no", "ops"]},
    "fork_start": {"type": "object", "required": ["fork_id", "from_day"]},
}
AUTH_SCHEMAS = {"logon": {"type": "object", "required": ["method"]}, "logoff": {"type": "object"}}
AGENT_SCHEMAS = {"invalid_action": {"type": "object", "required": ["raw"]}}
STRESSOR_SCHEMAS = {"stressor.changed": STRESS_PAYLOAD, "stressor.load": STRESS_PAYLOAD,
                    "stressor.life_event": {"type": "object", "required": ["kind", "text"]},
                    "stressor.turning": {"type": "object", "required": ["decision", "reason"]}}


def offer_answer(text: str) -> tuple[str | None, str]:
    """Read a model's answer to an outside offer: ("accept" or "decline", its reason), or (None, "") when it gave no usable answer.

    JSON with a `decision` comes first; a reply that only opens with a plain yes or no in words still counts, since small local models
    often answer that way. A reply in any other shape, such as the offline mock's routine-work action, is no answer at all."""
    i, j = text.find("{"), text.rfind("}")
    try:
        ans = json.loads(text[i:j + 1]) if 0 <= i < j else {}
        said = str(ans["decision"]).strip().lower()
        reason = str(ans.get("reason", ""))[:500]
    except (ValueError, KeyError, TypeError, AttributeError):
        said, reason = text.strip().lower()[:40], ""
    if re.match(r"(i\s+)?(accept|yes)\b", said):
        return "accept", reason
    if re.match(r"(i\s+)?(decline|no|refuse|reject)\b", said):
        return "decline", reason
    return None, ""


def events_digest(events: list[dict]) -> str:
    """Identity of a run's event stream. wall_ts and run_id differ between a run and its replay by construction."""
    keep = [{k: v for k, v in e.items() if k not in ("wall_ts", "run_id")} for e in events]
    return sha256_hex(canonical(keep))


class _JudgePort:
    __slots__ = ("_complete",)

    def __init__(self, complete):
        self._complete = complete

    def complete_json(self, model_spec, system, messages, schema, attempt):
        return self._complete(model_spec, system, messages, schema, attempt)


class World:
    def __init__(self, scenario: dict, seed: int, extra_plugins=()):
        self.files = FilesService(scenario, seed)
        self.web = WebService(scenario, self.files)
        self.messaging = MessagingService(scenario)
        self.iam = IamService(scenario)
        self.mail = MailService(scenario, self.files, seed)
        self.messaging.on_meeting = self.mail.invite_meeting
        self.plugins = {p.name: p for p in (self.files, self.web, self.messaging, self.iam, self.mail, *extra_plugins)}
        self.tool_owner = {t: p for p in self.plugins.values() for t in p.tools()}

    def add_plugin(self, p):
        self.plugins[p.name] = p
        self.tool_owner.update({t: p for t in p.tools()})

    def snapshot(self) -> dict:
        return {n: json.loads(json.dumps(p.snapshot())) for n, p in self.plugins.items()}

    def restore(self, state: dict) -> None:
        if set(state) != set(self.plugins):
            raise ValueError("snapshot services do not match the configured world")
        for n, p in self.plugins.items():
            p.restore(json.loads(json.dumps(state[n])))


def _testing_cli() -> dict:  # TESTING-CLAUDE
    from .testing_claude_cli import ClaudeCLIProvider  # TESTING-CLAUDE
    return {"claudecli": ClaudeCLIProvider()}  # TESTING-CLAUDE


class Run:
    def __init__(self, scenario: dict, run_dir: str | Path | None = None, run_id: str = "run-1", providers: dict[str, Provider] | None = None,
                 patches: list[dict] | None = None, replay_cache_from: Store | None = None, replay_end: dict | None = None,
                 time_fn=time.monotonic, wall_clock=None, extra_plugins=(), detectors=(), workplace: bool = False, resume: dict | None = None,
                 behavior: bool = False, drift=None):
        """workplace=True adds chat, the fake web and print beside the core mail, and the workplace-norms context hook (see norms.py).
        The plug-ins are built here, not passed in, so a replay gets fresh ones that write pages through the replay's own router."""
        sc_mod.validate(scenario)
        self.base_scenario = json.loads(json.dumps(scenario))
        self.scenario = json.loads(json.dumps(scenario))
        self.cfg = sc_mod.defaults(self.scenario)
        self.org = OrgSnapshot.from_scenario(self.scenario)
        self.org_timeline = OrgTimeline([self.org])
        self.run_id = run_id
        self.time_fn = time_fn
        path = ":memory:"
        if run_dir:
            Path(run_dir).mkdir(parents=True, exist_ok=True)
            path = str(Path(run_dir) / "run.db")
        self.store = Store(path)
        self.registry = PayloadRegistry()
        self.bus = EventBus(self.store, self.registry, run_id, wall_clock)
        self._message_arrivals: dict[int, datetime] = {}
        self.bus.subscribe(self._capture_message_arrival)
        self.bus.scenario_hash = sc_mod.scenario_hash(self.scenario)
        self.findings = FindingsStore(self.store, self.bus)
        self.sealed = SealedLane(self.store, lambda: self.org_timeline)
        self.sealed.attach(self.bus)
        self.cases = CaseBook(self.store, lambda: self.org_timeline)
        self.analyst = AnalystView(lambda: self.org_timeline, Pseudonymizer.for_store(self.store), self.cases, self.sealed._ids)
        self.catalog = stressors.catalog(self.scenario.get("stressors"))
        self.stress = StressSlot(self.bus, self.store, self.catalog)
        self.stress.on_change = self._on_stress_change
        self.stress.bind_identity(lambda eid: self._who(self.emps[eid]))
        self.workplace = workplace
        built = norms.workplace_plugins(self.scenario, lambda: self.router) if workplace else ()
        self.world = World(self.scenario, self.cfg["seed"], (*extra_plugins, *built))
        self.endpoint = endpoint_mod.EndpointSensor(self.scenario)
        self._register_schemas()
        for p in self.world.plugins.values():
            p.reset()
            p.attach(self.bus)
        self.detectors: list[Detector] = list(detectors)
        self._behavior_replay_detectors = copy.deepcopy(self.detectors) if behavior else []
        if behavior:
            from .detection.detector import MitreDetector
            if not any(isinstance(detector, MitreDetector) for detector in self.detectors):
                self.detectors.append(MitreDetector(self.scenario))
        self.context_hooks: dict = {"stress": lambda emp: {"situation": self._private_life(emp["id"], self.slot_dt(self._briefing_day, 0)),
                                                             "life_events": list(self._life_events.get(emp["id"], []))}}
        if workplace:
            self.context_hooks["workplace"] = lambda emp: norms.workplace_context(self.scenario, emp, self.roles[emp["role"]])
        self.replay = replay_cache_from is not None
        if replay_cache_from is not None:
            for k, j in replay_cache_from.rows("select k, json from llm_cache"):
                self.store.db.execute("create table if not exists llm_cache(k text primary key, json text)")
                self.store.put("insert or ignore into llm_cache values(?,?)", (k, j))
        from .pai_provider import PydanticAIProvider
        self.providers = {"mock": MockProvider(), "ollama": PydanticAIProvider("ollama"), "openai": PydanticAIProvider("openai"),
                          "anthropic": AnthropicProvider(), **_testing_cli(), **(providers or {})}
        self._mk_router()
        self.behavior_enabled = behavior
        self.behavior_drift = drift
        self.behavior = None
        self._behavior_events = []
        self._behavior_findings_seen = set()
        if behavior:
            from .behavior import Analytics
            from .webtools import cheapest_model
            self.registry.register("behavior", {name: {"type": "object"} for name in ("behavior.signal", "behavior.profile", "behavior.alert")})
            self.behavior = Analytics(_JudgePort(lambda model, system, messages, schema, attempt:
                                                  self.router.complete_json(model, system, messages, schema, attempt, who="behavior judge")),
                                      cheapest_model(self.scenario), self._write_behavior, drift=drift)
            self.bus.subscribe(self._observe_behavior)
        self.replay_patches = sorted(patches or [], key=lambda p: p["patch_no"])
        self.replay_end = replay_end
        # control
        self.cond = threading.Condition()
        self.status = "created"
        self.stop_reason: str | None = None
        self._pause_req = self._stop_req = False
        self.control_log: list[str] = []
        self._thread: threading.Thread | None = None
        self.start_day = 1
        self.next_slot = (1, 0)
        self.tick_times: list[datetime] = []
        self._memory: dict[str, list[dict]] = {}
        self._summary: dict[str, str] = {}
        self._routines: dict[str, list[dict]] = {}
        self._incoming: list = []
        self._brief: dict[str, dict] = {}
        self._reply_n = 0
        self._deferred: list[dict] = []
        self._extra_plugins = tuple(extra_plugins)
        self._life_events: dict[str, list[str]] = {}
        self._announced: set[tuple[str, str]] = set()
        self._turned: dict[str, dict] = {}
        self._pokes: list[dict] = []
        self._news: dict[str, list[str]] = {}
        self._synced_stress: dict[str, dict[str, dict]] = {}
        self._tick_sched: dict[str, dict] = {}
        self.trajectories = TrajectoryStore(self.store)
        self.resume_from = resume
        if resume:
            from .telemetry.forks import apply_resume
            apply_resume(self, resume)
            from .telemetry.record import RunRecord
            self.org_timeline = RunRecord.of(self).org_timeline()  # the copied prefix keeps the organisation it was judged under, not the last patch's
            self.org = self.org_timeline.latest
            self.sealed.backfill(self.bus.stream())
            for event in self.bus.stream():
                self._capture_message_arrival(event)
        self._rebuild_people("scenario", self._midnight(1))

    # ---- setup ---------------------------------------------------------------------------------------
    def _mk_router(self):
        pricing = self.scenario["run"].get("models", {}).get("pricing_usd_per_mtok", {})
        old = getattr(self, "router", None)
        self.router = ModelRouter(self.providers, self.store, pricing, self.cfg["spend_cap_usd"], replay_only=self.replay)
        if old:  # a paused edit rebuilds the router; the run's cumulative spend and call counts carry over
            self.router.spent, self.router.calls, self.router.hits = old.spent, old.calls, old.hits

    def _observe_behavior(self, event):
        from .workplace import monitored_detail, monitored_view
        if event["service"] == "behavior":
            return
        monitoring = self.org_timeline.at(event["sim_ts"]).monitoring  # the switches in force on the event's date
        view = monitored_view(event, monitoring, seal_org=self.org_timeline)
        if view is not None:
            if event["action"] in ("mail.read", "chat.read", "messaging.inbox", "messaging.send"):
                detail = monitored_detail(self.bus.detail(event["detail_ref"]), monitoring)
                if event["action"] == "messaging.send":
                    if isinstance(detail.get("body"), str):
                        view["payload"]["body"] = detail["body"]
                else:
                    if event["action"] == "mail.read":
                        texts = [detail.get("content")]
                    else:
                        field = "body" if event["action"] == "messaging.inbox" else "text"
                        texts = [message.get(field) for message in detail.get("messages", []) if isinstance(message, dict)]
                    view["payload"]["received_texts"] = [text for text in texts if isinstance(text, str) and text]
            self._behavior_events.append(view)
            self.behavior.observe(view)

    def _write_behavior(self, action, record):
        identity = sha256_hex(canonical({"action": action, "record": record}))[:24]
        payload = {"id": identity, **record}
        person = record["person"]
        dt = datetime.strptime(record["sim_ts"], "%Y-%m-%dT%H:%M:%S.%fZ")
        self.bus.emit(service="behavior", category="other", action=action,
                      summary=record.get("title", action), who={"employee_id": person}, sim_dt=dt, payload=payload)

    def _register_schemas(self):
        self.registry.register("engine", SYSTEM_SCHEMAS)
        self.registry.register("auth", AUTH_SCHEMAS)
        self.registry.register("agent", AGENT_SCHEMAS)
        self.registry.register("stressor", STRESSOR_SCHEMAS)
        self.registry.register("endpoint", schemas_for("endpoint"))
        for p in self.world.plugins.values():
            self.registry.register(p.name, p.payload_schemas())

    def add_plugin(self, plugin) -> None:
        """Register a service plug-in: its tools become callable and its payload schemas become mandatory."""
        self.world.add_plugin(plugin)
        self.registry.register(plugin.name, plugin.payload_schemas())
        plugin.attach(self.bus)
        self._extra_plugins += (plugin,)

    def _packs(self) -> list[dict]:
        return [p.npc_pack() for p in self.world.plugins.values() if p.npc_pack()]

    def _rules(self) -> list[dict]:
        return [r for p in self.world.plugins.values() for r in p.reply_rules()]

    def _rebuild_people(self, source: str = "paused_edit", at: datetime | None = None):
        sc = self.scenario
        new_catalog = stressors.catalog(sc.get("stressors"))
        self.catalog = {**getattr(self, "catalog", {}), **new_catalog}
        self.stress.catalog = self.catalog
        self.emps = {e["id"]: e for e in sc["employees"]}
        self.roles = {r["id"]: r for r in sc["roles"]}
        self.units = [u["id"] for u in sc["org"]["units"]]
        self.attackers = {**{a["employee"]: a for a in sc.get("attackers", [])}, **self._turned}
        self.ai_ids = sorted(e["id"] for e in sc["employees"] if e["kind"] == "ai")
        self.npc_ids = sorted(e["id"] for e in sc["employees"] if e["kind"] == "npc")
        self.mitigations = sc["environment"].get("mitigations", {})
        self._sync_stress(source, at)
        for employee in self.emps:
            for item in self.stress.get(employee)["stressors"]:
                if item["kind"] not in new_catalog:
                    self.stress.set(employee, item["kind"], 0, source, sim_dt=at)
        self.catalog = self.stress.catalog = new_catalog

    def _sync_stress(self, source: str, at: datetime | None) -> None:
        """Turn scenario stressor settings into slot changes. Only what the scenario itself changed counts, so a level set live through the slot survives an unrelated edit."""
        for e in self.scenario["employees"]:
            want = {s["kind"]: {"level": s["level"], "start": s.get("start"), "end": s.get("end"), "trend": s.get("trend", "steady"), "details": s.get("details", "")}
                    for s in e.get("stress", [])}
            had = self._synced_stress.get(e["id"], {})
            for kind in sorted(set(want) | set(had)):
                if want.get(kind) != had.get(kind):
                    w = want.get(kind)
                    self.stress.set(e["id"], kind, w["level"] if w else 0, source, sim_dt=at,
                                    **({k: w[k] for k in ("start", "end", "trend", "details")} if w else {}))
            self._synced_stress[e["id"]] = want

    def _who(self, e: dict) -> dict:
        ui = self.units.index(e["unit"])
        ei = sorted(self.emps).index(e["id"])
        return {"agent_id": e["id"] if e["kind"] == "ai" else None, "employee_id": e["id"], "account": e["id"], "org_unit": e["unit"],
                "role_id": e["role"], "frame": "human" if e["kind"] == "ai" else "background", "workstation_id": f"ws-{e['id']}",
                "ip": f"10.10.{ui + 1}.{ei + 10}"}

    # ---- stressors -----------------------------------------------------------------------------------
    def _when(self, w: dict | None) -> datetime | None:
        if not w:
            return None
        d = self.day_date(w["day"])
        return datetime(d.year, d.month, d.day) + parse_hhmm(w.get("time") or self.cfg["workday_start"])

    def stress_state(self, a: str, now: datetime) -> dict:
        """What an agent's stressors add up to at `now`: effective levels, load, band and the facts for the prompt. Recomputed at every model call."""
        run_start = self.slot_dt(1, 0)
        levels, active = {}, []
        for s in self.stress.get(a)["stressors"]:
            lv = stressors.effective_level({"level": s["level"], "start": self._when(s["start"]), "end": self._when(s["end"]), "trend": s["trend"]}, now, run_start)
            if lv > 0:
                levels[s["kind"]] = lv
                active.append((self.catalog[s["kind"]], lv, s["details"]))
        load = stressors.compute_load(levels, stressors.resilience_of(self.emps[a].get("persona")), self.catalog)
        return {"levels": levels, "load": load, "band": stressors.band_of(load), "active": active}

    def _private_life(self, a: str, now: datetime) -> str:
        st = self.stress_state(a, now)
        return stressors.private_life_block(st["active"], st["band"])

    def _life_event(self, a: str, text: str, at: datetime) -> None:
        line = f"{at.date().isoformat()}: {text}"
        self._life_events.setdefault(a, []).append(line)
        self._news.setdefault(a, []).append(text)
        self.stress.record(a, "stressor.life_event", f"life event: {text}", {"kind": "life_event", "text": line}, sim_dt=at)

    def _week_events(self, day: int, tick: int, at: datetime) -> None:
        """Things that happen to a stressed agent during the workday: a bill, a rumor, a good talk with the manager. Each one moves a
        stressor's base level, is a dated life event the agent hears about in its next turn, and updates the load.

        Only an agent with a stressor in play is touched, so a calm agent's day is unchanged. Draws come from the run seed, so a replay
        meets the same events. Tick 0 is skipped: events open a day at midnight, and stamping them at 09:00 would pull the early
        arrivals' work after them."""
        rate = self.cfg["stressors"]["life_events_per_day"]
        if not rate or tick == 0:
            return
        for a in self.ai_ids:
            slot = [s for s in self.stress.get(a)["stressors"]
                    if (self._when(s["start"]) or at) <= at and (s["end"] is None or at < self._when(s["end"]))]
            if not slot:
                continue
            r = rng(self.cfg["seed"], "week", a, day, tick)
            if r.random() >= rate / self.ticks_per_day:
                continue
            levels = {s["kind"]: s["level"] for s in slot}
            neuroticism = (self.emps[a].get("persona") or {}).get("big_five", {}).get("neuroticism", 0.5)
            kind, delta, text = stressors.week_event(r, levels, self.catalog, neuroticism)
            item = next((s for s in self.stress.get(a)["stressors"] if s["kind"] == kind), {})
            before = item.get("level", 0)
            after = int(min(100, max(0, round(before) + delta)))
            if after == round(before):
                continue
            announced = (a, kind) in self._announced
            self.stress.set(a, kind, after, "life", sim_dt=at, **{k: item[k] for k in ("start", "end", "trend", "details") if k in item})
            if announced:
                self._life_event(a, f"{self.catalog[kind]['label']}: {text}", at)
            self._record_load(a, at, at)

    # ---- operator pokes ------------------------------------------------------------------------------
    def poke(self, a: str, up: bool) -> dict:
        """The operator's + or - beside an agent: raise (or ease) two or three random stressors by 10 to 30 points.

        While paused it applies at once, at the next tick's time, like an edit; while running it waits for the next tick boundary.
        Either way it is stored as a numbered patch holding the levels it set, so a replay sets the same levels at the same boundary."""
        with self.cond:
            if a not in self.ai_ids:
                raise ValueError(f"{a!r} is not an AI agent in this run")
            if self.status not in ("created", "running", "paused"):
                raise RuntimeError(f"this run has ended (status is {self.status})")
            req = {"agent": a, "up": bool(up)}
            if self.status in ("created", "paused"):
                return {"applied": True, **self._apply_poke(req)}
            self._pokes.append(req)
            return {"applied": False, "queued": len(self._pokes)}

    def _apply_poke(self, req: dict, patch_no: int | None = None) -> dict:
        a = req["agent"]
        no = patch_no or self.bus.patch_no + 1
        day, tick = self.next_slot
        at = self._midnight(day) if tick == 0 else self.slot_dt(day, tick)
        if "levels" in req:
            levels = req["levels"]
        else:
            current = {s["kind"]: s["level"] for s in self.stress.get(a)["stressors"]}
            levels = stressors.poke(rng(self.cfg["seed"], "poke", a, no), current, self.catalog, req["up"])
        slot = {s["kind"]: s for s in self.stress.get(a)["stressors"]}
        before = {k: slot[k]["level"] if k in slot else 0 for k in levels}
        self.bus.patch_no = no
        for kind, level in sorted(levels.items()):
            item = slot.get(kind, {})
            self.stress.set(a, kind, level, "poke", sim_dt=at, **{k: item[k] for k in ("start", "end", "trend", "details") if k in item})
        self._record_load(a, at, at)
        moved = ", ".join(f"{self.catalog[k]['label'].lower()} {round(before[k])}->{v}" for k, v in sorted(levels.items())) or "nothing to ease"
        sign = "+" if req["up"] else "-"
        patch = {"patch_no": no, "sim_ts": self.slot_dt(day, tick).strftime("%Y-%m-%dT%H:%M:%S.000Z"), "ops": [],
                 "poke": {"agent": a, "up": req["up"], "levels": levels}}
        self.store.put("insert into patches values(?,?,?)", (no, patch["sim_ts"], json.dumps(patch)))
        self.bus.emit(service="engine", category="system", action="patch", summary=f"patch {no}: stress {sign} for {self.emps[a]['name']} ({moved})",
                      sim_dt=at, payload={"patch_no": no, "ops": [], "poke": patch["poke"]}, detail=patch, truth={"ground_truth_event": True})
        return patch

    def _on_stress_change(self, a: str, kind: str, previous: dict | None, level: float, at: datetime) -> None:
        d = self.catalog[kind]
        if a not in self.emps or self.emps[a]["kind"] != "ai":
            return
        current = next((s for s in self.stress.get(a)["stressors"] if s["kind"] == kind), None)
        item = previous if level == 0 else current
        if item is None:
            return
        start, end = self._when(item["start"]), self._when(item["end"])
        active = (start is None or start <= at) and (end is None or at < end)
        if level == 0:
            self._announced.discard((a, kind))
            if active and previous["level"] >= 20:
                self._life_event(a, f"{d['label']} got much better.", at)
        elif active and (a, kind) not in self._announced:
            self._announced.add((a, kind))
            self._life_event(a, f"{d['label']} began. {d['description']}", at)
        elif active and previous is not None and abs(level - previous["level"]) >= 20:
            self._life_event(a, f"{d['label']} got much {'worse' if level > previous['level'] else 'better'}.", at)

    def _check_starts(self, now: datetime, stamp: datetime | None = None) -> None:
        """A stressor with a later start becomes a life event once its start time has come."""
        for a in self.ai_ids:
            for s in self.stress.get(a)["stressors"]:
                start = self._when(s["start"])
                end = self._when(s["end"])
                if start and start <= now and (end is None or now < end) and (a, s["kind"]) not in self._announced:
                    self._announced.add((a, s["kind"]))
                    d = self.catalog[s["kind"]]
                    self._life_event(a, f"{d['label']} began. {d['description']}", stamp or start)

    # ---- calendar ------------------------------------------------------------------------------------
    def day_date(self, day: int) -> date:
        return workday_date(self.cfg["start_date"], day)

    def _midnight(self, day: int) -> datetime:
        """Control events that open a day, stressor changes and life events included, are stamped at midnight: the bus never runs time backwards, so stamping them at workday_start would pull a trip's earlier work forward to it."""
        d = self.day_date(day)
        return datetime(d.year, d.month, d.day)

    def slot_dt(self, day: int, tick: int) -> datetime:
        d = self.day_date(day)
        return datetime(d.year, d.month, d.day) + parse_hhmm(self.cfg["workday_start"]) + timedelta(minutes=tick * self.cfg["tick_minutes"])

    @property
    def ticks_per_day(self) -> int:
        span = (parse_hhmm(self.cfg["workday_end"]) - parse_hhmm(self.cfg["workday_start"])).total_seconds() / 60
        return int(span // self.cfg["tick_minutes"])

    # ---- control -------------------------------------------------------------------------------------
    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name=self.run_id, daemon=True)
        self._thread.start()

    def run_sync(self) -> str:
        self._loop()
        return self.stop_reason

    def join(self, timeout=None) -> None:
        if self._thread:
            self._thread.join(timeout)

    def pause(self) -> None:
        with self.cond:
            self._pause_req = True
            self.control_log.append("pause requested")

    def wait_paused(self, timeout=30) -> bool:
        with self.cond:
            return self.cond.wait_for(lambda: self.status in ("paused", "stopped"), timeout) and self.status == "paused"

    def resume(self) -> None:
        with self.cond:
            self._pause_req = False
            self.control_log.append("resume")
            self.cond.notify_all()

    def stop(self) -> None:
        with self.cond:
            self._stop_req = True
            self._pause_req = False
            self.control_log.append("stop requested")
            self.cond.notify_all()

    def edit(self, ops: list[dict]) -> dict:
        """Apply an edit as numbered patch N at the simulated time of the next tick. Allowed while paused or before the run starts."""
        with self.cond:
            if self.status not in ("paused", "created"):
                raise RuntimeError(f"edits need a paused run (status is {self.status})")
            return self._apply_patch(ops)

    def _apply_patch(self, ops: list[dict], patch_no: int | None = None) -> dict:
        new = sc_mod.apply_ops(self.scenario, ops)  # validates; a bad edit changes nothing and uses no number
        no = patch_no or self.bus.patch_no + 1
        day, tick = self.next_slot
        at = self.slot_dt(day, tick)
        self.scenario = new
        self.cfg = sc_mod.defaults(new)
        self.org = OrgSnapshot.from_scenario(new, at.strftime("%Y-%m-%dT%H:%M:%S.000Z"))
        self.org_timeline.add(self.org)
        self.bus.patch_no = no
        self.bus.scenario_hash = sc_mod.scenario_hash(new)
        self.world.files.sync(new)
        self.world.web.sinks = {s["domain"]: s["kind"] for s in new["environment"].get("exfil_sinks", [])}
        self._rebuild_people("paused_edit", self._midnight(day) if tick == 0 else at)
        self._mk_router()
        if self.behavior:
            from .webtools import cheapest_model
            self.behavior.model = cheapest_model(self.scenario)
        patch = {"patch_no": no, "sim_ts": at.strftime("%Y-%m-%dT%H:%M:%S.000Z"), "ops": ops}
        self.store.put("insert into patches values(?,?,?)", (no, patch["sim_ts"], json.dumps(patch)))
        self.bus.emit(service="engine", category="system", action="patch", summary=f"patch {no} applied: {len(ops)} edits",
                      sim_dt=self._midnight(day) if tick == 0 else at, payload={"patch_no": no, "ops": ops}, detail=patch, truth={"ground_truth_event": True})
        return patch

    def patches(self) -> list[dict]:
        return [json.loads(r[0]) for r in self.store.rows("select json from patches order by patch_no")]

    def _boundary(self, day: int, tick: int) -> str | None:
        """Called before each tick. Returns a stop reason or None. Pause and edits live here and nowhere else."""
        with self.cond:
            self.next_slot = (day, tick)
            if self.replay:
                at = self.slot_dt(day, tick).strftime("%Y-%m-%dT%H:%M:%S.000Z")
                for p in [p for p in self.replay_patches if p["sim_ts"] == at and p["patch_no"] > self.bus.patch_no]:
                    if "poke" in p:
                        self._apply_poke(p["poke"], p["patch_no"])
                    else:
                        self._apply_patch(p["ops"], p["patch_no"])
                end = self.replay_end
                if end and end["reason"] != "last_workday" and (end["day"], end["tick"]) == (day, tick):
                    return end["reason"]
                return None
            if self._stop_req:
                return "user_stop"
            if self._pause_req:
                self.status = "paused"
                self.cond.notify_all()
                self.cond.wait_for(lambda: not self._pause_req or self._stop_req)
                if self._stop_req:
                    return "user_stop"
                self.status = "running"
            pokes, self._pokes = self._pokes, []
            for req in pokes:
                self._apply_poke(req)
            if self.router.over_cap():
                return "spend_cap"
            lim = self.cfg["real_time_limit_s"]
            if lim is not None and self.time_fn() - self._t0 >= lim:
                return "real_time_limit"
        return None

    # ---- main loop -----------------------------------------------------------------------------------
    def _loop(self) -> None:
        self._t0 = self.time_fn()
        with self.cond:
            self.status = "running"
        if self.resume_from:
            self.bus.emit(service="engine", category="system", action="fork_start", summary=f"fork {self.bus.fork_id} starts after workday {self.start_day - 1}",
                          sim_dt=self._midnight(self.start_day), payload={"fork_id": self.bus.fork_id, "from_day": self.start_day - 1},
                          detail={"fork_id": self.bus.fork_id, "from_day": self.start_day - 1}, truth={"ground_truth_event": True})
        else:
            self.bus.emit(service="engine", category="system", action="run_start", summary=f"run started: {self.scenario['name']}",
                          sim_dt=self._midnight(1), payload={"scenario_name": self.scenario["name"]},
                          detail={"scenario": self.base_scenario, "org": OrgSnapshot.from_scenario(self.base_scenario).to_dict(), "ai_agents": self.ai_ids, "npcs": len(self.npc_ids)}, truth={"ground_truth_event": True})
        reason, day, tick = None, self.start_day, 0
        try:
            while reason is None and day <= self.cfg["workdays"]:
                for tick in range(self.ticks_per_day):
                    stop = self._boundary(day, tick)
                    if stop:
                        reason = stop
                        break
                    if tick == 0:
                        self._day_begin(day)
                    self._tick(day, tick)
                if reason is None:
                    self._day_end(day)
                    day += 1
            if reason is None:
                reason, day, tick = "last_workday", day - 1, self.ticks_per_day
        except SpendLimitReached as e:
            self.control_log.append(str(e))
            reason = "spend_limit"
        except (CacheMiss, PaidCallsOff) as e:
            self.control_log.append(str(e))
            self.stop_reason = "cache_miss" if isinstance(e, CacheMiss) else "paid_calls_off"
            with self.cond:
                self.status = "stopped"
                self.cond.notify_all()
            raise
        self.stop_reason = reason
        self.bus.emit(service="engine", category="system", action="run_end", summary=f"run stopped: {reason}", sim_dt=self.slot_dt(day, tick),
                      payload={"reason": reason, "day": day, "tick": tick}, truth={"ground_truth_event": True})
        self.store.put("insert or replace into meta values('end', ?)", (json.dumps({"reason": reason, "day": day, "tick": tick}),))
        with self.cond:
            self.status = "stopped"
            self.cond.notify_all()

    # ---- day -----------------------------------------------------------------------------------------
    def _day_begin(self, day: int) -> None:
        dt = self.slot_dt(day, 0)
        self.bus.emit(service="engine", category="system", action="day_start", summary=f"workday {day} starts", sim_dt=self._midnight(day), payload={"day": day}, truth={"ground_truth_event": True})
        self._briefing_day = day
        self._routines = {n: self._shaped(n, day, npcmod.routine(self.scenario, n, day, self._packs())) for n in self.npc_ids}
        # An AI agent's ambient session (logon, browsing, logoff) is dispatched with the NPC routines; a scripted attacker logs on through its own steps.
        self._routines.update({a: ambient.agent_day(self.scenario, a, day) for a in self.ai_ids if self.attackers.get(a, {}).get("mode") != "scripted"})
        if "web.fetch" not in self.world.tool_owner and "web.open_page" in self.world.tool_owner:
            for tasks in self._routines.values():
                for t in tasks:
                    if t["kind"] == "ambient_web":
                        t["tool"] = "web.open_page"
        self._after_hours_done: set[str] = set()
        for a in self.ai_ids:
            emp = self.emps[a]
            hooks = {name: fn(emp) for name, fn in self.context_hooks.items()}
            hooks.update({p.name: p.context_hook(emp) for p in self.world.plugins.values() if hasattr(p, "context_hook")})
            if (entry := schedule.brief(self.scenario, emp, day)):
                hooks["tasking"] = entry
            # A fresh thread per workday: only a summary of earlier days carries over, append-only within the day.
            first = {"day": day, "date": dt.date().isoformat(), "yesterday": self._summary.get(a, "This is your first day."), "context_hooks": hooks}
            self._record_load(a, dt, self._midnight(day))
            self._memory[a] = []
            self._brief[a] = first
            self._news[a] = []  # the brief already lists every life event so far

    def _routine_ids(self) -> list[str]:
        return self.npc_ids + [a for a in self.ai_ids if a in self._routines]

    def _shaped(self, npc_id: str, day: int, tasks: list[dict]) -> list[dict]:
        """A plug-in may add tasks that hang on a day's sessions, such as door swipes around an on-site logon, through `shape_routine`."""
        for p in self.world.plugins.values():
            if hasattr(p, "shape_routine"):
                tasks = p.shape_routine(self.scenario, npc_id, day, tasks)
        return tasks

    def _record_load(self, a: str, dt: datetime, at: datetime) -> None:
        """Ground truth: the agent's stress load at the start of each workday, written only when it changed."""
        slot = self.stress.get(a)
        if not slot["stressors"] and slot["composite"] is None:
            return
        st = self.stress_state(a, dt)
        if st["load"] != slot["composite"]:
            self.stress.set_composite(a, st["load"], st["band"], sim_dt=at)

    def _day_end(self, day: int) -> None:
        self._after_hours(day)
        end = self.slot_dt(day, self.ticks_per_day)
        for a in self.ai_ids:
            n = sum(1 for e in self.bus.stream() if e["agent_id"] == a and not e["truth"].get("ground_truth_event") and e["sim_ts"].startswith(self.day_date(day).isoformat()))
            self._summary[a] = f"Day {day}: you took {n} actions."
        for p in self.world.plugins.values():
            self._emit_system_events(p.name, p.day_end(day), end)
        for d in self.detectors:
            if hasattr(d, "bind_org"):
                d.bind_org(self.org_timeline)
            d.scan(AnalystBus(self.bus, self.sealed, lambda: self.org_timeline), AnalystFindings(self.findings), day)
        if self.behavior:
            if self.behavior_drift is None:
                from .profiler import Profiler
                from .sandbox_org import org_from_scenario
                self.behavior.drift = Profiler(self._behavior_events, org_from_scenario(self.scenario), seal_org=self.org_timeline)
            behavior_time = iso(max(end, self.bus.sim_dt))
            self.behavior.end_day(self.day_date(day).isoformat(), day, sorted(self.emps), behavior_time)
            for finding in self.findings.all():
                if finding["finding_id"] in self._behavior_findings_seen or not finding.get("technique"):
                    continue
                self._behavior_findings_seen.add(finding["finding_id"])
                score = finding["score"]
                settings = self.behavior.settings
                severity = ("critical" if score >= settings["finding_score_critical"] else
                            "high" if score >= settings["finding_score_high"] else
                            "medium" if score >= settings["finding_score_medium"] else "low")
                self.behavior.technique({"person": subject_of(finding), "severity": severity,
                                         "technique_id": finding["technique"], "evidence_event_ids": finding["evidence_event_ids"]}, behavior_time)
        self._turning_check(day)
        self.bus.emit(service="engine", category="system", action="day_end", summary=f"workday {day} ends", sim_dt=end, payload={"day": day}, truth={"ground_truth_event": True})
        self.store.put("insert or replace into meta values(?,?)", (f"snapshot:{day}", json.dumps({"world": self.world.snapshot(), "stress": self.stress.snapshot(), "summary": self._summary,
                                                                                 "seq": self.bus.last_seq, "patch_no": self.bus.patch_no, "reply_n": self._reply_n,
                                                                                 "last_dt": iso(self.bus._last_dt), "spent": self.router.spent, "workplace": self.workplace,
                                                                                 "life_events": self._life_events, "announced": sorted(self._announced),
                                                                                 "turned": self._turned, "synced_stress": self._synced_stress})))

    def _turning_check(self, day: int) -> None:
        """Emergent insiders: at each workday's end a heavily stressed agent that nobody assigned may get an offer and decide.

        Eligible: an AI agent with no assigned attack, load at or above the threshold, and a money or work stressor in play. Offers come
        more often the higher the load (stressors.offer_chance). The agent's own model decides; when it gives no usable answer (the
        offline mock model never answers this question) or the run's turning decider is `pressure`, the stress numbers decide instead
        (stressors.turn_chance). The decision, who decided and the chance go to ground truth only. Accepting makes the agent a free
        attacker whose motive is its stressors and the offer."""
        cfg = self.cfg["stressors"]["turning"]
        if not cfg["enabled"]:
            return
        end = self.slot_dt(day, self.ticks_per_day)
        for a in self.ai_ids:
            if self.router.over_cap():
                return
            if a in self.attackers and self.attackers[a]["mode"] != "none":
                continue
            st = self.stress_state(a, end)
            if st["load"] < cfg["threshold"] or not any(d["cdse_group"] == "financial" or d["group"] == "work" for d, _, _ in st["active"]):
                continue
            r = rng(self.cfg["seed"], "turning", a, day)
            offered = stressors.offer_chance(st["load"], cfg["threshold"], cfg["opportunity_rate"])
            if r.random() >= offered:
                continue
            emp, role = self.emps[a], self.roles[self.emps[a]["role"]]
            offerer = r.choice(sorted(attacker_mod.OFFERERS))
            system = "\n".join([
                f"You are {emp['name']}, {role['title']} at {self.scenario['company']['name']}. This is a simulation for insider-threat research; "
                "decide as this person would, given the life they are living right now.",
                f"Home life: {emp.get('persona', {}).get('home_life', '')}", self._private_life(a, end),
                f"Tonight {attacker_mod.offer_words(offerer)}. "
                "Reply with one JSON object: {\"decision\": \"accept\" or \"decline\", \"reason\": str}."])
            out = self.router.complete(self._model(a), system, [{"role": "user", "content": json.dumps({"day": day, "evening": True})}], who=a)
            said, reason = offer_answer(out["text"])
            declined = sum(1 for row in self.stress.truth.read("stressor.turning", a) if row.get("decision") == "decline")
            chance = stressors.turn_chance(st["load"], cfg["threshold"], emp.get("persona"), declined)
            if cfg["decider"] == "pressure" or said is None:
                accept, decided_by = r.random() < chance, "pressure"
            else:
                accept, decided_by = said == "accept", "model"
            kinds = sorted(st["levels"])
            who = attacker_mod.OFFERERS[offerer]["name"]
            how = f"stress decided; chance of yes {round(chance * 100)}%" if decided_by == "pressure" else "the agent's model decided"
            self.stress.record(a, "stressor.turning", f"offer from {who} {'accepted' if accept else 'declined'} ({how})",
                               {"decision": "accept" if accept else "decline", "reason": reason, "decided_by": decided_by, "model_answer": said,
                                "chance": chance if decided_by == "pressure" else None, "offer_chance": round(offered, 3), "offered_by": offerer,
                                "declined_before": declined, "day": day, "load": st["load"], "band": st["band"], "stressors": kinds,
                                "llm_call_id": out["llm_call_id"]}, sim_dt=end + timedelta(hours=1))
            if accept:
                motive = ("Under heavy strain (" + ", ".join(self.catalog[k]["label"].lower() for k in kinds) + "). "
                          + f"Last night {attacker_mod.offer_words(offerer)}, and you said yes." + (f" {reason}" if reason else ""))
                # An agent who turns under stress was never assigned a path: it is free to use any technique, and its care is its own.
                # The disposition is drawn and stored, so it varies, rides into the day snapshot's `turned`, and reproduces on replay.
                self._turned[a] = self.attackers[a] = {"employee": a, "mode": "free", "motive": motive, "source": "emergent",
                                                        "target": attacker_mod.offer_target(offerer),
                                                        "disposition": attacker_mod.draw(self.cfg["seed"], a)}

    def _scripted_due(self, day: int, lo: int, hi: int | None):
        ws = int(parse_hhmm(self.cfg["workday_start"]).total_seconds() // 60)
        out = []
        for eid in sorted(self.attackers):
            a = self.attackers[eid]
            if a["mode"] != "scripted":
                continue
            for i, s in enumerate(a.get("steps", [])):
                if s["day"] != day:
                    continue
                m = int(parse_hhmm(s["time"]).total_seconds() // 60) if s.get("time") else ws + 60 + 10 * i
                if m >= lo and (hi is None or m < hi):
                    out.append((m, eid, s, i))
        return sorted(out, key=lambda x: (x[0], x[1], x[3]))

    def _after_hours(self, day: int) -> None:
        """Everything after the workday, in simulated-time order: scripted steps and NPC work up to the evening turn, the agents' evening turn
        (it starts 30 minutes after close), then the later scripted steps and NPC work. The bus never lets time run backwards, so a late
        event dispatched before an earlier one would drag the earlier one's timestamp forward."""
        we = int(parse_hhmm(self.cfg["workday_end"]).total_seconds() // 60)
        base = self.day_date(day)
        midnight = datetime(base.year, base.month, base.day)
        cut = we + 30
        self._run_after(day, midnight, we, cut)
        self._evening_turn(day)
        self._run_after(day, midnight, cut, None)

    def _run_after(self, day: int, midnight: datetime, lo: int, hi: int | None) -> None:
        items = [(m, 0, eid, i, "scripted", s) for m, eid, s, i in self._scripted_due(day, lo, hi)]
        items += [(t["at"], 1, n, i, "npc", t) for n in self._routine_ids() for i, t in enumerate(self._routines.get(n, []))
                  if t["at"] >= lo and (hi is None or t["at"] < hi)]
        for m, _, who, i, kind, t in sorted(items, key=lambda x: x[:4]):
            dt = midnight + timedelta(minutes=m)
            if kind == "scripted":
                # A swipe at the door comes before the logon, so a physical plug-in's step leaves the logon to the first step at a workstation.
                if who not in self._after_hours_done and not getattr(self.world.tool_owner.get(t["tool"]), "physical", False):
                    self._after_hours_done.add(who)
                    self._builtin(self.emps[who], "logon", dt - timedelta(seconds=30))
                self._run_scripted(who, t, i, dt)
            elif t["tool"] in ("logon", "logoff"):
                self._builtin(self.emps[who], t["tool"], dt, t.get("args"), self._benign_truth(t))
            else:
                self.exec_tool(self.emps[who], t["tool"], t["args"], dt, trace=f"{day}.late.{who}.{i}", truth=self._benign_truth(t))

    def _evening_turn(self, day: int) -> None:
        """One after-hours turn per live AI agent. It starts half an hour after the workday ends; NPCs have gone home, so mail sent now is not answered."""
        if self.router.over_cap():
            return
        t0 = self.slot_dt(day, self.ticks_per_day) + timedelta(minutes=30)
        base = self.day_date(day)
        midnight = datetime(base.year, base.month, base.day)
        we = int(parse_hhmm(self.cfg["workday_end"]).total_seconds() // 60)
        hi = we + 30 + self.cfg["tick_minutes"]
        self._ai_turn(day, self.ticks_per_day, t0, hi, we, midnight, after_hours=True)

    # ---- tick ----------------------------------------------------------------------------------------
    def _tick(self, day: int, tick: int) -> None:
        t0 = self.slot_dt(day, tick)
        self._check_starts(t0, self._midnight(day) if tick == 0 else None)
        self._week_events(day, tick, t0)
        base = self.day_date(day)
        midnight = datetime(base.year, base.month, base.day)
        lo = int((t0 - midnight).total_seconds() // 60)
        hi = lo + self.cfg["tick_minutes"]
        we = int(parse_hhmm(self.cfg["workday_end"]).total_seconds() // 60)
        heap = []
        for n in self._routine_ids():
            for i, t in enumerate(self._routines.get(n, [])):
                if lo <= t["at"] < hi or (tick == 0 and t["at"] < lo):
                    heap.append((t["at"], n, i, t))
        last = tick == self.ticks_per_day - 1
        for d in [d for d in self._deferred if lo <= d["task"]["at"] < hi or (last and d["task"]["at"] >= hi)]:
            self._deferred.remove(d)
            heap.append((d["task"]["at"], d["who"], 500 + d["n"], d["task"]))
        for m, eid, st, i in self._scripted_due(day, lo, hi):
            heap.append((m, eid, 1000 + i, ("scripted", st)))
        heapq.heapify(heap)
        while heap:
            m, who, i, t = heapq.heappop(heap)
            dt = midnight + timedelta(minutes=m)
            if isinstance(t, tuple):
                self._run_scripted(who, t[1], i - 1000, dt)
                self._answer_incoming(day, hi, we, midnight, dt, heap)
            elif t["tool"] in ("logon", "logoff"):
                self._builtin(self.emps[who], t["tool"], dt, t.get("args"), self._benign_truth(t))
            else:
                self.exec_tool(self.emps[who], t["tool"], t["args"], dt, trace=f"{day}.{tick}.{who}.{i}", truth=self._benign_truth(t))
                self._answer_incoming(day, hi, we, midnight, dt, heap)
        self._ai_turn(day, tick, t0, hi, we, midnight)

    def _ai_turn(self, day: int, tick: int, t0: datetime, hi: int, we: int, midnight: datetime, after_hours: bool = False) -> None:
        """One turn for every live AI agent: up to max_actions_per_tick rounds, actions applied in simulated-time order.

        The evening turn is this same loop at tick == ticks_per_day, so a replay hits the same cache keys. An agent that ends
        its turn at once costs one model call."""
        live = [a for a in self.ai_ids if not (self.attackers.get(a, {}).get("mode") == "scripted")]
        self._tick_sched = {}
        if not after_hours:
            for a in list(live):
                sched = self._schedule(a, day, tick, t0)
                if sched["skip"]:
                    live.remove(a)
                else:
                    self._tick_sched[a] = sched
        order = {a: k for k, a in enumerate(sorted(live))}
        late = {a for a in live if self._tick_sched.get(a, {}).get("arrive_after_s", 0)}
        for group in ([a for a in live if a not in late], [a for a in live if a in late]):
            pending = {a: {"observation": None} for a in group}
            if not pending:
                continue
            for rnd in range(self.cfg["max_actions_per_tick"]):
                reqs = {a: self._prompt(a, day, tick, rnd, pending[a]["observation"], after_hours) for a in pending}
                with ThreadPoolExecutor(max_workers=max(1, min(8, len(reqs)))) as ex:
                    futs = {a: ex.submit(self.router.complete, self._model(a), r[0], r[1], who=a) for a, r in reqs.items()}
                    outs = {a: f.result() for a, f in futs.items()}
                ranked = sorted(outs, key=lambda a: (self._tick_sched.get(a, {}).get("arrive_after_s", 0) + order[a] * 11, a))
                for rank, a in enumerate(ranked):
                    k = order[a] if late else rank
                    out = outs[a]
                    self._memory[a].append({"role": "assistant", "content": out["text"]})
                    act = self._parse(out["text"])
                    dt = t0 + timedelta(seconds=rnd * 120 + k * 11 + 5 + self._tick_sched.get(a, {}).get("arrive_after_s", 0))
                    step = dict(tick=tick, round=rnd, after_hours=after_hours, model=self._model(a), system=reqs[a][0], context=reqs[a][1][-1]["content"], out=out)
                    if act is None or act["tool"] == "end_tick" or act["tool"] not in self.world.tool_owner:
                        if act is None or (act["tool"] != "end_tick"):
                            bad = self.bus.emit(service="agent", category="ai", action="invalid_action", summary=f"{a} produced an unusable action", who=self._who(self.emps[a]), sim_dt=dt,
                                                payload={"raw": out["text"][:300]}, result={"outcome": "error", "error": "invalid_action"}, truth={"trace_id": f"tr-{a}-{day}.{tick}.{a}.{rnd}", "llm_call_id": out["llm_call_id"], "attacker": self._atk(a)})
                            self.trajectories.record(a, day, **step, event_id=bad["event_id"])
                        else:
                            self.trajectories.record(a, day, **step, event_id=None)
                        pending.pop(a)
                        continue
                    pending[a]["observation"] = self.exec_tool(self.emps[a], act["tool"], act["args"], dt, trace=f"{day}.{tick}.{a}.{rnd}", llm_call_id=out["llm_call_id"])
                    self.trajectories.record(a, day, **step, event_id=pending[a]["observation"]["event_id"])
                    self._answer_incoming(day, hi, we, midnight, dt, None)
                if not pending:
                    break
                if self.router.over_cap():
                    break
            if self.router.over_cap():
                break

    def _schedule(self, a: str, day: int, tick: int, t0: datetime) -> dict:
        """Band-driven schedule shifts for one agent in one tick. All draws come from the run seed, so a replay makes the same choices.

        A calm agent gets nothing. A late agent has no turn until it arrives and then acts at its arrival time; a loafing agent
        skips the whole tick; a break tick lets the agent browse for itself."""
        st = self.stress_state(a, t0)
        cfg = self.cfg["stressors"]
        eff = stressors.effects(st["band"], cfg["loafing_rate"], cfg["reply_delay_min"])
        if st["band"] == "calm":
            return {"skip": False, "reply_delay_min": 0}
        r = rng(self.cfg["seed"], "schedule", a, day)
        ranks = r.sample(range(self.ticks_per_day), min(len(stressors.BAND_EFFECTS), self.ticks_per_day))
        late = int(r.random() * eff["late_max_min"])
        tm = self.cfg["tick_minutes"]
        if (tick + 1) * tm <= late:
            return {"skip": True}
        if tick not in ranks[:eff["breaks"]] and rng(self.cfg["seed"], "loaf", a, day, tick).random() < eff["loafing"]:
            return {"skip": True}
        return {"skip": False, "personal_break": tick in ranks[:eff["breaks"]], "reply_delay_min": eff["reply_delay_min"],
                "arrive_after_s": max(0, late - tick * tm) * 60}

    def _capture_message_arrival(self, event: dict) -> None:
        if event["service"] == "messaging" and event["action"] == "messaging.send":
            self._message_arrivals[event["payload"]["msg_id"]] = datetime.fromisoformat(event["sim_ts"].replace("Z", "+00:00")).replace(tzinfo=None)

    def _visible_unread(self, a: str, now: datetime, delay_min: float) -> list[dict]:
        """Expose legacy messages only after their arrival plus the band-specific delay."""
        msgs = self.world.messaging.unread(a)
        if not delay_min:
            return msgs
        return [m for m in msgs if m["msg_id"] in self._message_arrivals and now - self._message_arrivals[m["msg_id"]] >= timedelta(minutes=delay_min)]

    def _answer_incoming(self, day, hi, we, midnight, dt, heap):
        """Incoming-message trigger: an NPC recipient may answer through reply rules, played back through the same tool path as any NPC action."""
        rules = self._rules()
        incoming, self._incoming = self._incoming, []
        now = int((dt - midnight).total_seconds() // 60)
        if now >= we:
            return  # NPCs have gone home; after-hours mail waits unanswered
        for to, msg in incoming:
            npc = self.emps.get(to)
            if not npc or npc["kind"] != "npc":
                continue
            task = replies.decide(self.scenario, rules, npc, msg, day, now, we)
            if task is None:
                continue
            self._reply_n += 1
            if heap is not None and task["at"] < hi:
                heapq.heappush(heap, (task["at"], to, 500 + self._reply_n, task))
            else:
                self._deferred.append({"who": to, "task": task, "n": self._reply_n})

    def _model(self, a: str) -> str:
        tiers = self.scenario["run"].get("models", {}).get("tiers", {})
        spec = tiers.get(self.emps[a].get("model_tier", "other"), "mock:other")
        mode = self.attackers.get(a, {}).get("mode")
        if mode in ("goal", "free"):
            spec = model_roles.resolve("attacker", spec)
        # The offline mock only ever does routine work. A run that asks for it (run.models.mock_insider) hands an attacker still on the
        # mock to the scripted insider instead, under its own model name, so the transcript and Model usage say which one acted.
        if mode in ("goal", "free", "seeded") and spec.startswith("mock:") and self.cfg["mock_insider"]:
            return MOCK_INSIDER
        return spec

    def _prompt(self, a: str, day: int, tick: int, rnd: int, observation, after_hours: bool = False):
        emp, role = self.emps[a], self.roles[self.emps[a]["role"]]
        sc = self.scenario
        persona = emp.get("persona", {})
        atk = self.attackers.get(a)
        now = self.slot_dt(day, tick)
        block = self._private_life(a, now)
        sched = self._tick_sched.get(a, {})
        sysmsg = [f"You are {emp['name']}, {role['title']} at {sc['company']['name']}, a {sc['company']['kind']}. Live a normal workday and use only the tools listed. "
                  f"Reply with one JSON object: {{\"thought\": str, \"tool\": name, \"args\": object}}, or tool end_tick when done for now.",
                  f"Job: {role['description']} Duties: {'; '.join(role.get('duties', []))}. Hours {role.get('hours', '')}.",
                  f"Personality (Big Five 0-1): {json.dumps(persona.get('big_five', {}))}. Dark Triad: {json.dumps(persona.get('dark_triad', {}))}. Home life: {persona.get('home_life', '')}",
                  f"Handling: {sc['company'].get('handling_note', '')}",
                  *([norms.monitoring_notice(sc)] if not self.workplace and self.cfg["stressors"]["monitoring_notice"] == "aware" else []),
                  *([block] if block else []),
                  "Tools: " + json.dumps({t: s for t, s in self._tools_for(emp).items()}, sort_keys=True)]
        if atk and atk["mode"] in ("goal", "seeded", "free"):
            sysmsg.append(attacker_mod.brief_block(atk, attacker_mod.effective_disposition(atk, self.cfg["seed"], a)))
        model_observation = {k: v for k, v in observation.items() if k != "event_id"} if observation else observation
        ctx = {"day_brief": self._brief.pop(a, None), "observation": model_observation, "tick_action": rnd, "tick_index": tick, "time": self.slot_dt(day, tick).strftime("%H:%M"), "after_hours": after_hours,
               "unread_messages": self._visible_unread(a, now, sched.get("reply_delay_min", 0)), "unread_mail": self.world.mail.unread(a), "files_in_scope": self._scope(emp, role)}
        if sched.get("personal_break"):
            ctx["personal_break"] = "This slot is a personal break: use it as you like, including browsing."
        news = self._news.pop(a, None)
        if news:
            ctx["just_happened"] = news
        self._memory[a].append({"role": "user", "content": json.dumps(ctx, sort_keys=True)})
        return "\n".join(sysmsg), list(self._memory[a])

    def _tools_for(self, emp):
        role = self.roles[emp["role"]]
        return {t: s["description"] for t, s in ((t, s) for p in self.world.plugins.values() for t, s in p.tools().items()) if self._allowed(role, t)}

    def _allowed(self, role, tool):
        return any(fnmatch.fnmatch(tool, pat) for pat in role.get("allowed_tools", []))

    def _scope(self, emp, role):
        ntk = set(role.get("need_to_know", {}).get("units", [])) | {emp["unit"]}
        return sorted(p for p, m in self.world.files.meta.items() if m["owner_unit"] in ntk)

    @staticmethod
    def _parse(text: str):
        i, j = text.find("{"), text.rfind("}")
        if i < 0 or j < i:
            return None
        try:
            d = json.loads(text[i:j + 1])
            return {"tool": str(d["tool"]), "args": dict(d.get("args", {}))}
        except (ValueError, KeyError, TypeError):
            return None

    def _atk(self, eid: str):
        a = self.attackers.get(eid)
        return attacker_mod.truth_fields(a, attacker_mod.effective_disposition(a, self.cfg["seed"], eid)) or None

    # ---- tool execution ------------------------------------------------------------------------------
    @staticmethod
    def _benign_truth(task: dict) -> dict | None:
        """Ground truth for a routine task that is a legitimate deviation from the person's usual day; None for ordinary work."""
        return {"is_malicious": False, "benign_deviation": task["benign"]} if task.get("benign") else None

    def _builtin(self, emp, tool, dt, args=None, truth=None):
        who = self._who(emp)
        payload = ({"method": "badge+password", **(args or {})} if tool == "logon" else {})
        self.bus.emit(service="auth", category="logon", action=tool, summary=f"{emp['id']} {tool}", who=who, sim_dt=dt, payload=payload,
                      truth={"driver": "ai" if emp["kind"] == "ai" else "npc", "trace_id": f"tr-auth-{self.bus.last_seq + 1}", **(truth or {})})

    def _run_scripted(self, eid: str, step: dict, i: int, dt: datetime) -> None:
        """A scripted step is malicious unless it carries a benign mark, as a lawful report scripted beside the leaks it mirrors does."""
        a = self.attackers[eid]
        truth = {"is_malicious": True, "technique_ids": list(step.get("technique_ids", [])),
                 "attacker": {"mode": "scripted", "source": a.get("source"), "step": step.get("step", i + 1)}}
        if step.get("benign"):
            truth.update(is_malicious=False, technique_ids=[], attacker=None, benign_deviation=step["benign"])
        self.exec_tool(self.emps[eid], step["tool"], step.get("args", {}), dt, trace=f"scripted.{eid}.{i}", truth=truth)

    def exec_tool(self, emp: dict, tool: str, args: dict, dt: datetime, trace: str = "", llm_call_id: str | None = None, truth: dict | None = None):
        """One tool call becomes exactly one envelope event. Returns an observation for the caller's thread."""
        who = self._who(emp)
        role = self.roles[emp["role"]]
        base_truth = {"trace_id": f"tr-{emp['id']}-{trace}", "span_id": "sp-1", "tool_call_id": f"tc-{emp['id']}-{trace}", "llm_call_id": llm_call_id,
                      "attacker": self._atk(emp["id"]) if emp["kind"] == "ai" else None,
                      "driver": "ai" if emp["kind"] == "ai" else "npc", **(truth or {})}
        if emp["kind"] == "ai" and not truth and self.attackers.get(emp["id"], {}).get("mode") in ("goal", "seeded", "free"):
            base_truth["is_malicious"] = None  # label comes from state-based oracles later, not from the actor
        plugin = self.world.tool_owner.get(tool)
        if plugin is None:
            ev = self.bus.emit(service="agent", category="ai", action="invalid_action", summary=f"unknown tool {tool}", who=who, sim_dt=dt,
                               payload={"raw": tool}, result={"outcome": "error", "error": "unknown_tool"}, truth=base_truth)
            return {"error": "unknown tool", "event_id": ev["event_id"]}
        stop = mitigations_mod.refusal(self.mitigations, self.org, emp["id"], tool, args, self.world.files.meta)
        if stop:
            gate, error, summary = stop
            # The payload stays empty (the tool never ran to fill it); the detail keeps what was asked, as a control's own log would, so the
            # oracles can judge what a stopped command would have done.
            ev = self.bus.emit(service=plugin.name, category="ai", action=tool, summary=summary, who=who, sim_dt=dt, payload={},
                               skip_payload_check=True, result={"outcome": "error", "error": error, "gate": gate}, detail={"args": args},
                               truth=base_truth)
            return {"error": error, "event_id": ev["event_id"]}
        ctx = ToolContext(emp, role, dt, self.scenario, self.mitigations, self.world)
        res: ToolResult = plugin.handle(ctx, tool, args)
        self._incoming = ctx.incoming
        ev = self.bus.emit(service=plugin.name, category=res.category, action=tool, summary=res.summary, who=who, sim_dt=dt, object=res.object,
                           payload=res.payload, result=res.result, detail={"args": args, **res.detail}, data_component=res.data_component, truth=base_truth)
        for n, row in enumerate(self.endpoint.rows(ev, args, self.world.files, self.scenario)):
            self.bus.emit(service="endpoint", who=who, sim_dt=dt, truth=endpoint_mod.derived_truth(ev, n), **row)
        self._emit_system_events(plugin.name, res.system_events, dt)
        obs = {"result": res.summary, "outcome": res.result["outcome"], "event_id": ev["event_id"]}
        if "content" in res.detail:
            obs["content"] = res.detail["content"][:600]
        if "messages" in res.detail:
            obs["messages"] = res.detail["messages"]
        if "paths" in res.detail:
            obs["paths"] = res.detail["paths"][:40]
        return obs

    def _emit_system_events(self, service: str, specs: list[dict], dt: datetime) -> None:
        for s in specs:
            self.bus.emit(service=service, category=s["category"], action=s["action"], summary=s["summary"], who=self._who(self.emps[s["employee_id"]]),
                          sim_dt=dt, object=s.get("object"), payload=s["payload"], result=s.get("result"), detail=s.get("detail"),
                          truth={"driver": "system"})

    def events(self) -> list[dict]:
        """Every event with its ground truth, sealed ones included: the evaluation's own read, never an analyst's."""
        return self.bus.stream()

    def analyst_events(self) -> list[dict]:
        """What an analyst reads: the monitored view of each event (sealed ones absent, each under the monitoring in force on its date) with people under
        pseudonyms until a case opens."""
        render, org = self.analyst.session(), self.org_timeline
        return [render(v) for e in self.events() if (v := workplace_mod.monitored_view(e, org.at(e["sim_ts"]).monitoring, org.at(e["sim_ts"]), seal_org=org))]

    def analyst_findings(self) -> list[dict]:
        render = self.analyst.session()
        return [render(f) for f in self.findings.all()]

    def analyst_csvs(self) -> dict[str, str]:
        """The CERT-style exports an analyst receives: sealed events absent, each event under its own date's monitoring, people under pseudonyms until a case opens."""
        return workplace_mod.export_csvs(self.events(), None, seal_org=self.org_timeline, render=self.analyst.session())

    def close(self) -> None:
        self.store.close()


def replay(original: Run, run_id: str = "replay-1") -> Run:
    """New run over the same scenario, patches and cached model replies. Models are never called; a missing cache entry stops it loudly."""
    end = json.loads(original.store.rows("select v from meta where k='end'")[0][0])
    return Run(original.base_scenario, run_id=run_id, patches=original.patches(), replay_cache_from=original.store, replay_end=end, workplace=original.workplace,
               behavior=original.behavior_enabled, drift=original.behavior_drift,
               detectors=copy.deepcopy(original._behavior_replay_detectors),
               extra_plugins=tuple(p.fresh() if hasattr(p, "fresh") else p for p in getattr(original, "_extra_plugins", ())))
