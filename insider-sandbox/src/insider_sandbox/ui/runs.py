"""Runs for the local browser app: start a run from a frozen copy of the scenario, control it, and read its saved events.

One run is one folder `<scenario file>.runs/<run id>/` holding `run.db` (the engine's own store), `scenario.yaml` (the frozen copy), `run.json`
(the settings it started with and how it ended), `reviews.json` (alerts a person marked reviewed) and `machine.jsonl` (this computer's load,
read every few seconds while the run was live). A live run is an `engine.Run` in this process;
a finished one is read from its `run.db`, so the live view and the replay draw from the same rows.

The operator view shows ground truth (who is the attacker, which step, the hidden stress). It is for the person running the simulation, never a defender feed.
"""
from __future__ import annotations

import csv
import io
import json
import math
import re
import secrets
import shutil
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import yaml

from .. import attacker as attacker_mod, engine, roster, settings, stressors, usage
from .. import scenario as sc_mod
from ..bus import Store
from ..router import metered
from ..spend import PaidCallRefused

LIVE_STATES = ("created", "running", "paused")
RUN_ID = re.compile(r"^run-[0-9a-z-]{6,40}$")
MAX_EVENTS = 20000
PAGE = 50000  # page size when a reader walks a whole run


class RunError(Exception):
    def __init__(self, status: int, message: str, problems: list[str] | None = None):
        super().__init__(message)
        self.status, self.problems = status, problems or []


def kind_of(e: dict) -> str:
    """The row's kind in the run view. Drafts, searches and prints are their own kinds so a day's typing and printing can be filtered."""
    a, c, s = e["action"], e["category"], e["service"]
    if s == "behavior":
        return {"behavior.alert": "alert", "behavior.profile": "profile"}.get(a, "signal")
    if c == "stress":
        return "stressor"
    if c == "system":
        return "patch" if a == "patch" else "system"
    if a in ("logon", "logoff"):
        return "logon"
    if a in ("chat.save_draft", "chat.discard_draft", "mail.compose", "mail.discard_draft"):
        return "draft"
    if a in ("web.search", "chat.search_messages", "mail.search"):
        return "search"
    if a.startswith("print."):
        return "print"
    if a.startswith("chat."):
        return "chat"
    if a.startswith("web."):
        return "browse"
    if a.startswith("mail."):
        return "meeting" if a == "mail.respond_invite" else "email"
    if c == "meeting":
        return "meeting"
    if a.startswith("files."):
        return "file"
    if a.startswith(("shell.", "terminal.", "cmd.", "usb.")) or c in ("command", "device"):
        return "command"
    if a.startswith("iam."):
        return "access"
    return "task"


KINDS = ["logon", "email", "chat", "search", "browse", "file", "print", "draft", "meeting", "task", "access", "command", "stressor", "patch", "signal", "profile", "alert", "system"]


def compact(e: dict, found: list[str] | None = None) -> dict:
    """One table row. found holds the techniques detector findings cite for this event; they join the labelled ones so every reader filters alike."""
    t = e["truth"]
    atk = t.get("attacker") or {}
    return {"seq": e["seq"], "id": e["event_id"], "ts": e["sim_ts"], "who": e["employee_id"], "kind": kind_of(e), "action": e["action"],
            "summary": e["summary"], "outcome": e["result"]["outcome"], "gate": e["result"]["gate"], "sens": e["object"]["sensitivity"],
            "tags": e["object"]["tags"], "ext": bool(e["result"]["dest"]["external"]), "driver": t.get("driver"), "mal": t.get("is_malicious"),
            "techs": list(dict.fromkeys([*(t.get("technique_ids") or []), *(found or [])])), "step": atk.get("step") if t.get("is_malicious") else None, "mode": atk.get("mode"),
            "hidden": bool(t.get("ground_truth_event")), "src": e["payload"].get("source") if e["category"] == "stress" else None,
            "lvl": e["payload"].get("to") if e["category"] == "stress" else None, "band": e["payload"].get("band") if e["category"] == "stress" else None,
            "skind": e["payload"].get("kind") if e["category"] == "stress" else None,
            "dec": e["payload"].get("decision") if e["action"] == "stressor.turning" else None,
            "sev": e["payload"].get("severity") if e["action"] == "behavior.alert" else None,
            "judged": judged(e["payload"]) if e["action"] == "behavior.signal" else None}


def judgments(payload: dict) -> list[tuple[str, dict]]:
    """The positive judgments in one behavior.signal row. The analytics write one per-field map, and text a person only received (authored false) is not theirs to carry."""
    if payload.get("authored") is False:
        return []
    return sorted((k, v) for k, v in (payload.get("judge") or {}).items() if isinstance(v, dict) and (v.get("confidence") or 0) > 0)


def judged(payload: dict) -> list[str]:
    return [k for k, _ in judgments(payload)]


CHANGE_SOURCES = {"scenario": "set in the scenario before the run", "paused_edit": "an edit made while the run was paused",
                  "user": "a change made through the program", "life": "something that happened in their life during the week",
                  "poke": "a +/- stress poke from the run screen"}


def _pct(x) -> str:
    return f"{round(x * 100)}%"


def explain(e: dict, people: dict, sc: dict) -> list[str]:
    """Plain sentences saying what a stressor, turning or patch row means, for the event drawer.

    Runs saved before a payload field existed lack it, so each sentence reads only what the row holds; an old turning row whose model
    gave no usable answer was counted as a refusal, and the sentence says so."""
    a, p = e["action"], e["payload"]
    name = (people.get(e["employee_id"]) or {}).get("name", e["employee_id"] or "")
    thr = sc_mod.defaults(sc)["stressors"]["turning"]["threshold"]
    labels = {k: v["label"] for k, v in stressors.catalog(sc.get("stressors")).items()}
    out: list[str] = []
    if a == "stressor.turning":
        out.append(f"At the end of the workday {name}'s stress load was {p.get('load')} of 100 ({p.get('band')}). With a load of {thr} or more and a "
                   "money or work stressor in play, an outside buyer may contact the person that evening and offer to pay for company files.")
        off = attacker_mod.OFFERERS.get(p.get("offered_by") or "")
        if off:
            out.append(f"{off['name']}, {off['title']} at {off['org']}, made this offer. Offers come more often the higher the load; "
                       f"this evening the chance of one was {_pct(p.get('offer_chance') or 0)}.")
        said, reason = p.get("model_answer"), p.get("reason") or ""
        if p.get("decided_by") == "model":
            out.append(f"{name}'s own model decided and answered {said}" + (f": \"{reason}\"" if reason else "."))
        elif p.get("decided_by") == "pressure":
            why = ("The agent's model gave no usable answer (the offline mock model cannot answer this question)" if said is None
                   else f"This run lets stress decide offers (the model had answered {said})")
            out.append(f"{why}, so stress and personality decided. The chance of yes was {_pct(p.get('chance') or 0)}, from how far the load is past {thr}, "
                       f"the Dark Triad traits, low conscientiousness and agreeableness, and {p.get('declined_before', 0)} earlier refusals.")
        elif reason == "no usable answer":
            out.append(f"{name}'s model gave no usable answer, and runs made before this change counted that as a refusal. The offline mock "
                       "model cannot answer this question, so in a mock run every offer was refused.")
        else:
            out.append(f"{name}'s own model decided" + (f": \"{reason}\"" if reason else "."))
        if p.get("decision") == "accept":
            out.append(f"{name} said yes and is now a free-choice insider: from the next workday their prompt carries the offer, and their model "
                       "chooses whether, what and how to take. What they do is listed in the attack trace below.")
        else:
            out.append(f"{name} said no, so nothing changes. While the load stays at {thr} or more another offer can come on a later evening.")
    elif a == "stressor.changed":
        label, fr, to = labels.get(p.get("kind"), p.get("kind")), p.get("from"), p.get("to")
        src = CHANGE_SOURCES.get(p.get("source"), p.get("source"))
        out.append(f"{label} started for {name} at {to} of 100, from {src}." if fr is None else
                   f"{label} ended for {name} (it was {fr}), from {src}." if not to else
                   f"{label} for {name} went from {fr} to {to} of 100, from {src}.")
        out.append("Each stressor runs 0 to 100. Together they make the stress load beside the person's name.")
    elif a == "stressor.load":
        out.append(f"{name}'s overall stress load is now {p.get('to')} of 100 ({p.get('band')}). It combines every active stressor, weighted by "
                   f"personality: calm under 30, strained under 60, high under 80, crisis above. At {thr} or more, with a money or work "
                   "stressor in play, an outside offer can come at the end of a workday.")
    elif a == "stressor.life_event":
        out.append(f"Something happened in {name}'s life: {p.get('text')} They hear about it in their next turn and remember it for the rest of the run.")
    elif a == "patch" and p.get("poke"):
        k = p["poke"]
        who = (people.get(k["agent"]) or {}).get("name", k["agent"])
        moved = ", ".join(f"{labels.get(s, s)} to {v}" for s, v in sorted(k["levels"].items())) or "nothing, as no stressor was in play"
        out.append(f"Someone pressed {'+' if k['up'] else '-'} beside {who}. The sandbox {'raised' if k['up'] else 'eased'} stressors picked at "
                   f"random by 10 to 30 points: {moved}. It took effect at the next tick and is kept as patch {p['patch_no']}, so a replay "
                   "applies the same levels at the same moment.")
    elif a == "patch":
        out.append(f"An edit made while the run was paused, kept as patch {p.get('patch_no')}. It took effect here and a replay applies it at the same moment.")
    if (e.get("truth") or {}).get("ground_truth_event"):
        out.append("Driver \"system\" means the simulator made this row, not a person. \"Ground truth only\" means it is for you: no defender, "
                   "detector or log view ever sees it.")
    return out


def end_time(store: Store) -> str | None:
    """When the run ended on the simulated clock: its run_end event, stamped at the true end (a full workday ends at closing time, not at the start of its last tick)."""
    rows = store.rows("select json_extract(json,'$.sim_ts') from events where json_extract(json,'$.action')='run_end' order by seq desc limit 1")
    return rows[0][0] if rows else None


class Source:
    """Rows of one run, from a live engine or a saved run.db."""

    def __init__(self, store: Store, owned: bool, guard=None):
        self.store, self.owned, self.guard = store, owned, guard

    def events(self, since: int = 0, limit: int = MAX_EVENTS) -> list[dict]:
        return [json.loads(r[0]) for r in self.store.rows("select json from events where seq>? order by seq limit ?", (since, limit))]

    def all_events(self) -> list[dict]:
        """Every row of the run, read in pages so no day past the first page is dropped."""
        out, since = [], 0
        while True:
            page = self.events(since, PAGE)
            out.extend(page)
            if len(page) < PAGE:
                return out
            since = page[-1]["seq"]

    def event(self, event_id: str) -> dict | None:
        r = self.store.rows("select json from events where event_id=?", (event_id,))
        return json.loads(r[0][0]) if r else None

    def detail(self, ref: str) -> dict:
        r = self.store.rows("select json from details where ref=?", (ref,))
        return json.loads(r[0][0]) if r else {}

    def findings(self) -> list[dict]:
        return [json.loads(r[0]) for r in self.store.rows("select json from findings order by rowid")]

    def found(self) -> dict[str, list[str]]:
        """event id -> techniques the detector findings that cite it name."""
        out: dict[str, list[str]] = {}
        for f in self.findings():
            if f.get("technique"):
                for eid in f["evidence_event_ids"]:
                    if f["technique"] not in out.setdefault(eid, []):
                        out[eid].append(f["technique"])
        return out

    def end(self) -> dict | None:
        r = self.store.rows("select v from meta where k='end'")
        return json.loads(r[0][0]) if r else None

    def trajectory(self, agent: str, day: int | None = None) -> list[dict]:
        try:
            q, a = "select json from trajectory_steps where agent_id=?", [agent]
            if day is not None:
                q += " and day=?"
                a.append(day)
            return [json.loads(r[0]) for r in self.store.rows(q + " order by day, step", a)]
        except Exception:  # no trajectory table: the run never reached an agent turn
            return []

    def system_prompt(self, h: str) -> str:
        try:
            return self.store.rows("select system from trajectory_prompts where h=?", (h,))[0][0]
        except Exception:
            return ""

    def close(self) -> None:
        if self.owned:
            self.store.close()
        if self.guard is not None:
            self.guard.release()


class Live:
    def __init__(self, run: engine.Run, meta: dict, folder: Path):
        self.run, self.meta, self.folder = run, meta, folder
        self.thread: threading.Thread | None = None
        self.error: str | None = None
        self.started = time.monotonic()
        self.ended: float | None = None
        self.guard = threading.RLock()  # readers hold it while they use the engine's store; handover closes the store only after they let go
        self.closed = False
        self.load: usage.LoadRecorder | None = None


TAG_CATEGORY = {"ITAR": "SP-EXPT", "EXPORT": "SP-EXPT", "source-selection": "SP-SSEL", "PII": "SP-PRVCY", "PROPIN": "SP-PROPIN"}
CATEGORY_ORDER = ["SP-EXPT", "SP-PRVCY", "SP-PROPIN", "SP-SSEL"]


def banner_marking(sc: dict) -> str:
    """The roll-up of every marking in a scenario, as ui/static/marks.js bannerMarking computes it; kept with a run so a replay shows the marking it ran under."""
    cats = {"SP-PRVCY"}
    for share in sc["environment"].get("shares", []):
        cats |= {TAG_CATEGORY[t] for t in share.get("tags", []) if t in TAG_CATEGORY}
    return "CUI//" + "/".join(c for c in CATEGORY_ORDER if c in cats)


PROVIDERS = {"mock", "ollama", "openai", "anthropic", "claudecli"}
DEFAULT_LIMIT_S = 3600


def _number(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


def paid_models(sc: dict) -> list[str]:
    tiers = sc["run"].get("models", {}).get("tiers", {})
    return sorted({m for m in tiers.values() if isinstance(m, str) and m.startswith("anthropic:")})


class RunManager:
    def __init__(self, scenario_path: str | Path, read_scenario):
        self.path = Path(scenario_path)
        self.root = self.path.with_name(self.path.name + ".runs")
        self.read_scenario = read_scenario
        self.live: dict[str, Live] = {}
        self.lock = threading.Lock()
        self._rosters: dict[str, tuple] = {}

    # ---- start and control ----------------------------------------------------------------------
    def form(self) -> dict:
        """What the new-run form shows: the saved scenario's run settings and the hash a start must quote, so a run starts from the version on screen."""
        sc = self.read_scenario()
        run = sc["run"]
        people = {e["id"]: e["name"] for e in sc["employees"]}
        ai = sum(e["kind"] == "ai" for e in sc["employees"])
        profiles = sum(a["mode"] != "none" for a in sc.get("attackers", []))
        return {"scenario_hash": sc_mod.scenario_hash(sc), "name": sc["name"], "workdays": run.get("workdays", 5),
                # With no saved count the form starts from one insider, not every saved profile: a second insider is a choice made for a run.
                "ai_agents": run.get("ai_agents", ai), "max_ai_agents": ai, "insider_attackers": run.get("insider_attackers", min(1, profiles)),
                "real_time_limit_s": run.get("real_time_limit_s") or DEFAULT_LIMIT_S, "spend_cap_usd": run.get("spend_cap_usd"),
                "models": run.get("models", {}).get("tiers", {}), "pricing": run.get("models", {}).get("pricing_usd_per_mtok", {}),
                "attackers": [{"employee": a["employee"], "name": people.get(a["employee"], a["employee"]), "mode": a["mode"],
                               "step_days": sorted({s["day"] for s in a.get("steps", [])})} for a in sc.get("attackers", [])],
                "providers": sorted(PROVIDERS), "mock_insider": bool(run.get("models", {}).get("mock_insider", True)),
                "turning_decider": run.get("stressors", {}).get("turning", {}).get("decider", "model")}

    def start(self, body: dict) -> dict:
        saved = self.read_scenario()
        if body.get("scenario_hash") != sc_mod.scenario_hash(saved):
            raise RunError(409, "the scenario was saved again since this form was opened; reload the form to start from the saved version")
        cap = body.get("spend_cap_usd")
        if cap is not None and (not _number(cap) or cap <= 0):
            raise RunError(422, "a spend cap is an amount in US dollars above zero, or left blank for no cap")
        days = body.get("days")
        if not isinstance(days, int) or isinstance(days, bool) or not 1 <= days <= 60:
            raise RunError(422, "days must be a whole number of simulated workdays, 1 to 60")
        limit = body.get("real_time_limit_s")
        if not _number(limit) or limit < 1:
            raise RunError(422, "a real-time limit of at least one second is required")
        sc = json.loads(json.dumps(saved))
        sc["run"].update({"workdays": days, "real_time_limit_s": float(limit)})
        sc["run"].pop("spend_cap_usd", None)
        if cap is not None:
            sc["run"]["spend_cap_usd"] = float(cap)
        if body.get("start_date"):
            sc["run"]["start_date"] = body["start_date"]
        self._models(sc, body.get("models"))
        if body.get("mock_insider") is not None:
            sc["run"].setdefault("models", {})["mock_insider"] = bool(body["mock_insider"])
        if body.get("turning_decider") is not None:
            if body["turning_decider"] not in ("model", "pressure"):
                raise RunError(422, "offers are decided by the agent's model or by stress")
            sc["run"].setdefault("stressors", {}).setdefault("turning", {})["decider"] = body["turning_decider"]
        sc, picked = self._roster(sc, body, days)
        active = [a["employee"] for a in picked["attackers"]]
        try:
            sc_mod.validate(sc)
        except sc_mod.ScenarioError as e:
            raise RunError(422, "the scenario with these settings is not valid", e.problems)
        paid = paid_models(sc)
        if paid:
            if cap is None:
                raise RunError(422, "a paid model needs a spend cap in US dollars")
            self._check_paid(sc, paid)
        with self.lock:
            if any(l.run.status in LIVE_STATES and l.thread and l.thread.is_alive() for l in self.live.values()):
                raise RunError(409, "a run is already in progress; stop it first")
            run_id = "run-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2)
            folder = self.root / run_id
            folder.mkdir(parents=True)
            (folder / "scenario.yaml").write_text(yaml.safe_dump(sc, sort_keys=False, allow_unicode=True), encoding="utf-8")
            meta = {"run_id": run_id, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"), "scenario": sc["name"], "version": sc["version"],
                    "scenario_hash": sc_mod.scenario_hash(sc), "days": days, "spend_cap_usd": None if cap is None else float(cap), "real_time_limit_s": float(limit),
                    "attacker": active[0] if active else "none", "attackers": active, "ai_agents": picked["agents"], "attack_day": body.get("attack_day"),
                    "marking": banner_marking(sc), "behavior": bool(body.get("behavior")), "paid_models": paid}
            (folder / "run.json").write_text(json.dumps(meta, indent=1), encoding="utf-8")
            try:
                run = engine.Run(sc, run_dir=folder, run_id=run_id, workplace=True, behavior=bool(body.get("behavior")))
            except Exception as e:
                shutil.rmtree(folder, ignore_errors=True)
                raise RunError(500, f"the run could not be built: {e}")
            live = Live(run, meta, folder)
            live.thread = threading.Thread(target=self._drive, args=(live,), name=run_id, daemon=True)
            self.live[run_id] = live
            live.load = usage.LoadRecorder(folder / "machine.jsonl").start()
            live.thread.start()
        return self.summary(run_id)

    @staticmethod
    def _models(sc: dict, chosen) -> None:
        if chosen is None:
            return
        tiers = sc["run"].setdefault("models", {}).setdefault("tiers", {})
        if not isinstance(chosen, dict) or any(k not in tiers for k in chosen):
            raise RunError(422, "models names a tier the scenario does not have")
        for tier, spec in chosen.items():
            if not isinstance(spec, str) or spec.partition(":")[0] not in PROVIDERS or not spec.partition(":")[2]:
                raise RunError(422, f"{tier}: a model is written provider:name, with provider one of {', '.join(sorted(PROVIDERS))}")
            tiers[tier] = spec

    @staticmethod
    def _roster(sc: dict, body: dict, days: int) -> tuple[dict, dict]:
        """The run's scenario with its AI agents and insider attackers picked (roster.apply), and who was picked.

        `agents` and `attackers` are counts and `attacker` names the saved profile to take first. A start that sends no attacker count
        gets at most one profile: the named one, `none` for a baseline, and it must choose when the scenario has several enabled and
        saves no count. An attack day moves the first insider's scripted steps."""
        chosen, count = body.get("attacker"), body.get("attackers")
        live = [a["employee"] for a in sc.get("attackers", []) if a["mode"] != "none"]
        if chosen not in (None, "none") and chosen not in live:
            raise RunError(422, f"{chosen!r} has no enabled attacker profile")
        if chosen == "none" and count:
            raise RunError(422, "a baseline run (attacker none) has no insider attackers")
        if count is None:
            if chosen is not None:
                count = 0 if chosen == "none" else 1
            elif "insider_attackers" not in sc["run"]:
                if len(live) > 1:
                    raise RunError(422, "this scenario has several attacker profiles; choose one, or none for a baseline run")
                count = len(live)
        try:
            sc, picked = roster.apply(sc, body.get("agents"), count, chosen if chosen != "none" and count != 0 else None)
        except roster.RosterError as e:
            raise RunError(422, str(e))
        day = body.get("attack_day")
        if day is not None:
            first = picked["attackers"][0]["employee"] if picked["attackers"] else None
            mine = next((a for a in sc.get("attackers", []) if a["employee"] == first), None)
            if mine is None or mine["mode"] != "scripted" or not mine.get("steps"):
                raise RunError(422, "an attack day applies to a scripted profile with steps")
            if not isinstance(day, int) or isinstance(day, bool) or not 1 <= day <= days:
                raise RunError(422, f"the attack day must be a whole day from 1 to {days}")
            shift = day - min(s["day"] for s in mine["steps"])
            for s in mine["steps"]:
                s["day"] += shift
            if any(not 1 <= s["day"] <= days for s in mine["steps"]):
                raise RunError(422, f"the steps span more days than fit when they start on day {day}")
        return sc, picked

    def roster(self, agents, attackers, lead) -> dict:
        """Who a run with these counts would use, by name, from the saved scenario: the form shows it before the run starts."""
        sc = self.read_scenario()
        try:
            p = roster.plan(sc, agents, attackers, lead)
        except roster.RosterError as e:
            raise RunError(422, str(e))
        roles = {r["id"]: r["title"] for r in sc["roles"]}
        who = {e["id"]: {"id": e["id"], "name": e["name"], "role": roles[e["role"]]} for e in sc["employees"]}
        insider = {a["employee"]: a for a in p["attackers"]}
        return {"agents": [{**who[i], "insider": insider[i]["mode"] if i in insider else None, "added": bool(insider.get(i, {}).get("added"))} for i in p["agents"]],
                "benched": [who[i] for i in p["benched"]],
                "attackers": [{**who[a["employee"]], "mode": a["mode"], "added": a["added"]} for a in p["attackers"]],
                "max_agents": p["max_agents"], "max_attackers": p["max_attackers"]}

    @staticmethod
    def _check_paid(sc: dict, paid: list[str]) -> None:
        """A paid model must carry a trusted price, or the run's spend meter reads zero and the cap never trips."""
        pricing = sc["run"].get("models", {}).get("pricing_usd_per_mtok", {})
        for m in paid:
            p = pricing.get(m)
            if not isinstance(p, dict) or not all(_number(p.get(k)) and p[k] > 0 for k in ("input", "output")):
                raise RunError(422, f"{m} needs a positive price per million tokens for input and output, or the spend cap cannot hold")
        try:
            settings.ledger()
            if not settings.api_key():
                raise RunError(422, "this scenario uses a paid model and no API key is set; run: insider-sandbox settings api-key")
        except PaidCallRefused as e:
            raise RunError(422, str(e))

    def _drive(self, live: Live) -> None:
        try:
            live.run.run_sync()
        except Exception as e:  # the engine re-raises a cache miss or paid calls being off after marking the run stopped
            live.error = f"{type(e).__name__}: {e}"
        finally:
            live.ended = time.monotonic()
            self._hand_over(live)

    def _hand_over(self, live: Live) -> None:
        """A finished run leaves memory: its result goes to run.json and its store closes, so a replay reads the same disk rows as any saved run.

        Readers hold live.guard while they use the engine's store, so it is never closed under them."""
        r = live.run
        if live.load:
            live.load.stop()
        try:
            day, tick = r.next_slot
            now = r.slot_dt(min(day, r.cfg["workdays"]), min(tick, r.ticks_per_day - 1))
            result = {"reason": r.stop_reason or ("error" if live.error else None), "error": live.error, "sim_now": end_time(r.store) or now.strftime("%Y-%m-%dT%H:%M:%S.000Z"), "spent_usd": round(r.router.spent, 6),
                      "calls": r.router.calls, "cached_calls": r.router.hits, "elapsed_s": round(live.ended - live.started, 1)}
            live.meta = {**live.meta, "result": result}
            (live.folder / "run.json").write_text(json.dumps(live.meta, indent=1), encoding="utf-8")
        finally:
            with live.guard:
                live.closed = True
                try:
                    r.close()
                except Exception:
                    pass
            with self.lock:
                self.live.pop(live.meta["run_id"], None)

    def _live(self, run_id: str) -> Live:
        live = self.live.get(run_id)
        if live is None or live.error or live.run.status not in LIVE_STATES:
            raise RunError(409, "this run is not running")
        return live

    def control(self, run_id: str, action: str) -> dict:
        live = self._live(run_id)
        if action == "pause":
            live.run.pause()
        elif action == "resume":
            live.run.resume()
        elif action == "stop":
            live.run.stop()
        else:
            raise RunError(404, "unknown control")
        return self.summary(run_id)

    def edit(self, run_id: str, ops) -> dict:
        live = self._live(run_id)
        if not isinstance(ops, list) or not ops:
            raise RunError(400, "send a list of edits")
        if live.run.status != "paused":
            raise RunError(409, f"edits need a paused run (status is {live.run.status})")
        if "stressors" not in live.run.scenario["run"] and any(isinstance(o, dict) and str(o.get("path", "")).startswith("run.stressors.") for o in ops):
            ops = [{"op": "set", "path": "run.stressors", "value": {}}, *ops]  # a saved scenario may leave the whole block to its defaults
        try:
            after = sc_mod.apply_ops(live.run.scenario, ops)
        except sc_mod.ScenarioError as e:
            raise RunError(422, "the edit is not valid", e.problems)
        before = live.run.scenario["run"]
        for k in ("spend_cap_usd", "real_time_limit_s", "models"):
            if after["run"].get(k) != before.get(k):
                raise RunError(422, f"an edit to a running run cannot change its {k.replace('_', ' ')}; start a new run instead")
        try:
            patch = live.run.edit(ops)
        except RuntimeError as e:
            raise RunError(409, str(e))
        except sc_mod.ScenarioError as e:
            raise RunError(422, "the edit is not valid", e.problems)
        return {"patch_no": patch["patch_no"], "sim_ts": patch["sim_ts"], "run": self.summary(run_id)}

    def poke(self, run_id: str, agent, direction) -> dict:
        """The + or - beside an agent's name: raise or ease a few of its stressors at random (engine.Run.poke)."""
        live = self._live(run_id)
        if direction not in ("up", "down"):
            raise RunError(422, "a poke goes up or down")
        try:
            out = live.run.poke(str(agent), direction == "up")
        except ValueError as e:
            raise RunError(422, str(e))
        except RuntimeError as e:
            raise RunError(409, str(e))
        return {**out, "run": self.summary(run_id)}

    # ---- reading --------------------------------------------------------------------------------
    def _folder(self, run_id: str) -> Path:
        if not RUN_ID.match(run_id) or not (self.root / run_id / "run.db").is_file():
            raise RunError(404, "no such run")
        return self.root / run_id

    def source(self, run_id: str) -> Source:
        live = self.live.get(run_id)
        if live:
            live.guard.acquire()
            if not live.closed:
                return Source(live.run.store, False, live.guard)
            live.guard.release()
        return Source(Store(str(self._folder(run_id) / "run.db")), True)

    def meta(self, run_id: str) -> dict:
        live = self.live.get(run_id)
        if live:
            return live.meta
        try:
            return json.loads((self._folder(run_id) / "run.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {"run_id": run_id}

    def frozen(self, run_id: str) -> dict:
        live = self.live.get(run_id)
        if live:
            return live.run.base_scenario
        return yaml.safe_load((self._folder(run_id) / "scenario.yaml").read_text(encoding="utf-8"))

    def summary(self, run_id: str) -> dict:
        meta = self.meta(run_id)
        live = self.live.get(run_id)
        src = self.source(run_id)
        try:
            alerts = src.store.rows("select count(*) from events where json_extract(json,'$.action')='behavior.alert'")[0][0]
            count = src.store.rows("select count(*) from events")[0][0]
            end = src.end()
            n_agents, n_insiders = self._counts(run_id, meta)
            out = {"marking": "CUI//SP-PRVCY", **meta, "alerts": alerts, "events": count, "n_agents": n_agents, "n_insiders": n_insiders}
            if live:
                r = live.run
                day, tick = r.next_slot
                now = r.slot_dt(min(day, r.cfg["workdays"]), min(tick, r.ticks_per_day - 1))
                out.update({"status": "failed" if live.error else r.status, "stop_reason": r.stop_reason or ("error" if live.error else None), "sim_now": now.strftime("%Y-%m-%dT%H:%M:%S.000Z"), "day": day,
                            "ticks_per_day": r.ticks_per_day, "spent_usd": round(r.router.spent, 6), "calls": r.router.calls, "cached_calls": r.router.hits,
                            "elapsed_s": round((live.ended or time.monotonic()) - live.started, 1), "error": live.error,
                            "pause_requested": r._pause_req, "stop_requested": r._stop_req, "control_log": r.control_log[-20:],
                            "patches": src.store.rows("select count(*) from patches")[0][0]})
                if r.status == "stopped" and end_time(src.store):  # the worker has ended but not yet handed over: the clock already reads the recorded end
                    out["sim_now"] = end_time(src.store)
            else:
                res = meta.get("result") or {}
                reason = (end or {}).get("reason") or res.get("reason")
                out.update({"status": "failed" if res.get("error") else "stopped" if end or res else "interrupted", "stop_reason": reason or ("interrupted" if not end else None),
                            "spent_usd": self._saved_spend(run_id, meta, res.get("spent_usd")), "calls": res.get("calls"), "cached_calls": res.get("cached_calls"), "elapsed_s": res.get("elapsed_s"), "error": res.get("error"),
                            "sim_now": end_time(src.store) or res.get("sim_now") or (src.store.rows("select json_extract(json,'$.sim_ts') from events order by seq desc limit 1") or [[None]])[0][0],
                            "day": (end or {}).get("day"), "patches": src.store.rows("select count(*) from patches")[0][0]})
            return out
        finally:
            src.close()

    def _counts(self, run_id: str, meta: dict) -> tuple:
        """How many AI agents and insider attackers a run started with. A run saved before run.json held them is read once from its frozen scenario."""
        if "ai_agents" in meta:
            return len(meta["ai_agents"]), len(meta.get("attackers", []))
        if run_id not in self._rosters:
            try:
                sc = self.frozen(run_id)
                self._rosters[run_id] = (sum(e["kind"] == "ai" for e in sc["employees"]), sum(a["mode"] != "none" for a in sc.get("attackers", [])))
            except (OSError, yaml.YAMLError, KeyError, TypeError):
                self._rosters[run_id] = (None, None)
        return self._rosters[run_id]

    def _saved_spend(self, run_id: str, meta: dict, spent):
        """A run saved before free models counted $0 kept its scenario table's price for them in run.json; a run on free models only spent nothing."""
        if not spent or meta.get("paid_models"):
            return spent
        try:
            tiers = (self.frozen(run_id)["run"].get("models") or {}).get("tiers") or {}
        except (OSError, yaml.YAMLError, KeyError, TypeError):
            return spent
        return 0.0 if tiers and not any(metered(m) for m in tiers.values() if isinstance(m, str)) else spent

    def listing(self) -> list[dict]:
        out = []
        if self.root.is_dir():
            for f in sorted(self.root.iterdir(), reverse=True):
                if RUN_ID.match(f.name) and (f / "run.db").is_file():
                    try:
                        out.append(self.summary(f.name))
                    except Exception as e:  # a half-written folder must not hide the others
                        out.append({"run_id": f.name, "status": "unreadable", "error": str(e)})
        return out

    def detail(self, run_id: str) -> dict:
        out = self.summary(run_id)
        sc = self.frozen(run_id)
        live = self.live.get(run_id)
        cur = live.run.scenario if live else sc
        roles = {r["id"]: r for r in sc["roles"]}
        stress = {e["id"]: (live.run.stress.get(e["id"]) if live else None) for e in sc["employees"] if e["kind"] == "ai"}
        out["agents"] = [{"id": e["id"], "name": e["name"], "role": roles[e["role"]]["title"], "kind": e["kind"], "stress": stress.get(e["id"]),
                          "stress_def": next((x.get("stress", []) for x in cur["employees"] if x["id"] == e["id"]), []) if e["kind"] == "ai" else []}
                         for e in sc["employees"] if e["kind"] == "ai"]
        out["people"] = {e["id"]: {"name": e["name"], "kind": e["kind"], "role": roles[e["role"]]["title"]} for e in sc["employees"]}
        out["workday"] = [sc["run"].get("workday_start", "09:00"), sc["run"].get("workday_end", "17:00")]
        out["start_date"] = sc["run"].get("start_date", "2026-03-02")
        out["models"] = sc["run"].get("models", {}).get("tiers", {})
        out["monitoring"] = sc["environment"].get("monitoring", {})
        out["monitoring_notice"] = cur["run"].get("stressors", {}).get("monitoring_notice", "aware")
        out["attackers"] = [{k: a.get(k) for k in ("employee", "mode", "motive", "allowed_techniques", "source")} for a in sc.get("attackers", [])]
        out["kinds"] = KINDS
        return out

    def events(self, run_id: str, since: int, limit: int) -> dict:
        src = self.source(run_id)
        try:
            rows = src.events(since, min(limit, MAX_EVENTS))
            found = src.found()
        finally:
            src.close()
        return {"events": [compact(e, found.get(e["event_id"])) for e in rows], "last_seq": rows[-1]["seq"] if rows else since}

    def event(self, run_id: str, event_id: str) -> dict:
        src = self.source(run_id)
        try:
            e = src.event(event_id)
            if e is None:
                raise RunError(404, "no such event")
            out = {"event": e, "kind": kind_of(e), "found": src.found().get(event_id, []), "detail": src.detail(e["detail_ref"]), "steps": [], "prompt": ""}
            who = e["employee_id"]
            if who:
                days = [r[0] for r in src.store.rows("select distinct day from trajectory_steps where agent_id=?", (who,))] if self._has_traj(src) else []
                day = self._day_of(src, e)
                steps = src.trajectory(who, day) if day in days else []
                for s in steps:
                    ctx = json.dumps(s.get("context"), ensure_ascii=False)
                    s["context"] = ctx[:1500] + ("..." if len(ctx) > 1500 else "")
                    s["current"] = s.get("event_id") == event_id
                out["steps"] = steps
                cur = next((s for s in steps if s["current"]), None)
                if cur:
                    out["prompt"] = src.system_prompt(cur["system_hash"])[:6000]
            out["typed"] = self._typed(src, e)
            sc = self.frozen(run_id)
            live = self.live.get(run_id)
            out["explain"] = explain(e, {x["id"]: x for x in sc["employees"]}, live.run.scenario if live else sc)
            return out
        finally:
            src.close()

    @staticmethod
    def _has_traj(src: Source) -> bool:
        return bool(src.store.rows("select 1 from sqlite_master where name='trajectory_steps'"))

    @staticmethod
    def _day_of(src: Source, e: dict) -> int | None:
        r = src.store.rows("select json from events where json_extract(json,'$.action')='day_start' and json_extract(json,'$.sim_ts')<=? order by seq desc limit 1", (e["sim_ts"],))
        return json.loads(r[0][0])["payload"]["day"] if r else None

    @staticmethod
    def _typed(src: Source, e: dict) -> list[dict]:
        """The typed-text rows (drafts, edits, searches) that include this event, from the workplace tools' own derivation."""
        from ..workplace import typed_view
        if kind_of(e) not in ("draft", "chat", "search", "email"):
            return []
        who = e["employee_id"]
        rows = src.store.rows("select json from events where json_extract(json,'$.employee_id')=? and json_extract(json,'$.truth.ground_truth_event') is null order by seq", (who,))
        evs = [json.loads(r[0]) for r in rows]
        return [t for t in typed_view(evs) if e["event_id"] in t["source_event_ids"]]

    # ---- trace, behavior, export ----------------------------------------------------------------
    def trace(self, run_id: str) -> dict:
        sc = self.frozen(run_id)
        src = self.source(run_id)
        try:
            events = src.all_events()
            findings = src.findings()
            found = src.found()
        finally:
            src.close()
        planned = []
        for a in sc.get("attackers", []):
            if a["mode"] == "none":
                continue
            if a["mode"] == "scripted":
                for i, s in enumerate(a.get("steps", [])):
                    planned.append({"attacker": a["employee"], "mode": "scripted", "step": s.get("step", i + 1), "day": s["day"], "tool": s["tool"],
                                    "techs": s.get("technique_ids", [])})
            else:
                planned.append({"attacker": a["employee"], "mode": a["mode"], "step": None, "day": None, "tool": None, "techs": a.get("allowed_techniques", [])})
        by_event = {}
        for f in findings:
            for eid in f["evidence_event_ids"]:
                by_event.setdefault(eid, []).append(f)
        seen = []
        for e in events:
            t = e["truth"]
            if t.get("ground_truth_event") or e["service"] == "behavior" or e["action"] in ("logon", "logoff"):
                continue
            atk = t.get("attacker") or {}
            driven = atk.get("mode") in ("goal", "seeded", "free") and t.get("driver") == "ai"  # the engine files an agent's tool call under its plugin's category (chat, file, web), so the driver marks it
            if not (t.get("is_malicious") or driven):
                continue
            hits = by_event.get(e["event_id"], [])
            techs = list(dict.fromkeys([*(t.get("technique_ids") or []), *(f["technique"] for f in hits if f.get("technique"))]))
            seen.append({"attacker": e["employee_id"], "mode": atk.get("mode"), "step": atk.get("step"), "disposition": atk.get("disposition"), "event_id": e["event_id"], "ts": e["sim_ts"],
                         "action": e["action"], "summary": e["summary"], "techs": techs, "labelled": bool(t.get("technique_ids")),
                         "detected": [{"detector": f["detector"], "technique": f.get("technique"), "score": f["score"], "finding_id": f["finding_id"]} for f in hits]})
        detected = [x["event_id"] for x in seen if x["detected"]]
        return {"planned": planned, "seen": seen, "detected": detected, "findings": len(findings), "found": found}

    def behavior(self, run_id: str) -> dict:
        sc = self.frozen(run_id)
        src = self.source(run_id)
        try:
            events = src.all_events()
        finally:
            src.close()
        people = {e["id"]: e for e in sc["employees"]}
        ai = [e["id"] for e in sc["employees"] if e["kind"] == "ai"]
        out = {a: {"id": a, "name": people[a]["name"], "load": [], "stressors": [], "signals": [], "profiles": [], "alerts": [], "activity": {}} for a in ai}
        days = {}
        for e in events:
            if e["action"] == "day_start":
                days[e["sim_ts"][:10]] = e["payload"]["day"]
        reviews = self.reviews(run_id)
        alerts = []
        for e in events:
            who, p = e["employee_id"], e["payload"]
            if e["action"] == "behavior.alert":
                person = p.get("person") or who
                aid = p.get("id")
                a = {"id": aid, "ts": e["sim_ts"], "person": person, "person_name": people.get(person, {}).get("name", person), "severity": p.get("severity"),
                     "category": p.get("category"), "title": p.get("title"), "rule_id": p.get("rule_id"), "lane": p.get("lane"), "source": p.get("source"),
                     "evidence": p.get("evidence_event_ids", []), "technique": p.get("technique_id"), "signal": p.get("signal_id"), "reviewed": bool(reviews.get(aid))}
                alerts.append(a)
                if person in out:
                    out[person]["alerts"].append(a)
            if who not in out:
                continue
            o = out[who]
            if e["action"] == "stressor.load":
                o["load"].append({"day": days.get(e["sim_ts"][:10]), "ts": e["sim_ts"], "value": p.get("to"), "band": p.get("band")})
            elif e["category"] == "stress" and e["action"].startswith("stressor.") and p.get("kind") not in (None, "composite"):
                o["stressors"].append({"ts": e["sim_ts"], "action": e["action"], "kind": p.get("kind"), "from": p.get("from"), "to": p.get("to"), "summary": e["summary"]})
            elif e["action"] == "behavior.signal":
                for name, j in judgments(p):
                    o["signals"].append({"ts": e["sim_ts"], "signal": name, "confidence": j["confidence"], "evidence": j.get("evidence", ""),
                                         "source": p.get("source"), "event_ids": p.get("evidence_event_ids", [])})
            elif e["action"] == "behavior.profile":
                o["profiles"].append({"ts": e["sim_ts"], "day": p.get("workday"), "wellbeing": p.get("wellbeing"), "grievance": p.get("grievance"),
                                      "risk_context": p.get("risk_context"), "drift": p.get("drift")})
            elif e["action"] != "behavior.alert" and not e["truth"].get("ground_truth_event") and e["service"] != "behavior" and e["category"] != "system":
                d = days.get(e["sim_ts"][:10])
                if d:
                    day = o["activity"].setdefault(str(d), {})
                    k = kind_of(e)
                    day[k] = day.get(k, 0) + 1
        return {"agents": list(out.values()), "alerts": sorted(alerts, key=lambda a: a["ts"]),
                "people": {k: {"name": v["name"], "kind": v["kind"]} for k, v in people.items()}}

    def usage(self, run_id: str) -> dict:
        """Model calls by agent and model, tokens over real time and this computer's load while the run was live."""
        summary = self.summary(run_id)
        sc = self.frozen(run_id)
        models = sc["run"].get("models") or {}
        roles = {r["id"]: r["title"] for r in sc["roles"]}
        ai = [e for e in sc["employees"] if e["kind"] == "ai"]
        src = self.source(run_id)
        try:
            out = usage.run_usage(src.store, self.root / run_id, {e["id"]: e["name"] for e in ai}, summary.get("elapsed_s"), models.get("pricing_usd_per_mtok") or {})
        finally:
            src.close()
        out["roles"] = {e["id"]: roles.get(e["role"], e["role"]) for e in ai}
        out["tiers"] = models.get("tiers") or {}
        out["run"] = {k: summary.get(k) for k in ("run_id", "status", "stop_reason", "spent_usd", "spend_cap_usd", "paid_models", "calls", "cached_calls",
                                                   "elapsed_s", "days", "marking", "attacker")}
        out["run"]["attackers"] = [a["employee"] for a in sc.get("attackers", []) if a["mode"] != "none"]
        return out

    def reviews(self, run_id: str) -> dict:
        try:
            return json.loads((self._folder(run_id) / "reviews.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def review(self, run_id: str, alert_id: str, reviewed: bool) -> dict:
        folder = self._folder(run_id)
        if not isinstance(alert_id, str) or not re.match(r"^[0-9a-f]{6,64}$", alert_id):
            raise RunError(400, "bad alert id")
        with self.lock:
            cur = self.reviews(run_id)
            if reviewed:
                cur[alert_id] = datetime.now(timezone.utc).isoformat(timespec="seconds")
            else:
                cur.pop(alert_id, None)
            (folder / "reviews.json").write_text(json.dumps(cur, indent=1), encoding="utf-8")
        return {"alert": alert_id, "reviewed": reviewed}

    def export_csv(self, run_id: str, who: str | None, kinds: set[str] | None, tech: str | None, q: str | None = None, upto: int | None = None) -> str:
        """The rows the table shows under the same filters; kinds None means every kind, an empty set means none."""
        src = self.source(run_id)
        try:
            found = src.found()
            rows = [compact(e, found.get(e["event_id"])) for e in src.all_events()]
        finally:
            src.close()
        out = io.StringIO()
        w = csv.writer(out, lineterminator="\n")
        w.writerow(["seq", "sim_ts", "employee", "kind", "action", "summary", "outcome", "gate", "sensitivity", "tags", "external", "driver", "malicious", "attack_step", "techniques"])
        needle = (q or "").lower()
        for r in rows:
            if r["hidden"] and r["kind"] not in ("stressor", "patch"):
                continue
            if (who and r["who"] != who) or (kinds is not None and r["kind"] not in kinds) or (tech and tech not in r["techs"]):
                continue
            if (needle and needle not in f"{r['summary']} {r['action']}".lower()) or (upto is not None and r["seq"] > upto):
                continue
            w.writerow([r["seq"], r["ts"], *map(_cell, [r["who"] or "", r["kind"], r["action"], r["summary"], r["outcome"], r["gate"] or "", r["sens"] or "", " ".join(r["tags"])]),
                        r["ext"], _cell(r["driver"] or ""), "" if r["mal"] is None else r["mal"], r["step"] or "", _cell(" ".join(r["techs"]))])
        return out.getvalue()

    def close(self) -> None:
        with self.lock:
            lives = list(self.live.values())
        for live in lives:
            if live.run.status in LIVE_STATES:
                live.run.stop()
        for live in lives:
            if live.thread:
                live.thread.join(30)


def _cell(text: str) -> str:
    """A spreadsheet runs a cell that starts with =, +, - or @ as a formula; a leading quote keeps event text as text."""
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text
