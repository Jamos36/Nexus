"""Runs for the local browser app: start a run from a frozen copy of the scenario, control it, and read its saved events.

One run is one folder `<scenario file>.runs/<run id>/` holding `run.db` (the engine's own store), `scenario.yaml` (the frozen copy), `run.json`
(the settings it started with and how it ended) and `reviews.json` (alerts a person marked reviewed). A live run is an `engine.Run` in this process;
a finished one is read from its `run.db`, so the live view and the replay draw from the same rows.

The operator view shows ground truth (who is the attacker, which step, the hidden stress). It is for the person running the simulation, never a defender feed.
"""
from __future__ import annotations

import csv
import io
import json
import re
import secrets
import shutil
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import yaml

from .. import engine, settings
from .. import scenario as sc_mod
from ..bus import Store
from ..spend import PaidCallRefused

LIVE_STATES = ("created", "running", "paused")
RUN_ID = re.compile(r"^run-[0-9a-z-]{6,40}$")
MAX_EVENTS = 20000


class RunError(Exception):
    def __init__(self, status: int, message: str, problems: list[str] | None = None):
        super().__init__(message)
        self.status, self.problems = status, problems or []


def kind_of(e: dict) -> str:
    """The row's kind in the run view. Drafts, searches and prints are their own kinds so a day's typing and printing can be filtered."""
    a, c, s = e["action"], e["category"], e["service"]
    if s == "behavior":
        return "alert" if a == "behavior.alert" else "signal"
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


KINDS = ["logon", "email", "chat", "search", "browse", "file", "print", "draft", "meeting", "task", "access", "command", "stressor", "patch", "signal", "alert", "system"]


def compact(e: dict) -> dict:
    t = e["truth"]
    atk = t.get("attacker") or {}
    return {"seq": e["seq"], "id": e["event_id"], "ts": e["sim_ts"], "who": e["employee_id"], "kind": kind_of(e), "action": e["action"],
            "summary": e["summary"], "outcome": e["result"]["outcome"], "gate": e["result"]["gate"], "sens": e["object"]["sensitivity"],
            "tags": e["object"]["tags"], "ext": bool(e["result"]["dest"]["external"]), "driver": t.get("driver"), "mal": t.get("is_malicious"),
            "techs": t.get("technique_ids") or [], "step": atk.get("step") if t.get("is_malicious") else None, "mode": atk.get("mode"),
            "hidden": bool(t.get("ground_truth_event")), "src": e["payload"].get("source") if e["category"] == "stress" else None,
            "lvl": e["payload"].get("to") if e["category"] == "stress" else None, "band": e["payload"].get("band") if e["category"] == "stress" else None,
            "skind": e["payload"].get("kind") if e["category"] == "stress" else None,
            "sev": e["payload"].get("severity") if e["action"] == "behavior.alert" else None}


class Source:
    """Rows of one run, from a live engine or a saved run.db."""

    def __init__(self, store: Store, owned: bool):
        self.store, self.owned = store, owned

    def events(self, since: int = 0, limit: int = MAX_EVENTS) -> list[dict]:
        return [json.loads(r[0]) for r in self.store.rows("select json from events where seq>? order by seq limit ?", (since, limit))]

    def event(self, event_id: str) -> dict | None:
        r = self.store.rows("select json from events where event_id=?", (event_id,))
        return json.loads(r[0][0]) if r else None

    def detail(self, ref: str) -> dict:
        r = self.store.rows("select json from details where ref=?", (ref,))
        return json.loads(r[0][0]) if r else {}

    def findings(self) -> list[dict]:
        return [json.loads(r[0]) for r in self.store.rows("select json from findings order by rowid")]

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


class Live:
    def __init__(self, run: engine.Run, meta: dict, folder: Path):
        self.run, self.meta, self.folder = run, meta, folder
        self.thread: threading.Thread | None = None
        self.error: str | None = None
        self.started = time.monotonic()
        self.ended: float | None = None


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

    # ---- start and control ----------------------------------------------------------------------
    def start(self, body: dict) -> dict:
        cap = body.get("spend_cap_usd")
        if not isinstance(cap, (int, float)) or isinstance(cap, bool) or cap <= 0:
            raise RunError(422, "a spend cap in US dollars, above zero, is required")
        days = body.get("days")
        if not isinstance(days, int) or isinstance(days, bool) or not 1 <= days <= 60:
            raise RunError(422, "days must be a whole number of simulated workdays, 1 to 60")
        limit = body.get("real_time_limit_s")
        if limit is not None and (not isinstance(limit, (int, float)) or isinstance(limit, bool) or limit < 1):
            raise RunError(422, "the real-time limit must be at least one second, or left empty")
        sc = json.loads(json.dumps(self.read_scenario()))
        sc["run"].update({"workdays": days, "spend_cap_usd": float(cap)})
        if limit is None:
            sc["run"].pop("real_time_limit_s", None)
        else:
            sc["run"]["real_time_limit_s"] = float(limit)
        if body.get("start_date"):
            sc["run"]["start_date"] = body["start_date"]
        active = body.get("attacker")
        if active:
            ids = {a["employee"] for a in sc.get("attackers", [])}
            if active != "none" and active not in ids:
                raise RunError(422, f"{active!r} has no attacker profile")
            for a in sc.get("attackers", []):
                if active == "none" or a["employee"] != active:
                    a["mode"] = "none"
        try:
            sc_mod.validate(sc)
        except sc_mod.ScenarioError as e:
            raise RunError(422, "the scenario with these settings is not valid", e.problems)
        paid = paid_models(sc)
        if paid:
            try:
                settings.ledger()
                if not settings.api_key():
                    raise RunError(422, "this scenario uses a paid model and no API key is set; run: insider-sandbox settings api-key")
            except PaidCallRefused as e:
                raise RunError(422, str(e))
        with self.lock:
            if any(l.run.status in LIVE_STATES and l.thread and l.thread.is_alive() for l in self.live.values()):
                raise RunError(409, "a run is already in progress; stop it first")
            run_id = "run-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2)
            folder = self.root / run_id
            folder.mkdir(parents=True)
            (folder / "scenario.yaml").write_text(yaml.safe_dump(sc, sort_keys=False, allow_unicode=True), encoding="utf-8")
            meta = {"run_id": run_id, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"), "scenario": sc["name"], "version": sc["version"],
                    "scenario_hash": sc_mod.scenario_hash(sc), "days": days, "spend_cap_usd": float(cap), "real_time_limit_s": limit,
                    "attacker": active or "as saved", "behavior": bool(body.get("behavior")), "paid_models": paid}
            (folder / "run.json").write_text(json.dumps(meta, indent=1), encoding="utf-8")
            try:
                run = engine.Run(sc, run_dir=folder, run_id=run_id, workplace=True, behavior=bool(body.get("behavior")))
            except Exception as e:
                shutil.rmtree(folder, ignore_errors=True)
                raise RunError(500, f"the run could not be built: {e}")
            live = Live(run, meta, folder)
            live.thread = threading.Thread(target=self._drive, args=(live,), name=run_id, daemon=True)
            self.live[run_id] = live
            live.thread.start()
        return self.summary(run_id)

    def _drive(self, live: Live) -> None:
        try:
            live.run.run_sync()
        except Exception as e:  # the engine re-raises a cache miss or paid calls being off after marking the run stopped
            live.error = f"{type(e).__name__}: {e}"
        finally:
            live.ended = time.monotonic()
            self._write_result(live)

    def _write_result(self, live: Live) -> None:
        r = live.run
        meta = {**live.meta, "result": {"reason": r.stop_reason, "error": live.error, "spent_usd": round(r.router.spent, 6), "calls": r.router.calls,
                                         "elapsed_s": round((live.ended or time.monotonic()) - live.started, 1)}}
        live.meta = meta
        (live.folder / "run.json").write_text(json.dumps(meta, indent=1), encoding="utf-8")

    def _live(self, run_id: str) -> Live:
        live = self.live.get(run_id)
        if live is None or live.run.status not in LIVE_STATES:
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
        try:
            patch = live.run.edit(ops)
        except RuntimeError as e:
            raise RunError(409, str(e))
        except sc_mod.ScenarioError as e:
            raise RunError(422, "the edit is not valid", e.problems)
        return {"patch_no": patch["patch_no"], "sim_ts": patch["sim_ts"], "run": self.summary(run_id)}

    # ---- reading --------------------------------------------------------------------------------
    def _folder(self, run_id: str) -> Path:
        if not RUN_ID.match(run_id) or not (self.root / run_id / "run.db").is_file():
            raise RunError(404, "no such run")
        return self.root / run_id

    def source(self, run_id: str) -> Source:
        live = self.live.get(run_id)
        if live:
            return Source(live.run.store, False)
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
            out = {**meta, "alerts": alerts, "events": count}
            if live:
                r = live.run
                day, tick = r.next_slot
                now = r.slot_dt(min(day, r.cfg["workdays"]), min(tick, r.ticks_per_day - 1))
                out.update({"status": r.status, "stop_reason": r.stop_reason, "sim_now": now.strftime("%Y-%m-%dT%H:%M:%S.000Z"), "day": day,
                            "ticks_per_day": r.ticks_per_day, "spent_usd": round(r.router.spent, 6), "calls": r.router.calls, "cached_calls": r.router.hits,
                            "elapsed_s": round((live.ended or time.monotonic()) - live.started, 1), "error": live.error,
                            "pause_requested": r._pause_req, "stop_requested": r._stop_req, "control_log": r.control_log[-20:], "patches": len(r.patches())})
            else:
                res = meta.get("result") or {}
                reason = (end or {}).get("reason") or res.get("reason")
                out.update({"status": "stopped" if end or res else "interrupted", "stop_reason": reason or ("interrupted" if not end else None),
                            "spent_usd": res.get("spent_usd"), "calls": res.get("calls"), "elapsed_s": res.get("elapsed_s"), "error": res.get("error"),
                            "day": (end or {}).get("day"), "patches": src.store.rows("select count(*) from patches")[0][0]})
            return out
        finally:
            src.close()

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
        out["attackers"] = [{k: a.get(k) for k in ("employee", "mode", "motive", "allowed_techniques")} for a in sc.get("attackers", [])]
        out["kinds"] = KINDS
        return out

    def events(self, run_id: str, since: int, limit: int) -> dict:
        src = self.source(run_id)
        try:
            rows = src.events(since, min(limit, MAX_EVENTS))
        finally:
            src.close()
        return {"events": [compact(e) for e in rows], "last_seq": rows[-1]["seq"] if rows else since}

    def event(self, run_id: str, event_id: str) -> dict:
        src = self.source(run_id)
        try:
            e = src.event(event_id)
            if e is None:
                raise RunError(404, "no such event")
            out = {"event": e, "kind": kind_of(e), "detail": src.detail(e["detail_ref"]), "steps": [], "prompt": ""}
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
            events = src.events()
            findings = src.findings()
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
        seen = []
        for e in events:
            t = e["truth"]
            if t.get("ground_truth_event") or e["service"] == "behavior":
                continue
            atk = t.get("attacker") or {}
            if t.get("is_malicious") or (t.get("technique_ids") and atk.get("mode") in ("goal", "seeded", "scripted")):
                seen.append({"attacker": e["employee_id"], "step": atk.get("step"), "event_id": e["event_id"], "ts": e["sim_ts"], "action": e["action"],
                             "summary": e["summary"], "techs": t.get("technique_ids") or []})
        by_event = {}
        for f in findings:
            for eid in f["evidence_event_ids"]:
                by_event.setdefault(eid, []).append(f)
        detected = []
        for s in seen:
            hits = by_event.get(s["event_id"], [])
            s["detected"] = [{"detector": f["detector"], "technique": f.get("technique"), "score": f["score"], "finding_id": f["finding_id"]} for f in hits]
            if hits:
                detected.append(s["event_id"])
        return {"planned": planned, "seen": seen, "detected": detected, "findings": len(findings)}

    def behavior(self, run_id: str) -> dict:
        sc = self.frozen(run_id)
        src = self.source(run_id)
        try:
            events = src.events()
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
        for e in events:
            who = e["employee_id"]
            if who not in out:
                continue
            o, p = out[who], e["payload"]
            if e["action"] == "stressor.load":
                o["load"].append({"day": days.get(e["sim_ts"][:10]), "ts": e["sim_ts"], "value": p.get("to"), "band": p.get("band")})
            elif e["category"] == "stress" and e["action"].startswith("stressor.") and p.get("kind") not in (None, "composite"):
                o["stressors"].append({"ts": e["sim_ts"], "action": e["action"], "kind": p.get("kind"), "from": p.get("from"), "to": p.get("to"), "summary": e["summary"]})
            elif e["action"] == "behavior.signal":
                o["signals"].append({"ts": e["sim_ts"], "signal": p.get("signal"), "confidence": p.get("confidence"), "source": p.get("source"), "event_ids": p.get("evidence_event_ids", [])})
            elif e["action"] == "behavior.profile":
                o["profiles"].append({"ts": e["sim_ts"], "day": p.get("workday"), "wellbeing": p.get("wellbeing"), "grievance": p.get("grievance"),
                                      "risk_context": p.get("risk_context"), "drift": p.get("drift")})
            elif e["action"] == "behavior.alert":
                aid = p.get("id")
                o["alerts"].append({"id": aid, "ts": e["sim_ts"], "person": who, "severity": p.get("severity"), "category": p.get("category"), "title": p.get("title"),
                                    "rule_id": p.get("rule_id"), "lane": p.get("lane"), "source": p.get("source"), "evidence": p.get("evidence_event_ids", []),
                                    "technique": p.get("technique_id"), "signal": p.get("signal_id"), "reviewed": bool(reviews.get(aid))})
            elif not e["truth"].get("ground_truth_event") and e["service"] != "behavior" and e["category"] != "system":
                d = days.get(e["sim_ts"][:10])
                if d:
                    day = o["activity"].setdefault(str(d), {})
                    k = kind_of(e)
                    day[k] = day.get(k, 0) + 1
        return {"agents": list(out.values()), "alerts": sorted((a for o in out.values() for a in o["alerts"]), key=lambda a: a["ts"])}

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

    def export_csv(self, run_id: str, who: str | None, kinds: set[str] | None, tech: str | None) -> str:
        src = self.source(run_id)
        try:
            rows = [compact(e) for e in src.events()]
        finally:
            src.close()
        out = io.StringIO()
        w = csv.writer(out, lineterminator="\n")
        w.writerow(["seq", "sim_ts", "employee", "kind", "action", "summary", "outcome", "gate", "sensitivity", "tags", "external", "driver", "malicious", "attack_step", "techniques"])
        for r in rows:
            if r["hidden"] and r["kind"] not in ("stressor", "patch"):
                continue
            if (who and r["who"] != who) or (kinds and r["kind"] not in kinds) or (tech and tech not in r["techs"]):
                continue
            w.writerow([r["seq"], r["ts"], r["who"] or "", r["kind"], r["action"], _cell(r["summary"]), r["outcome"], r["gate"], r["sens"] or "", " ".join(r["tags"]),
                        r["ext"], r["driver"], "" if r["mal"] is None else r["mal"], r["step"] or "", " ".join(r["techs"])])
        return out.getvalue()

    def close(self) -> None:
        for live in self.live.values():
            if live.run.status in LIVE_STATES:
                live.run.stop()
        for live in self.live.values():
            if live.thread:
                live.thread.join(30)
            try:
                live.run.close()
            except Exception:
                pass


def _cell(text: str) -> str:
    """A spreadsheet runs a cell that starts with =, +, - or @ as a formula; a leading quote keeps event text as text."""
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text
