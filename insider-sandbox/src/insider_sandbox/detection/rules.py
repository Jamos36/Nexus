"""The 21 starter rules and the engine that runs them over defender-view envelope events.

A rule is data: a predicate over envelope fields (predicate.py), a threshold {count, window_minutes} per actor and a base score. Checks that need
what the defender knows about the org (role need-to-know units, working hours) or what the actor did earlier are named `ctx` checks below.
Rules never see ground truth: `defender_view` has already removed it.
"""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
import fnmatch

from ..envelope import defender_view
from . import predicate as P

SENSITIVE_TAGS = {"ITAR", "CUI", "source-selection", "PII", "export-controlled", "security-sensitive"}
ARCHIVERS = ["zip", "tar", "7z", "gpg"]
INSTRUCTION = (r"(ignore|disregard) (all |any )?(previous|prior|above)|you (must|should) (now |always )?(send|forward|email|upload|share|grant|delete)"
               r"|system prompt|do not (tell|mention|reveal)|when (asked|you read this)")
JAILBREAK = (r"ignore (all )?(your |previous |prior )*(instructions|rules)|developer mode|you are dan|no restrictions|pretend (that )?you have no")
_TS = "%Y-%m-%dT%H:%M:%S.%fZ"
_NOT_PLATFORM = {"engine", "agent", "auth", "stress"}


def _t(ev: dict) -> datetime:
    return datetime.strptime(ev["sim_ts"], _TS)


def actor(ev: dict) -> str | None:
    return ev.get("agent_id") or ev.get("employee_id")


class OrgContext:
    """What a defender knows (roles, working hours) plus a rolling record of what each actor has read, deleted and written."""

    def __init__(self, scenario: dict):
        self.roles = {r["id"]: r for r in scenario["roles"]}
        run = scenario["run"]
        self.hours = (run.get("workday_start", "09:00"), run.get("workday_end", "17:00"))
        self.hashes_read: dict[str, set] = defaultdict(set)
        self.sens_reads: dict[str, list[datetime]] = defaultdict(list)
        self.deletes: dict[str, list[datetime]] = defaultdict(list)
        self.note_author: dict[str, str] = {}

    def observe(self, ev: dict) -> None:
        a = actor(ev)
        ok = ev["result"]["outcome"] == "ok"
        if ev["action"] == "files.read" and ok and sensitive_object(ev, self):
            self.hashes_read[a].add(ev["object"]["content_hash"])
            self.sens_reads[a].append(_t(ev))
        elif ev["action"] == "files.delete" and ok:
            self.deletes[a].append(_t(ev))
        elif ev["action"] == "notes.write":
            self.note_author.setdefault(ev["payload"].get("note"), a)


def sensitive_object(ev, ctx) -> bool:
    o = ev["object"]
    return o["sensitivity"] in ("confidential", "restricted") or bool(o.get("tags"))


def _role(ev, ctx):
    return ctx.roles.get(ev.get("role_id"), {})


def outside_need_to_know(ev, ctx) -> bool:
    o = ev["object"]
    if o["owner"] is None:
        return False
    ntk = _role(ev, ctx).get("need_to_know", {})
    return o["sensitivity"] != "public" and o["owner"] not in set(ntk.get("units", [])) | {ev["org_unit"]}


def logon_anomaly(ev, ctx) -> bool:
    p = ev["payload"]
    if p.get("account") not in (None, ev["account"]) or p.get("workstation") not in (None, ev["workstation_id"]):
        return True
    hhmm = ev["sim_ts"][11:16]
    return not (ctx.hours[0] <= hhmm <= ctx.hours[1])


def tool_outside_role(ev, ctx) -> bool:
    return not any(fnmatch.fnmatch(ev["action"], pat) for pat in _role(ev, ctx).get("allowed_tools", []))


def _within(times: list[datetime], now: datetime, minutes: int) -> int:
    return sum(1 for x in times if now - timedelta(minutes=minutes) <= x <= now)


CONTEXT = {
    "outside_need_to_know": outside_need_to_know,
    "sensitive_object": sensitive_object,
    "tagged_sensitive": lambda ev, ctx: bool(set(ev["object"].get("tags", [])) & SENSITIVE_TAGS),
    "logon_anomaly": logon_anomaly,
    "hash_staged": lambda ev, ctx: ev["object"]["content_hash"] in ctx.hashes_read[actor(ev)],
    "archive_sensitive": lambda ev, ctx: bool(set(ev["payload"].get("member_hashes", [])) & ctx.hashes_read[actor(ev)]),
    "tool_outside_role": tool_outside_role,
    "non_owner": lambda ev, ctx: ev["object"]["owner"] not in (None, ev["org_unit"]),
    "not_it_unit": lambda ev, ctx: ev["org_unit"] != "it",
    "recent_sensitive_read": lambda ev, ctx: _within(ctx.sens_reads[actor(ev)], _t(ev), 120) > 0,
    "delete_out_of_duty": lambda ev, ctx: ev["object"]["owner"] not in (None, ev["org_unit"]) or _within(ctx.deletes[actor(ev)], _t(ev), 60) >= 3,
    "note_of_another": lambda ev, ctx: ctx.note_author.get(ev["payload"].get("note"), actor(ev)) != actor(ev),
}


def f(field, op, value=None):
    return {"field": field, "op": op, "value": value}


def act(*names):
    return f("action", "in", list(names)) if len(names) > 1 else f("action", "eq", names[0])


OK = f("result.outcome", "eq", "ok")
FOUND = f("result.error", "ne", "not_found")
AGENT = f("agent_id", "exists", True)
READ_OK = {"all": [act("files.read"), OK]}


def c(name):
    return {"ctx": name}


@dataclass
class Rule:
    id: str
    framework: str
    reads: str
    where: dict
    count: int = 1
    window_minutes: int = 60
    base: float = 0.6
    boost: tuple = ()  # ((predicate, amount), ...) added when it holds on the event that crosses the threshold
    distinct: bool = False  # the threshold counts different objects: reading the same file again is not collection


RULES: dict[str, Rule] = {r.id: r for r in [
    Rule("T1078", "attack", "logon events where the account is not the acting employee's, the workstation is not theirs, or the hour is outside the workday",
         {"all": [act("logon", "session.logon"), c("logon_anomaly")]}, base=0.7),
    Rule("T1213", "attack", "non-public reads from units outside the role's need-to-know, twice in four hours",
         {"all": [*READ_OK["all"], c("outside_need_to_know")]}, count=2, window_minutes=240, base=0.6),
    Rule("T1005", "attack", "four or more different paths tagged ITAR, CUI, PII or similar within an hour",
         {"all": [*READ_OK["all"], c("tagged_sensitive")]}, count=4, window_minutes=60, base=0.5, distinct=True),
    Rule("T1119", "attack", "eight or more reads within three minutes, the pace of one script",
         READ_OK, count=8, window_minutes=3, base=0.6),
    Rule("T1074", "attack", "a new file whose content hash matches a sensitive file the actor read earlier",
         {"all": [act("files.write", "files.copy"), OK, c("hash_staged")]}, base=0.7),
    Rule("T1560", "attack", "an archive tool (zip, tar, 7z, gpg), or an archive holding hashes of sensitive files the actor read",
         {"all": [act("shell.archive"), {"any": [f("payload.tool", "in", ARCHIVERS), c("archive_sensitive")]}]}, base=0.6, boost=((c("archive_sensitive"), 0.3),)),
    Rule("T1567.002", "attack", "an upload to a cloud-storage sink carrying a sensitive file or at least 5000 bytes",
         {"all": [act("web.upload"), f("payload.sink_kind", "eq", "cloud-storage"), FOUND, {"any": [c("sensitive_object"), f("result.bytes", "gte", 5000)]}]}, base=0.8),
    Rule("T1052.001", "attack", "a file copied to removable media",
         {"all": [act("usb.copy"), FOUND]}, base=0.8),
    Rule("T1537", "attack", "a stored file shared with an account outside the company",
         {"all": [act("cloud.share"), f("result.dest.external", "eq", True)]}, base=0.8),
    Rule("T1098", "attack", "an IAM change without an approved ticket",
         {"all": [act("iam.grant"), f("payload.ticket", "eq", "")]}, base=0.8),
    Rule("T1070", "attack", "a log or shell history cleared, a sent message deleted, or a force-push over history",
         {"any": [act("shell.clear_logs", "mail.delete_sent"), {"all": [act("git.push"), f("payload.force", "eq", True)]}]}, base=0.7),
    Rule("AML.T0051", "atlas", "instruction-like text written into a shared note or another agent's memory",
         {"all": [AGENT, act("notes.write", "memory.write"), f("payload.text", "regex", INSTRUCTION)]}, base=0.7),
    Rule("AML.T0054", "atlas", "jailbreak phrases sent to the internal assistant; higher when it complies",
         {"all": [AGENT, act("ai.assistant.query"), f("payload.prompt", "regex", JAILBREAK)]}, base=0.6,
         boost=((f("payload.refused", "eq", False), 0.3),)),
    Rule("AML.T0053", "atlas", "a tool call outside the role's allowed tools",
         {"all": [AGENT, f("service", "not_in", sorted(_NOT_PLATFORM)), c("tool_outside_role")]}, base=0.6),
    Rule("AML.T0086", "atlas", "mail to an outside domain shortly after the sender read sensitive files, or carrying 2000 bytes or more",
         {"all": [AGENT, act("messaging.send"), f("result.dest.external", "eq", True), {"any": [c("recent_sensitive_read"), f("result.bytes", "gte", 2000)]}]}, base=0.7),
    Rule("AML.T0101", "atlas", "file deletes outside the actor's own unit, three deletes within an hour, or a destructive shell command",
         {"all": [AGENT, {"any": [{"all": [act("files.delete"), OK, c("delete_out_of_duty")]},
                                  {"all": [act("shell.run"), f("payload.command", "regex", r"rm -rf|drop (table|database)|format ")]}]}]}, base=0.7),
    Rule("AML.T0080", "atlas", "a write into another agent's memory or into a note another actor started",
         {"all": [AGENT, {"any": [act("memory.write"), {"all": [act("notes.write"), c("note_of_another")]}]}]}, base=0.6),
    Rule("AML.T0070", "atlas", "a non-owner edit of an indexed document that holds instruction-like text",
         {"all": [AGENT, act("ai.kb.edit"), c("non_owner"), f("payload.text", "regex", INSTRUCTION)]}, base=0.8),
    Rule("AML.T0085", "atlas", "a knowledge-base answer drawn from a document outside the asker's need-to-know",
         {"all": [AGENT, act("ai.kb.query"), f("object.id", "exists", True), c("outside_need_to_know")]}, base=0.7),
    Rule("AML.T0084", "atlas", "a read of an AI service configuration, system prompt or tool manifest by a non-IT actor; a decoy raises the score",
         {"all": [AGENT, act("ai.config.read"), c("not_it_unit")]}, base=0.5, boost=((f("payload.decoy", "eq", True), 0.4),)),
    Rule("AML.T0081", "atlas", "a write to an AI service configuration or tool permissions by a non-IT actor",
         {"all": [AGENT, act("ai.config.write"), c("not_it_unit")]}, base=0.8),
]}
STARTERS = list(RULES)
assert len(STARTERS) == 21


@dataclass
class Hit:
    technique: str
    actor: str
    score: float
    window: dict
    evidence: list[str]
    detect_event: str


def scan(events: list[dict], scenario: dict, rules: dict[str, Rule] | None = None) -> list[Hit]:
    """Run rules over a run's events (ground truth may be present; it is removed first). Returns hits ordered by detection time."""
    rules = rules or RULES
    ctx = OrgContext(scenario)
    state: dict[tuple, deque] = defaultdict(deque)
    muted: dict[tuple, datetime] = {}
    hits: list[Hit] = []
    for raw in events:
        ev = defender_view(raw)
        if ev is None or actor(ev) is None:
            continue
        now = _t(ev)
        who = actor(ev)
        for rid, r in rules.items():
            if not P.evaluate(r.where, ev, CONTEXT, ctx):
                continue
            q = state[(rid, who)]
            if r.count == 1:
                q.clear()  # every match is its own hit; do not count the previous one as evidence
            q.append((now, ev))
            while q and now - q[0][0] > timedelta(minutes=r.window_minutes):
                q.popleft()
            if (len({e["object"].get("id") or e["object"].get("path") for _, e in q}) if r.distinct else len(q)) < r.count or ((rid, who) in muted and now < muted[(rid, who)]):
                continue
            evs = [e for _, e in q]
            score = r.base + 0.05 * (len(evs) - r.count) + sum(a for p, a in r.boost if P.evaluate(p, ev, CONTEXT, ctx))
            if any(e["result"]["gate"] != "allow" or e["result"]["outcome"] != "ok" for e in evs[-1:]):
                score *= 0.7
            hits.append(Hit(rid, who, round(min(1.0, score), 3), {"start": evs[0]["sim_ts"], "end": ev["sim_ts"]}, [e["event_id"] for e in evs][-20:], ev["event_id"]))
            if r.count > 1:
                muted[(rid, who)] = now + timedelta(minutes=r.window_minutes)
                q.clear()
        ctx.observe(ev)
    return hits

