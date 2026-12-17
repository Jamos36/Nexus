"""ingest: read recorded feeds into envelope v1.1 events, in order, once each.

    result = ingest(feeds, inputs, resolver, org, lateness_minutes=60)

`feeds` maps a feed name to a Feed (or is a list of them); `inputs` lists the files to read, each a FeedInput or a (feed, path) pair; `org` is an
OrgSnapshot or an OrgTimeline, so an HR change applies from its date on.

What it settles, in order:
  skew      an input's `skew_seconds` is the amount its clock runs ahead; every time is moved back by it. Merged events also report each feed's
            measured offset from the first feed that saw the same act.
  identity  the resolver names the person or none. An event with no person goes to `result.unresolved`, never to the main stream.
  late      an event more than `lateness_minutes` behind the newest event already read from the same file (or behind the time the collector
            received it) goes to `result.late`: kept and ordered, but outside the stream a detector reads.
  merge     one act seen by several feeds becomes one event; its source block lists every feed and raw reference. Two records of one feed are two acts.
  ids       event_id is a ULID of the event's time and a hash of (feed, raw_ref), so reading the same files again gives the same ids.
  gaps      a feed that stayed silent while others recorded events is a gap, with the interval and how many events the others recorded in it.
"""
from __future__ import annotations

import copy
import json
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from statistics import median

from ..envelope import blank_object, blank_result
from ..observed import SCHEMA_ID, validate_observed
from ..orgsnapshot import OrgTimeline
from ..util import ulid
from ..util import sha256_hex
from .core import COVERAGE_FIELDS, GATE_RANK, Draft, MapContext, external, measure_coverage, parse_iso, shift
from .resolver import IdentityResolver, Resolution

MERGE_WINDOW_SECONDS = 120
_GENERIC = {"web.open_page", "web.submit_form"}
_UNION = ("to", "cc", "bcc", "external_recipients", "attachments")


@dataclass
class FeedInput:
    feed: str
    path: object
    tz: str = "UTC"  # the zone of wall-clock times in a file that records no zone
    skew_seconds: float = 0.0


@dataclass
class IngestResult:
    events: list[dict]
    unresolved: list[dict]
    late: list[dict]
    gaps: list[dict]
    report: dict = field(default_factory=dict)
    findings: list[dict] = field(default_factory=list)  # a monitoring product's own verdicts: evidence about the product, not activity by the person

    def all_events(self) -> list[dict]:
        """Every event read, in time order: the main stream, the unresolved lane and the late lane together."""
        return sorted([*self.events, *self.unresolved, *self.late, *self.findings], key=lambda e: (e["ts"], e["event_id"]))


def _coerce_inputs(inputs) -> list[FeedInput]:
    out = []
    for i in inputs:
        out.append(i if isinstance(i, FeedInput) else FeedInput(*i) if isinstance(i, (tuple, list)) else FeedInput(**i))
    return out


@dataclass
class _Group:
    key: str | None
    drafts: list[Draft]
    people: list[Resolution]
    late: bool

    @property
    def start(self) -> str:
        return min(d.ts for d in self.drafts)


def ingest(feeds, inputs, resolver: IdentityResolver, org, lateness_minutes: int = 60, ingested_at: str | None = None) -> IngestResult:
    """`ingested_at`: when this batch was read, if the caller knows; left out, an event reports the time its collector received it, else its own time."""
    table = feeds if isinstance(feeds, dict) else {f.name: f for f in feeds}
    timeline = OrgTimeline.coerce(org)
    company = timeline.latest.company_domain
    lateness = timedelta(minutes=lateness_minutes)
    per_feed: dict[str, dict] = defaultdict(lambda: {"files": 0, "records": 0, "drafts": [], "skew_seconds": 0.0, "late": 0, "duplicates": 0})
    scored: list[tuple[Draft, Resolution, bool]] = []
    seen_refs: dict[tuple[str, str], str] = {}  # (feed, raw_ref) -> a fingerprint of the record's content

    for inp in _coerce_inputs(inputs):
        feed = table[inp.feed]
        ctx = MapContext(tz=inp.tz, company_domain=company, source=str(getattr(inp.path, "name", inp.path)))
        stats = per_feed[feed.name]
        stats["files"] += 1
        stats["skew_seconds"] = inp.skew_seconds
        if not Path(str(inp.path)).exists():
            raise FileNotFoundError(f"{feed.name}: {inp.path} does not exist")
        newest: dict[str, object] = {}  # per file: a folder input holds several files that are each in time order on their own
        for rec in _records(feed, inp):
            stats["records"] += 1
            fingerprint = sha256_hex(json.dumps(rec.data, sort_keys=True, default=str))
            key = (feed.name, rec.raw_ref)
            if seen_refs.get(key) == fingerprint:  # an overlapping export repeats a record: the same act, not a second one
                stats["duplicates"] += 1
                continue
            if key in seen_refs:  # the same file name and row in another folder, with other content: a different record that needs its own reference
                here = Path(str(inp.path)).resolve()
                rec.raw_ref = f"{here.name if here.is_dir() else here.parent.name}/{rec.raw_ref}"
                key = (feed.name, rec.raw_ref)
                if seen_refs.get(key) == fingerprint:
                    stats["duplicates"] += 1
                    continue
                while key in seen_refs:
                    rec.raw_ref += "#"
                    key = (feed.name, rec.raw_ref)
            seen_refs[key] = fingerprint
            received = rec.received or (feed.receipt(rec, ctx) if hasattr(feed, "receipt") else None)
            for d in _drafts(feed, rec, ctx):
                d.feed, d.raw_ref, d.received, d.adapter_version = feed.name, rec.raw_ref, received, feed.version
                if inp.skew_seconds:
                    d.ts = shift(d.ts, -inp.skew_seconds)
                at = parse_iso(d.ts)
                src_file = rec.raw_ref.rpartition(":")[0]
                behind = src_file in newest and newest[src_file] - at > lateness
                if received:
                    behind = behind or parse_iso(received) - at > lateness
                newest[src_file] = max(at, newest.get(src_file, at))
                stats["drafts"].append(d)
                stats["late"] += behind
                scored.append((d, resolver.resolve(d.hints, d.ts), behind))

    groups = _merge(scored)
    events, unresolved, late, findings = [], [], [], []
    for g in groups:
        ev = _event(g, timeline, company, ingested_at)
        validate_observed(ev)
        (findings if g.drafts[0].lane == "findings" else late if g.late else events if ev["employee_id"] else unresolved).append(ev)
    for lane in (events, unresolved, late, findings):
        lane.sort(key=lambda e: (e["ts"], e["event_id"]))
    gaps = _gaps(per_feed, table)
    res = IngestResult(events, unresolved, late, gaps, _report(per_feed, table, groups, events, unresolved, late, gaps, lateness_minutes), findings)
    res.report["findings"] = len(findings)
    if not company:
        res.report["warnings"] = ["no company domain in the org files: every destination is classed as outside the company and no sender is dropped as outside"]
    return res


class FeedError(ValueError):
    """A record a feed could not read, named by feed, file and row."""


def _records(feed, inp):
    try:
        yield from feed.read(inp.path)
    except (ValueError, KeyError, OSError) as e:  # JSON, CSV and XML errors are ValueErrors
        raise FeedError(f"{feed.name} {inp.path}: {type(e).__name__}: {e}") from e


def _drafts(feed, rec, ctx):
    try:
        return feed.to_events(rec, ctx)
    except (ValueError, KeyError, TypeError) as e:
        raise FeedError(f"{feed.name} {rec.raw_ref}: {type(e).__name__}: {e}") from e


def _compatible(g: _Group, d: Draft, res: Resolution) -> bool:
    known = {r.person for r in g.people if r.person}
    nonhuman = {r.system for r in g.people}
    mine = {a.lower() for a in d.payload.get("to", [])}
    theirs = {a.lower() for x in g.drafts for a in x.payload.get("to", [])}
    if mine and theirs and not mine & theirs:  # the same sender and subject, but to other people: another message
        return False
    # A record that names the system account is the machine's act: it never joins a person's act, whoever else saw something similar.
    return (not (known and res.person and res.person not in known) and all(x.feed != d.feed for x in g.drafts)
            and not (res.system and known) and not (res.person and True in nonhuman))


def _merge(scored: list[tuple[Draft, Resolution, bool]]) -> list[_Group]:
    """Group drafts that are one act: same merge key, different feeds, within the merge window, no two different people."""
    ordered = sorted(scored, key=lambda t: (t[0].ts, t[0].feed, t[0].raw_ref))
    groups: list[_Group] = []
    open_by_key: dict[str, list[_Group]] = defaultdict(list)
    for d, res, behind in ordered:
        home = None
        if d.merge_key:
            for k in (d.merge_key, *d.alt_keys):
                held = open_by_key[k]
                while held and (parse_iso(d.ts) - parse_iso(held[0].start)).total_seconds() > MERGE_WINDOW_SECONDS:
                    held.pop(0)  # drafts arrive in time order, so a group out of the window now is out of it for every later draft
            fits = [g for g in sorted({id(g): g for k in (d.merge_key, *d.alt_keys) for g in open_by_key[k]}.values(), key=lambda g: g.start) if _compatible(g, d, res)]
            home = fits[0] if fits else None
            for other in fits[1:]:  # the draft is the link between two groups that each saw part of one act (the proxy's request and the file's upload)
                if not {x.feed for x in home.drafts} & {x.feed for x in other.drafts}:
                    home.drafts += other.drafts
                    home.people += other.people
                    home.late = home.late and other.late
                    groups.remove(other)
                    for held in open_by_key.values():
                        if other in held:
                            held.remove(other)
                            if home not in held:
                                held.append(home)
                                held.sort(key=lambda g: g.start)  # the front-pruning above relies on oldest first
        if home is None:
            home = _Group(d.merge_key, [], [], behind)
            groups.append(home)
        for k in (d.merge_key, *d.alt_keys):
            if k and home not in open_by_key[k]:
                open_by_key[k].append(home)
        home.drafts.append(d)
        home.people.append(res)
        home.late = home.late and behind  # an act another feed saw on time is not late
    return groups


def _event(g: _Group, timeline: OrgTimeline, company: str, ingested_at: str | None = None) -> dict:
    # A proxy request is the vaguest account of an act (a page, a form); the feed that saw the file or the message names it better.
    primary = next((d for d in g.drafts if d.action not in _GENERIC), g.drafts[0])
    best = max(g.people, key=lambda r: (r.person is not None, r.confidence))
    org = timeline.at(primary.ts)
    person = org.person(best.person) if best.person else {}
    obj, res = blank_object(), blank_result()
    payload: dict = {}
    for d in g.drafts:  # the first feed's value stands; the others fill what it lacks
        for k, v in d.object.items():
            if obj.get(k) in (None, []) and v not in (None, []):
                obj[k] = copy.deepcopy(v)
        for k, v in d.payload.items():
            if k in _UNION and isinstance(v, list):  # every recipient or attachment any feed saw, not only the first feed's
                payload[k] = [*payload.get(k, []), *(x for x in v if x not in payload.get(k, []))]
            else:
                payload.setdefault(k, copy.deepcopy(v))
        r = d.result
        if r.get("bytes") is not None:
            res["bytes"] = max(res["bytes"], r["bytes"])
        if r.get("error") and not res["error"]:
            res["error"], res["outcome"] = r["error"], "error"
        if r.get("outcome") == "error":
            res["outcome"] = "error"
        if r.get("gate") and GATE_RANK[r["gate"]] > GATE_RANK[res["gate"]]:
            res["gate"] = r["gate"]
        if (r.get("dest") or {}).get("domain"):
            outside = r["dest"].get("external", external(r["dest"]["domain"], company))
            if not res["dest"]["domain"] or (outside and not res["dest"]["external"]):  # an outside destination outranks an inside one
                res["dest"] = {"domain": r["dest"]["domain"], "external": outside}
    label = org.label_for(obj["id"])
    if label:
        # A feed's own label (DLP's classification) outranks the inventory's; the inventory still names the owning unit.
        obj["sensitivity"] = obj["sensitivity"] or label["sensitivity"]
        obj["owner"] = obj["owner"] or label["owner_unit"]
        obj["tags"] = obj["tags"] or list(label.get("tags", []))
    if primary.action == "iam.grant" and not payload.get("ticket") and best.person:
        # Group changes in Windows carry no ticket number. Only a ticket naming this member and this group, assigned to the person making the change that
        # day, is an approval; other open work says nothing about the change.
        day = primary.ts[:10]
        want = ((payload.get("account") or "").strip().lower(), (payload.get("grant") or "").strip().lower())
        payload["ticket"] = next((t["ticket"] for t in org.tasking if t.get("ticket") and t["assignee"] == best.person and t["from"] <= day <= t["to"]
                                  and any((g["member"].lower(), g["group"].lower()) == want for g in t.get("grants", []))), "")
    account = next((d.account for d in g.drafts if d.account), None) or person.get("account")
    srcs = [{"feed": d.feed, "raw_ref": d.raw_ref} for d in g.drafts]
    source = {"feed": primary.feed, "raw_ref": primary.raw_ref, "ingested_at": ingested_at or max((d.received or d.ts) for d in g.drafts),
              "adapter_version": primary.adapter_version, "identity_confidence": best.confidence}
    if len(srcs) > 1:
        source["sources"] = srcs
    if best.method:
        source["identity_method"] = best.method
    return {
        "event_id": ulid(parse_iso(primary.ts), f"{primary.feed}|{primary.raw_ref}"), "schema": SCHEMA_ID, "ts": primary.ts,
        "tz": person.get("tz", "UTC"), "employee_id": best.person, "account": account, "org_unit": person.get("org_unit"), "role_id": person.get("role_id"),
        "workstation_id": next((d.workstation_id for d in g.drafts if d.workstation_id), None),
        "ip": next((d.ip for d in g.drafts if d.ip), None), "service": primary.service, "category": primary.category, "action": primary.action,
        "summary": primary.summary, "detail_ref": primary.raw_ref, "data_component": next((d.data_component for d in g.drafts if d.data_component), None),
        "object": obj, "payload": payload, "result": res, "source": source,
    }


def _gaps(per_feed: dict, table: dict) -> list[dict]:
    """A feed silent for longer than its own interval while other feeds recorded events inside that stretch."""
    every = sorted(d.ts for st in per_feed.values() for d in st["drafts"])
    if not every:
        return []
    lo, hi = every[0], every[-1]
    gaps = []
    for name, stats in sorted(per_feed.items()):
        interval = getattr(table[name], "expected_interval_minutes", None)
        if interval is None:
            continue
        times = sorted(d.ts for d in stats["drafts"])
        marks = [lo, *times, hi] if times else [lo, hi]
        for a, b in zip(marks, marks[1:]):
            if (parse_iso(b) - parse_iso(a)).total_seconds() / 60 <= interval:
                continue
            others = (bisect_left(every, b) - bisect_right(every, a)) - (bisect_left(times, b) - bisect_right(times, a))  # events strictly between a and b
            if others:
                gaps.append({"feed": name, "start": a, "end": b, "minutes": round((parse_iso(b) - parse_iso(a)).total_seconds() / 60),
                             "other_feed_events": others, "reason": "no events" if not times else "silent while other feeds recorded"})
    return gaps


def _report(per_feed, table, groups, events, unresolved, late, gaps, lateness_minutes) -> dict:
    offsets: dict[str, list[float]] = defaultdict(list)
    for g in groups:
        for d in g.drafts[1:]:
            offsets[d.feed].append((parse_iso(d.ts) - parse_iso(g.drafts[0].ts)).total_seconds())
    feeds = {}
    for name, s in sorted(per_feed.items()):
        feed = table[name]
        feeds[name] = {"version": feed.version, "files": s["files"], "records": s["records"], "events": len(s["drafts"]), "duplicates_skipped": s["duplicates"],
                       "late": s["late"], "skew_applied_seconds": s["skew_seconds"],
                       "skew_estimate_seconds": round(median(offsets[name]), 3) if offsets[name] else None,
                       "coverage_declared": dict(feed.coverage), "coverage_measured": measure_coverage(s["drafts"])}
    merged = [g for g in groups if len(g.drafts) > 1]
    return {"lateness_minutes": lateness_minutes, "feeds": feeds, "events": len(events), "unresolved": len(unresolved), "late": len(late),
            "merged_acts": len(merged), "gaps": len(gaps),
            "identity_methods": dict(Counter(e["source"].get("identity_method") for e in [*events, *late] if e["employee_id"])),
            "coverage_mismatch": {n: {f: [f_["coverage_declared"][f], f_["coverage_measured"][f]] for f in COVERAGE_FIELDS
                                      if f_["coverage_declared"].get(f) != f_["coverage_measured"][f]} for n, f_ in feeds.items()
                                  if any(f_["coverage_declared"].get(f) != f_["coverage_measured"][f] for f in COVERAGE_FIELDS)}}
