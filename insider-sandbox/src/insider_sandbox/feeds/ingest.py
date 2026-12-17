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
import csv
import json
import xml.etree.ElementTree as ET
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
    sessions: list[dict] = field(default_factory=list)  # lock, unlock and sleep state of a workstation: workday context that no detector scores

    def all_events(self) -> list[dict]:
        """Every event read, in time order, from all five lanes: events (the activity stream detectors replay), unresolved, late, findings and sessions."""
        return sorted([*self.events, *self.unresolved, *self.late, *self.findings, *self.sessions], key=lambda e: (e["ts"], e["event_id"]))


def _qualifiers(inputs: list[FeedInput]) -> list[str]:
    """A prefix for the raw references of each input, fixed before any row is read so it does not depend on the order the inputs come in.

    Two different folders can each hold `access.log`; their rows would share references and so ids. An input whose file names another input of the
    same feed also holds gets the shortest tail of its own folder's path that no other such input has. The same path given twice is one input."""
    def names(inp) -> set[str]:
        p = Path(str(inp.path))
        return {f.name for f in p.iterdir() if f.is_file()} if p.is_dir() else {p.name}

    where = {i: Path(str(inp.path)).resolve() for i, inp in enumerate(inputs)}
    folder = {i: (p if p.is_dir() else p.parent) for i, p in where.items()}
    out = [""] * len(inputs)
    for i, inp in enumerate(inputs):
        clash = {folder[j] for j, other in enumerate(inputs) if other.feed == inp.feed and folder[j] != folder[i] and names(other) & names(inp)}
        if clash:
            group = [folder[i], *clash]
            depth = 1
            while len({tuple(f.parts[-depth:]) for f in group}) < len(group):
                depth += 1
            out[i] = "/".join(folder[i].parts[-depth:]).replace(":", "").replace("\\", "")
    return out


def _coerce_inputs(inputs) -> list[FeedInput]:
    out = []
    for i in inputs:
        out.append(i if isinstance(i, FeedInput) else FeedInput(*i) if isinstance(i, (tuple, list)) else FeedInput(**i))
    return out


@dataclass(eq=False)  # a group is its own identity: two groups holding equal drafts are still two groups
class _Group:
    key: str | None
    drafts: list[Draft]
    people: list[Resolution]
    late: bool
    start: str = ""
    keys: set = field(default_factory=set)  # the key buckets this group sits in
    primary: set = field(default_factory=set)  # the merge keys its own drafts carry, as against keys another feed knows the act by
    alive: bool = True  # False once another group has absorbed it


def ingest(feeds, inputs, resolver: IdentityResolver, org, lateness_minutes: int = 60, ingested_at: str | None = None) -> IngestResult:
    """`ingested_at`: when this batch was read, if the caller knows; left out, an event reports the time its collector received it, else its own time."""
    table = feeds if isinstance(feeds, dict) else {f.name: f for f in feeds}
    timeline = OrgTimeline.coerce(org)
    lateness = timedelta(minutes=lateness_minutes)
    per_feed: dict[str, dict] = defaultdict(lambda: {"files": 0, "records": 0, "drafts": [], "skew_seconds": 0.0, "late": 0, "duplicates": 0, "resolved": 0})
    scored: list[tuple[Draft, Resolution, bool]] = []
    seen_refs: dict[tuple[str, str], str] = {}  # (feed, raw_ref) -> a fingerprint of the record's content

    inputs = _coerce_inputs(inputs)
    quals = _qualifiers(inputs)
    for idx, inp in enumerate(inputs):
        feed = table[inp.feed]
        ctx = MapContext(tz=inp.tz, company_domain=timeline.latest.company_domain, source=str(getattr(inp.path, "name", inp.path)),
                         domain_at=lambda ts: timeline.at(ts).company_domain, skew_seconds=inp.skew_seconds)
        stats = per_feed[feed.name]
        stats["files"] += 1
        stats["skew_seconds"] = inp.skew_seconds
        if not Path(str(inp.path)).exists():
            raise FileNotFoundError(f"{feed.name}: {inp.path} does not exist")
        newest: dict[str, object] = {}  # per file: a folder input holds several files that are each in time order on their own
        for rec in _records(feed, inp):
            stats["records"] += 1
            if quals[idx]:
                rec.raw_ref = f"{quals[idx]}/{rec.raw_ref}"
            fingerprint = sha256_hex(json.dumps(rec.data, sort_keys=True, default=str))
            key = (feed.name, rec.raw_ref)
            if seen_refs.get(key) == fingerprint:  # an overlapping export repeats a record: the same act, not a second one
                stats["duplicates"] += 1
                continue
            if key in seen_refs:  # the same file read twice, but the row now says something else: two records cannot share one reference
                raise FeedError(f"{feed.name} {rec.raw_ref}: the file changed between two reads")
            seen_refs[key] = fingerprint
            received = rec.received or (feed.receipt(rec, ctx) if hasattr(feed, "receipt") else None)
            for d in _drafts(feed, rec, ctx):
                d.feed, d.raw_ref, d.received, d.adapter_version = feed.name, rec.raw_ref, received, feed.version
                if inp.skew_seconds:
                    d.ts = shift(d.ts, -inp.skew_seconds)
                at = parse_iso(d.ts)
                src_file = rec.raw_ref.rpartition(":")[0]  # the file part of the reference, which is "name:row"; the input's index keeps it apart from other inputs
                behind = src_file in newest and newest[src_file] - at > lateness
                if received:
                    behind = behind or parse_iso(received) - at > lateness
                newest[src_file] = max(at, newest.get(src_file, at))
                stats["drafts"].append(d)
                stats["late"] += behind
                who = resolver.resolve(d.hints, d.ts)
                stats["resolved"] += who.person is not None
                scored.append((d, who, behind))

    groups = _merge(scored)
    events, unresolved, late, findings, sessions = [], [], [], [], []
    for g in groups:
        ev = _event(g, timeline, ingested_at)
        validate_observed(ev)
        (findings if g.drafts[0].lane == "findings" else sessions if g.drafts[0].lane == "session" else late if g.late else events if ev["employee_id"] else unresolved).append(ev)
    for lane in (events, unresolved, late, findings, sessions):
        lane.sort(key=lambda e: (e["ts"], e["event_id"]))
    gaps = _gaps(per_feed, table)
    res = IngestResult(events, unresolved, late, gaps, _report(per_feed, table, groups, events, unresolved, late, gaps, lateness_minutes), findings, sessions)
    res.report["findings"] = len(findings)
    res.report["sessions"] = len(sessions)
    if not any(snap.company_domain for snap in timeline.snapshots):
        res.report["warnings"] = ["no company domain in the org files: every destination is classed as outside the company and no sender is dropped as outside"]
    return res


class FeedError(ValueError):
    """A record a feed could not read, named by feed, file and row."""


# What a malformed file raises: ValueError (JSON, bad times; the readers turn csv.Error into one), ElementTree's ParseError (not a ValueError), a missing field (KeyError) and
# a record of the wrong shape (a JSON line that is a list or a string, a field that is not text).
_BAD_INPUT = (ValueError, KeyError, TypeError, AttributeError, IndexError, ET.ParseError)


def _records(feed, inp):
    try:
        yield from feed.read(inp.path)
    except OSError as e:
        raise FeedError(f"{feed.name} {inp.path}: {e}") from e
    except _BAD_INPUT as e:
        raise FeedError(f"{feed.name} {inp.path}: {type(e).__name__}: {e}") from e


def _drafts(feed, rec, ctx):
    try:
        return feed.to_events(rec, ctx)
    except _BAD_INPUT as e:
        raise FeedError(f"{feed.name} {rec.raw_ref}: {type(e).__name__}: {e}") from e


def _profile(drafts: list[Draft], people: list[Resolution]) -> tuple[set, bool, set, set, set]:
    """What a group or a single draft says about who, to whom and where: known people, a system account among them, recipients, domains, feeds."""
    known = {r.person for r in people if r.person}
    recipients = {a.lower() for x in drafts for a in x.payload.get("to", [])}
    domains = set()
    for x in drafts:
        if (x.result.get("dest") or {}).get("domain"):
            domains.add(x.result["dest"]["domain"].lower())
        domains |= {a.rsplit("@", 1)[-1].lower() for k in ("to", "cc", "bcc", "external_recipients") for a in x.payload.get(k, []) if "@" in a}
    return known, any(r.system for r in people), recipients, domains, {x.feed for x in drafts}


def _same_act(one: tuple, other: tuple) -> bool:
    """Whether two accounts of an act can be one: different feeds, never two people or a person and the system, and no recipient or destination
    on one side that the other contradicts. A side that names none says nothing against the other."""
    (k1, s1, r1, d1, f1), (k2, s2, r2, d2, f2) = one, other
    return (not f1 & f2 and not (k1 and k2 and not k1 & k2) and not (s1 and k2) and not (s2 and k1)
            and not (r1 and r2 and not r1 & r2) and not (d1 and d2 and not d1 & d2))


def _corroborated(fits: list[_Group], d: Draft, mine: tuple) -> list[_Group]:
    """Drop the groups that would give an unresolved transfer to a person, or a person's to an unresolved one, on a destination alone.

    A DLP row that names no one and a proxy request to the same site share only the site; the same file on the same PC, which is what the row's own key
    names, is what ties it to someone. A group reached only through a key another feed knows the act by joins when the draft and the group both name a
    person or both name none, or when a group tied to the draft by its own key carries that person."""
    firm = [g for g in fits if d.merge_key in g.primary]
    kept = []
    for g in fits:
        known = _profile(g.drafts, g.people)[0]
        if g in firm or bool(known) == bool(mine[0]) or any((_profile(f.drafts, f.people)[0] & (known | mine[0])) for f in firm if f is not g):
            kept.append(g)
    return kept


def _merge(scored: list[tuple[Draft, Resolution, bool]]) -> list[_Group]:
    """Group drafts that are one act: same merge key, different feeds, within the merge window, no two different people.

    A draft that fits several groups joins them only when those groups are also one act with each other (the proxy's request and the file's upload,
    linked by the DLP row that saw both); when they contradict each other the draft is ambiguous evidence and stays on its own."""
    ordered = sorted(scored, key=lambda t: (t[0].ts, t[0].feed, t[0].raw_ref))
    carriers = _Carriers(ordered)
    groups: list[_Group] = []
    open_by_key: dict[str, list[_Group]] = defaultdict(list)
    for d, res, behind in ordered:
        keys = [k for k in (d.merge_key, *d.alt_keys) if k]
        at, mine = parse_iso(d.ts), _profile([d], [res])
        home = None
        if keys:
            for k in keys:
                held = open_by_key[k]
                while held and (at - parse_iso(held[0].start)).total_seconds() > MERGE_WINDOW_SECONDS:
                    held.pop(0)  # drafts arrive in time order, so a group out of the window now is out of it for every later draft
            near = {id(g): g for k in keys for g in open_by_key[k]}.values()
            fits = [g for g in near if _same_act(_profile(g.drafts, g.people), mine)]
            fits = sorted((g for g in _corroborated(fits, d, mine) if not _contested(g, [d], keys, carriers)), key=lambda g: g.start)
            profiles = [_profile(g.drafts, g.people) for g in fits]
            if fits and all(_same_act(x, y) for i, x in enumerate(profiles) for y in profiles[i + 1:]):
                home = fits[0]
                for other in fits[1:]:
                    _absorb(home, other, open_by_key)
        if home is None:
            home = _Group(d.merge_key, [], [], behind, start=d.ts)
            groups.append(home)
        for k in keys:
            if k not in home.keys:
                home.keys.add(k)
                open_by_key[k].append(home)
        if d.merge_key:
            home.primary.add(d.merge_key)
        home.drafts.append(d)
        home.people.append(res)
        home.late = home.late and behind  # an act another feed saw on time is not late
        _link(home, at, open_by_key, carriers)
    return [g for g in groups if g.alive]


class _Carriers:
    """Every draft by each key it carries, in time order with cached times, so a match can be checked against drafts that have not been read yet."""

    def __init__(self, ordered: list[tuple[Draft, Resolution, bool]]) -> None:
        self.who = {id(d): r for d, r, _ in ordered}
        self.at = {id(d): parse_iso(d.ts).timestamp() for d, _, _ in ordered}
        self.times: dict[str, list[float]] = defaultdict(list)
        self.drafts: dict[str, list[Draft]] = defaultdict(list)
        for d, _, _ in ordered:  # already in time order
            for k in {k for k in (d.merge_key, *d.alt_keys) if k}:
                self.times[k].append(self.at[id(d)])
                self.drafts[k].append(d)

    def near(self, key: str, moment: float) -> list[Draft]:
        lo, hi = bisect_left(self.times[key], moment - MERGE_WINDOW_SECONDS), bisect_right(self.times[key], moment + MERGE_WINDOW_SECONDS)
        return self.drafts[key][lo:hi]


def _contested(g: _Group, side: list[Draft], keys, carriers: _Carriers) -> bool:
    """Whether a match on a key is one of several the evidence allows, counting drafts that have not been read yet.

    A destination is shared by every request to it. When the key is not the one both sides name for the act (the file and PC), another draft that could be
    this act's counterpart - from the feed of one side, near a record of the other that names the same key, and not naming someone else - makes the match wait for evidence that is
    unique. Each side is checked against the other's records, so a request an equal distance before and after does not depend on which was read first."""
    own = {id(x) for x in (*g.drafts, *side)}
    for k in keys:
        if k in g.primary and any(k == x.merge_key for x in side):
            continue
        for mine, other in ((side, g.drafts), (g.drafts, side)):
            feeds, theirs = {x.feed for x in mine}, _profile(other, [carriers.who[id(x)] for x in other] if other is side else g.people)
            for y in (y for y in other if k in (y.merge_key, *y.alt_keys)):  # only a record that names this destination says when the site was contacted
                if any(id(x) not in own and x.feed in feeds and _same_act(_profile([x], [carriers.who[id(x)]]), theirs) for x in carriers.near(k, carriers.at[id(y)])):
                    return True
    return False


def _link(home: _Group, at, open_by_key: dict[str, list[_Group]], carriers: _Carriers) -> None:
    """Join the groups that share a key with this one once a new draft has made them fit.

    A draft is matched only on its own keys, but an unresolved DLP row sits in a bucket of the destination too. When the file upload later proves who it was,
    the proxy request under that destination, which the upload never names, is the same act: without this a transfer would be one event or two by the order
    the sensors reported it. The same rules hold as for a draft: other feeds, no contradiction, and no person-for-unresolved join on a destination alone."""
    mine = _profile(home.drafts, home.people)
    fits = sorted((g for g in {id(x): x for k in home.keys for x in open_by_key[k] if x is not home and x.alive}.values()
                   if (at - parse_iso(g.start)).total_seconds() <= MERGE_WINDOW_SECONDS and _same_act(mine, _profile(g.drafts, g.people))
                   and bool(_profile(g.drafts, g.people)[0]) == bool(mine[0]) and not _contested(g, home.drafts, home.keys & g.keys, carriers)),
                  key=lambda x: x.start)
    profiles = [_profile(g.drafts, g.people) for g in fits]
    if all(_same_act(x, y) for i, x in enumerate(profiles) for y in profiles[i + 1:]):  # two requests that could each be the one transfer stay apart
        for g in fits:
            _absorb(home, g, open_by_key)


def _absorb(home: _Group, other: _Group, open_by_key: dict[str, list[_Group]]) -> None:
    home.drafts += other.drafts
    home.people += other.people
    home.late = home.late and other.late
    home.start = min(home.start, other.start)
    home.primary |= other.primary
    other.alive = False
    for k in other.keys:  # only the buckets this group sat in; each is short, since a bucket keeps only the groups inside the merge window
        held = open_by_key[k]
        held.remove(other)
        if k not in home.keys:
            home.keys.add(k)
            held.append(home)
        held.sort(key=lambda g: g.start)  # the front-pruning in _merge relies on oldest first


def _event(g: _Group, timeline: OrgTimeline, ingested_at: str | None = None) -> dict:
    # A proxy request is the vaguest account of an act (a page, a form); the feed that saw the file or the message names it better.
    primary = next((d for d in g.drafts if d.action not in _GENERIC), g.drafts[0])
    best = max(g.people, key=lambda r: (r.person is not None, r.confidence))
    org = timeline.at(primary.ts)
    company = org.company_domain  # the domain in force when the act happened, not the latest one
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
    held = {x.lower() for d in g.drafts for x in d.payload.get("undelivered", [])}
    reached = [x for x in payload.get("to", []) if x.lower() not in held]
    if held:
        # The gateway's per-recipient status outranks a feed that saw only the attempt: what was held back is no destination of the mail, and a message held
        # for everyone reached no one. The attempts stay in `to`, `undelivered` and `recipient_status`.
        payload["external_recipients"] = [x for x in payload.get("external_recipients", []) if x.lower() not in held]
        out = next((x for x in reached if external(x.rsplit("@", 1)[-1], company)), None)
        pick = out or (reached or payload["to"])[0]
        res["dest"] = {"domain": pick.rsplit("@", 1)[-1].lower(), "external": out is not None}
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
        feeds[name] = {"version": feed.version, "files": s["files"], "records": s["records"], "events": len(s["drafts"]), "resolved_rows": s["resolved"], "duplicates_skipped": s["duplicates"],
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
