"""The Feed contract: what an adapter for one recorded log format must declare and do.

A feed reads a file into `RawRecord`s, each with a `raw_ref` that points back to the exact bytes (file, line), and turns a record into zero or more
`Draft` observed events. A draft holds only what the log carries; `ingest` adds the person, the org's unit and role and the label from the data
inventory, and writes envelope v1.1.

`coverage` says, for each field in COVERAGE_FIELDS, whether every event the feed emits has it ("full"), some do ("partial") or none ("none").
tests/test_feeds_coverage.py measures it on a real sample of the format and fails when a declaration is wrong.
"""
from __future__ import annotations

import csv
import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterator, Protocol
from zoneinfo import ZoneInfo

COVERAGE_FIELDS = ("ts", "person", "account", "workstation_id", "ip", "object.id", "object.content_hash", "result.bytes", "result.dest", "result.gate", "payload",
                   "object.sensitivity", "object.tags", "payload.script_text")
LEVELS = ("full", "partial", "none")
# Strongest outcome first: when two feeds saw one action and disagree, the merged event keeps the strictest gate.
GATE_RANK = {"block": 5, "escalate": 4, "warn": 3, "override": 2, "allow": 1}


@dataclass
class RawRecord:
    """One parsed record from a feed's file. `raw_ref` is `<file name>:<line>` (or `:<first>+<second>` for a record built from several lines)."""
    raw_ref: str
    data: dict
    received: str | None = None  # when the collector got it (ISO, UTC), if the format carries that


@dataclass
class Draft:
    """What one log record says happened. `hints` are the ways the log names a person: account, user_host, alias, ip, badge, device."""
    ts: str  # envelope v1.1 form: 2020-10-23T06:36:43.542Z
    action: str
    category: str
    service: str
    summary: str
    hints: dict = field(default_factory=dict)
    account: str | None = None
    workstation_id: str | None = None
    ip: str | None = None
    object: dict = field(default_factory=dict)  # any of id, type, content_hash, sensitivity, tags, owner
    payload: dict = field(default_factory=dict)
    result: dict = field(default_factory=dict)  # any of outcome, bytes, error, dest {domain, external}, gate
    data_component: str | None = None
    # Two feeds that saw one act give the same key, which is how ingest knows they are one event.
    merge_key: str | None = None
    alt_keys: list = field(default_factory=list)  # other keys the same act is known by in another feed, for a feed whose own key differs
    lane: str | None = None  # "findings": a product's own verdict about the person; "session": lock and sleep context; both kept out of the activity stream
    # Filled by ingest.
    feed: str = ""
    raw_ref: str = ""
    received: str | None = None
    adapter_version: str = ""

    def field_values(self) -> dict:
        """The COVERAGE_FIELDS values this draft carries, None for a field it does not."""
        dest = self.result.get("dest") or {}
        return {"ts": self.ts or None, "person": any(self.hints.values()) or None, "account": self.account, "workstation_id": self.workstation_id,
                "ip": self.ip, "object.id": self.object.get("id"), "object.content_hash": self.object.get("content_hash"),
                "result.bytes": self.result.get("bytes"), "result.dest": dest.get("domain"), "result.gate": self.result.get("gate"),
                "payload": self.payload or None, "object.sensitivity": self.object.get("sensitivity"),
                "object.tags": self.object.get("tags") or None, "payload.script_text": self.payload.get("script_text")}


@dataclass
class MapContext:
    """What an adapter may use while mapping one record: the input's time zone and the organisation's domain."""
    tz: str = "UTC"
    company_domain: str = ""
    source: str = ""  # the input file's name
    domain_at: Callable[[str], str] | None = None  # the company's domain in force at an envelope time (the org's history), when the caller has one
    skew_seconds: float = 0.0  # how far ahead the input's clock runs: the time an event has once ingest corrects it is its mapped time minus this

    def company_at(self, ts: str) -> str:
        """The company's domain at the event's corrected time; an adapter's mapped time is not yet skew-corrected."""
        if not self.domain_at:
            return self.company_domain
        return self.domain_at(shift(ts, -self.skew_seconds) if self.skew_seconds else ts)

    def is_out(self, domain: str | None, ts: str) -> bool:
        return external(domain, self.company_at(ts))

    def to_utc(self, naive: str, fmt: str, tz: str | None = None) -> str:
        """A wall-clock time in `tz` (default: the input's zone) as envelope time. A time with no daylight-saving ambiguity is exact; an ambiguous
        autumn hour takes the first occurrence."""
        at = datetime.strptime(naive, fmt)
        if at.tzinfo is None:
            at = at.replace(tzinfo=ZoneInfo(tz or self.tz))
        return iso_ms(at.astimezone(timezone.utc))


class Feed(Protocol):
    name: str
    version: str
    coverage: dict[str, str]
    # Minutes of silence inside a stretch of activity that count as a gap; None for a feed that records only when something happens (badge readers).
    expected_interval_minutes: int | None

    def read(self, path) -> Iterator[RawRecord]: ...

    def to_events(self, rec: RawRecord, ctx: MapContext) -> list[Draft]: ...


def iso_ms(at: datetime) -> str:
    at = at.astimezone(timezone.utc)
    return at.strftime("%Y-%m-%dT%H:%M:%S.") + f"{at.microsecond // 1000:03d}Z"


def parse_iso(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def shift(ts: str, seconds: float) -> str:
    return iso_ms(parse_iso(ts) + timedelta(seconds=seconds))


def epoch_ms(value: float | int | str, unit: str = "s") -> str:
    v = float(value)
    return iso_ms(datetime.fromtimestamp(v / (1000 if unit == "ms" else 1), tz=timezone.utc))


def measure_coverage(drafts: list[Draft]) -> dict[str, str]:
    """full when every draft carries the field, none when no draft does, else partial. No drafts at all is none throughout."""
    out = {}
    values = [d.field_values() for d in drafts]
    for f in COVERAGE_FIELDS:
        have = sum(1 for v in values if v[f] is not None)
        out[f] = "none" if have == 0 else "full" if have == len(drafts) else "partial"
    return out


SEARCH_WORDS = re.compile(r"[?&](?:q|query|search|term|keywords?)=([^&\s]+)", re.I)


def split_query(url: str) -> tuple[str, dict]:
    """A URL without its query string, and the query string as a payload entry of its own.

    What follows `?` can be anything a person typed, so a monitoring switch hides it as content; the rest of the URL is metadata. Splitting at the boundary,
    for every parameter and not a list of names, keeps a search word in `term=` out of the visible URL and an unrelated `?p=2` from being mistaken for one."""
    base, sep, query = url.partition("?")
    return base, ({"url_query": query} if query else {})


def json_object(line: str, ref: str) -> dict:
    """One JSON-lines record, which must be an object; anything else is a ValueError naming the file and line."""
    try:
        obj = json.loads(line)
    except ValueError as e:
        raise ValueError(f"{ref}: not JSON: {e}") from e
    if not isinstance(obj, dict):
        raise ValueError(f"{ref}: expected a JSON object, found {type(obj).__name__}")
    return obj


def csv_rows(path, first_line: int = 2) -> Iterator[tuple[int, dict]]:
    """(line number, row) for each CSV row; a file that is not CSV is a ValueError naming the file and line."""
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        try:
            for n, row in enumerate(reader, first_line):
                yield n, row
        except csv.Error as e:
            raise ValueError(f"{getattr(path, 'name', path)}:{reader.line_num}: not CSV: {e}") from e


def short_hash(*parts) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:16]


def external(domain: str | None, company_domain: str) -> bool:
    """Whether a destination domain is outside the company: true for any domain that is not the company's or a subdomain of it."""
    if not domain:
        return False
    d, c = domain.lower(), company_domain.lower()
    return not (c and (d == c or d.endswith("." + c)))
