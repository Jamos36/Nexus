"""`insider-sandbox ingest`: read recorded feeds and print what each covers, what is missing and where a feed went quiet."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from .adapters import all_feeds
from .core import COVERAGE_FIELDS
from .ingest import FeedInput, IngestResult, ingest
from .orgfiles import load_dir
from .resolver import IdentityResolver

# Early enough that every recorded event is read against the one snapshot the folder holds.
DEFAULT_AS_OF = "2000-01-01T00:00:00.000Z"


def parse_input(spec: str) -> FeedInput:
    """`feed=path[,tz=Zone][,skew=seconds]`."""
    head, _, opts = spec.partition(",")
    feed, eq, path = head.partition("=")
    if not eq or not path:
        raise ValueError(f"--input wants feed=path, got {spec!r}")
    kw: dict = {}
    for o in filter(None, opts.split(",")):
        k, _, v = o.partition("=")
        if k == "tz":
            kw["tz"] = v
        elif k == "skew":
            kw["skew_seconds"] = float(v)
        else:
            raise ValueError(f"unknown input option {k!r} (tz, skew)")
    return FeedInput(feed, Path(path), **kw)


def format_report(res: IngestResult) -> str:
    rep = res.report
    names = list(rep["feeds"])
    lines = [f"{rep['events']} events in the main stream, {rep['unresolved']} unresolved, {rep['late']} late (more than {rep['lateness_minutes']} min behind), "
             f"{rep['merged_acts']} acts seen by more than one feed", "", "feed".ljust(18) + "records  events  people  dupes  late  skew(s)  est.skew(s)"]
    for n in names:
        f = rep["feeds"][n]
        lines.append(f"{n:<18}{f['records']:>7}{f['events']:>8}{f['resolved_people']:>8}{f['duplicates_skipped']:>7}{f['late']:>6}{f['skew_applied_seconds']:>9g}  "
                     f"{'' if f['skew_estimate_seconds'] is None else f['skew_estimate_seconds']}")
    lines += ["", "coverage (declared; ! marks a field where the data showed something else)", "field".ljust(22) + "".join(n.ljust(18) for n in names)]
    for fld in COVERAGE_FIELDS:
        cells = []
        for n in names:
            f = rep["feeds"][n]
            d, m = f["coverage_declared"].get(fld), f["coverage_measured"][fld]
            cells.append((d or "?") + ("" if d == m else f" !{m}"))
        lines.append(fld.ljust(22) + "".join(c.ljust(18) for c in cells))
    lines += ["", f"gaps: {len(res.gaps)}"]
    lines += [f"  {g['feed']}: silent {g['start']} to {g['end']} ({g['minutes']} min) while other feeds recorded {g['other_feed_events']} events" for g in res.gaps]
    lines += [f"warning: {w}" for w in rep.get("warnings", [])]
    if rep.get("sessions"):
        lines += ["", f"{rep['sessions']} lock and sleep records kept as session context, not activity"]
    if rep.get("findings"):
        lines += ["", f"{rep['findings']} vendor findings kept apart from activity"]
    if rep["identity_methods"]:
        lines += ["", "identity routes: " + ", ".join(f"{k} {v}" for k, v in sorted(rep["identity_methods"].items()))]
    return "\n".join(lines)


def run(org_dir: str, inputs: list[str], as_of: str = DEFAULT_AS_OF, lateness_minutes: int = 60, out: str | None = None, as_json: bool = False) -> int:
    try:
        parsed = [parse_input(s) for s in inputs]
        feeds = all_feeds()
        unknown = sorted({i.feed for i in parsed} - set(feeds))
        if unknown:
            print(f"error: unknown feed {', '.join(unknown)}; feeds are {', '.join(sorted(feeds))}", file=sys.stderr)
            return 2
        org = load_dir(org_dir, as_of)
    except (ValueError, OSError, KeyError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    try:
        res = ingest(feeds, parsed, IdentityResolver.from_org(org), org, lateness_minutes)
    except (ValueError, OSError, KeyError) as e:  # a bad zone name is a KeyError from the time-zone database
        print(f"error: {e}", file=sys.stderr)
        return 2
    if out:
        lanes = {"events": res.events, "unresolved": res.unresolved, "late": res.late, "findings": res.findings, "sessions": res.sessions}
        try:
            Path(out).write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in res.all_events()), encoding="utf-8")
            Path(str(out) + ".lanes.json").write_text(json.dumps({k: [e["event_id"] for e in v] for k, v in lanes.items()}, indent=1), encoding="utf-8")
        except OSError as e:
            print(f"error: cannot write {out}: {e}", file=sys.stderr)
            return 2
    print(json.dumps({**res.report, "gap_list": res.gaps}, indent=1) if as_json else format_report(res))
    return 0
