"""Intent (SCR-92 part feed-adapters): each adapter's declared coverage per envelope field (full, partial or none) is what its samples show.
Sysmon, PowerShell 4104 and Windows Security are read from unmodified OTRF Security Datasets records (MIT licence, see fixtures/feeds/NOTICE.md). The
other formats are read from files written to each product's documented layout: CERT r4.2 is public but its archive is too large to ship or fetch here, so
its sample is six invented rows in the published column layout, and the SIEM, mail, proxy, DLP and badge formats have no public recording. Those samples show
the adapters parse the documented layout, not that a real export parses; a real export of each is the gap the report names."""
from pathlib import Path

import pytest

from insider_sandbox.feeds import COVERAGE_FIELDS, MapContext, all_feeds, measure_coverage
from insider_sandbox.feeds.core import LEVELS

F = Path(__file__).parent / "fixtures" / "feeds"
OTRF = F / "otrf_windows.jsonl"
# (feed, sample file, input time zone, number of events the sample must yield)
SAMPLES = [
    ("win.sysmon", OTRF, "UTC", 14), ("win.powershell", OTRF, "UTC", 3), ("win.security", OTRF, "America/New_York", 9),
    ("win.sysmon", F / "sysmon_events.xml", "UTC", 2), ("win.printservice", F / "printservice.jsonl", "UTC", 1),
    ("uam.json", F / "uam.jsonl", "UTC", 10), ("uam.cef", F / "uam.cef", "UTC", 3), ("mail.trace", F / "mail_trace.csv", "UTC", 2),
    ("mail.audit", F / "mail_audit.jsonl", "UTC", 3), ("proxy.access", F / "proxy_access.log", "UTC", 5), ("dlp.events", F / "dlp_events.jsonl", "UTC", 3),
    ("pacs.badge", F / "pacs_badge.csv", "America/New_York", 4), ("cert.r42", F / "cert", "America/New_York", 6),
]


def drafts(feed_name, path, tz):
    feed = all_feeds()[feed_name]
    ctx = MapContext(tz=tz, company_domain="acme.example" if feed_name != "cert.r42" else "dtaa.com")
    return [d for rec in feed.read(path) for d in feed.to_events(rec, ctx)]


@pytest.mark.parametrize("feed,path,tz,count", SAMPLES, ids=[f"{s[0]}:{s[1].name}" for s in SAMPLES])
def test_sample_parses_and_matches_the_declared_coverage(feed, path, tz, count):
    got = drafts(feed, path, tz)
    assert len(got) == count
    declared = all_feeds()[feed].coverage
    assert set(declared) == set(COVERAGE_FIELDS) and set(declared.values()) <= set(LEVELS)
    # A file can carry events that exercise only part of an adapter (the OTRF Security recording has no 6416, say), so coverage is read per feed over
    # every sample of it below; this one checks that a declared "full" holds on this sample and a declared "none" never shows.
    measured = measure_coverage(got)
    for f in COVERAGE_FIELDS:
        if declared[f] == "full":
            assert measured[f] == "full", f
        if declared[f] == "none":
            assert measured[f] == "none", f


@pytest.mark.parametrize("feed", sorted({s[0] for s in SAMPLES}))
def test_declared_coverage_equals_the_measured_coverage_over_the_feeds_samples(feed):
    got = [d for f, p, tz, _ in SAMPLES if f == feed for d in drafts(f, p, tz)]
    assert measure_coverage(got) == all_feeds()[feed].coverage


def test_an_adapter_that_claims_more_than_it_delivers_is_caught():
    got = drafts("proxy.access", F / "proxy_access.log", "UTC")
    lying = {**all_feeds()["proxy.access"].coverage, "workstation_id": "full"}
    assert measure_coverage(got) != lying


def test_sysmon_times_are_utc_even_when_the_collector_labels_local_time_with_a_z():
    first = next(d for d in drafts("win.sysmon", OTRF, "UTC") if d.action == "endpoint.process_start")
    # The OTRF record has TimeCreated 2020-10-23T02:36:43.547Z but UtcTime 2020-10-23 06:36:43.542, which is the true UTC.
    assert first.ts == "2020-10-23T06:36:43.542Z"


def test_a_script_longer_than_one_record_is_one_event():
    got = drafts("win.powershell", F / "powershell_pc_fin.jsonl", "UTC")
    assert len(got) == 1
    assert got[0].payload["script_text"] == "$f = Get-ChildItem '\\\\fs01\\Finance' -Recurse; $f | Compress-Archive -DestinationPath C:\\Temp\\f.zip"
    assert (got[0].payload["parts"], got[0].payload["parts_expected"]) == (2, 2)
