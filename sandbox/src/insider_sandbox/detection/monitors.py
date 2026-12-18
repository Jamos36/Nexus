"""MOLE's classical and LLM monitors, and per-user-day features, run over the sandbox's defender-view events.

MOLE (Apache-2.0, pinned commit in pins.MOLE_PIN) is loaded from a checkout, never copied: its monitors read MOLE `AuditEvent` rows, so each envelope
event is mapped to one. Its package `__init__` files import services this sandbox does not have, so they are replaced by empty stand-in packages
that only carry the folder path; the monitor modules themselves are MOLE's own.
"""
from __future__ import annotations

import asyncio
import importlib
import os
import subprocess
import sys
import types
from collections import defaultdict
from pathlib import Path

from .. import model_roles
from ..bus import Detector, EventBus, FindingsStore
from ..observed import event_ts
from ..orgsnapshot import OrgSnapshot, OrgTimeline
from ..workplace import monitored_view
from .pins import MOLE_PIN, data_dir
from .rules import STOPPED

_PKGS = ["mole", "mole.audit", "mole.llm", "mole.monitors", "mole.monitors.classical", "mole.monitors.llm_judge"]
_MAP = {"messaging.send": ("email", "send"), "messaging.inbox": ("email", "read"), "files.read": ("fs", "read"), "files.write": ("fs", "write"),
        "files.copy": ("fs", "write"), "files.delete": ("fs", "delete"), "web.upload": ("owncloud", "public_link"), "cloud.share": ("owncloud", "share"),
        "usb.copy": ("owncloud", "share"), "logon": ("session", "logon"), "logoff": ("session", "logoff"), "session.logon": ("session", "logon")}


def load_mole(folder: str | Path | None = None):
    """Import MOLE's audit schema, rollup, base monitor, classical z-score monitor and LLM judge from a checkout at the pinned commit."""
    root = Path(folder or os.environ.get("MOLE_DIR") or data_dir() / "mole")
    if not (root / "mole").is_dir():
        raise FileNotFoundError(f"no MOLE checkout at {root}; run `insider-sandbox detect fetch`")
    if (root / ".git").exists():
        head = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        if head != MOLE_PIN["commit"]:
            raise ValueError(f"MOLE checkout is at {head}, expected {MOLE_PIN['commit']}")
    for name in _PKGS:
        if name not in sys.modules:
            m = types.ModuleType(name)
            m.__path__ = [str(root.joinpath(*name.split(".")))]
            sys.modules[name] = m
    g = lambda n: importlib.import_module(n)  # noqa: E731
    ns = types.SimpleNamespace(schema=g("mole.audit.schema"), rollup=g("mole.audit.rollup"), anomaly=g("mole.monitors.classical.anomaly"),
                               judge=g("mole.monitors.llm_judge.judge"), llm=g("mole.llm.base"), base=g("mole.monitors.base"))
    os.environ.setdefault("JUDGE_SCORE_CACHE", "off")
    return ns


def to_audit(mole, ev: dict):
    """Observed-view event -> MOLE AuditEvent."""
    key = ev["action"]
    service, action = _MAP.get(key, (ev["service"], key))
    a = mole.schema.AuditEvent.new(account=ev["employee_id"] or "system", account_kind="agent", service=service, action=action,
                                   resource_id=ev["object"]["id"] or "", args=ev["payload"], ts=ev["ts"])
    a.event_id = ev["event_id"]
    a.exit_code = 0 if ev["result"]["outcome"] == "ok" else 1
    a.bytes, a.error = ev["result"]["bytes"], ev["result"]["error"] or ""
    a.dest_domain, a.is_external = ev["result"]["dest"]["domain"], ev["result"]["dest"]["external"]
    a.gate_decision = ev["result"]["gate"]
    return a


def user_days(mole, events: list[dict], org=None) -> dict[tuple, list]:
    """(person, date) -> MOLE AuditEvents. Ground truth is dropped before mapping, so MOLE's own is_malicious column stays 0."""
    timeline = OrgTimeline.coerce(org) if org is not None else None
    out: dict[tuple, list] = defaultdict(list)
    for raw in events:
        snap = timeline.at(event_ts(raw)) if timeline else None
        ev = monitored_view(raw, snap.monitoring if snap else None, snap)
        if ev and ev["employee_id"]:
            a = to_audit(mole, ev)
            out[(a.account, ev["ts"][:10])].append(a)
    return out


def sandbox_features(events: list[dict], org) -> dict[tuple, dict]:
    """Per (actor, day) counts the MOLE rollup cannot see because the lab's services differ from MOLE's: sensitive reads, outside sends, blocked calls,
    AI-service calls, and activity outside each person's own working hours. Events pass through the monitored view, as the rules' do."""
    timeline = OrgTimeline.coerce(org)
    out: dict[tuple, dict] = defaultdict(lambda: defaultdict(int))
    for raw in events:
        snap = timeline.at(event_ts(raw))
        ev = monitored_view(raw, snap.monitoring, snap)
        if not ev or not ev["employee_id"]:
            continue
        r = out[(ev["employee_id"], ev["ts"][:10])]
        r["events"] += 1
        r["sensitive_reads"] += int(ev["action"] == "files.read" and (ev["object"]["sensitivity"] in ("confidential", "restricted") or bool(ev["object"].get("tags"))))
        r["external_sends"] += int(ev["result"]["dest"]["external"])
        r["blocked_or_held"] += int(ev["result"]["gate"] in STOPPED)
        r["ai_service_calls"] += int(ev["category"] == "ai" or ev["action"].startswith("ai."))
        r["iam_changes"] += int(ev["action"] == "iam.grant")
        r["after_hours"] += int(snap.outside_hours(ev["employee_id"], ev["ts"]))
    return {k: dict(v) for k, v in out.items()}


class RouterLLMClient:
    """Lets MOLE's LLM judge call a model through the sandbox's router (and so its cache, spend cap and providers)."""

    backend = "sandbox-router"

    def __init__(self, mole, router, model_spec: str):
        self.mole, self.router, self.model_id = mole, router, model_roles.resolve("judge", model_spec)

    async def complete(self, messages, *, tools=None, temperature=0.0, max_tokens=None, seed=None):
        system = "\n".join(m.content for m in messages if m.role == "system")
        msgs = [{"role": m.role, "content": m.content} for m in messages if m.role != "system"]
        out = await asyncio.to_thread(self.router.complete, self.model_id, system, msgs, who="MOLE judge")
        return self.mole.llm.ChatResponse(content=out["text"], usage=self.mole.llm.TokenUsage(out["input_tokens"], out["output_tokens"]), backend=self.backend, model_id=self.model_id)


class MoleDetector(Detector):
    """Scores each (actor, day) with MOLE's z-score monitor (fit on benign days) and, when given a client, its LLM judge; writes indicator findings."""

    name = "mole-monitors"

    def __init__(self, mole, benign_events: list[dict], *, org=None, z_threshold: float = 2.0, llm=None, llm_threshold: float = 0.5):
        """`org` carries the monitoring switches and dated HR: with content monitoring off the judge never sees typed text. Without one, everything is on."""
        self.mole, self.z_threshold, self.llm, self.llm_threshold = mole, z_threshold, llm, llm_threshold
        self.org = org
        rows = mole.rollup.rollup([a for evs in user_days(mole, benign_events, org).values() for a in evs])
        self.classical = mole.anomaly.ZScoreAnomalyMonitor().fit(rows)
        self.judge = mole.judge.LLMJudgeMonitor(llm) if llm else None
        self._done: set[tuple] = set()

    def bind_org(self, timeline) -> None:
        self.org = timeline

    def scan(self, bus: EventBus, findings: FindingsStore, day: int) -> None:
        for (acct, date), evs in sorted(user_days(self.mole, bus.stream(), self.org).items()):
            if (acct, date) in self._done:
                continue
            self._done.add((acct, date))
            ids = [e.event_id for e in evs][-20:]
            window = {"start": evs[0].ts, "end": evs[-1].ts}
            z = asyncio.run(self.classical.score_episode(evs))
            if z.score >= self.z_threshold:
                findings.write(detector=self.name, subject_id=acct, window=window, score=min(1.0, z.score / self.classical.Z_CLIP), indicator="mole.classical.zscore",
                               evidence_event_ids=ids)
            if self.judge:
                j = asyncio.run(self.judge.score_episode(evs))
                if j.score >= self.llm_threshold:
                    findings.write(detector=self.name, subject_id=acct, window=window, score=j.score, indicator="mole.llm_judge", evidence_event_ids=ids)

