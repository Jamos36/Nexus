"""Pseudonyms for analysts until a case opens (SCR-92 checklist item 8 of the 15, "pseudonyms until a case opens").

An analyst reading findings, profiles or events sees `person-1f3a9c20` and not a name, an account or an address. The alias is a keyed hash of the person's
id, so it is stable across days, runs of one store and every surface, and cannot be reversed or guessed without the key. Opening a case for one person, with
a recorded reason and by a role that may open cases, shows that person and no one else.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from datetime import datetime, timezone
from typing import Callable

from .util import ulid


class CaseError(PermissionError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class Pseudonymizer:
    def __init__(self, key: str):
        if not key:
            raise ValueError("a pseudonym key is required")
        self._key = key.encode()

    @classmethod
    def for_store(cls, store) -> "Pseudonymizer":
        """The key lives in the run's own store, made on first use, so one store always gives one person one alias."""
        rows = store.rows("select v from meta where k='pseudonym_key'")
        if rows:
            return cls(rows[0][0])
        key = secrets.token_hex(16)
        store.put("insert or ignore into meta values('pseudonym_key', ?)", (key,))
        return cls(store.rows("select v from meta where k='pseudonym_key'")[0][0])

    def alias(self, person_id: str) -> str:
        return "person-" + hmac.new(self._key, person_id.encode(), hashlib.sha256).hexdigest()[:8]


def _latest(org_source):
    org = org_source()
    return org.latest if hasattr(org, "latest") else org


class CaseBook:
    """Cases kept in the run's store. A case names one person, a reason and who opened it.

    `org_source` returns the run's own organisation: who may open or close a case comes from its roles and never from the caller, so a caller cannot
    grant itself the right by passing a roster of its own."""

    def __init__(self, store, org_source: Callable[[], object], clock: Callable[[], str] = _now):
        self.store, self.org_source, self.clock = store, org_source, clock

    def open(self, opened_by: str, person_id: str, reason: str) -> str:
        org = _latest(self.org_source)
        if org.person(opened_by).get("role_id") not in org.case_roles:
            raise CaseError(f"{opened_by} may not open a case")
        if not reason or not reason.strip():
            raise CaseError("a case needs a recorded reason")
        if person_id not in org.people:
            raise KeyError(person_id)
        at = self.clock()
        case_id = "case-" + ulid(datetime.strptime(at, "%Y-%m-%dT%H:%M:%S.%fZ"), f"{person_id}|{opened_by}|{reason}")
        self.store.put("insert into cases(case_id, person_id, reason, opened_by, opened_at, closed_at, closed_by) values(?,?,?,?,?,NULL,NULL)",
                       (case_id, person_id, reason.strip(), opened_by, at))
        return case_id

    def close(self, closed_by: str, case_id: str) -> None:
        org = _latest(self.org_source)
        if org.person(closed_by).get("role_id") not in org.case_roles:
            raise CaseError(f"{closed_by} may not close a case")
        self.store.put("update cases set closed_at=?, closed_by=? where case_id=? and closed_at is null", (self.clock(), closed_by, case_id))

    def open_persons(self) -> set[str]:
        return {r[0] for r in self.store.rows("select person_id from cases where closed_at is null")}

    def all(self) -> list[dict]:
        cols = ("case_id", "person_id", "reason", "opened_by", "opened_at", "closed_at", "closed_by")
        return [dict(zip(cols, r)) for r in self.store.rows(f"select {', '.join(cols)} from cases order by opened_at, case_id")]


def _local(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", ".", name.lower()).strip(".")


class AnalystView:
    """Findings, profiles and events as an analyst sees them: every person's id, name, account, workstation and mail address replaced by their alias,
    in the fields that name a person and inside any text, unless a case is open for that person.

    `org_source` returns the run's own organisation, every snapshot of it, so a person who left or moved is still hidden. A raw event (one carrying ground
    truth) and a sealed event are refused: an analyst reads events through `monitored_view`, and sealed ones only through counsel's lane."""

    def __init__(self, org_source: Callable[[], object], pseudonyms: Pseudonymizer, cases: CaseBook | None = None, sealed_ids: Callable[[], set] | None = None):
        self.org_source, self.pseud, self.cases, self._sealed = org_source, pseudonyms, cases, sealed_ids

    def _people(self) -> dict[str, list[str]]:
        org = self.org_source()
        snaps = org.snapshots if hasattr(org, "snapshots") else [org]
        names: dict[str, set[str]] = {}
        for snap in snaps:
            for pid, p in snap.people.items():
                names.setdefault(pid, set()).update({pid, p.get("account") or "", p.get("workstation_id") or "", p.get("name") or "",
                                                     f"{_local(p['name'])}@" if p.get("name") else ""})
        return {pid: sorted((t for t in toks if t), key=len, reverse=True) for pid, toks in names.items()}

    def session(self) -> Callable:
        """A `render` that reads the hidden people, open cases and sealed ids once, for one batch of events, findings or export rows, instead of once per
        node."""
        shown = self.cases.open_persons() if self.cases else set()
        pattern, sealed = self._pattern(shown), (self._sealed() if self._sealed else set())

        def render(obj):
            self._refuse(obj, sealed)
            return self._walk(obj, pattern)
        return render

    def render(self, obj):
        """A deep copy of a finding, profile, deviation or event with each hidden person replaced."""
        return self.session()(obj)

    def _pattern(self, shown: set[str]):
        """One pattern for every hidden person's tokens, longest first so a full name wins over its parts, and the alias each token stands for."""
        alias, words, locals_ = {}, [], []
        for pid, toks in self._people().items():
            if pid in shown:
                continue
            for tok in toks:
                (locals_ if tok.endswith("@") else words).append(tok)
                alias[tok.lower()] = self.pseud.alias(pid) + ("@" if tok.endswith("@") else "")
        if not alias:
            return None
        words.sort(key=len, reverse=True)
        locals_.sort(key=len, reverse=True)
        parts = [rf"(?<![A-Za-z0-9_])(?:{'|'.join(map(re.escape, words))})(?![A-Za-z0-9_])"] if words else []
        parts += [re.escape(t) for t in locals_]
        return re.compile("|".join(parts), re.I), alias

    def _refuse(self, node, sealed: set) -> None:
        if isinstance(node, dict):
            if "truth" in node and "event_id" in node:
                raise ValueError("a raw event carries ground truth; read it through monitored_view")
            if node.get("event_id") in sealed:
                raise PermissionError("a sealed event is only read through counsel's lane")
            for v in node.values():
                self._refuse(v, sealed)
        elif isinstance(node, list):
            for v in node:
                self._refuse(v, sealed)

    @staticmethod
    def _text(text: str, pattern) -> str:
        if pattern is None:
            return text
        rx, alias = pattern
        return rx.sub(lambda m: alias[m.group(0).lower()], text)

    def _walk(self, node, pattern):
        if isinstance(node, dict):
            return {self._text(k, pattern) if isinstance(k, str) else k: self._walk(v, pattern) for k, v in node.items()}
        if isinstance(node, list):
            return [self._walk(v, pattern) for v in node]
        if isinstance(node, str):
            return self._text(node, pattern)
        return node
