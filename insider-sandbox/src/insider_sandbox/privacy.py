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


class CaseBook:
    """Cases kept in the run's store. A case names one person, a reason and who opened it."""

    def __init__(self, store, clock: Callable[[], str] = _now):
        self.store, self.clock = store, clock

    def open(self, org, opened_by: str, person_id: str, reason: str) -> str:
        role = org.person(opened_by).get("role_id")
        if role not in org.case_roles:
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

    def close(self, org, closed_by: str, case_id: str) -> None:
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
    in the fields that name a person and inside any text, unless a case is open for that person."""

    def __init__(self, org, pseudonyms: Pseudonymizer, cases: CaseBook | None = None):
        self.org, self.pseud, self.cases = org, pseudonyms, cases
        self._names: dict[str, list[str]] = {}
        for pid, p in org.people.items():
            toks = {pid, p.get("account") or "", p.get("workstation_id") or "", p.get("name") or "", f"{_local(p['name'])}@" if p.get("name") else ""}
            self._names[pid] = sorted((t for t in toks if t), key=len, reverse=True)

    def _hidden(self) -> list[str]:
        shown = self.cases.open_persons() if self.cases else set()
        return [p for p in self.org.people if p not in shown]

    def _text(self, text: str, hidden: list[str]) -> str:
        for pid in hidden:
            alias = self.pseud.alias(pid)
            for tok in self._names[pid]:
                if tok.endswith("@"):
                    text = re.sub(re.escape(tok), alias + "@", text, flags=re.I)
                else:
                    text = re.sub(rf"(?<![A-Za-z0-9_]){re.escape(tok)}(?![A-Za-z0-9_])", alias, text, flags=re.I)
        return text

    def render(self, obj):
        """A deep copy of a finding, profile, deviation or event with each hidden person replaced."""
        hidden = self._hidden()
        return self._walk(obj, hidden)

    def _walk(self, node, hidden):
        if isinstance(node, dict):
            return {self._text(k, hidden) if isinstance(k, str) else k: self._walk(v, hidden) for k, v in node.items()}
        if isinstance(node, list):
            return [self._walk(v, hidden) for v in node]
        if isinstance(node, str):
            return self._text(node, hidden)
        return node
