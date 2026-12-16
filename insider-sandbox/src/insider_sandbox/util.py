"""Deterministic helpers. Replays must reproduce events, so nothing here reads the wall clock or global random state."""
from __future__ import annotations

import hashlib
import json
import random
from datetime import date, datetime, timedelta, timezone

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(text: str | bytes) -> str:
    if isinstance(text, str):
        text = text.encode("utf-8")
    return hashlib.sha256(text).hexdigest()


def rng(*parts) -> random.Random:
    """Independent stream per key; the same parts always give the same stream."""
    return random.Random(int(sha256_hex("|".join(str(p) for p in parts))[:16], 16))


def ulid(ts: datetime, seed_material: str) -> str:
    """ULID whose time part is the simulated time and whose random part is derived, so replays match."""
    ms = int(ts.replace(tzinfo=timezone.utc).timestamp() * 1000)
    rand = int(sha256_hex(seed_material)[:20], 16)  # 80 bits
    n = (ms << 80) | rand
    out = []
    for _ in range(26):
        out.append(_CROCKFORD[n & 31])
        n >>= 5
    return "".join(reversed(out))


def iso(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}Z"


def workday_date(start_date: str, day: int) -> date:
    d = date.fromisoformat(start_date)
    n = 0
    while True:
        if d.weekday() < 5:
            n += 1
            if n == day:
                return d
        d += timedelta(days=1)


def parse_hhmm(text: str) -> timedelta:
    h, m = text.split(":")
    return timedelta(hours=int(h), minutes=int(m))
