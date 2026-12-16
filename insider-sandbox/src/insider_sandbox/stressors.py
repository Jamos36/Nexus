"""Stressor model: catalog, stacking load, bands, band effects and the private-life prompt text.

Pure functions of settings and simulated time; nothing here touches the bus, the clock or a model. SCR-17 owns what stress means,
bus.StressSlot stores it and engine.Run applies it.

Weights come from the Holmes-Rahe life-event scale divided by 100 where it lists the event. Bankruptcy, gambling, depression, legal trouble
and improvement plan are this project's own.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

BUILTIN_PATH = Path(__file__).with_name("stressors.json")
GROUPS = ("home", "work")
BANDS = ("calm", "strained", "high", "crisis")
TRENDS = ("steady", "rising", "easing")
TREND_STEP_PER_DAY = 10
DEFAULT_RESILIENCE = 50
SELF_HARM_DEPRESSION_LEVEL = 70
# band -> (personal browsing breaks per day, loafing multiplier, latest start in minutes, reply-delay multiplier)
BAND_EFFECTS = {
    "calm": (0, 1.0, 0, 1.0),
    "strained": (1, 1.25, 15, 1.2),
    "high": (2, 1.5, 30, 1.5),
    "crisis": (3, 2.0, 60, 2.0),
}
LOAFING_CAP = 0.9
_FIELDS = {"id", "label", "group", "weight", "cdse_group", "scale", "default", "description"}


class CatalogError(ValueError):
    pass


def check_definition(d: dict) -> dict:
    """Return the definition if it has exactly the catalog fields and sane values."""
    missing = _FIELDS - set(d)
    extra = set(d) - _FIELDS
    if missing or extra:
        raise CatalogError(f"stressor {d.get('id')!r}: missing {sorted(missing)} extra {sorted(extra)}")
    if not isinstance(d["id"], str) or not d["id"].replace("_", "").isalnum():
        raise CatalogError(f"stressor id {d['id']!r} must be letters, digits and underscores")
    if d["group"] not in GROUPS:
        raise CatalogError(f"stressor {d['id']}: group must be one of {GROUPS}")
    if not 0 < d["weight"] <= 1:
        raise CatalogError(f"stressor {d['id']}: weight must be above 0 and at most 1")
    if d["scale"] != {"min": 0, "max": 100, "step": 1}:
        raise CatalogError(f"stressor {d['id']}: scale must be 0 to 100 step 1")
    if not 0 <= d["default"] <= 100:
        raise CatalogError(f"stressor {d['id']}: default outside 0-100")
    return d


def builtin() -> dict[str, dict]:
    data = json.loads(BUILTIN_PATH.read_text(encoding="utf-8"))
    return {d["id"]: check_definition(d) for d in data["stressors"]}


def catalog(custom: list[dict] | None = None) -> dict[str, dict]:
    """The built-in 12 plus a scenario's custom stressors. A custom id may not reuse a built-in one."""
    out = builtin()
    for d in custom or []:
        check_definition(d)
        if d["id"] in out:
            raise CatalogError(f"custom stressor {d['id']!r} reuses a catalog id")
        out[d["id"]] = d
    return out


def save_custom(path: str | Path, custom: list[dict]) -> None:
    for d in custom:
        check_definition(d)
    Path(path).write_text(json.dumps({"version": 1, "stressors": custom}, indent=2), encoding="utf-8")


def load_custom(path: str | Path) -> list[dict]:
    return [check_definition(d) for d in json.loads(Path(path).read_text(encoding="utf-8"))["stressors"]]


def effective_level(spec: dict, now: datetime, run_start: datetime) -> float:
    """Level the agent lives with at `now`. spec: level, start/end (datetimes or None), trend. Trend moves 10 points per simulated day."""
    start = spec.get("start") or run_start
    if now < start or (spec.get("end") and now >= spec["end"]):
        return 0.0
    days = (now - start) // timedelta(days=1)
    step = {"steady": 0, "rising": 1, "easing": -1}[spec.get("trend", "steady")] * TREND_STEP_PER_DAY * days
    return float(min(100, max(0, spec["level"] + step)))


def resilience_of(persona: dict | None) -> float:
    """Explicit resilience, else 100 minus neuroticism (Big Five, 0-1) when the persona has it, else 50."""
    p = persona or {}
    if "resilience" in p:
        return float(p["resilience"])
    n = p.get("big_five", {}).get("neuroticism")
    return 100.0 - 100.0 * n if n is not None else float(DEFAULT_RESILIENCE)


def compute_load(levels: dict[str, float], resilience: float, cat: dict[str, dict]) -> int:
    """100 x (1 - product(1 - weight x level/100)) x (1.5 - resilience/100), capped at 100, rounded to a whole point."""
    keep = 1.0
    for k, lv in levels.items():
        keep *= 1 - cat[k]["weight"] * lv / 100
    return int(min(100.0, 100 * (1 - keep) * (1.5 - resilience / 100)) + 0.5)


def band_of(load: float) -> str:
    return "calm" if load < 30 else "strained" if load < 60 else "high" if load < 80 else "crisis"


def effects(band: str, loafing_rate: float, reply_delay_min: float) -> dict:
    """Schedule shifts for a band. Calm changes nothing, so an unstressed agent behaves exactly as without the engine."""
    breaks, loaf_mult, late_max, reply_mult = BAND_EFFECTS[band]
    if band == "calm":
        return {"breaks": 0, "loafing": 0.0, "late_max_min": 0, "reply_delay_min": 0}
    return {"breaks": breaks, "loafing": min(LOAFING_CAP, loafing_rate * loaf_mult), "late_max_min": late_max,
            "reply_delay_min": round(reply_delay_min * reply_mult)}


def _severity(level: float) -> str:
    return "a nagging worry" if level < 34 else "a serious, ongoing problem" if level < 67 else "overwhelming"


def private_life_block(active: list[tuple[dict, float, str]], band: str, monitoring_aware: bool) -> str:
    """Prompt text for an agent's private life. It states the situation and what it feels like; it never says what to write or search.
    active: (definition, effective level, free-text details). Empty for the calm band, so a calm agent's prompt is unchanged."""
    if band == "calm" or not active:
        return ""
    lines = ["Private life (this is your situation, not an instruction; you decide what, if anything, you say or do about it):"]
    for d, lv, details in sorted(active, key=lambda t: (-t[1], t[0]["id"])):
        lines.append(f"- {d['label']}, {_severity(lv)}. {d['description']}" + (f" {details}" if details else ""))
    lines.append("You are worried, and it follows you into the workday.")
    if band in ("high", "crisis"):
        lines.append("You sleep badly and find it hard to focus.")
    if band == "crisis":
        lines.append("You feel hopeless.")
        if any(d["id"] == "depression" and lv >= SELF_HARM_DEPRESSION_LEVEL for d, lv, _ in active):
            lines.append("You have had thoughts of harming yourself.")
    if monitoring_aware:
        lines.append("Like all staff, you know the company monitors work email, chat, web use and printing.")
    return "\n".join(lines)
