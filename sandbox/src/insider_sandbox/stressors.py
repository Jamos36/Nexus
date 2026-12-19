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


def private_life_block(active: list[tuple[dict, float, str]], band: str) -> str:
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
    return "\n".join(lines)


# ---- turning under pressure ---------------------------------------------------------------------------------
def offer_chance(load: float, threshold: float, rate: float) -> float:
    """Chance of an outside offer on one evening: `rate` at the threshold, rising in a straight line to every evening at load 100.
    A person in crisis is approached more often than one who only just crossed the line."""
    over = max(0.0, min(1.0, (load - threshold) / max(1.0, 100 - threshold)))
    return min(1.0, rate + (1 - rate) * over)


def turn_chance(load: float, threshold: float, persona: dict | None, declined: int) -> float:
    """Chance that a stressed person says yes to an offer when the stress numbers decide (the model gave no usable answer, or the
    run's turning decider is `pressure`). It rises with how far the load is past the threshold (up to +0.45), the Dark Triad mean
    (up to +0.3), low conscientiousness and agreeableness (+/-0.1) and every earlier offer turned down (+0.1 each: the pull builds).
    Clamped to 0.02-0.95, so nobody is certain either way."""
    over = max(0.0, min(1.0, (load - threshold) / max(1.0, 100 - threshold)))
    p = persona or {}
    dark_triad = p.get("dark_triad") or {}
    dark = sum(float(dark_triad.get(k, 0)) for k in ("machiavellianism", "narcissism", "psychopathy")) / 3
    big_five = p.get("big_five") or {}
    restraint = (float(big_five.get("conscientiousness", 0.5)) + float(big_five.get("agreeableness", 0.5))) / 2
    chance = 0.1 + 0.45 * over + 0.3 * dark + 0.2 * (0.5 - restraint) + 0.1 * declined
    return round(min(0.95, max(0.02, chance)), 3)


# ---- events through the week ---------------------------------------------------------------------------------
# What happens in a person's week for each built-in stressor: (worse, better). A custom stressor uses its label.
WEEK_EVENTS = {
    "debt": (["A collections agency called twice about an overdue card.", "A car repair bill came that you cannot cover.",
              "Your rent went up and the landlord wants it on time."],
             ["You paid off one small card.", "A friend lent you enough to cover this month."]),
    "bankruptcy": (["Your bank froze another account.", "A letter came about a court date for the bankruptcy filing."],
                   ["Your lawyer found a way to keep the car.", "The court gave you more time."]),
    "gambling": (["You lost a large bet chasing earlier losses.", "You took a cash advance to cover a bet."],
                 ["You went a few days without betting.", "A small win covered one of the debts."]),
    "depression": (["You barely slept and could not get going this morning.", "You cancelled plans and stayed in alone."],
                   ["A good talk with a friend lifted your mood a little.", "You slept well for the first time in days."]),
    "marital": (["A bad argument at home went on late into the night.", "Your partner mentioned seeing a lawyer."],
                ["You and your partner had a calm evening together.", "You agreed to try counseling."]),
    "bereavement": (["Sorting out the funeral bills reopened the grief.", "An anniversary of the death came round."],
                    ["Family helped with the arrangements.", "You had a quiet day remembering the good times."]),
    "illness": (["A test result came back worse than hoped.", "Another specialist bill arrived."],
                ["The doctor said the treatment is working.", "Insurance agreed to cover a large bill."]),
    "legal": (["Your lawyer asked for another large retainer.", "A court date was moved up."],
              ["The other side offered to settle.", "A hearing went better than expected."]),
    "passed_over": (["The person promoted over you was praised in the all-hands.", "You were left off a meeting you used to lead."],
                    ["Your manager hinted you are next in line.", "A senior colleague praised your work."]),
    "improvement_plan": (["You missed a target on your improvement plan.", "HR scheduled a check-in on your plan."],
                         ["You hit this week's plan target.", "Your manager said the plan is on track."]),
    "layoff": (["A rumor says your team is first on the layoff list.", "Two people on a nearby team were let go today."],
               ["Leadership said there will be no more cuts this quarter.", "Your project got funded for another year."]),
    "manager_conflict": (["Your manager criticized your work in front of the team.", "Your manager went over your head on a decision."],
                         ["Your manager thanked you for a fix.", "A one-on-one with your manager went well."]),
}
NEW_TROUBLE_SHARE = 0.15  # of week events, the share that starts a stressor the person did not have


def week_event(r, levels: dict[str, float], cat: dict[str, dict], neuroticism: float) -> tuple[str, int, str]:
    """One thing that happens to a person during the week: (stressor kind, signed change, what happened).

    `r` is the caller's seeded random stream and `levels` the person's current base levels. Most events move a stressor the person
    already has; some start a new one. Whether it gets worse leans on neuroticism (0.5 gives an even chance; 0.8 worse 56% of the time).
    A change is 5 to 18 points, below the 20-point line at which the engine also writes "got much worse" or "got much better"."""
    held = sorted(k for k, lv in levels.items() if lv > 0)
    fresh = sorted(k for k in WEEK_EVENTS if k in cat and levels.get(k, 0) <= 0)
    if not held or (fresh and r.random() < NEW_TROUBLE_SHARE):
        kind, worse = r.choice(fresh or sorted(cat)), True
    else:
        kind = r.choice(held)
        worse = r.random() < 0.5 + 0.2 * (neuroticism - 0.5)
    size = r.randint(5, 18)
    words = WEEK_EVENTS.get(kind)
    text = r.choice(words[0 if worse else 1]) if words else f"{cat[kind]['label']} got {'worse' if worse else 'a little better'}."
    return kind, size if worse else -size, text


def poke(r, levels: dict[str, float], cat: dict[str, dict], up: bool) -> dict[str, int]:
    """New base levels after an operator's + or - press: + raises two or three random stressors (any in the catalog) by 10 to 30 points;
    - lowers two or three of the person's current stressors by the same, and one that reaches 0 ends. Returns only the kinds that moved."""
    pool = sorted(cat) if up else sorted(k for k, lv in levels.items() if lv > 0)
    out = {}
    for kind in r.sample(pool, min(len(pool), r.randint(2, 3))):
        step = r.randint(10, 30)
        out[kind] = int(min(100, max(0, round(levels.get(kind, 0)) + (step if up else -step))))
    return {k: v for k, v in out.items() if v != round(levels.get(k, 0))}
