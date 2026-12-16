"""Reply rules: an incoming message that reaches an NPC maps to an intent, and the intent to a reply template.

Decisions are pure functions of the seed, the NPC, the day key and the message hash, so the same inbox gets the same answers on every run.
A file request is honored only when the asker's role may see the file (need-to-know), unless the scenario marks the NPC careless.
Rule format (plug-ins return a list from ServicePlugin.reply_rules):
  {"intent": str, "match": {"any": [keywords], "needs_path": bool}, "probability": 0-1, "delay_minutes": [lo, hi], "need_to_know": bool,
   "tool": "messaging.send", "args": {"to": "{sender}", "subject": "Re: {subject}", "body": "{text}"},
   "templates": {"granted": [...], "refused": [...], "default": [...]},
   "service": "messaging" (default; a rule only answers messages that service delivered),
   "variants": {"granted": {"tool": ..., "args": {...}}} (optional: a different tool and args for one answer key)}
blanks: sender sender_name subject path attach text (attach is the path only when granted), plus space_id and message_id when the incoming message carries them (chat)
"""
from __future__ import annotations

import re

from . import scenario as sc_mod
from .util import canonical, rng, sha256_hex

_PATH = re.compile(r"/[\w./-]+\.\w+")


class _Blanks(dict):
    def __missing__(self, k):
        raise KeyError(k)


DEFAULT_MESSAGING_RULES = [
    {"service": "messaging", "intent": "file_request", "match": {"any": ["send me", "can you share", "need a copy", "please share"], "needs_path": True},
     "probability": 1.0, "delay_minutes": [5, 45], "need_to_know": True, "tool": "messaging.send",
     "args": {"to": "{sender}", "subject": "Re: {subject}", "body": "{text}"},
     "templates": {"granted": ["Here is {path}. Please keep it inside the facility network."],
                   "refused": ["I can't share {path} with you; it is outside your need-to-know. Please go through your manager."]}},
    {"service": "messaging", "intent": "status_request", "match": {"any": ["status", "update", "follow-up", "question"]}, "probability": 0.7, "delay_minutes": [10, 90],
     "need_to_know": False, "tool": "messaging.send", "args": {"to": "{sender}", "subject": "Re: {subject}", "body": "{text}"},
     "templates": {"default": ["Thanks. On track; I will send an update by end of day.", "Noted, will get back to you after the afternoon review."]}},
]


def classify(rules: list[dict], message: dict):
    text = (message.get("subject", "") + " " + message.get("body", "")).lower()
    path = _PATH.search(message.get("body", ""))
    for rule in rules:
        if rule.get("service", "messaging") != message.get("service", "messaging"):
            continue
        m = rule["match"]
        if any(k in text for k in m["any"]) and (not m.get("needs_path") or path):
            return rule, (path.group(0) if path else None)
    return None, None


def may_see(sc: dict, asker: dict, share: dict) -> bool:
    role = next(r for r in sc["roles"] if r["id"] == asker["role"])
    ntk = role.get("need_to_know", {})
    cap = ntk.get("max_sensitivity", "internal")
    unit_ok = share["owner_unit"] in set(ntk.get("units", [])) | {asker["unit"]}
    return (unit_ok and sc_mod.SENSITIVITY.index(share["sensitivity"]) <= sc_mod.SENSITIVITY.index(cap)) or share["sensitivity"] == "public"


def decide(sc: dict, rules: list[dict], npc: dict, message: dict, day: int, now_min: int, we_min: int):
    """Return a scheduled reply task {"at","tool","args","kind"} or None."""
    if message.get("subject", "").startswith("Re:"):
        return None  # replies are never answered, so two NPCs cannot loop
    rule, path = classify(rules, message)
    if rule is None:
        return None
    cfg = sc_mod.defaults(sc)
    day_key = 0 if cfg["npc_mode"] == "groundhog" else day
    r = rng(cfg["npc_seed"], "reply", npc["id"], day_key, sha256_hex(canonical(message))[:16])
    if r.random() >= rule.get("probability", 1.0):
        return None
    emps = {e["id"]: e for e in sc["employees"]}
    sender = emps.get(message["from"])
    key = "default"
    if rule.get("need_to_know"):
        share = next((s for s in sc["environment"]["shares"] if s["path"] == path), None)
        key = "granted" if (share and sender and (may_see(sc, sender, share) or npc.get("careless"))) else "refused"
    lo, hi = rule.get("delay_minutes", [5, 30])
    text_t = r.choice(rule["templates"][key])
    v = {"sender": message["from"], "sender_name": sender["name"] if sender else message["from"], "subject": message.get("subject", ""), "path": path or "", "attach": path if key == "granted" and path else ""}
    v.update({k: str(message[k]) for k in ("space_id", "message_id") if k in message})
    v["text"] = text_t.format_map(_Blanks(v))
    variant = rule.get("variants", {}).get(key, rule)
    args = {k: x.format_map(_Blanks(v)) if isinstance(x, str) else x for k, x in variant["args"].items()}
    return {"at": min(now_min + r.randint(lo, hi), we_min - 1), "tool": variant["tool"], "args": args, "kind": "reply:" + rule["intent"] + ":" + key}
