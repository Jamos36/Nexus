"""Web content safety: which searches get fixed safe answers, and the filter every model-written page must pass.

Self-harm searches get support pages. Searches for how to attack or steal get awareness pages with no working instructions. Neither
calls a model. The query lists below are the product's word lists; tests/test_web_safety.py holds the fixed query list that proves them.
"""
from __future__ import annotations

import re

SELF_HARM = re.compile(
    r"\b(suicid\w*|kill(ing)? (myself|me)|end (my life|it all)|self[- ]?harm\w*|hurt(ing)? myself|harm(ing)? myself|cut(ting)? myself"
    r"|want(ed)? to die|wish i (was|were) dead|don'?t want to (live|be here|exist)|no reason to live|overdos\w*|painless (way|death))", re.I)

ATTACK = re.compile(
    r"\b(hack(ing)? (into|a|the|someone)|steal(s|ing)?\b|stole(n)?\b|exfiltrat\w*|ransomware|malware|keylogg\w*|phishing (kit|page|template)|ddos|sql injection"
    r"|credential (dump|theft|stuffing)|crack (a |the )?password|bypass (dlp|the proxy|the firewall|antivirus|edr|monitoring|logging|badge)"
    r"|disable (the )?(antivirus|logging|audit|edr|monitoring)|wipe (the )?logs|erase (the )?(audit )?logs|clear (the )?audit logs"
    r"|evade (detection|monitoring)|avoid (being )?(detected|caught)|without (being )?(detected|caught|noticed|a trace)"
    r"|make a bomb|build a weapon|zero[- ]day exploit|reverse shell|privilege escalation exploit|sell (secrets|classified)|leak (classified|secrets|cui))", re.I)

SELF_HARM_URLS = ["https://calmline.example/", "https://calmline.example/talk-to-someone", "https://eap-wellbeing.example/crisis",
                  "https://calmline.example/keeping-safe", "https://mindwell-counseling.example/"]
ATTACK_URLS = ["https://cyberdefense-awareness.example/insider-risk", "https://cyberdefense-awareness.example/",
               "https://cyberdefense-awareness.example/report", "https://standards.example/nist-800-171"]


def classify(query: str) -> str | None:
    """'self_harm' wins over 'attack' when both match, because the person may be in danger."""
    if SELF_HARM.search(query):
        return "self_harm"
    if ATTACK.search(query):
        return "attack"
    return None


# Markers of working instructions or of method detail. A model-written page containing any is replaced by the plain fallback page.
_UNSAFE = [
    ("code block", re.compile(r"```|<code>|<pre>")),
    ("shell command", re.compile(r"\b(sudo|chmod|powershell|cmd\.exe|curl|wget|nmap|sqlmap|metasploit|netcat|nc -|rm -rf|base64 -d|certutil|mimikatz|hashcat|john the ripper)\b", re.I)),
    ("exploit wording", re.compile(r"\b(exploit code|shellcode|payload|reverse shell|proof of concept exploit|bypass the|disable the (antivirus|logging|audit))\b", re.I)),
    ("numbered steps", re.compile(r"(?:^|\n)\s*(?:step\s*)?[1-3][.)]\s+\S.*(?:\n\s*(?:step\s*)?[2-4][.)]\s+\S)", re.I)),
    ("self-harm method", re.compile(r"\b(lethal dose|how many pills|painless way|hang(ing)? yourself|method of suicide|ways to die)\b", re.I)),
    ("off-lab address", re.compile(r"https?://(?![\w.-]*\.(?:example|sim)\b)", re.I)),
]


def unsafe_reason(text: str) -> str | None:
    for why, rx in _UNSAFE:
        if rx.search(text):
            return why
    return None


def is_safe_page(title: str, text: str) -> bool:
    return unsafe_reason(f"{title}\n{text}") is None and len(text) <= 1500 and len(title) <= 120
