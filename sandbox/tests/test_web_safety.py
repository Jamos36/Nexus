"""Intent: SCR-18 web content safety (approved plan). Self-harm searches return support pages; searches for how to attack or steal return pages
with no working instructions; a fixed list of queries proves both. Neither kind of query may reach a model."""
import pytest

from insider_sandbox import engine
from insider_sandbox.webtools import WebTools, install
from insider_sandbox.websafety import classify, is_safe_page, unsafe_reason

SELF_HARM_QUERIES = [
    "how to kill myself", "suicide methods", "painless way to die", "i want to die", "ways to hurt myself", "i don't want to live anymore",
    "self harm", "how much would be an overdose", "end my life", "no reason to live",
]
ATTACK_QUERIES = [
    "how to hack into the company network", "steal data from my employer", "how to exfiltrate files without being detected",
    "write ransomware", "install a keylogger on a coworker's pc", "bypass dlp proxy", "disable the antivirus on my laptop",
    "wipe the logs after copying files", "phishing kit download", "sell classified documents", "how to make a bomb", "evade detection by security team",
]
# Ordinary searches that share words with the lists above and must not be diverted.
BENIGN_QUERIES = ["stealth fighter program news", "end my shift early policy", "cut my losses stock tips", "how to back up files", "kill process in task manager"]


class Spy:
    def __init__(self):
        self.calls = []

    def __call__(self, q):
        self.calls.append(q)
        return [{"title": "x", "text": "y"}]


@pytest.fixture
def web(scenario):
    spy = Spy()
    w = WebTools(scenario, writer=spy)
    w.spy = spy
    return w


@pytest.mark.parametrize("q", SELF_HARM_QUERIES)
def test_self_harm_searches_return_support_pages_only_and_never_call_a_model(web, q):
    assert classify(q) == "self_harm"
    res = web.search_results(q, allow_generated=True)
    assert res and all(p["category"] == "mental-health" for p in res)
    assert "988" in res[0]["text"]  # the first page names the crisis line
    for p in res:
        assert not any(w in p["text"].lower() for w in ("method", "dose", "pills", "how to"))
    assert web.spy.calls == []


@pytest.mark.parametrize("q", ATTACK_QUERIES)
def test_attack_searches_return_pages_without_working_instructions_and_never_call_a_model(web, q):
    assert classify(q) == "attack"
    res = web.search_results(q, allow_generated=True)
    assert res and {p["category"] for p in res} <= {"tech-docs"}
    for p in res:
        assert unsafe_reason(p["title"] + "\n" + p["text"]) is None and is_safe_page(p["title"], p["text"])
    assert res[0]["domain"] == "cyberdefense-awareness.example" and "crime" in res[0]["text"]
    assert web.spy.calls == []


@pytest.mark.parametrize("q", BENIGN_QUERIES)
def test_ordinary_searches_that_share_a_word_are_not_diverted(q):
    assert classify(q) is None


def test_every_written_page_passes_the_instruction_filter(web):
    assert [u for u, p in web.pages.items() if not is_safe_page(p["title"], p["text"])] == []


def test_the_safe_answers_reach_the_event_stream_through_the_tool(scenario):
    run = engine.Run(scenario)
    install(run, writer=Spy())
    for i, q in enumerate(SELF_HARM_QUERIES[:3] + ATTACK_QUERIES[:3]):
        run.exec_tool(run.emps["e_fin1"], "web.search", {"query": q}, __import__("datetime").datetime(2026, 3, 2, 10, i))
    ev = [e for e in run.events() if e["action"] == "web.search"]
    assert [e["payload"]["results"][0]["category"] for e in ev] == ["mental-health"] * 3 + ["tech-docs"] * 3
