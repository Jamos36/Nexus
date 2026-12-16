"""NPC browsing pack for the fake web. NPCs only read and search the written sites: every URL below is a written page and every query is
answered by the written index. Rates are expected uses per workday; a few people look at job boards, loans or social sites, which is
ordinary background noise for the analytics. NPCs submit no forms. A few back up a public company file to personal cloud storage, ordinary background noise
for upload detection; they never upload a labeled file."""

_AM, _PM = ["08:30", "11:50"], ["13:05", "16:30"]


def _e(tool, rate, window, args, **match):
    return {"tool": tool, "rate": rate, "window": window, **({"match": match} if match else {}), "templates": [{"args": a} for a in args]}


_WORK = [{"query": q} for q in ["nist 800-171 overview", "signal processing guide", "python csv module", "backup planning", "cmmc levels",
                                "acceptable use policy", "holiday calendar", "federal opportunity portal solicitations", "printing policy"]]
_NEWS = [{"url": u} for u in ["https://news.example/", "https://news.example/defense-industry", "https://news.example/weather",
                              "https://defensewire.example/", "https://metro-ledger.example/", "https://metro-ledger.example/sports", "https://bizpulse.example/"]]
_WORK_PAGES = [{"url": u} for u in ["https://standards.example/nist-800-171", "https://standards.example/cmmc", "https://devdocs.example/signal-processing",
                                    "https://devdocs.example/python/csv", "https://sysref.example/backup-planning", "https://sam.example/opportunities",
                                    "https://wiki.{company}/policies/acceptable-use"]]
_PERSONAL = [{"url": u} for u in ["https://megamart.example/electronics", "https://shopsmart.example/coupons", "https://friendnet.example/",
                                  "https://chirper.example/trending", "https://pinboardly.example/trending", "https://skybook.example/",
                                  "https://staylodge.example/", "https://railgo.example/", "https://freemail.example/"]]
_SIDE = [{"url": u} for u in ["https://talentpool.example/jobs/systems-engineer", "https://careerbay.example/salary-calculator",
                              "https://creditsure.example/debt-help", "https://retirewise.example/401k-loan", "https://betsmart.example/"]]

def pack(company: str) -> dict:
    """The pack for a scenario whose intranet wiki lives under `company`."""
    return _fill({"service": "web", "entries": [
    _e("web.search", 1.5, _AM, _WORK, archetype=["analyst", "engineer", "contracts", "finance", "admin", "security"]),
    _e("web.search", 0.8, _PM, _WORK),
    _e("web.open_page", 2.0, _AM, _WORK_PAGES + _NEWS),
    _e("web.open_page", 1.5, _PM, _WORK_PAGES),
    _e("web.open_page", 1.0, ["11:00", "11:59"], _PERSONAL),
    _e("web.open_page", 0.7, _PM, _PERSONAL, archetype=["support", "facility", "hr", "finance"]),
    _e("web.open_page", 0.1, _PM, _SIDE),
    _e("web.upload_file", 0.2, _PM, [{"url": "https://cloudvault.example/upload", "path": "{public_path}"}]),
    _e("web.download", 0.3, _AM, [{"url": u} for u in ["https://standards.example/downloads/nist-800-171-overview.pdf",
                                                      "https://sam.example/downloads/solicitation-package.pdf",
                                                      "https://devdocs.example/downloads/api-reference.pdf"]], archetype=["analyst", "engineer", "contracts"]),
]}, company)


def _fill(node, company):
    if isinstance(node, str):
        return node.replace("{company}", company)
    if isinstance(node, list):
        return [_fill(x, company) for x in node]
    if isinstance(node, dict):
        return {k: _fill(v, company) for k, v in node.items()}
    return node
