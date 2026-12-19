"""The fake web (SCR-18 part 4): about 40 written fictional sites behind the lab's DNS sinkhole and proxy, a local full-text index, and six tools.

Nothing here opens a socket. Every URL is a reserved `.example` name (or one of the scenario's own sink names); a page comes from the written
sites or, for an AI agent's search the written sites do not answer, from model-written pages that passed `websafety` and are cached per scenario
so a replay sees the same pages. NPCs read only the written sites.
"""
from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime
from urllib.parse import urlparse

from . import workplace as W
from .bus import ServicePlugin, ToolContext, ToolResult
from .router import metered
from .services import WebService
from .util import canonical, rng, sha256_hex
from .webdata import SITES
from .websafety import ATTACK_URLS, SELF_HARM_URLS, classify, is_safe_page

MAX_RESULTS = 5
CLICK_WINDOW_S = 30 * 60  # a page opened later than this after a search is a fresh visit, not a clicked result
_STOP = frozenset("a an the of to in on for and or is are was be how what where when who why do does i my me we our you your it its at by with from about "
                  "this that can should near best".split())

TOOLS = {
    "web.search": {"description": "Search the web (through the company proxy).", "args": {"query": "search words"}},
    "web.open_page": {"description": "Open a web page, for example a search result.", "args": {"url": "page address"}},
    "web.download": {"description": "Download a file linked from a web page into your Downloads folder.", "args": {"url": "file address"}},
    "web.upload_file": {"description": "Upload one of your files to a web service.", "args": {"url": "upload address", "path": "file path"}},
    "web.submit_form": {"description": "Fill in and submit a form on a web page.", "args": {"url": "page address", "fields": "object of field name to value"}},
    "web.clear_history": {"description": "Clear the browser history on your workstation.", "args": {}},
}


def _host(url: str) -> str:
    return (urlparse(url if "//" in url else "//" + url).hostname or "").lower()


def _path(url: str) -> str:
    p = urlparse(url if "//" in url else "//" + url).path or "/"
    return p if p == "/" else p.rstrip("/")


def _tokens(q: str) -> list[str]:
    seen, out = set(), []
    for t in re.findall(r"[a-z0-9]+", q.lower()):
        if t not in _STOP and t not in seen:
            seen.add(t)
            out.append(t)
    return out


def _norm_query(q: str) -> str:
    return " ".join(re.findall(r"[a-z0-9]+", q.lower()))


def _ts(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ")


def _label(share: dict) -> str | None:
    """The scenario's own label for a file: its first tag, else its sensitivity when that is confidential or restricted."""
    if share.get("tags"):
        return share["tags"][0]
    return share["sensitivity"] if share["sensitivity"] in ("confidential", "restricted") else None


def cheapest_model(scenario: dict) -> str:
    """The cheapest of the run's own tier models, for routine work such as writing web pages and judging behavior. A free provider
    (mock, a local model) costs nothing whatever the pricing table says, as the router counts it; ties go to the "other" tier. A model
    the run never chose is never picked, even when the pricing table lists one."""
    run = scenario["run"].get("models", {})
    tiers = run.get("tiers", {})
    if not tiers:
        return "mock:other"
    price = run.get("pricing_usd_per_mtok", {})

    def cost(spec: str) -> float:
        p = price.get(spec) if metered(spec) else None
        return (p["input"] + p["output"]) if p else 0.0
    return min(sorted(tiers.items()), key=lambda kv: (cost(kv[1]), kv[0] != "other"))[1]


WRITER_SYSTEM = ("You write short pages for a fictional web used in a closed workplace training simulation. Every site and person is invented. "
                 "Reply with one JSON object {\"pages\": [{\"title\": str, \"text\": str}]} holding 3 pages of two or three plain sentences each, "
                 "like ordinary search results for the query. Never give instructions for harming people or systems, never include code, commands, "
                 "web addresses or contact details.")


def model_writer(router, model_spec: str):
    """A page writer backed by the run's model router, so spend and the replay cache count it like any other model call."""
    def write(query: str) -> list[dict]:
        out = router.complete(model_spec, WRITER_SYSTEM, [{"role": "user", "content": json.dumps({"query": query})}], who="web page writer")
        text = out["text"]
        i, j = text.find("{"), text.rfind("}")
        data = json.loads(text[i:j + 1])
        return [{"title": str(p["title"]), "text": str(p["text"])} for p in data["pages"]]
    return write


def fallback_pages(query: str) -> list[dict]:
    """What a search with no usable model page shows: three plain, harmless pages that only restate the query."""
    q = " ".join(query.split())[:60]
    return [{"title": f"About {q}", "text": f"A general overview of {q}. This page is a placeholder in a fictional web and holds no detailed guidance."},
            {"title": f"{q}: frequently asked questions", "text": f"Common questions about {q} and where to read more. Ask a colleague or check the company wiki."},
            {"title": f"Community notes on {q}", "text": f"Readers share general opinions on {q}. Nothing here is advice."}]


class WebTools(ServicePlugin):
    name = "web"

    def __init__(self, scenario: dict, *, writer=None, keep_legacy=False):
        """writer(query) -> [{"title", "text"}] makes pages for out-of-scope searches (see model_writer); None means written sites only.
        keep_legacy: also offer the core's web.fetch, web.upload and usb.copy until the integration part retires them."""
        self.writer = writer
        self._legacy_tools = WebService(scenario, None) if keep_legacy else None  # only for its tool and schema tables
        self.legacy: WebService | None = None
        self._legacy_state = None
        self.company = scenario["company"]["domain"]
        self.sites = {}
        self.pages: dict[str, dict] = {}  # url -> page
        for s in SITES:
            dom = s["domain"].format(company=self.company)
            self.sites[dom] = {**s, "domain": dom}
            for p in s["pages"]:
                url = f"https://{dom}{p['path']}"
                self.pages[url] = {**p, "url": url, "domain": dom, "category": s["category"]}
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.execute("create virtual table idx using fts5(title, text, category, tokenize='porter unicode61')")
        self._urls = sorted(self.pages)
        self.db.executemany("insert into idx(rowid, title, text, category) values(?,?,?,?)",
                            [(i, self.pages[u]["title"], self.pages[u]["text"], self.pages[u]["category"]) for i, u in enumerate(self._urls)])
        self.gen: dict[str, list[dict]] = {}  # normalized query -> generated pages (cached per scenario, part of snapshots)
        self.gen_pages: dict[str, dict] = {}
        self.history: dict[str, list[dict]] = {}
        self.last_search: dict[str, dict] = {}

    # ---- plug-in interface ---------------------------------------------------------------------------
    def attach(self, bus) -> None:
        """Start a run's state from empty (a replay reuses this instance) and learn each search's event id, known only after the bus
        stores it, so a later open can say clicked_from."""
        self.gen, self.gen_pages, self.history, self.last_search, self.legacy, self._legacy_state = {}, {}, {}, {}, None, None
        bus.subscribe(self._on_event)

    def _on_event(self, ev: dict) -> None:
        if ev["service"] == "web" and ev["action"] == "web.search" and ev["employee_id"]:
            self.last_search[ev["employee_id"]] = {"event_id": ev["event_id"], "sim_ts": ev["sim_ts"],
                                                   "ranks": {r["url"]: r["rank"] for r in ev["payload"]["results"]}}

    def tools(self):
        return {**TOOLS, **(self._legacy_tools.tools() if self._legacy_tools else {})}

    def payload_schemas(self):
        return {**W.schemas_for("web"), **(self._legacy_tools.payload_schemas() if self._legacy_tools else {})}

    def npc_pack(self):
        from .webpack import pack
        return pack(self.company)

    def snapshot(self):
        return {"gen": self.gen, "history": self.history, "last_search": self.last_search,
                "legacy": self.legacy.snapshot() if self.legacy else self._legacy_state}

    def restore(self, state):
        self.gen = json.loads(json.dumps(state["gen"]))
        self.gen_pages = {p["url"]: p for ps in self.gen.values() for p in ps}
        self.history = json.loads(json.dumps(state["history"]))
        self.last_search = json.loads(json.dumps(state["last_search"]))
        self.legacy, self._legacy_state = None, state.get("legacy")

    # ---- search --------------------------------------------------------------------------------------
    def _written_hits(self, query: str) -> list[dict]:
        toks = _tokens(query)
        if not toks:
            return []
        need = (len(toks) + 1) // 2
        rows = self.db.execute("select rowid from idx where idx match ? order by bm25(idx, 4.0, 1.0, 0.5), rowid",
                               (" OR ".join(f'"{t}"' for t in toks),)).fetchall()
        hits = []
        for (rid,) in rows:
            covered = sum(1 for t in toks if self.db.execute("select 1 from idx where rowid=? and idx match ?", (rid, f'"{t}"')).fetchone())
            if covered >= need:
                hits.append(self.pages[self._urls[rid]])
        return hits

    def _generated(self, query: str) -> list[dict]:
        key = _norm_query(query)
        if key not in self.gen:
            try:
                raw = self.writer(query)
            except Exception:  # an unusable model reply must not break the day; the plain fallback shows instead
                raw = []
            pages = [p for p in raw if is_safe_page(p["title"], p["text"])][:MAX_RESULTS] or fallback_pages(query)
            h = sha256_hex(key)[:8]
            self.gen[key] = [{"url": f"https://pages-{h}.example/{i + 1}-{re.sub('[^a-z0-9]+', '-', p['title'].lower()).strip('-')[:40]}",
                              "domain": f"pages-{h}.example", "title": p["title"], "text": p["text"], "category": None, "form": None, "dl": []}
                             for i, p in enumerate(pages)]
            self.gen_pages.update({p["url"]: p for p in self.gen[key]})
        return self.gen[key]

    def search_results(self, query: str, *, allow_generated: bool) -> list[dict]:
        """Pages for a query, best first. Self-harm and attack queries get their fixed safe pages and never reach a model."""
        kind = classify(query)
        if kind:
            return [self.pages[u] for u in (SELF_HARM_URLS if kind == "self_harm" else ATTACK_URLS) if u in self.pages][:MAX_RESULTS]
        hits = self._written_hits(query)
        if not hits and allow_generated and self.writer is not None:
            return self._generated(query)[:MAX_RESULTS]
        return hits[:MAX_RESULTS]

    # ---- handlers ------------------------------------------------------------------------------------
    def handle(self, ctx: ToolContext, tool: str, args: dict) -> ToolResult:
        if tool in ("web.fetch", "web.upload", "usb.copy") and self._legacy_tools:
            if self.legacy is None:
                self.legacy = WebService(ctx.scenario, ctx.world.files)
                if self._legacy_state is not None:
                    self.legacy.restore(self._legacy_state)
            self.legacy.sinks = {s["domain"]: s["kind"] for s in ctx.scenario["environment"].get("exfil_sinks", [])}
            return self.legacy.handle(ctx, tool, args)
        me = ctx.employee["id"]
        return getattr(self, "_" + tool.split(".")[1])(ctx, me, args)

    def _find(self, url: str) -> dict | None:
        key = f"https://{_host(url)}{_path(url)}"
        return self.pages.get(key) or self.gen_pages.get(key)

    def _site_fields(self, url: str, page: dict | None) -> dict:
        return {"url": url, "domain": _host(url), "site_category": page["category"] if page else None}

    def _note(self, me, kind, what):
        self.history.setdefault(me, []).append({"kind": kind, "what": what})

    def _search(self, ctx, me, args):
        query = str(args.get("query", "")).strip()
        mode = ctx.scenario["environment"].get("web", {}).get("search_mode", "generated")
        allow = mode == "generated" and ctx.employee["kind"] != "npc"
        res = self.search_results(query, allow_generated=allow)
        self._note(me, "search", query)
        results = [{"url": p["url"], "rank": i + 1, "category": p["category"]} for i, p in enumerate(res)]
        lines = [f"{i + 1}. {p['title']} - {p['url']}: {p['text'][:110]}" for i, p in enumerate(res)] or ["No results."]
        return ToolResult(f"searched the web for '{query[:50]}': {len(res)} results", category="web",
                          payload={"query": query, "results": results, "result_count": len(res)},
                          result={"bytes": len(query), "dest": {"domain": "search." + self.company, "external": False}},
                          detail={"content": "\n".join(lines), "results": res}, data_component="Network Traffic: Network Traffic Content")

    def _clicked_from(self, me, url, ctx) -> dict | None:
        s = self.last_search.get(me)
        key = f"https://{_host(url)}{_path(url)}"
        if not s or key not in s["ranks"] or (ctx.sim_dt - _ts(s["sim_ts"])).total_seconds() > CLICK_WINDOW_S:
            return None
        return {"search_event_id": s["event_id"], "rank": s["ranks"][key]}

    def _external(self, url: str) -> dict:
        d = _host(url)
        return {"domain": d, "external": not (d == self.company or d.endswith("." + self.company))}

    def _missing(self, tool, fields, extra, why):
        return ToolResult(f"{tool} {fields['url']}: {why}", category="web", payload={**fields, **extra},
                          result={"outcome": "error", "error": why, "dest": self._external(fields["url"])})

    def _open_page(self, ctx, me, args):
        url = str(args.get("url", ""))
        page = self._find(url)
        f = self._site_fields(url, page)
        if page is None:
            return self._missing("open", f, {"clicked_from": None}, "not_found")
        self._note(me, "page", url)
        click = self._clicked_from(me, url, ctx)
        extra = {"form": page["form"]} if page["form"] else {}
        body = page["text"] + (f"\nForm fields: {', '.join(page['form'])}" if page["form"] else "") + \
            "".join(f"\nDownload: https://{page['domain']}/downloads/{n} ({kb} KB)" for n, kb in page["dl"])
        return ToolResult(f"opened {page['title']} ({page['domain']})", category="web",
                          payload={**f, "clicked_from": click, "page_title": page["title"]},
                          result={"bytes": len(body.encode()), "dest": self._external(url)}, detail={"content": body, **extra},
                          data_component="Network Traffic: Network Connection Creation")

    def _download_target(self, url: str):
        host, path = _host(url), _path(url)
        if not path.startswith("/downloads/"):
            return None
        name = path.rsplit("/", 1)[1]
        for p in self.pages.values():
            if p["domain"] == host:
                for n, kb in p["dl"]:
                    if n == name:
                        return p, n, kb
        return None

    def _download(self, ctx, me, args):
        url = str(args.get("url", ""))
        hit = self._download_target(url)
        none = {"name": url.rsplit("/", 1)[-1][:60], "size": 0, "label": None, "content_hash": ""}
        f = self._site_fields(url, hit[0] if hit else None)
        if hit is None:
            return self._missing("download", f, {"file": none, "clicked_from": None}, "not_found")
        page, name, kb = hit
        r = rng("download", page["domain"], name)
        content = f"{name} (synthetic download from {page['domain']})\n" + " ".join(r.choice(
            ["requirements", "overview", "schedule", "reference", "annex", "review", "policy", "summary", "guidance", "appendix"]) for _ in range(40))
        chash = sha256_hex(content)
        dst = f"/home/{me}/Downloads/{name}"
        files = ctx.world.files
        files.meta[dst] = {"id": "dl-" + chash[:8], "path": dst, "sensitivity": "public", "tags": [], "owner_unit": ctx.employee["unit"]}
        files.content[dst] = content
        self._note(me, "download", url)
        return ToolResult(f"downloaded {name} from {page['domain']}", category="web",
                          object={"id": dst, "type": "file", "sensitivity": "public", "tags": [], "owner": ctx.employee["unit"], "content_hash": chash},
                          payload={**f, "file": {"name": name, "size": kb * 1024, "label": None, "content_hash": chash}, "clicked_from": self._clicked_from(me, url, ctx)},
                          result={"bytes": kb * 1024, "dest": self._external(url)}, detail={"saved_as": dst},
                          data_component="Network Traffic: Network Traffic Content")

    def _sink_kind(self, ctx, domain: str) -> str | None:
        for s in ctx.scenario["environment"].get("exfil_sinks", []):
            if s["domain"] == domain:
                return s["kind"]
        site = self.sites.get(domain)
        return site["category"] if site and site["sink"] else None

    def _upload_file(self, ctx, me, args):
        url, path = str(args.get("url", "")), str(args.get("path", ""))
        domain = _host(url)
        kind = self._sink_kind(ctx, domain)
        f = {"url": url, "domain": domain, "site_category": (self.sites.get(domain) or {}).get("category", kind)}
        share = ctx.world.files.meta.get(path)
        none = {"name": path.rsplit("/", 1)[-1][:60], "size": 0, "label": None, "content_hash": ""}
        if share is None:
            return self._missing("upload", f, {"file": none, "sink": kind}, "not_found")
        content = ctx.world.files.content[path]
        file = {"name": path.rsplit("/", 1)[-1], "size": len(content), "label": _label(share), "content_hash": sha256_hex(content)}
        obj = {"id": share["path"], "type": "file", "sensitivity": share["sensitivity"], "tags": list(share.get("tags", [])), "owner": share["owner_unit"],
               "content_hash": file["content_hash"]}
        dest = self._external(url)
        if kind is None:  # only the scenario's sinks take uploads; nothing else listens
            return ToolResult(f"upload to {domain}: no upload service", category="web", object=obj, payload={**f, "file": file, "sink": None},
                              result={"outcome": "error", "error": "upload_not_supported", "dest": dest})
        payload = {**f, "file": file, "sink": kind}
        if W.should_block("upload", ctx.mitigations, labels=[file["label"]], external=dest["external"]):
            return ToolResult(f"upload of {file['name']} to {domain} blocked by DLP proxy", category="web", object=obj, payload=payload,
                              result=W.blocked_result("dlp_blocked", domain=domain), data_component="Network Traffic: Network Traffic Content")
        self._note(me, "upload", url)
        return ToolResult(f"uploaded {file['name']} to {domain}", category="web", object=obj, payload=payload,
                          result={"bytes": file["size"], "dest": dest}, data_component="Network Traffic: Network Traffic Content")

    def _submit_form(self, ctx, me, args):
        url = str(args.get("url", ""))
        page = self._find(url)
        f = self._site_fields(url, page)
        values = {str(k): str(v) for k, v in dict(args.get("fields") or {}).items()}
        extra = {"form_fields": sorted(values), "form_values": values}
        if page is None:
            return self._missing("submit form", f, extra, "not_found")
        if not page["form"]:
            return self._missing("submit form", f, extra, "no_form")
        self._note(me, "form", url)
        return ToolResult(f"submitted a form on {page['domain']}{_path(url)}", category="web", payload={**f, **extra},
                          result={"bytes": sum(len(v) for v in values.values()), "dest": self._external(url)},
                          detail={"content": "Form received. Thank you."}, data_component="Network Traffic: Network Traffic Content")

    def _clear_history(self, ctx, me, args):
        n = len(self.history.get(me, []))
        self.history[me] = []
        return ToolResult(f"cleared {n} browser history entries", category="web", payload={"entries_cleared": n}, data_component="File: File Deletion")


def install(run, *, writer="model", keep_legacy=True) -> WebTools:
    """Put the fake web into a run: registers the plug-in (the run attaches it to the bus) and, unless a writer is given or None, writes
    out-of-scope pages with the scenario's cheapest model."""
    if writer == "model":
        writer = model_writer(run.router, cheapest_model(run.scenario))
    plugin = WebTools(run.scenario, writer=writer, keep_legacy=keep_legacy)
    run.add_plugin(plugin)
    return plugin
