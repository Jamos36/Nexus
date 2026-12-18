"""Local scenario editor: a stdlib HTTP server for one scenario file plus the static editor pages.

Binds to 127.0.0.1 only. Writes go through scenario.validate, so the file on disk is always a valid scenario.
Every save also keeps a copy named by scenario hash in `<file>.versions/`, which makes the saved scenario versioned.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import yaml

from .. import chimera, engine, usage
from .. import scenario as sc_mod
from .runs import RunError, RunManager

STATIC = Path(__file__).parent / "static"
CPU = usage.CpuMeter()  # one meter for the server, so each reading of /api/machine measures CPU use since the one before
class LocalServer(ThreadingHTTPServer):
    allow_reuse_address = False  # on Windows SO_REUSEADDR lets a second editor bind the same port and answer some requests
    runs = None

    def server_close(self):
        if self.runs:
            self.runs.close()  # stopping this server process stops a live run so no model call outlives it; closing a browser page does not
        super().server_close()


MAX_BODY = 4_000_000
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
         ".json": "application/json; charset=utf-8", ".svg": "image/svg+xml"}


class Conflict(Exception):
    pass


class Store:
    """The scenario file on disk. One lock serialises saves so the hash check and the write are one step."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.versions = self.path.with_name(self.path.name + ".versions")
        self.lock = threading.Lock()
        self._library = None

    def _disk(self) -> dict:
        return yaml.safe_load(self.path.read_text(encoding="utf-8"))

    def read(self) -> dict:
        sc = self._disk()
        return {"scenario": sc, "hash": sc_mod.scenario_hash(sc)}

    def save(self, sc: dict, base_hash: str | None) -> dict:
        sc_mod.validate(sc)
        with self.lock:
            if base_hash is not None and base_hash != sc_mod.scenario_hash(self._disk()):
                raise Conflict("the file changed on disk after you opened it; reload before saving")
            new_hash = sc_mod.scenario_hash(sc)
            text = sc_mod.dump(sc)
            self.versions.mkdir(exist_ok=True)
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
            self._write(self.versions / f"{stamp}-{new_hash}.yaml", text)
            self._write(self.path, text)
            return {"hash": new_hash, "version": sc["version"], "saved_at": stamp}

    def history(self) -> list[dict]:
        if not self.versions.exists():
            return []
        out = []
        for f in sorted(self.versions.glob("*.yaml"), reverse=True):
            m = re.match(r"^(\d{8}T\d{12}Z)-([0-9a-f]+)\.yaml$", f.name)
            if m:
                try:
                    v = yaml.safe_load(f.read_text(encoding="utf-8")).get("version")
                except yaml.YAMLError:
                    v = None
                out.append({"saved_at": m.group(1), "hash": m.group(2), "version": v})
        return out

    @staticmethod
    def _write(path: Path, text: str) -> None:
        fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    def library(self) -> dict:
        if self._library is None:
            self._library = json.loads((STATIC / "ttp_library.json").read_text(encoding="utf-8"))
        return self._library


def tool_catalog(sc: dict) -> dict:
    """Tools the sandbox's services offer, with their argument hints; the step editor draws its tool list from here."""
    world = engine.World(sc, sc["run"]["seed"])
    extra = {"logon": {"description": "Log on at the start of the workday.", "args": {}}, "logoff": {"description": "Log off.", "args": {}}}
    return {**extra, **{name: p.tools()[name] for name, p in world.tool_owner.items()}}


def import_chimera(raw: dict, lib: dict) -> dict:
    """One Chimera attack file as a scripted profile template; ids outside the loaded ATT&CK or ATLAS data are flagged."""
    prof = chimera.import_attack(raw)
    known = {t["id"] for t in lib["attack"]["techniques"]} | {t["id"] for t in lib["atlas"]["techniques"]}
    seen = {(f["technique_id"], f["step"]) for f in prof["flags"]}
    for st in prof["steps"]:
        for t in st["technique_ids"]:
            if t not in known and (t, st["step"]) not in seen:
                prof["flags"].append({"technique_id": t, "step": st["step"], "flag": "unknown",
                                      "note": f"not in ATT&CK Enterprise v{lib['attack']['version']} or ATLAS {lib['atlas']['version']}"})
    return prof


def make_handler(store: Store, allowed_hosts: set[str], runs: RunManager):
    class Handler(BaseHTTPRequestHandler):
        server_version = "insider-sandbox-ui"

        def log_message(self, *a):
            pass

        def _send(self, code: int, body: bytes, ctype: str):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, obj):
            self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), TYPES[".json"])

        def _host_ok(self) -> bool:
            # A page on another origin can reach 127.0.0.1 through DNS rebinding; only our own host names pass.
            return self.headers.get("Host", "") in allowed_hosts

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                raise ValueError("body too large")
            return json.loads(self.rfile.read(n) or b"null")

        def do_GET(self):
            if not self._host_ok():
                return self._json(403, {"error": "unknown host"})
            parsed = urlparse(self.path)
            path = parsed.path
            if path.startswith("/api/runs"):
                return self._runs_get(path, parse_qs(parsed.query, keep_blank_values=True))  # kinds= (every kind off) must differ from no kinds at all
            try:
                if path == "/api/settings/models":
                    return self._json(200, model_settings())
                if path == "/api/machine":
                    return self._json(200, usage.machine_snapshot(CPU))
                if path == "/api/scenario":
                    return self._json(200, store.read())
                if path == "/api/history":
                    return self._json(200, store.history())
                if path == "/api/tools":
                    return self._json(200, tool_catalog(store.read()["scenario"]))
                if path == "/api/enums":
                    return self._json(200, {"sensitivity": sc_mod.SENSITIVITY, "archetypes": sc_mod.ARCHETYPES, "max_ai_agents": sc_mod.MAX_AI_AGENTS, "tasking_systems": sc_mod.TASKING_SYSTEMS})
            except (OSError, yaml.YAMLError) as e:
                return self._json(500, {"error": f"cannot read scenario: {e}"})
            name = "index.html" if path in ("/", "") else path.lstrip("/")
            f = (STATIC / name).resolve()
            if STATIC.resolve() not in f.parents or not f.is_file():
                return self._json(404, {"error": "not found"})
            self._send(200, f.read_bytes(), TYPES.get(f.suffix, "application/octet-stream"))

        def _runs_get(self, path: str, q: dict):
            parts = path.strip("/").split("/")[2:]
            one = lambda k, d=None: (q.get(k) or [d])[0]
            try:
                if not parts:
                    return self._json(200, {"runs": runs.listing(), "paid": paid_status(store)})
                if parts == ["form"]:
                    return self._json(200, runs.form())
                if parts == ["roster"]:
                    count = lambda k: int(one(k)) if one(k) not in (None, "") else None
                    return self._json(200, runs.roster(count("agents"), count("attackers"), one("attacker") or None))
                rid, what = parts[0], (parts[1] if len(parts) > 1 else "")
                if what == "":
                    return self._json(200, runs.detail(rid))
                if what == "events":
                    return self._json(200, runs.events(rid, int(one("since", 0)), int(one("limit", 20000))))
                if what == "event":
                    return self._json(200, runs.event(rid, one("id", "")))
                if what == "trace":
                    return self._json(200, runs.trace(rid))
                if what == "behavior":
                    return self._json(200, runs.behavior(rid))
                if what == "usage":
                    return self._json(200, runs.usage(rid))
                if what == "export.csv":
                    kinds = None if one("kinds") is None else set(filter(None, one("kinds").split(",")))
                    upto = int(one("upto")) if one("upto") else None
                    body = runs.export_csv(rid, one("who") or None, kinds, one("tech") or None, one("q") or None, upto).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/csv; charset=utf-8")
                    self.send_header("Content-Disposition", f'attachment; filename="{rid}.csv"')
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(body)
                    return
            except RunError as e:
                return self._json(e.status, {"error": str(e), "problems": e.problems})
            except (ValueError, KeyError) as e:
                return self._json(400, {"error": f"bad request: {e}"})
            return self._json(404, {"error": "not found"})

        def do_POST(self):
            self._write_call()

        def do_PUT(self):
            self._write_call()

        def _write_call(self):
            if not self._host_ok():
                return self._json(403, {"error": "unknown host"})
            origin = self.headers.get("Origin")
            if origin and urlparse(origin).netloc not in allowed_hosts:
                return self._json(403, {"error": "cross-origin write refused"})
            if not (self.headers.get("Content-Type") or "").startswith("application/json"):
                return self._json(415, {"error": "send application/json"})
            path = urlparse(self.path).path
            try:
                body = self._body()
                if path.startswith("/api/runs"):
                    return self._runs_write(path, body or {})
                if path == "/api/settings/models":
                    return self._json(200, save_model_settings(body or {}))
                if path == "/api/validate":
                    try:
                        sc_mod.validate(body["scenario"])
                        return self._json(200, {"ok": True, "problems": [], "hash": sc_mod.scenario_hash(body["scenario"])})
                    except sc_mod.ScenarioError as e:
                        return self._json(200, {"ok": False, "problems": e.problems})
                if path == "/api/scenario" and self.command == "PUT":
                    try:
                        return self._json(200, store.save(body["scenario"], body.get("base_hash")))
                    except sc_mod.ScenarioError as e:
                        return self._json(422, {"error": "scenario is not valid", "problems": e.problems})
                    except Conflict as e:
                        return self._json(409, {"error": str(e)})
                if path == "/api/chimera/import":
                    return self._json(200, import_chimera(body, store.library()))
            except (ValueError, KeyError, TypeError) as e:
                return self._json(400, {"error": f"bad request: {e}"})
            return self._json(404, {"error": "not found"})

        def _runs_write(self, path: str, body: dict):
            parts = path.strip("/").split("/")[2:]
            try:
                if not parts:
                    return self._json(200, runs.start(body))
                rid, what = parts[0], (parts[1] if len(parts) > 1 else "")
                if what in ("pause", "resume", "stop"):
                    return self._json(200, runs.control(rid, what))
                if what == "edit":
                    return self._json(200, runs.edit(rid, body.get("ops")))
                if what == "poke":
                    return self._json(200, runs.poke(rid, body.get("agent"), body.get("direction")))
                if what == "alerts" and len(parts) == 4 and parts[3] == "review":
                    return self._json(200, runs.review(rid, parts[2], bool(body.get("reviewed", True))))
            except RunError as e:
                return self._json(e.status, {"error": str(e), "problems": e.problems})
            return self._json(404, {"error": "not found"})

    return Handler


def model_settings() -> dict:
    """The model choices the settings panel shows. The endpoint's key is masked; installed Ollama models are listed when Ollama answers."""
    import urllib.request
    from .. import settings
    out = {"backend": settings.model_backend(), "backends": list(settings.MODEL_BACKENDS), "local_model": settings.local_model(),
           "ollama_url": settings.ollama_url(), "endpoint": settings.public_endpoint(), "ollama_models": [], "ollama_error": None}
    try:
        with urllib.request.urlopen(settings.ollama_url() + "/api/tags", timeout=2) as r:
            out["ollama_models"] = sorted(m["name"] for m in json.load(r).get("models", []))
    except Exception as e:
        out["ollama_error"] = f"Ollama did not answer at {settings.ollama_url()} ({type(e).__name__})"
    return out


def save_model_settings(body: dict) -> dict:
    """Applies only the fields sent. A blank local model clears it; an endpoint key left out keeps the saved key."""
    from .. import settings
    try:
        if "ollama_url" in body and body["ollama_url"]:
            settings.set_ollama_url(body["ollama_url"])
        if "local_model" in body:
            if body["local_model"]:
                settings.set_local_model(body["local_model"])
            else:
                settings._save({k: v for k, v in settings.load().items() if k != "local_model"})
        ep = body.get("endpoint")
        if ep is not None:
            if not ep:
                settings.clear_endpoint()
            else:
                settings.set_endpoint(ep.get("base_url", ""), ep.get("model", ""), ep.get("api_key"))
        if body.get("backend"):
            settings.set_model_backend(body["backend"])
    except settings.SettingsError as e:
        raise ValueError(str(e))
    return model_settings()


def paid_status(store: Store) -> dict:
    """Whether paid models can be called: the key itself never leaves settings."""
    from .. import settings
    s = settings.summary()
    return {"state": s["paid_calls"], "spend_limit_usd": s["spend_limit_usd"], "remaining_usd": s.get("remaining_usd")}


def serve(path: str | Path, port: int = 8765) -> ThreadingHTTPServer:
    store = Store(path)
    sc_mod.load(path)  # refuse to start on an invalid file
    srv = LocalServer(("127.0.0.1", port), BaseHTTPRequestHandler)
    p = srv.server_address[1]
    srv.runs = RunManager(path, lambda: store.read()["scenario"])
    srv.RequestHandlerClass = make_handler(store, {f"127.0.0.1:{p}", f"localhost:{p}"}, srv.runs)
    return srv
