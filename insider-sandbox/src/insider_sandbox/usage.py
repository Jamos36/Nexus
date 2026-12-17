"""Model usage per agent and model, and how busy this computer is, for the Model usage screen.

A run's router writes one `model_calls` row per call: who asked (an AI agent's id, or a helper such as the web page writer), the model,
its token counts and its wall-clock latency. Runs saved before that table existed still hold each agent turn's model and tokens in
`trajectory_steps`, so they show agent turns without timing.

Machine load is read from the operating system (CPU and memory on Windows and Linux), nvidia-smi (NVIDIA GPUs) and Ollama's /api/ps
(the models it holds and how much of each sits in GPU memory). Anything this computer does not expose reads as None.
While a run is live, `LoadRecorder` appends one such reading every few seconds to the run folder's `machine.jsonl`.
"""
from __future__ import annotations

import ctypes
import json
import math
import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from . import settings
from .router import metered

HELPERS = ("web page writer", "behavior judge", "MOLE judge", "labels judge")
OTHER = "other"
COLUMNS = ("wall_ts", "who", "model", "input_tokens", "output_tokens", "latency_ms", "cached", "outcome")
BUCKETS = (5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200)
MAX_BARS = 40
MAX_POINTS = 300


# ---- one run's model calls ----------------------------------------------------------------------
def _has_table(store, name: str) -> bool:
    return bool(store.rows("select 1 from sqlite_master where type='table' and name=?", (name,)))


def calls_of(store) -> tuple[list[dict], str]:
    """Every model call of a run and where the rows came from: "calls" (timed per call), "trajectories" (agent turns only) or "none"."""
    if _has_table(store, "model_calls"):
        return [dict(zip(COLUMNS, r)) for r in store.rows(f"select {', '.join(COLUMNS)} from model_calls order by n")], "calls"
    if _has_table(store, "trajectory_steps"):
        out = []
        for agent, raw in store.rows("select agent_id, json from trajectory_steps order by day, step"):
            s = json.loads(raw)
            out.append({"wall_ts": None, "who": agent, "model": s.get("model") or "unknown", "input_tokens": s.get("input_tokens"),
                        "output_tokens": s.get("output_tokens"), "latency_ms": None, "cached": int(bool(s.get("cached"))), "outcome": "ok"})
        return out, "trajectories"
    return [], "none"


def _epoch(ts: str) -> float:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def _pct(xs: list[float], q: float) -> float | None:
    """Nearest-rank percentile."""
    if not xs:
        return None
    s = sorted(xs)
    return s[min(len(s) - 1, max(0, math.ceil(q / 100 * len(s)) - 1))]


def _stats(rows: list[dict], price) -> dict:
    ok = [r for r in rows if r["outcome"] == "ok"]
    # The offline mock answers in microseconds without running any model, so its calls give no latency or speed worth showing.
    timed = [r for r in ok if not r["cached"] and r["latency_ms"] is not None and not r["model"].startswith("mock:")]
    lat = [r["latency_ms"] / 1000 for r in timed]
    busy = sum(lat)
    timed_out = sum(r["output_tokens"] or 0 for r in timed)
    spend = sum(((r["input_tokens"] or 0) * price(r["model"])["input"] + (r["output_tokens"] or 0) * price(r["model"])["output"]) / 1e6 for r in ok)
    return {"calls": len(rows), "cached": sum(1 for r in rows if r["cached"]), "errors": len(rows) - len(ok),
            "input_tokens": sum(r["input_tokens"] or 0 for r in ok), "output_tokens": sum(r["output_tokens"] or 0 for r in ok),
            "timed_calls": len(timed), "busy_s": round(busy, 3),
            "latency_avg_s": round(busy / len(lat), 3) if lat else None, "latency_p50_s": _pct(lat, 50), "latency_p95_s": _pct(lat, 95),
            "latency_max_s": max(lat) if lat else None,
            # Output tokens over the time calls were running: the speed one call sees, including any wait in the model server's queue.
            "output_tps": round(timed_out / busy, 2) if busy > 0 else None,
            "spend_usd": round(spend, 6)}


def _who(who, people: dict) -> str:
    return who if who in people or who in HELPERS else OTHER


def summarize(rows: list[dict], people: dict[str, str], elapsed_s: float | None, pricing: dict) -> dict:
    """Totals, one row per (who, model), one row per model, and tokens over real time.

    people maps an AI agent's id to its name; pricing is the run's table, applied only to metered models as the router does."""
    def price(model: str) -> dict:
        p = pricing.get(model) if metered(model) else None
        return p or {"input": 0.0, "output": 0.0}

    def label(who):
        return people.get(who, who)

    order = [*people, *HELPERS, OTHER]
    groups: dict[tuple, list[dict]] = {}
    for r in rows:
        groups.setdefault((_who(r["who"], people), r["model"]), []).append(r)
    by_who = []
    for (who, model), rs in sorted(groups.items(), key=lambda kv: (order.index(kv[0][0]), kv[0][1])):
        by_who.append({"who": who, "name": label(who), "kind": "agent" if who in people else "helper", "model": model, **_stats(rs, price)})
    models: dict[str, list[dict]] = {}
    for r in rows:
        models.setdefault(r["model"], []).append(r)
    by_model = [{"model": m, "provider": m.partition(":")[0], "metered": metered(m), **_stats(rs, price)} for m, rs in sorted(models.items())]
    totals = _stats(rows, price)
    totals["elapsed_s"] = elapsed_s
    if elapsed_s:
        # Busy time over real time: on average this many calls were waiting on a model at once.
        totals["in_flight_avg"] = round(totals["busy_s"] / elapsed_s, 2) if totals["timed_calls"] else None
        ran = [r for r in rows if r["outcome"] == "ok" and not r["cached"] and not r["model"].startswith("mock:")]
        totals["throughput_tps"] = round(sum(r["output_tokens"] or 0 for r in ran) / elapsed_s, 2) if ran else None
    present = [w for w in order if any(g["who"] == w for g in by_who)]
    return {"totals": totals, "by_who": by_who, "by_model": by_model, "who_order": present, "names": {w: label(w) for w in present}}


def timeline(rows: list[dict], origin: float, people: dict[str, str]) -> dict | None:
    """Tokens (input plus output) per bucket of real time since origin, by who, counted at each call's end; cached replies put no load on a model."""
    timed = [r for r in rows if r["wall_ts"] and not r["cached"] and r["outcome"] == "ok"]
    if not timed:
        return None
    ends = [_epoch(r["wall_ts"]) - origin for r in timed]
    span = max(1.0, max(ends))
    size = next((b for b in BUCKETS if span / b <= MAX_BARS), BUCKETS[-1])
    n = int(span // size) + 1
    buckets = [{"t": i * size, "parts": {}} for i in range(n)]
    for r, t in zip(timed, ends):
        parts = buckets[min(n - 1, int(max(0.0, t) // size))]["parts"]
        who = _who(r["who"], people)
        parts[who] = parts.get(who, 0) + (r["input_tokens"] or 0) + (r["output_tokens"] or 0)
    return {"bucket_s": size, "buckets": buckets}


# ---- this computer ------------------------------------------------------------------------------
class _FILETIME(ctypes.Structure):
    _fields_ = [("lo", ctypes.c_uint32), ("hi", ctypes.c_uint32)]


class _MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong), ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong), ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong), ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]


def _cpu_times() -> tuple[int, int] | None:
    """(idle, total) CPU time since boot, in the system's own units."""
    if sys.platform == "win32":
        idle, kernel, user = _FILETIME(), _FILETIME(), _FILETIME()
        if not ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)):
            return None
        v = lambda f: (f.hi << 32) | f.lo  # noqa: E731
        return v(idle), v(kernel) + v(user)  # kernel time already includes idle time
    try:
        with open("/proc/stat", encoding="ascii") as f:
            parts = [int(x) for x in f.readline().split()[1:9]]
    except (OSError, ValueError):
        return None
    return parts[3] + parts[4], sum(parts)  # idle plus iowait


class CpuMeter:
    """Whole-machine CPU use between two readings. A reading more than ten seconds after the last one measures a fresh quarter second instead."""

    def __init__(self):
        self._last: tuple[float, tuple[int, int]] | None = None
        self._lock = threading.Lock()

    def percent(self) -> float | None:
        with self._lock:
            now = _cpu_times()
            if now is None:
                return None
            if self._last is None or time.monotonic() - self._last[0] > 10:
                time.sleep(0.25)
                prev, now = now, _cpu_times()
            else:
                prev = self._last[1]
            self._last = (time.monotonic(), now)
            d_idle, d_total = now[0] - prev[0], now[1] - prev[1]
            return round(100 * (1 - d_idle / d_total), 1) if d_total > 0 else None


def memory() -> dict | None:
    if sys.platform == "win32":
        m = _MEMORYSTATUSEX()
        m.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)):
            return None
        total, avail = m.ullTotalPhys, m.ullAvailPhys
    else:
        try:
            with open("/proc/meminfo", encoding="ascii") as f:
                info = {k: int(v.split()[0]) * 1024 for k, v in (line.split(":", 1) for line in f)}
            total, avail = info["MemTotal"], info["MemAvailable"]
        except (OSError, KeyError, ValueError):
            return None
    return {"total_bytes": total, "used_bytes": total - avail, "percent": round(100 * (total - avail) / total, 1)}


NVSMI_FIELDS = ("index", "name", "utilization.gpu", "memory.used", "memory.total", "temperature.gpu", "power.draw")


def parse_nvidia_smi(text: str) -> list[dict]:
    """Rows of `nvidia-smi --query-gpu=<NVSMI_FIELDS> --format=csv,noheader,nounits`; a field the card does not report ([N/A]) is None."""
    def num(x: str):
        try:
            return float(x)
        except ValueError:
            return None
    out = []
    for line in text.splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < len(NVSMI_FIELDS):
            continue
        name = ",".join(parts[1:len(parts) - 5]).strip()  # a card name may hold a comma; the five numbers after it never do
        util, used, total, temp, power = (num(p) for p in parts[-5:])
        out.append({"index": int(parts[0]), "name": name, "util_percent": util, "mem_used_mib": used, "mem_total_mib": total, "temp_c": temp, "power_w": power})
    return out


def gpus() -> list[dict] | None:
    """NVIDIA GPUs through nvidia-smi; None when it is not installed or does not answer (other GPUs are not readable here)."""
    exe = shutil.which("nvidia-smi")
    if not exe:
        return None
    try:
        r = subprocess.run([exe, "--query-gpu=" + ",".join(NVSMI_FIELDS), "--format=csv,noheader,nounits"], capture_output=True, text=True, timeout=5,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return None
    return parse_nvidia_smi(r.stdout) if r.returncode == 0 else None


def parse_ollama_ps(d: dict) -> list[dict]:
    out = []
    for m in d.get("models", []):
        size, vram = m.get("size") or 0, m.get("size_vram") or 0
        det = m.get("details") or {}
        out.append({"name": m.get("name") or m.get("model"), "size_bytes": size, "vram_bytes": vram, "gpu_percent": round(100 * vram / size) if size else None,
                    "context_length": m.get("context_length"), "expires_at": m.get("expires_at"), "parameter_size": det.get("parameter_size"),
                    "quantization": det.get("quantization_level")})
    return out


def ollama(url: str | None = None, timeout: float = 2.0) -> dict:
    url = (url or settings.ollama_url()).rstrip("/")
    out = {"url": url, "reachable": False, "version": None, "models": [], "error": None}
    try:
        with urllib.request.urlopen(url + "/api/ps", timeout=timeout) as r:
            out["models"] = parse_ollama_ps(json.load(r))
        out["reachable"] = True
        with urllib.request.urlopen(url + "/api/version", timeout=timeout) as r:
            out["version"] = json.load(r).get("version")
    except Exception as e:  # any failure reads as "not reachable" with its reason; the screen shows it instead of the models
        out["error"] = f"Ollama did not answer at {url} ({type(e).__name__})"
    return out


def machine_snapshot(cpu: CpuMeter) -> dict:
    return {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "cpu_percent": cpu.percent(), "cpu_count": os.cpu_count(),
            "memory": memory(), "gpus": gpus(), "ollama": ollama()}


# ---- machine load during a run ------------------------------------------------------------------
class LoadRecorder:
    """Appends one machine reading to `path` (JSON lines) every `every_s` seconds until stopped."""

    def __init__(self, path: str | Path, every_s: float = 5.0, sample=None):
        self.path, self.every = Path(path), every_s
        self._stop = threading.Event()
        cpu = CpuMeter()
        self._sample = sample or (lambda: machine_snapshot(cpu))
        self.thread = threading.Thread(target=self._loop, name="load-recorder", daemon=True)

    def start(self) -> "LoadRecorder":
        self.thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        self.thread.join(15)

    def _loop(self) -> None:
        while True:
            s = self._sample()
            try:
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(s) + "\n")
            except OSError:  # the run folder is gone or full: recording ends, the run goes on
                return
            if self._stop.wait(self.every):
                return


def read_load(path: str | Path) -> list[dict]:
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out = []
    for line in lines:
        try:
            out.append(json.loads(line))
        except ValueError:  # a line cut short when the server stopped mid-write
            continue
    return out


def load_series(samples: list[dict], origin: float) -> dict | None:
    """Percent series (CPU, memory, busiest GPU, fullest GPU memory) by seconds since origin, thinned to MAX_POINTS, with peaks and the models Ollama held."""
    if not samples:
        return None
    pts = []
    for s in samples:
        g = s.get("gpus") or []
        vram = [100 * x["mem_used_mib"] / x["mem_total_mib"] for x in g if x.get("mem_used_mib") is not None and x.get("mem_total_mib")]
        util = [x["util_percent"] for x in g if x.get("util_percent") is not None]
        pts.append({"t": round(_epoch(s["ts"]) - origin, 1), "cpu": s.get("cpu_percent"), "mem": (s.get("memory") or {}).get("percent"),
                    "gpu": max(util) if util else None, "vram": round(max(vram), 1) if vram else None})
    step = max(1, math.ceil(len(pts) / MAX_POINTS))
    peaks = {k: max((p[k] for p in pts if p[k] is not None), default=None) for k in ("cpu", "mem", "gpu", "vram")}
    avgs = {}
    for k in ("cpu", "mem", "gpu", "vram"):
        xs = [p[k] for p in pts if p[k] is not None]
        avgs[k] = round(sum(xs) / len(xs), 1) if xs else None
    held = {}
    for s in samples:
        for m in (s.get("ollama") or {}).get("models", []):
            held[m["name"]] = max(held.get(m["name"], 0), m.get("gpu_percent") or 0)
    return {"points": pts[::step], "samples": len(pts), "peak": peaks, "avg": avgs, "gpu_readable": any(s.get("gpus") for s in samples),
            "ollama_models": [{"name": n, "gpu_percent": p} for n, p in sorted(held.items())]}


def run_usage(store, run_dir: Path, people: dict[str, str], elapsed_s: float | None, pricing: dict) -> dict:
    rows, source = calls_of(store)
    samples = read_load(run_dir / "machine.jsonl")
    starts = [_epoch(r["wall_ts"]) - (r["latency_ms"] or 0) / 1000 for r in rows if r["wall_ts"]]
    starts += [_epoch(s["ts"]) for s in samples[:1]]
    origin = min(starts) if starts else 0.0
    out = summarize(rows, people, elapsed_s, pricing)
    out.update(source=source, timeline=timeline(rows, origin, people), load=load_series(samples, origin))
    return out
