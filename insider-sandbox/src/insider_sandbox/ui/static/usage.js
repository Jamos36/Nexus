// Model usage: what each agent's model calls took in a run (calls, tokens, speed, latency, spend) and how busy this computer is,
// now and while the run was live. The computer panel refreshes every three seconds while the screen is open; a live run's figures too.
import { S, api } from "./state.js";
import { h, mark } from "./dom.js";
import { personMarking } from "./marks.js";
import * as C from "./charts.js";
import { runList } from "./runs.js";

const U = { id: null, followed: null, runs: [], run: null, timer: null, gen: 0, busy: false };
const ACTIVE = (r) => r && ["running", "paused", "created"].includes(r.status);
const HELPERS = ["web page writer", "behavior judge"];
// Dark-surface categorical slots in fixed order (checked: adjacent colour-blind separation at least 10 on the panel surface). A colour
// follows the agent's place in the scenario, never its rank, so an agent keeps its colour from run to run; rarer helpers share grey.
const SERIES = ["#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b", "#0aac23", "#9887ef"];
const GREY = "#8fa0ba";
const RUNS_ON = { mock: "offline stand-in, no model runs", ollama: "Ollama on this computer", openai: "OpenAI-compatible endpoint", anthropic: "Claude API (paid)", claudecli: "Claude Code login" };

const fmt = new Intl.NumberFormat("en-US");
const num = (v) => (v == null ? "n/a" : fmt.format(Math.round(v)));
const big = (v) => (v == null ? "n/a" : v >= 1e6 ? `${(v / 1e6).toFixed(2)} M` : v >= 1e4 ? `${(v / 1e3).toFixed(1)} k` : num(v));
const secs = (v) => (v == null ? "n/a" : v < 1 ? `${Math.round(v * 1000)} ms` : `${v.toFixed(v < 10 ? 2 : 1)} s`);
const gb = (b) => (b == null ? "n/a" : `${(b / 1e9).toFixed(1)} GB`);
const pct = (v) => (v == null ? "n/a" : `${Math.round(v)}%`);
const money = (v) => (v == null ? "n/a" : "$" + Number(v).toFixed(v > 0 && v < 1 ? 4 : 2));
const clock = (s) => `${Math.floor(s / 60)}:${String(Math.round(s % 60)).padStart(2, "0")}`;
const local = (iso) => new Date(iso).toLocaleTimeString([], { hour: "numeric", minute: "2-digit", second: "2-digit" });

export async function render(root, { rerender }) {
  clearInterval(U.timer);
  root.append(h("h2", null, "Model usage"));
  const gen = ++U.gen;
  U.runs = await runList();
  // A run newly opened on the Runs screen (its Spend tile links here) wins once; after that the choice made here holds until another opens.
  if (S.sel.run && S.sel.run !== U.followed && U.runs.some((r) => r.run_id === S.sel.run)) U.id = U.followed = S.sel.run;
  if (!U.runs.some((r) => r.run_id === U.id)) U.id = U.runs[0]?.run_id || null;
  const machine = h("section", { class: "panel", id: "u-machine" }, h("p", { class: "note" }, "Reading this computer's load..."));
  const body = h("div", { id: "u-body" });
  if (U.runs.length) {
    const sel = h("select", { id: "u-run", "aria-label": "Run" }, U.runs.map((r) => h("option", { value: r.run_id, selected: r.run_id === U.id }, `${r.run_id} (${r.status}, ${r.days ?? "?"} days)`)));
    sel.addEventListener("change", () => { U.id = sel.value; rerender(); });
    root.append(h("div", { class: "toolbar" }, h("label", { class: "f", style: "width:420px" }, h("span", null, "Run"), sel),
      mark(U.runs.find((r) => r.run_id === U.id)?.marking || personMarking()), h("span", { class: "muted" }, "Token counts are what each model reported; the mock model estimates them.")));
  }
  root.append(machine, body);
  if (!U.runs.length) body.append(h("p", { class: "note", id: "u-no-runs" }, "No runs yet. Start one on the Runs screen; its model calls appear here."));
  await Promise.all([paintMachine(machine), U.id ? loadRun(body, gen) : null]);
  U.timer = setInterval(async () => {
    if (!root.isConnected || gen !== U.gen) { clearInterval(U.timer); return; }
    if (U.busy) return;
    U.busy = true;
    try { await Promise.all([paintMachine(machine), ACTIVE(U.run) ? loadRun(body, gen) : null]); } finally { U.busy = false; }
  }, 3000);
}

// ---- this computer now ---------------------------------------------------------------------------
async function paintMachine(box) {
  let m;
  try { m = await api("/api/machine"); } catch (e) { box.replaceChildren(h("p", { class: "status-bad", role: "alert" }, `Cannot read this computer's load: ${e.message}`)); return; }
  if (!box.isConnected) return;
  const meter = (v, label) => h("div", { class: "meter", role: "img", "aria-label": label }, h("i", { style: `width:${Math.min(100, v || 0)}%;background:${v > 90 ? "var(--danger)" : "var(--accent)"}` }));
  const tile = (label, value, sub, id, extra) => h("div", { class: "tile", id }, h("span", { class: "lab" }, label), h("b", null, value), sub ? h("span", { class: "sub" }, sub) : null, extra || null);
  const o = m.ollama;
  const tiles = [
    tile("CPU", pct(m.cpu_percent), m.cpu_count ? `${m.cpu_count} logical processors, whole computer` : "whole computer", "m-cpu", meter(m.cpu_percent, `CPU ${pct(m.cpu_percent)} busy`)),
    tile("Memory", pct(m.memory?.percent), m.memory ? `${gb(m.memory.used_bytes)} of ${gb(m.memory.total_bytes)} in use` : "not readable on this computer", "m-mem", meter(m.memory?.percent, `memory ${pct(m.memory?.percent)} in use`)),
    ...(m.gpus || []).map((g) => tile(`GPU ${g.index}`, pct(g.util_percent), `${g.name}; ${((g.mem_used_mib || 0) / 1024).toFixed(1)} of ${((g.mem_total_mib || 0) / 1024).toFixed(1)} GB memory${g.temp_c != null ? `; ${Math.round(g.temp_c)} °C` : ""}`,
      `m-gpu-${g.index}`, meter(g.util_percent, `GPU ${g.index} ${pct(g.util_percent)} busy`))),
    tile("Ollama", o.reachable ? `${o.models.length} loaded` : "not answering", o.reachable ? `version ${o.version || "unknown"} at ${o.url}` : o.error, "m-ollama"),
  ];
  const models = o.models.length ? h("table", { id: "m-models" }, h("thead", null, h("tr", null, ["Model loaded in Ollama", "Parameters", "Quantization", "Size", "In GPU memory", "Context", "Unloads at"].map((c) => h("th", null, c)))),
    h("tbody", null, o.models.map((x) => h("tr", { "data-model": x.name }, h("td", { class: "mono" }, x.name), h("td", null, x.parameter_size || ""), h("td", null, x.quantization || ""), h("td", { class: "num" }, gb(x.size_bytes)),
      h("td", { class: "num" }, x.gpu_percent == null ? "n/a" : `${x.gpu_percent}%${x.gpu_percent < 100 ? " (rest on CPU)" : ""}`), h("td", { class: "num" }, num(x.context_length)), h("td", { class: "mono" }, x.expires_at ? local(x.expires_at) : "")))))
    : h("p", { class: "note", id: "m-no-models" }, o.reachable ? "Ollama holds no model in memory right now; it loads one on the first call and unloads it after a few idle minutes." : "");
  // replaceChildren writes a null argument as the text "null", so absent parts are dropped first.
  box.replaceChildren(...[h("div", { class: "head-row" }, h("h3", { style: "margin:0" }, "This computer now"), h("span", { class: "muted", id: "m-updated" }, `read at ${local(m.ts)}, every 3 seconds`)),
    h("div", { class: "tiles" }, tiles), models,
    m.gpus ? null : h("p", { class: "note" }, "No GPU reading: nvidia-smi is not installed or did not answer. Only NVIDIA GPUs are readable here.")].filter(Boolean));
}

// ---- one run -------------------------------------------------------------------------------------
async function loadRun(body, gen) {
  const id = U.id;
  let u;
  try { u = await api(`/api/runs/${id}/usage`); } catch (e) { if (body.isConnected) body.replaceChildren(h("p", { class: "status-bad", role: "alert" }, `Cannot read this run's usage: ${e.message}`)); return; }
  if (id !== U.id || gen !== U.gen || !body.isConnected) return; // an answer for a run or visit no longer on screen
  U.run = u.run;
  S.banner = u.run.marking || null;
  S.refreshBanner?.();
  const order = [...Object.keys(u.roles), ...HELPERS];
  const color = (who) => { const i = order.indexOf(who); return i >= 0 && i < SERIES.length ? SERIES[i] : GREY; };
  const chartKey = (who) => (color(who) === GREY ? "other" : who);
  const nameOf = (who) => (who === "other" ? "other helpers" : u.names[who] || who);
  body.replaceChildren(h("section", { class: "panel", id: "u-run-panel", "data-run": id },
    h("div", { class: "head-row" }, h("h3", { style: "margin:0" }, `Run ${id}`), h("span", { class: "pill", id: "u-status" }, u.run.status === "stopped" ? `stopped: ${u.run.stop_reason}` : u.run.status)),
    ...notes(u), runTiles(u), whoTable(u, color), modelTable(u),
    h("div", { class: "plots" }, tokenChart(u, color, chartKey, nameOf), loadChart(u)),
    h("details", { class: "note" }, h("summary", null, "How these numbers are measured"), h("ul", null,
      h("li", null, "Tokens are what each model reported for its call: input is the prompt it read, output is the reply it wrote. The offline mock model estimates both at four characters a token, and shows no latency or speed since no model runs."),
      h("li", null, "Latency is the wall-clock time from sending a call to its reply. Agents call at the same time, so a local model may queue them, and a call's latency includes that wait."),
      h("li", null, "Output tokens per second is output tokens over the time calls were running. In flight is that running time over the run's real time: about how many calls waited on a model at once."),
      h("li", null, "A cached call is a repeat of an earlier identical request, answered from the run's own store without a model."),
      h("li", null, "Spend counts only paid models (Claude API, or an endpoint the scenario gives a price). Mock, Ollama and the Claude Code login cost nothing here."),
      h("li", null, "This computer's load is read every five seconds while a run is live and kept with the run. CPU and memory are the whole computer, not only the model.")))));
}

function notes(u) {
  const out = [];
  const models = u.by_model.map((m) => m.model);
  if (models.length && u.by_model.every((m) => m.provider === "mock"))
    out.push(h("p", { class: "callout", id: "u-mock-note", role: "note" }, h("b", null, "This run used only the offline mock model "), `(${models.join(", ")}). It sent nothing to Ollama or any other model and cost nothing. `,
      "To run agents on your local model, set each model tier to ollama:<model> in the Runs screen's new-run form, for example ollama:qwen3.5:9b."));
  if (u.source === "trajectories")
    out.push(h("p", { class: "note", id: "u-old-run" }, "This run was saved before per-call timing was kept, so it shows agent turns from their transcripts, with no latency, speed, helper calls or machine load."));
  if (u.source === "none" || !u.by_who.length) out.push(h("p", { class: "note" }, "No model calls yet."));
  return out;
}

function runTiles(u) {
  const t = u.totals, r = u.run;
  const tile = (label, value, sub, id) => h("div", { class: "tile", id }, h("span", { class: "lab" }, label), h("b", null, value), sub ? h("span", { class: "sub" }, sub) : null);
  const paid = (r.paid_models || []).length;
  return h("div", { class: "tiles", id: "u-tiles" },
    tile("Model calls", num(t.calls), `${num(t.cached)} cached, ${num(t.errors)} failed`, "u-calls"),
    tile("Input tokens", big(t.input_tokens), "prompts the models read", "u-in"),
    tile("Output tokens", big(t.output_tokens), "replies the models wrote", "u-out"),
    tile("Output speed", t.output_tps == null ? "n/a" : `${t.output_tps.toFixed(1)} tok/s`, t.throughput_tps != null ? `${t.throughput_tps.toFixed(1)} tok/s over the run's real time` : "no timed calls", "u-speed"),
    tile("Latency", secs(t.latency_avg_s), t.latency_p95_s != null ? `average; 95% of calls under ${secs(t.latency_p95_s)}` : "not recorded", "u-latency"),
    tile("In flight", t.in_flight_avg == null ? "n/a" : t.in_flight_avg.toFixed(2), "calls waiting on a model at once, on average", "u-flight"),
    tile("Spend", money(r.spent_usd), paid ? `paid models: ${r.paid_models.join(", ")}` : "free models only; nothing billed", "u-spend"));
}

function whoTable(u, color) {
  const total = u.by_who.reduce((n, r) => n + r.input_tokens + r.output_tokens, 0) || 1;
  const heads = ["Agent or helper", "Role", "Model", "Calls", "Cached", "Failed", "Input tokens", "Output tokens", "Share of tokens", "Avg latency", "95th pct latency", "Output tok/s"];
  return h("div", { class: "nw-scroll" }, h("h4", { class: "u-h" }, "By agent"), h("table", { id: "u-by-who" }, h("thead", null, h("tr", null, heads.map((c) => h("th", null, c)))),
    h("tbody", null, u.by_who.map((r) => {
      const share = (100 * (r.input_tokens + r.output_tokens)) / total;
      return h("tr", { "data-who": r.who, "data-model": r.model },
        h("td", { style: "white-space:nowrap" }, h("span", { class: "dot", style: `background:${color(r.who)}` }), r.name, (u.run.attackers ?? [u.run.attacker]).includes(r.who) ? h("span", { class: "muted" }, " (attacker)") : null),
        h("td", null, u.roles[r.who] || (r.kind === "helper" ? "helper" : "")), h("td", { class: "mono" }, r.model),
        h("td", { class: "num" }, num(r.calls)), h("td", { class: "num" }, num(r.cached)), h("td", { class: "num" }, num(r.errors)),
        h("td", { class: "num" }, num(r.input_tokens)), h("td", { class: "num" }, num(r.output_tokens)),
        h("td", null, h("div", { class: "share" }, h("i", { style: `width:${share}%;background:${color(r.who)}` }), h("span", { class: "mono" }, `${share.toFixed(1)}%`))),
        h("td", { class: "num" }, secs(r.latency_avg_s)), h("td", { class: "num" }, secs(r.latency_p95_s)), h("td", { class: "num" }, r.output_tps == null ? "n/a" : r.output_tps.toFixed(1)));
    }))));
}

function modelTable(u) {
  const heads = ["Model", "Runs on", "Calls", "Input tokens", "Output tokens", "Avg latency", "Output tok/s", "Spend"];
  return h("div", { class: "nw-scroll" }, h("h4", { class: "u-h" }, "By model"), h("table", { id: "u-by-model" }, h("thead", null, h("tr", null, heads.map((c) => h("th", null, c)))),
    h("tbody", null, u.by_model.map((m) => h("tr", { "data-model": m.model }, h("td", { class: "mono" }, m.model), h("td", null, RUNS_ON[m.provider] || m.provider),
      h("td", { class: "num" }, num(m.calls)), h("td", { class: "num" }, num(m.input_tokens)), h("td", { class: "num" }, num(m.output_tokens)),
      h("td", { class: "num" }, secs(m.latency_avg_s)), h("td", { class: "num" }, m.output_tps == null ? "n/a" : m.output_tps.toFixed(1)), h("td", { class: "num" }, money(m.metered ? m.spend_usd : 0)))))));
}

function tokenChart(u, color, chartKey, nameOf) {
  const tl = u.timeline;
  if (!tl) return h("div", { class: "plot" }, h("p", { class: "note" }, "Tokens over real time appear for runs that record each call's timing."));
  const sums = tl.buckets.map((b) => {
    const parts = {};
    for (const [who, n] of Object.entries(b.parts)) parts[chartKey(who)] = (parts[chartKey(who)] || 0) + n;
    return parts;
  });
  // Segments stack and the legend reads in the scenario's agent order, helpers after, so neither shifts as calls arrive.
  const keys = [...new Set([...u.who_order.map(chartKey), "other"])].filter((k) => sums.some((p) => p[k]));
  const data = tl.buckets.map((b, i) => ({ label: clock(b.t), parts: Object.fromEntries(keys.map((k) => [k, sums[i][k] || 0])) }));
  const colors = Object.fromEntries(keys.map((k) => [k, k === "other" ? GREY : color(k)]));
  const per = tl.bucket_s >= 60 ? `${tl.bucket_s / 60} minute${tl.bucket_s > 60 ? "s" : ""}` : `${tl.bucket_s} seconds`;
  return h("div", { class: "plot", id: "u-token-chart" }, h("p", { class: "note" }, `Tokens (input plus output) per ${per} of real time, by agent. Minutes and seconds since the run began.`),
    C.stackedBars(`Tokens per ${per} of real time, by agent`, data, colors), C.legend(keys.map((k) => [nameOf(k), colors[k]])));
}

function loadChart(u) {
  const L = u.load;
  if (!L) return h("div", { class: "plot" }, h("p", { class: "note" }, "This computer's load during a run is kept for runs started after this screen existed."));
  const xmax = Math.max(1, ...L.points.map((p) => p.t));
  const step = [5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600].find((s) => xmax / s <= 8) || 7200;
  const xticks = Array.from({ length: Math.floor(xmax / step) + 1 }, (_, i) => [i * step, clock(i * step)]);
  const series = [["CPU", "cpu", SERIES[0]], ["Memory", "mem", SERIES[1]], ["GPU busy", "gpu", SERIES[2]], ["GPU memory", "vram", SERIES[3]]]
    .map(([name, k, c]) => ({ name, color: c, points: L.points.filter((p) => p[k] != null).map((p) => [p.t, p[k]]) })).filter((s) => s.points.length);
  const held = L.ollama_models.length ? `Ollama held ${L.ollama_models.map((m) => `${m.name} (${m.gpu_percent}% in GPU memory)`).join(", ")}.` : "Ollama held no model during the readings.";
  return h("div", { class: "plot", id: "u-load-chart" }, h("p", { class: "note" }, `This computer during the run, percent, from ${L.samples} readings. Peaks: CPU ${pct(L.peak.cpu)}, memory ${pct(L.peak.mem)}, GPU ${pct(L.peak.gpu)}, GPU memory ${pct(L.peak.vram)}.`),
    C.lines("This computer's load during the run", series, { xmin: 0, xmax, ymax: 100, xticks, dots: false }), C.legend(series.map((s) => [s.name, s.color])),
    h("p", { class: "note", id: "u-held" }, held));
}
