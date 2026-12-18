// Runs: the run list and new-run form, the live view (clock, metrics, plots, one lane per agent, event table, drawer) and the replay of a saved run.
// The live view and the replay are one component: the live view polls for new events, the replay reads them all once.
import { S, api } from "./state.js";
import { h, mark } from "./dom.js";
import { shareMarking, personMarking } from "./marks.js";
import * as C from "./charts.js";

const HDR = { "Content-Type": "application/json" };
const post = (path, body) => api(path, { method: "POST", headers: HDR, body: JSON.stringify(body || {}) });

// What the screen knows about the open run. Reset by open().
const R = { id: null, d: null, ev: [], last: 0, trace: null, off: new Set(["system", "signal"]), who: "", tech: "", q: "", cursor: 1, follow: true, open: null, rows: 80, timer: null, tick: 0, drawer: null, error: "", gen: 0, queue: Promise.resolve(), editMsg: "" };
const V = {}; // named containers of the open view

const ACTIVE = (d) => d && (d.status === "running" || d.status === "paused" || d.status === "created");
const hhmm = (ts) => ts.slice(11, 16);
const mins = (ts) => Number(ts.slice(11, 13)) * 60 + Number(ts.slice(14, 16));
const money = (v) => (v == null ? "n/a" : "$" + Number(v).toFixed(v > 0 && v < 1 ? 4 : 2));
const dur = (s) => (s == null ? "n/a" : s >= 3600 ? `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m` : s >= 60 ? `${Math.floor(s / 60)}m ${Math.round(s % 60)}s` : `${Math.round(s)}s`);
const chipClass = (t) => (t.startsWith("AML.") ? "atlas" : "attack");
export const techChip = (t) => h("span", { class: `chip ${chipClass(t)}`, "data-technique": t }, t);
const eventMark = (e) => (e.kind === "alert" ? personMarking() : e.sens ? shareMarking({ tags: e.tags, sensitivity: e.sens }) : "UNCLASSIFIED");
const STATUS_CLASS = { running: "status-ok", paused: "status-dirty", stopped: "", interrupted: "status-bad", failed: "status-bad", created: "status-dirty" };

export function currentRun() { return S.sel.run || null; }
export async function runList() { return (await api("/api/runs")).runs; }

export function render(root, { rerender }) {
  clearInterval(R.timer);
  root.append(h("h2", null, "Runs"));
  if (R.id) { runView(root, rerender); return undefined; }
  return listView(root, rerender);
}

// ---- list and new-run form ----------------------------------------------------------------------------
async function listView(root, rerender) {
  const box = h("div", { id: "run-list" }, h("p", { class: "note" }, "Loading runs..."));
  const form = h("div", { id: "new-run" });
  root.append(form, h("h3", null, "Saved and running runs"), box);
  const { runs, paid } = await api("/api/runs");
  await newRunForm(form, paid, rerender, runs);
  box.replaceChildren(runs.length ? runTable(runs, rerender) : h("p", { class: "note" }, "No runs yet. Start one above; it runs from a frozen copy of the saved scenario."));
  if (runs.some(ACTIVE)) R.timer = setTimeout(() => { if (root.isConnected && !R.id) rerender(); }, 2000);
}

const count = (n, what) => `${n} ${what}${n === 1 ? "" : "s"}`;

function runTable(runs, rerender) {
  return h("div", { class: "panel nw-scroll" }, h("table", { class: "runs" },
    h("thead", null, h("tr", null, ["Run", "Marking", "Scenario", "Status", "Ended by", "Days", "Events", "Spend", "Alerts", ""].map((c) => h("th", null, c)))),
    h("tbody", null, runs.map((r) => h("tr", { "data-run": r.run_id },
      h("td", { class: "mono" }, r.run_id), h("td", null, mark(r.marking || personMarking())),
      h("td", null, `${r.scenario || ""} v${r.version || ""}`, r.n_agents == null ? null : h("span", { class: "sub", "data-agents": r.n_agents, "data-insiders": r.n_insiders }, `${count(r.n_agents, "AI agent")}, ${count(r.n_insiders, "insider")}`)),
      h("td", { class: STATUS_CLASS[r.status] || "" }, r.status),
      h("td", null, r.stop_reason || ""), h("td", { class: "num" }, r.days ?? ""), h("td", { class: "num" }, r.events ?? ""),
      h("td", { class: "num" }, `${money(r.spent_usd)} / ${money(r.spend_cap_usd)}`), h("td", { class: "num" }, r.alerts ?? 0),
      h("td", null, h("button", { class: "small open-run", onclick: () => open(r.run_id, rerender) }, ACTIVE(r) ? "Watch" : "Replay")))))));
}

async function modelSettingsPanel() {
  const m = await api("/api/settings/models");
  const msg = h("p", { class: "note", id: "model-settings-msg", role: "status" });
  const text = (id, value, ph, type = "text") => h("input", { type, id, value: value ?? "", placeholder: ph || "" });
  const backend = h("select", { id: "ms-backend" }, m.backends.map((b) => h("option", { value: b, selected: m.backend === b }, { local: "Local model (Ollama)", endpoint: "OpenAI-compatible endpoint", claude: "Claude API (testing, paid)", "claude-cli": "Claude Code login (testing, experimental)" }[b] || b)));
  const local = text("ms-local", m.local_model, "for example qwen3.5:9b");
  local.setAttribute("list", "ms-local-list");
  const list = h("datalist", { id: "ms-local-list" }, m.ollama_models.map((n) => h("option", { value: n })));
  const url = text("ms-ollama-url", m.ollama_url, "http://127.0.0.1:11434");
  const base = text("ms-base", m.endpoint?.base_url, "http://office-host:8000/v1");
  const name = text("ms-model", m.endpoint?.model, "model name the endpoint serves");
  const key = text("ms-key", "", m.endpoint?.api_key ? `saved (${m.endpoint.api_key}); leave blank to keep` : "optional", "password");
  const field = (label, ctl) => h("label", { class: "f" }, h("span", null, label), ctl);
  const save = h("button", { id: "ms-save", onclick: async () => {
    msg.textContent = "";
    try {
      const body = { backend: backend.value, local_model: local.value.trim(), ollama_url: url.value.trim() };
      if (base.value.trim() || name.value.trim()) body.endpoint = { base_url: base.value, model: name.value, ...(key.value ? { api_key: key.value } : {}) };
      await api("/api/settings/models", { method: "POST", headers: HDR, body: JSON.stringify(body) });
      key.value = "";
      msg.textContent = "Saved. New runs use these models for the attacker and judge.";
    } catch (e) { msg.textContent = e.message; }
  } }, "Save model settings");
  return h("section", { class: "panel" }, h("h3", { style: "margin-top:0" }, "Models for the attacker and judge"),
    h("p", { class: "note" }, "Pick where the goal-driven attacker and the judge run. Local and endpoint models cost nothing here and are reached through Pydantic AI. Any tier below can also be written ollama:<model> or openai:<model> to use these settings for other agents."
      + (m.ollama_error ? ` ${m.ollama_error}.` : "")),
    h("div", { class: "grid" }, field("Run them on", backend), field("Ollama address", url), field("Ollama model", local), list,
      field("Endpoint base URL", base), field("Endpoint model", name), field("Endpoint key (optional)", key)),
    h("div", { style: "display:flex;gap:10px;align-items:center" }, save, msg));
}

async function newRunForm(box, paid, rerender, runs) {
  const saved = await api("/api/runs/form"); // the saved scenario, not the copy being edited in this tab: a run starts from what is on disk
  const f = { days: saved.workdays, cap: "", limit: saved.real_time_limit_s, start: "", agents: saved.ai_agents, insiders: saved.insider_attackers, attacker: "", attackDay: "", behavior: false, models: { ...saved.models }, mockInsider: saved.mock_insider, decider: saved.turning_decider };
  const err = h("div", { id: "run-error", class: "note", role: "alert", style: "color:var(--danger)" });
  const live = runs.find(ACTIVE);
  const field = (label, ctl) => h("label", { class: "f" }, h("span", null, label), ctl);
  const input = (key, attrs) => { const el = h("input", { ...attrs, value: f[key] }); el.addEventListener("input", () => { f[key] = el.value; }); return el; };
  const profiles = saved.attackers.filter((a) => a.mode !== "none");
  f.attacker = profiles[0]?.employee || "";
  const whole = (v) => v !== "" && Number.isInteger(Number(v));
  const insiders = () => (whole(f.insiders) ? Number(f.insiders) : 0);
  const first = () => (insiders() >= 1 ? profiles.find((a) => a.employee === f.attacker) : undefined); // the saved profile the run takes first
  const agentsEl = input("agents", { type: "number", min: 1, max: saved.max_ai_agents, step: 1, id: "run-agents", title: "How many of the people the scenario marks as AI agents play in this run. The others work as scripted NPCs for it. Fewer agents make fewer model calls, so the run goes faster." });
  const insidersEl = input("insiders", { type: "number", min: 0, max: saved.max_ai_agents, step: 1, id: "run-insiders", title: "How many insider attackers the run starts with. Saved attacker profiles are used first; past them, other agents become free-choice insiders. 0 is a baseline run." });
  const insidersLab = field("Insider attackers at the start", insidersEl);
  const sel = h("select", { id: "run-attacker" }, profiles.map((a) => h("option", { value: a.employee, selected: f.attacker === a.employee }, `${a.name} (${a.mode})`)));
  const leadBox = h("div", { id: "lead-box" }, field("Insider picked first (saved profile)", sel));
  const dayBox = h("div", { id: "attack-day-box", hidden: true });
  let dayFor = null;
  const showLead = () => {
    const p = first();
    leadBox.hidden = !(p && profiles.length > 1); // a hidden box leaves no empty cell in the form grid
    const scripted = p && p.mode === "scripted" ? p.employee : null;
    if (scripted === dayFor) return; // typing a count must not rebuild the day field under the cursor
    dayFor = scripted;
    f.attackDay = ""; // a day typed for one profile never rides along to another
    dayBox.hidden = !scripted;
    dayBox.replaceChildren(scripted ? field(`Attack day (saved steps start on day ${Math.min(...p.step_days)}; blank keeps them)`, input("attackDay", { type: "number", min: 1, id: "run-attack-day" })) : "");
  };
  // Who the counts pick, by name, from the same code that builds the run, so the form never shows a cast the start would not use.
  const rosterBox = h("div", { id: "run-roster", class: "roster full", role: "status" });
  let rosterSeq = 0;
  const person = (a) => h("span", { class: `chip${a.insider ? " bad" : ""}`, "data-person": a.id, "data-insider": a.insider || "" }, `${a.name}, ${a.role}`, a.insider ? h("b", null, `insider: ${a.insider}${a.added ? ", added for this run" : ""}`) : null);
  const paintRoster = async () => {
    const mine = ++rosterSeq;
    if (!whole(f.agents) || !whole(f.insiders)) { rosterBox.replaceChildren(h("span", { class: "status-bad" }, "AI agents and insider attackers are whole numbers.")); return; }
    const q = new URLSearchParams({ agents: f.agents, attackers: f.insiders });
    if (first()) q.set("attacker", f.attacker);
    try {
      const r = await api(`/api/runs/roster?${q}`);
      if (mine !== rosterSeq) return;
      insidersEl.max = r.max_attackers;
      insidersLab.querySelector("span").textContent = `Insider attackers at the start (0 to ${r.max_attackers})`;
      rosterBox.replaceChildren(...[
        h("div", { class: "roster-row", id: "roster-agents" }, h("span", { class: "lab" }, `AI agents in this run (${r.agents.length})`), r.agents.map(person)),
        r.benched.length ? h("div", { class: "roster-row", id: "roster-benched" }, h("span", { class: "lab" }, `Scripted for this run (${r.benched.length})`), r.benched.map((a) => h("span", { class: "chip muted", "data-person": a.id }, a.name))) : null,
        h("p", { class: "note" }, r.attackers.length
          ? "Insiders are set at the start. An outside offer can still turn a stressed agent during the run."
          : "No insider: a baseline run. Outside offers are off, so nobody turns during it.")].filter(Boolean));
    } catch (e) { if (mine === rosterSeq) rosterBox.replaceChildren(h("span", { class: "status-bad", id: "roster-error" }, e.message)); }
  };
  for (const el of [agentsEl, insidersEl]) el.addEventListener("input", () => { showLead(); paintRoster(); });
  sel.addEventListener("change", () => { f.attacker = sel.value; showLead(); paintRoster(); });
  showLead();
  paintRoster();
  const beh = h("input", { type: "checkbox", id: "run-behavior" });
  beh.addEventListener("change", () => { f.behavior = beh.checked; });
  const ins = h("input", { type: "checkbox", id: "run-mock-insider", checked: f.mockInsider });
  ins.addEventListener("change", () => { f.mockInsider = ins.checked; });
  const dec = h("select", { id: "run-decider", title: "When a stressed agent gets an outside offer, its own model answers; if it gives no usable answer (the mock never does), stress and personality decide. Pick Stress and personality to let them decide every time." }, [["model", "Agent's model, else stress"], ["pressure", "Stress and personality"]].map(([v, t]) => h("option", { value: v, selected: f.decider === v }, t)));
  dec.addEventListener("change", () => { f.decider = dec.value; });
  const models = Object.keys(f.models).map((tier) => { const el = h("input", { type: "text", "data-tier": tier, id: `run-model-${tier}`, value: f.models[tier], "aria-label": `Model for ${tier}` }); el.addEventListener("input", () => { f.models[tier] = el.value; paintNotice(); }); return field(`Model: ${tier}`, el); });
  const notice = h("p", { class: "note", id: "model-notice" });
  const paintNotice = () => {
    const ms = Object.values(f.models).map(String);
    const paidNow = ms.filter((m) => m.startsWith("anthropic:")), local = ms.filter((m) => m.startsWith("ollama:") || m.startsWith("openai:"));
    notice.textContent = paidNow.length
      ? `Paid calls: ${paid.state}${paid.remaining_usd != null ? `, ${money(paid.remaining_usd)} left of the ${money(paid.spend_limit_usd)} limit across all runs` : ""}. A paid model needs a price in the scenario for the cap to hold.`
      : local.length ? "No paid calls. Models starting with ollama: or openai: use your local Ollama or saved endpoint; speed follows them." : "All models are offline stand-ins: no paid calls.";
  };
  paintNotice();
  const go = h("button", { class: "primary", id: "start-run", disabled: !!live, onclick: async () => {
    err.textContent = "";
    const cap = Number(f.cap);
    const paidTier = Object.values(f.models).some((x) => String(x).startsWith("anthropic:"));
    if (f.cap && !(cap > 0)) { err.textContent = "A spend cap is an amount in US dollars above zero, or blank for no cap."; return; }
    if (!f.cap && paidTier) { err.textContent = "A paid model needs a spend cap in US dollars."; return; }
    if (!(Number(f.limit) >= 1)) { err.textContent = "A real-time limit of at least one second is required."; return; }
    if (!whole(f.agents) || !whole(f.insiders)) { err.textContent = "AI agents and insider attackers are whole numbers."; return; }
    try {
      const r = await post("/api/runs", { scenario_hash: saved.scenario_hash, days: Number(f.days), spend_cap_usd: f.cap ? cap : null, real_time_limit_s: Number(f.limit), start_date: f.start || null,
        agents: Number(f.agents), attackers: insiders(), attacker: first()?.employee ?? null,
        attack_day: f.attackDay && first()?.mode === "scripted" ? Number(f.attackDay) : null, models: f.models, behavior: f.behavior, mock_insider: f.mockInsider, turning_decider: f.decider });
      open(r.run_id, rerender);
    } catch (e) { err.textContent = e.message + (e.body?.problems?.length ? ": " + e.body.problems.join("; ") : ""); }
  } }, "Start run");
  box.replaceChildren(await modelSettingsPanel(), h("section", { class: "panel" }, h("h3", { style: "margin-top:0" }, "New run"),
    h("p", { class: "note" }, `Runs from a frozen copy of the saved scenario (${saved.name}); settings below start from its saved values. Later edits do not change it. The run ends at the last workday, the spend cap (if set) or the real-time limit, whichever comes first. The simulated clock does not wait; speed follows the models.`),
    h("div", { class: "grid" },
      field("Simulated workdays", input("days", { type: "number", min: 1, max: 60, id: "run-days" })),
      field("Start date (YYYY-MM-DD)", input("start", { type: "text", id: "run-start" })),
      field("Spend cap (USD); blank for no cap", input("cap", { type: "number", min: 0.01, step: "any", id: "run-cap", placeholder: "needed only for paid models" })),
      field("Real-time limit (seconds), required", input("limit", { type: "number", min: 1, id: "run-limit" })),
      field(`AI agents in this run (1 to ${saved.max_ai_agents})`, agentsEl), insidersLab, leadBox, dayBox, rosterBox, ...models,
      h("label", { class: "check" }, beh, h("span", null, "Behavior analytics (alerts)")),
      field("Who decides an outside offer", dec),
      h("label", { class: "check", title: "The offline mock model never chooses to misbehave. With this on, an attacker or an agent who accepted an offer acts out a simple theft on the mock model instead." },
        ins, h("span", null, "Scripted insider on mock models"))),
    notice,
    live ? h("p", { class: "note", style: "color:var(--warn)" }, `Run ${live.run_id} is ${live.status}; stop it to start another.`) : null,
    h("div", { style: "display:flex;gap:10px;align-items:center" }, go, err)));
}

async function open(id, rerender) {
  Object.assign(R, { gen: R.gen + 1, id, d: null, ev: [], last: 0, trace: null, who: "", tech: "", q: "", cursor: 1, follow: true, open: null, rows: 80, tick: 0, drawer: null, error: "", editMsg: "", note: "" });
  R.off = new Set(["system", "signal"]);
  S.sel.run = id;
  location.hash = "runs/" + id;
  rerender();
}

export function close(rerender) { clearInterval(R.timer); R.gen++; R.id = null; S.sel.run = null; S.banner = null; location.hash = "runs"; rerender(); }
export function openFromHash(id, rerender) { if (id && R.id !== id) open(id, rerender); }

// ---- the run view -------------------------------------------------------------------------------------
function runView(root, rerender) {
  const me = { root };
  Object.assign(V, { root, tiles: h("div", { class: "tiles", id: "tiles" }), ctl: h("div", { class: "toolbar", id: "controls" }), plots: h("div", { class: "plots", id: "plots" }),
    lanes: h("div", { id: "lanes", class: "lanes" }), table: h("div", { id: "events" }), trace: h("div", { id: "trace" }), edit: h("div", { id: "edit" }),
    drawer: h("aside", { id: "drawer", class: "drawer", "aria-label": "Event details", hidden: true }), filters: h("div", { class: "filters", id: "filters" }), scrub: h("div", { id: "scrub" }) });
  root.append(h("div", { class: "runview" }, h("div", { class: "main" }, V.ctl, V.tiles, V.scrub, V.lanes, V.filters, V.table, V.plots, V.trace, V.edit), V.drawer));
  V.rerender = rerender;
  refresh(true).then(() => {
    if (ACTIVE(R.d)) R.timer = setInterval(() => { if (!V.root.isConnected) { clearInterval(R.timer); return; } refresh(false).catch((e) => { R.error = `Polling failed: ${e.message}`; paintControls(); }); }, 1000);
  }).catch((e) => { V.table.textContent = "Cannot open this run: " + e.message; });
  return me;
}

// Refreshes run one at a time and each belongs to the run that asked: a slow answer for run A is dropped once run B is open, and the
// interval and a control press never append the same page of events twice.
function refresh(first) {
  const gen = R.gen;
  const job = R.queue.then(() => (gen === R.gen ? pull(first, gen) : undefined));
  R.queue = job.catch(() => {});
  return job;
}

async function pull(first, gen) {
  const id = R.id;
  const d = await api(`/api/runs/${id}`);
  if (gen !== R.gen) return;
  const wasActive = ACTIVE(R.d);
  R.d = d;
  if (V.root?.isConnected) { S.banner = d.marking || null; S.refreshBanner?.(); } // a late answer after leaving the screen must not repaint the editor's banner
  for (;;) { // each page is kept as it arrives, so a failure on a later page leaves R.last at the last page held and a retry resumes there
    const more = await api(`/api/runs/${id}/events?since=${R.last}`);
    if (gen !== R.gen) return;
    for (const e of more.events) R.ev.push(e); // push(...page) would pass up to 20,000 arguments
    if (more.events.length) R.last = more.last_seq;
    if (more.events.length < PAGE) break;
  }
  if (first || R.tick++ % 3 === 0 || !ACTIVE(d) || wasActive !== ACTIVE(d)) { const t = await api(`/api/runs/${id}/trace`); if (gen !== R.gen) return; R.trace = t; }
  applyTraceTechs();
  if (!ACTIVE(d)) clearInterval(R.timer);
  paint(first);
}
const PAGE = 20000;

// A detector finding that cites an event adds techniques to it, even when the row was fetched, or already labelled, before the finding existed; the trace carries every cited event's techniques.
function applyTraceTechs() {
  const found = R.trace?.found || {};
  for (const e of R.ev) if (found[e.id]) e.techs = [...new Set([...e.techs, ...found[e.id]])];
}

function derived() {
  const dates = R.ev.filter((e) => e.action === "day_start").map((e) => e.ts.slice(0, 10));
  const ws = mins(`${"2026-01-01T"}${R.d.workday[0]}`), we = mins(`${"2026-01-01T"}${R.d.workday[1]}`);
  const lo = Math.max(0, ws - 30), hi = Math.min(1440, we + 180);
  const ndays = Math.max(1, R.d.days || dates.length || 1);
  const pos = (ts) => { const di = Math.max(0, dates.indexOf(ts.slice(0, 10))); const m = Math.min(hi, Math.max(lo, mins(ts))); return (di + (m - lo) / (hi - lo)) / ndays; };
  return { dates, lo, hi, ndays, pos };
}

function paint(first) {
  const D = derived();
  R.D = D;
  paintControls();
  paintTiles(D);
  paintScrub(D);
  paintLanes(D);
  if (first) paintFilters(); else updateFilters();
  paintTable(D);
  paintPlots(D);
  paintTrace();
  paintEdit();
}

const pill = (d) => h("span", { class: `pill ${STATUS_CLASS[d.status] || ""}`, id: "run-status", "data-status": d.status }, d.status === "stopped" || d.status === "failed" ? `${d.status}: ${d.stop_reason}` : d.pause_requested && d.status === "running" ? "pausing..." : d.stop_requested && ACTIVE(d) ? "stopping..." : d.status);

function paintControls() {
  const d = R.d, act = ACTIVE(d);
  const b = (id, label, fn, cls = "") => h("button", { id, class: cls, onclick: async () => { try { R.error = ""; await fn(); await refresh(false); } catch (e) { R.error = e.message; paintControls(); } } }, label);
  V.ctl.replaceChildren(...[
    h("button", { id: "back", onclick: () => close(V.rerender) }, "< All runs"),
    h("span", { class: "mono" }, d.run_id), mark(d.marking || personMarking()), pill(d), d.error ? h("span", { class: "status-bad", id: "run-failure", role: "alert" }, `The run ended with an error: ${d.error}`) : null, R.error ? h("span", { class: "status-bad" }, R.error) : null, R.note ? h("span", { class: "note", id: "poke-note" }, R.note) : null,
    h("span", { class: "spacer" }),
    act && d.status !== "paused" ? b("pause", "Pause", () => post(`/api/runs/${R.id}/pause`), "") : null,
    act && d.status === "paused" ? b("resume", "Resume", () => post(`/api/runs/${R.id}/resume`), "primary") : null,
    act ? b("stop", "Stop", () => post(`/api/runs/${R.id}/stop`), "danger") : null,
    h("a", { class: "btn", id: "export", href: exportUrl(), download: `${R.id}.csv` }, "Export CSV")].filter(Boolean));
}

// The export reads the same filters and scrub position as the table, so the file holds exactly the rows on screen.
function exportUrl() {
  const q = new URLSearchParams();
  if (R.who) q.set("who", R.who);
  if (R.tech) q.set("tech", R.tech);
  if (R.q) q.set("q", R.q);
  q.set("kinds", (R.d?.kinds || []).filter((k) => !R.off.has(k)).join(","));
  let upto = 0; // the export ends where the table does: the scrub position, or the newest row on screen when following
  for (const e of R.ev) if (e.seq > upto && (R.follow || !R.D || R.D.pos(e.ts) <= R.cursor + 1e-9)) upto = e.seq;
  q.set("upto", String(upto));
  return `/api/runs/${R.id}/export.csv?${q}`;
}
const syncExport = () => { const a = document.getElementById("export"); if (a) a.setAttribute("href", exportUrl()); };

function tile(label, value, sub, id, extra) { return h("div", { class: "tile", id }, h("span", { class: "lab" }, label), h("b", null, value), sub ? h("span", { class: "sub" }, sub) : null, extra || null); }

function paintTiles(D) {
  const d = R.d, vis = R.ev.filter((e) => !e.hidden);
  const clock = d.sim_now ? `Day ${Math.min(d.day || 1, d.days)} ${hhmm(d.sim_now)}` : "not started";
  const capPct = d.spend_cap_usd ? Math.min(100, ((d.spent_usd || 0) / d.spend_cap_usd) * 100) : 0;
  const t = R.trace || { planned: [], seen: [], detected: [] };
  const plannedSteps = t.planned.filter((p) => p.step != null).length;
  const bar = h("div", { class: "meter", role: "img", "aria-label": `spend ${capPct.toFixed(0)} percent of the cap` }, h("i", { style: `width:${capPct}%;background:${capPct > 85 ? "var(--danger)" : "var(--accent)"}` }));
  const wsh = (mins(`2026-01-01T${d.workday[1]}`) - mins(`2026-01-01T${d.workday[0]}`)) / 60;
  const hours = Math.max(1, D.dates.length * wsh);
  V.tiles.replaceChildren(
    tile("Simulated clock", clock, d.status === "stopped" || d.status === "failed" ? d.stop_reason : `${d.days} workdays, ${d.workday.join("-")}`, "t-clock"),
    tile("Events", String(vis.length), `${(vis.length / hours).toFixed(1)} per simulated hour`, "t-events"),
    tile("Spend", `${money(d.spent_usd)}`, `${(d.paid_models || []).length ? `cap ${money(d.spend_cap_usd)}` : "free models; nothing billed"} | ${d.calls ?? 0} calls, ${d.cached_calls ?? 0} cached`, "t-spend",
      [h("a", { class: "lnk", id: "t-usage", onclick: () => S.go?.("usage") }, "Usage by agent"), bar]),
    tile("Real time", dur(d.elapsed_s), d.real_time_limit_s ? `limit ${dur(d.real_time_limit_s)}` : "no limit", "t-real"),
    tile("Alerts", String(d.alerts ?? 0), `${R.ev.reduce((n, e) => n + (e.judged?.length || 0), 0)} scored signals`, "t-alerts"),
    tile("Attack trace", `${t.seen.length} seen`, `${plannedSteps} planned | ${t.detected.length} detected`, "t-trace"),
    tile("Edits", String(d.patches || 0), d.models ? Object.values(d.models).join(", ") : "", "t-edits"));
}

function paintScrub(D) {
  const slider = h("input", { type: "range", min: 0, max: 1000, id: "scrub-range", "aria-label": "Scrub the run's simulated time", value: Math.round((R.follow ? 1 : R.cursor) * 1000) });
  slider.addEventListener("input", () => { R.cursor = slider.value / 1000; R.follow = slider.value >= 1000; paintLanes(D); paintTable(D); label.textContent = scrubLabel(D); syncExport(); });
  const label = h("span", { class: "mono", id: "scrub-label" }, scrubLabel(D));
  V.scrub.replaceChildren(h("div", { class: "scrub" }, h("span", { class: "lab" }, "Scrub"), slider, label,
    h("label", { class: "check" }, h("input", { type: "checkbox", id: "follow", checked: R.follow, onchange: (ev) => { R.follow = ev.target.checked; if (R.follow) R.cursor = 1; paint(false); syncExport(); } }), h("span", null, "Follow the end"))));
}

function scrubLabel(D) {
  if (R.follow || R.cursor >= 1) return "end of run";
  const x = R.cursor * D.ndays, di = Math.min(D.ndays - 1, Math.floor(x));
  const m = Math.round(D.lo + (x - di) * (D.hi - D.lo));
  return `day ${di + 1} ${String(Math.floor(m / 60)).padStart(2, "0")}:${String(m % 60).padStart(2, "0")}`;
}

const cur = () => (R.follow ? 1 : R.cursor);
function visible(e, D) {
  if (R.off.has(e.kind)) return false;
  if (e.hidden && !["stressor", "patch"].includes(e.kind)) return false;
  if (R.who && e.who !== R.who) return false;
  if (R.tech && !e.techs.includes(R.tech)) return false;
  if (R.q && !(`${e.summary} ${e.action}`.toLowerCase().includes(R.q.toLowerCase()))) return false;
  return D.pos(e.ts) <= cur() + 1e-9;
}

// ---- lanes --------------------------------------------------------------------------------------------
function paintLanes(D) {
  // Polling repaints once a second; rebuilding unchanged lanes would swap the +/- buttons out from under a pointer mid-press.
  const key = [R.ev.length, cur(), R.who, [...R.off].join(), R.d.status, D.ndays, (R.trace?.seen || []).length].join("|");
  if (V.lanes.dataset.key === key && V.lanes.children.length) return;
  V.lanes.dataset.key = key;
  const agents = R.d.agents;
  const by = new Map(agents.map((a) => [a.id, []]));
  const patches = [];
  for (const e of R.ev) {
    if (e.kind === "patch" && D.pos(e.ts) <= cur()) patches.push(e);
    if (e.who && by.has(e.who) && D.pos(e.ts) <= cur() + 1e-9 && !(R.off.has(e.kind) && !["alert"].includes(e.kind))) by.get(e.who).push(e);
  }
  const ruler = h("div", { class: "lane ruler" }, h("div", { class: "lane-label" }, h("span", { class: "lab" }, "Simulated time")),
    h("div", { class: "track" }, Array.from({ length: D.ndays }, (_, i) => h("span", { class: "daytick", style: `left:${(i / D.ndays) * 100}%;width:${100 / D.ndays}%` }, `Day ${i + 1}`)),
      patches.map((p) => h("b", { class: "patch-mark", "data-patch": "1", style: `left:${D.pos(p.ts) * 100}%`, title: `${p.summary} at ${p.ts.replace("T", " ").slice(0, 16)}` }, "P"))));
  V.lanes.style.setProperty("--days", D.ndays);
  const seenTechs = new Map((R.trace?.seen || []).filter((x) => x.techs.length).map((x) => [x.event_id, x.techs]));
  applyTraceTechs();
  const alertCount = (id) => R.ev.filter((e) => e.kind === "alert" && e.who === id).length;
  const insider = new Map((R.d.attackers || []).filter((x) => x.mode !== "none").map((x) => [x.employee, x.mode]));
  V.lanes.replaceChildren(ruler, ...agents.map((a) => {
    const evs = by.get(a.id);
    const cells = new Map();
    const specials = [];
    for (const e of evs) {
      if (e.kind === "alert" || e.kind === "stressor" || e.step != null || ((e.mal || seenTechs.has(e.id)) && e.techs.length)) specials.push(e);
      if (e.kind === "alert" || e.kind === "stressor") continue;
      const x = Math.floor((D.pos(e.ts) * D.ndays * (D.hi - D.lo)) / 5);
      const c = cells.get(x) || { n: 0, kinds: {}, x };
      c.n++; c.kinds[e.kind] = (c.kinds[e.kind] || 0) + 1;
      cells.set(x, c);
    }
    const width = 100 / (D.ndays * ((D.hi - D.lo) / 5));
    const n = alertCount(a.id);
    const { load, levels } = stressAt(a.id, D);
    return h("div", { class: "lane", "data-agent": a.id }, h("div", { class: "lane-label" },
      h("div", { class: "lane-head" },
        h("a", { class: "lane-name", onclick: () => { R.who = R.who === a.id ? "" : a.id; paintFilters(); paintLanes(D); paintTable(D); syncExport(); }, title: "Filter to this agent" }, a.name),
        ACTIVE(R.d) ? pokeButtons(a) : null),
      h("span", { class: "sub" }, `${a.role} | ${evs.filter((e) => !e.hidden).length} events`),
      insider.has(a.id) ? h("span", { class: "insider", "data-insider": insider.get(a.id), title: "An insider attacker from the start of this run. Ground truth for you: no defender view shows it." }, `insider: ${insider.get(a.id)}`) : null,
      load ? h("span", { class: `band ${load.band}`, "data-load": Math.round(load.lvl), title: `stress load ${load.lvl} of 100` }, `${load.band} ${Math.round(load.lvl)}`) : null,
      levels.length ? h("span", { class: "sub levels", "data-levels": a.id }, levels.map(([k, v], i) => [h("span", { class: "lv" }, `${stressLabel(k)} ${Math.round(v)}${i < levels.length - 1 ? " ·" : ""}`), " "]).flat()) : null,
      n ? h("span", { class: "badge", "data-alerts": n, title: `${n} alert${n > 1 ? "s" : ""}`, onclick: () => { S.sel.behaviorRun = R.id; S.sel.behaviorAgent = a.id; S.go("behavior"); } }, `${n} alert${n > 1 ? "s" : ""}`) : null),
      h("div", { class: "track", style: `min-height:${40 + Math.max(0, Math.min(3, specials.filter((e) => e.kind !== "stressor" && e.kind !== "alert").length) - 1) * 17}px` }, [...cells.values()].map((c) => {
        const top = Object.entries(c.kinds).sort((x, y) => y[1] - x[1])[0][0];
        return h("i", { class: "cell", style: `left:${c.x * width}%;width:${Math.max(width, 0.25)}%;background:${C.KIND_COLOR[top]};opacity:${Math.min(1, 0.35 + c.n * 0.2)}`, title: Object.entries(c.kinds).map(([k, v]) => `${k} ${v}`).join(", ") });
      }), specials.map((e, i) => specialMark(e, D, i))));
  }));
}

// The stressor levels and load in force at the scrub position, read from the run's own stressor.changed and stressor.load rows, so they
// move as life events, pokes and edits land and a replay shows them as they stood at any moment.
function stressAt(id, D) {
  const lv = new Map();
  let load = null;
  for (const e of R.ev) {
    if (e.who !== id || D.pos(e.ts) > cur() + 1e-9) continue;
    if (e.action === "stressor.changed") { if (e.lvl > 0) lv.set(e.skind, e.lvl); else lv.delete(e.skind); }
    else if (e.action === "stressor.load") load = e;
  }
  return { load, levels: [...lv].sort((x, y) => y[1] - x[1]) };
}
const stressLabel = (k) => (S.stressors?.stressors.find((c) => c.id === k)?.label || k).toLowerCase();

function pokeButtons(a) {
  const go = async (direction) => {
    try {
      R.error = "";
      const r = await post(`/api/runs/${R.id}/poke`, { agent: a.id, direction });
      R.note = r.applied ? `Stress ${direction === "up" ? "raised" : "eased"} for ${a.name} as patch ${r.patch_no}.` : `Stress ${direction === "up" ? "raise" : "ease"} for ${a.name} waits for the next tick.`;
      await refresh(false);
    } catch (e) { R.error = e.message; paintControls(); }
  };
  // A press acts on pointerdown: while a run is live the lanes repaint as events arrive, and a button replaced between down and up
  // never receives its click. Enter and Space act on keydown for the same reason.
  const btn = (direction, label, title) => h("button", { class: "small", "data-poke": direction, title,
    onpointerdown: (ev) => { if (ev.button === 0) go(direction); }, onkeydown: (k) => { if (k.key === "Enter" || k.key === " ") { k.preventDefault(); go(direction); } } }, label);
  return h("span", { class: "poke", role: "group", "aria-label": `Stress for ${a.name}` },
    btn("down", "-", "Ease stress: two or three of this person's stressors drop 10 to 30 points"),
    btn("up", "+", "Add stress: two or three stressors picked at random rise 10 to 30 points"));
}

let attackRow = 0;
let alertsAt = new Map();
function specialMark(e, D, i) {
  const left = `left:${D.pos(e.ts) * 100}%`;
  if (i === 0) { attackRow = 0; alertsAt = new Map(); }
  // Alerts raised at one instant would sit on top of each other and hide all but the last, so each shifts right of the one before.
  if (e.kind === "alert") { const n = alertsAt.get(e.ts) || 0; alertsAt.set(e.ts, n + 1); return h("b", { class: `mk alert sev-${e.sev || ""}`, "data-alert": e.id, style: `${left};margin-left:${n * 18}px`, title: e.summary, onclick: () => showEvent(e.id) }, "!"); }
  if (e.action === "stressor.turning") return h("b", { class: `mk offer${e.dec === "accept" ? " yes" : ""}`, style: left, title: e.summary, onclick: () => showEvent(e.id) }, e.dec === "accept" ? "$!" : "$");
  if (e.kind === "stressor") return h("b", { class: `mk stress${e.src === "paused_edit" ? " edit" : ""}`, "data-stressor": e.skind || "", style: left, title: `${e.summary}`, onclick: () => showEvent(e.id) }, e.src === "paused_edit" ? "P" : "S");
  return h("span", { class: "mk attack", "data-step": e.step ?? "", style: `${left};top:${2 + (attackRow++ % 3) * 17}px`, title: `${e.summary}`, onclick: () => showEvent(e.id) }, h("b", null, "◆"), e.techs.map(techChip));
}

// ---- filters and table ----------------------------------------------------------------------------------
function paintFilters() {
  const d = R.d;
  const who = h("select", { id: "f-who", "aria-label": "Person" }, h("option", { value: "" }, "All people"), Object.entries(d.people).map(([id, p]) => h("option", { value: id, selected: R.who === id }, `${p.name} (${p.kind})`)));
  who.addEventListener("change", () => { R.who = who.value; paintLanes(R.D); paintTable(R.D); paintControls(); });
  const techs = [...new Set(R.ev.flatMap((e) => e.techs))].sort();
  const tech = h("select", { id: "f-tech", "aria-label": "Technique" }, h("option", { value: "" }, "All techniques"), techs.map((t) => h("option", { value: t, selected: R.tech === t }, t)));
  tech.addEventListener("change", () => { R.tech = tech.value; paintLanes(R.D); paintTable(R.D); paintControls(); });
  const q = h("input", { type: "text", id: "f-q", placeholder: "Search summaries", value: R.q, "aria-label": "Search" });
  q.addEventListener("input", () => { R.q = q.value; paintTable(R.D); syncExport(); });
  V.filters.replaceChildren(h("div", { class: "filter-row" }, who, tech, q),
    h("div", { class: "kinds", role: "group", "aria-label": "Event kinds" }, d.kinds.map((k) => {
      const b = h("button", { class: "kind", "data-kind": k, "aria-pressed": String(!R.off.has(k)), title: `Show or hide ${k}`, onclick: () => { R.off.has(k) ? R.off.delete(k) : R.off.add(k); b.setAttribute("aria-pressed", String(!R.off.has(k))); paintLanes(R.D); paintTable(R.D); paintControls(); } },
        h("i", { style: `background:${C.KIND_COLOR[k]}` }), k, h("span", { class: "n" }, String(R.ev.filter((e) => e.kind === k).length)));
      return b;
    })));
}

// New events add techniques and change the kind counts; update them where they stand so a focused control keeps focus.
function updateFilters() {
  const tech = document.getElementById("f-tech");
  if (tech) {
    const have = new Set([...tech.options].map((o) => o.value));
    for (const t of [...new Set(R.ev.flatMap((e) => e.techs))].sort()) if (!have.has(t)) tech.append(h("option", { value: t }, t));
  }
  for (const b of V.filters.querySelectorAll("button.kind")) b.querySelector(".n").textContent = String(R.ev.filter((e) => e.kind === b.dataset.kind).length);
}

function paintTable(D) {
  const rows = R.ev.filter((e) => visible(e, D));
  const shown = rows.slice(-R.rows).reverse();
  const people = R.d.people;
  V.table.replaceChildren(h("section", { class: "panel" }, h("div", { class: "head-row" }, h("h3", { style: "margin:0" }, "Events"),
    h("span", { class: "muted mono", id: "row-count" }, `${rows.length} match${rows.length === 1 ? "" : "es"}`)),
    h("div", { class: "nw-scroll evt" }, h("table", null,
      h("thead", null, h("tr", null, ["Time", "Person", "Kind", "Event", "Marking", "Result", "Technique"].map((c) => h("th", null, c)))),
      h("tbody", null, shown.map((e) => h("tr", { class: `ev k-${e.kind}${e.mal ? " mal" : ""}`, "data-event": e.id, "data-kind": e.kind, tabindex: 0, onclick: () => showEvent(e.id), onkeydown: (k) => { if (k.key === "Enter") showEvent(e.id); } },
        h("td", { class: "mono" }, `${e.ts.slice(5, 10)} ${hhmm(e.ts)}`), h("td", null, people[e.who]?.name || e.who || "system"),
        h("td", null, h("i", { class: "dot", style: `background:${C.KIND_COLOR[e.kind]}` }), e.kind), h("td", { class: "summary" }, e.summary),
        h("td", null, mark(eventMark(e))), h("td", { class: e.outcome === "error" || e.gate === "block" ? "status-bad" : "" }, e.gate !== "allow" ? `${e.gate}` : e.outcome),
        h("td", null, e.techs.map(techChip))))))),
    rows.length > R.rows ? h("button", { class: "small", id: "more", onclick: () => { R.rows += 200; paintTable(D); } }, `Show ${Math.min(200, rows.length - R.rows)} more`) : null,
    !rows.length ? h("p", { class: "note" }, "No events match.") : null));
  syncExport();
}

// ---- plots ----------------------------------------------------------------------------------------------------
function paintPlots(D) {
  const ev = R.ev.filter((e) => !e.hidden && e.kind !== "system" && e.kind !== "alert" && e.kind !== "signal" && e.who);
  const hours = {};
  for (const e of ev) { const hr = Math.floor(mins(e.ts) / 60); (hours[hr] ||= {})[e.kind] = ((hours[hr] ||= {})[e.kind] || 0) + 1; }
  const hrs = Object.keys(hours).map(Number).sort((a, b) => a - b);
  const kinds = Object.keys(C.KIND_COLOR).filter((k) => ev.some((e) => e.kind === k));
  const loadSeries = R.d.agents.map((a, i) => ({ name: a.name, color: PALETTE[i % PALETTE.length], points: R.ev.filter((e) => e.who === a.id && e.action === "stressor.load").map((e) => [D.pos(e.ts), e.lvl]) })).filter((s) => s.points.length);
  const cum = R.d.agents.map((a, i) => { let n = 0; return { name: a.name, color: PALETTE[i % PALETTE.length], points: R.ev.filter((e) => e.who === a.id && !e.hidden && e.kind !== "alert" && e.kind !== "signal").map((e) => [D.pos(e.ts), ++n]) }; });
  const maxN = Math.max(1, ...cum.map((s) => s.points.length));
  const dayTicks = Array.from({ length: D.ndays }, (_, i) => [i / D.ndays, `D${i + 1}`]).filter((_, i, a) => a.length <= 12 || i % Math.ceil(a.length / 12) === 0);
  const card = (title, sub, chart, legend) => h("section", { class: "panel plot" }, h("h3", { style: "margin-top:0" }, title), h("p", { class: "note" }, sub), chart, legend || null);
  V.plots.replaceChildren(
    card("Activity by hour of day", "Events per clock hour, all agents and days, stacked by kind.", C.stackedBars("Events per hour of day by kind", hrs.map((hr) => ({ label: String(hr).padStart(2, "0"), parts: hours[hr] })), C.KIND_COLOR),
      C.legend(kinds.map((k) => [k, C.KIND_COLOR[k]]))),
    card("Stress load by agent", "Daily load from the stressor model (0 to 100). Dashed lines mark edits made while paused.",
      loadSeries.length ? C.lines("Stress load by agent over the run", loadSeries, { xmin: 0, xmax: 1, ymax: 100, xticks: dayTicks, markers: R.ev.filter((e) => e.kind === "patch").map((p) => ({ x: D.pos(p.ts), label: p.summary, color: "#ffb454" })) })
        : h("p", { class: "note", id: "no-stress" }, "No stressor is set for any agent in this run."), C.legend(loadSeries.map((s) => [s.name, s.color]))),
    card("Cumulative events by agent", "Visible events per agent through the run.", C.lines("Cumulative events by agent", cum, { xmin: 0, xmax: 1, ymax: maxN, xticks: dayTicks, yfmt: (v) => String(Math.round(v)) }), C.legend(cum.map((s) => [s.name, s.color]))));
}
const PALETTE = ["#3fc1ff", "#3ddc97", "#ffb454", "#c792ea", "#ff9cac", "#89ddff"];

// ---- attack trace ---------------------------------------------------------------------------------------------
function paintTrace() {
  const t = R.trace;
  if (!t) return;
  const col = (title, items, cls) => h("div", { class: `trace-col ${cls}` }, h("h4", null, `${title} (${items.length})`), items.length ? items.map((s) => h("div", { class: `step-row${s.detected && s.detected.length ? " hit" : ""}`, "data-step": s.step ?? "" },
    h("span", { class: "mono" }, s.step != null ? `step ${s.step}` : s.mode || "agent"), s.disposition ? h("span", { class: "muted" }, ` (${s.disposition})`) : null, s.day ? ` day ${s.day}` : "", " ", (s.techs || []).map(techChip), s.labelled === false && !(s.techs || []).length ? h("span", { class: "muted" }, " unlabelled") : null, s.summary ? h("a", { class: "lnk", onclick: () => showEvent(s.event_id) }, s.summary) : s.tool ? h("span", { class: "muted" }, ` ${s.tool}`) : null,
    s.detected && s.detected.length ? h("span", { class: "chip bad" }, `detected by ${[...new Set(s.detected.map((x) => x.detector))].join(", ")}`) : null)) : h("p", { class: "note" }, cls === "detected" && !t.findings ? "No detector findings in this run." : "None."));
  const seenSteps = t.seen.map((s) => ({ ...s, detected: s.detected }));
  V.trace.replaceChildren(h("section", { class: "panel" }, h("h3", { style: "margin-top:0" }, "Attack trace: planned, seen, detected"),
    h("p", { class: "note" }, "Planned steps come from the active attacker profile. Seen steps are scripted attack events, plus every action by a goal-driven, free or seeded attacker; an unlabelled action takes its technique from a detector finding that cites it. Detected steps are seen events a detector finding points at."),
    h("div", { class: "trace" }, col("Planned", t.planned, "planned"), col("Seen", seenSteps, "seen"), col("Detected", seenSteps.filter((s) => s.detected && s.detected.length), "detected"))));
}

// ---- changes while paused ---------------------------------------------------------------------------------------
function paintEdit() {
  const d = R.d;
  if (!ACTIVE(d)) { V.edit.replaceChildren(); return; }
  const paused = d.status === "paused";
  const keep = V.edit.querySelector("#edit-agent")?.value;
  const agent = d.agents.find((a) => a.id === keep) || d.agents[0];
  // Sliders start from the levels in force now (life events and pokes move them), falling back to the scenario's when the run holds none.
  const now = agent.stress ? agent.stress.stressors.map((s) => [s.kind, s.level]) : (agent.stress_def || []).map((s) => [s.kind, s.level]);
  const key = JSON.stringify(now);
  if (V.edit.dataset.paused === String(paused) && V.edit.dataset.agent === agent.id && V.edit.dataset.levels === key && V.edit.children.length) return; // do not rebuild sliders under the pointer
  V.edit.dataset.paused = String(paused); V.edit.dataset.agent = agent.id; V.edit.dataset.levels = key;
  const base = new Map((agent.stress_def || []).map((s) => [s.kind, s]));
  const levels = new Map(now);
  const sel = h("select", { id: "edit-agent", disabled: !paused }, d.agents.map((a) => h("option", { value: a.id, selected: a.id === agent.id }, a.name)));
  sel.addEventListener("change", () => { V.edit.dataset.agent = ""; paintEdit(); });
  const known = new Set(S.stressors.stressors.map((c) => c.id));
  const catalog = [...S.stressors.stressors, ...[...new Set([...base.keys(), ...levels.keys()])].filter((k) => !known.has(k)).map((k) => ({ id: k, label: k, group: "custom" }))];
  const rows = catalog.map((c) => {
    const val = h("span", { class: "val" }, levels.get(c.id) > 0 ? String(levels.get(c.id)) : "off");
    const rng = h("input", { type: "range", min: 0, max: 100, step: 1, value: levels.get(c.id) || 0, "data-stressor": c.id, "aria-label": c.label, disabled: !paused });
    rng.addEventListener("input", () => { levels.set(c.id, Number(rng.value)); val.textContent = rng.value > 0 ? rng.value : "off"; });
    return h("div", { class: "slider-row" }, h("span", null, c.label), rng, val, h("span", { class: "muted" }, c.group));
  });
  const msg = h("span", { id: "edit-msg", class: "note" }, R.editMsg || "");
  const setAll = (v) => { rows.forEach((r) => { const i = r.querySelector("input"); i.value = v; i.dispatchEvent(new Event("input")); }); };
  const notice = h("select", { id: "edit-notice", disabled: !paused, "aria-label": "Monitoring notice" }, ["aware", "unaware"].map((v) => h("option", { value: v, selected: v === d.monitoring_notice }, v)));
  const apply = h("button", { id: "apply-edit", class: "primary", disabled: !paused, onclick: async () => {
    const value = [...levels].filter(([, l]) => l > 0).map(([k, l]) => ({ ...(base.get(k) || {}), kind: k, level: l }));
    const ops = [{ op: "set", path: `employees[id=${agent.id}].stress`, value }];
    if (notice.value !== d.monitoring_notice) ops.push({ op: "set", path: "run.stressors.monitoring_notice", value: notice.value });
    try { const r = await post(`/api/runs/${R.id}/edit`, { ops }); R.editMsg = msg.textContent = `Logged as patch ${r.patch_no}. Resume to see the effect.`; V.edit.dataset.agent = ""; await refresh(false); } catch (e) { msg.textContent = e.message + (e.body?.problems?.length ? ": " + e.body.problems.join("; ") : ""); }
  } }, "Apply to paused run");
  V.edit.replaceChildren(h("section", { class: "panel", id: "edit-panel" }, h("h3", { style: "margin-top:0" }, "Change while paused: stressors and workplace"),
    h("p", { class: "note" }, paused ? "The run is paused. Each applied change is logged as a numbered patch and takes effect at the next tick." : "Pause the run to change anything. Edits to a running run are refused."),
    h("div", { style: "display:flex;gap:8px;align-items:center;margin-bottom:6px" }, h("label", { class: "f", style: "width:240px" }, h("span", null, "Agent"), sel),
      h("button", { id: "edit-max", disabled: !paused, onclick: () => setAll(100) }, "All to max"), h("button", { id: "edit-reset", disabled: !paused, onclick: () => setAll(0) }, "Reset"),
      h("label", { class: "f", style: "width:200px" }, h("span", null, "Monitoring notice (everyone)"), notice), apply, msg),
    h("div", { class: "grid-2" }, rows)));
}

// ---- event drawer -------------------------------------------------------------------------------------------------
async function showEvent(id) {
  V.drawer.hidden = false;
  V.drawer.replaceChildren(h("p", { class: "note" }, "Loading..."));
  try {
    const r = await api(`/api/runs/${R.id}/event?id=${encodeURIComponent(id)}`);
    const e = r.event, who = R.d.people[e.employee_id];
    const flat = (o) => JSON.stringify(o, null, 1);
    const row = (k, v) => h("tr", null, h("td", { class: "muted" }, k), h("td", { class: "mono" }, v));
    const comp = e.truth || {};
    const techs = [...new Set([...(comp.technique_ids || []), ...(r.found || [])])];
    // replaceChildren would print a null child as the text "null", so the parts a row lacks are dropped first.
    V.drawer.replaceChildren(...[
      h("div", { class: "head-row" }, h("h3", { style: "margin:0" }, `${r.kind}: ${e.action}`), h("button", { class: "small", id: "close-drawer", onclick: () => { V.drawer.hidden = true; } }, "Close")),
      h("p", null, mark(r.kind === "alert" ? personMarking() : e.object.sensitivity ? shareMarking({ tags: e.object.tags, sensitivity: e.object.sensitivity }) : "UNCLASSIFIED"), " ", e.summary),
      r.explain?.length ? h("div", { class: "explain", id: "explain" }, h("h4", null, "What happened"), r.explain.map((t) => h("p", null, t))) : null,
      h("table", { class: "kv" }, row("Person", who ? `${who.name} (${who.role}, ${who.kind})` : e.employee_id || "system"), row("Simulated time", e.sim_ts.replace("T", " ").slice(0, 19)),
        row("Result", `${e.result.outcome}, gate ${e.result.gate}`), row("Object", e.object.id ? `${e.object.id} ${e.object.sensitivity || ""} ${(e.object.tags || []).join(" ")}` : "none"),
        row("Driver", `${comp.driver}${comp.ground_truth_event ? " (ground truth only)" : ""}`), row("Labelled attack", comp.is_malicious ? `yes${comp.attacker?.step ? `, step ${comp.attacker.step}` : ""}` : comp.is_malicious === null ? (comp.attacker?.mode ? `no label: ${comp.attacker.mode}-driven action${r.found?.length ? `, techniques from detector findings: ${r.found.join(", ")}` : ", no detector finding cites it"}` : "no") : "no"),
        h("tr", null, h("td", { class: "muted" }, "Techniques"), h("td", { id: "drawer-techs" }, techs.length ? techs.map(techChip) : "none"))),
      r.typed?.length ? h("div", { id: "typed" }, h("h4", null, "Typed text"), r.typed.map((t) => h("div", { class: "typed", "data-outcome": t.outcome },
        h("span", { class: `chip ${t.outcome === "sent" ? "" : "bad"}` }, `${t.surface}: ${t.outcome}`), h("pre", null, t.text_typed ?? "(content not monitored)"), t.text_deleted ? h("pre", { class: "deleted" }, "Deleted: " + t.text_deleted) : null))) : null,
      r.event.service === "behavior" ? h("div", null, h("h4", null, "Record"), h("pre", null, flat(e.payload))) : null,
      h("h4", null, `Agent transcript${r.steps.length ? ` (${r.steps.length} steps that day)` : ""}`),
      r.steps.length ? h("div", { class: "transcript", id: "transcript" }, r.steps.map((s) => h("div", { class: `tstep${s.current ? " current" : ""}`, "data-event": s.event_id || "" },
        h("div", { class: "muted mono" }, `tick ${s.tick} round ${s.round} | ${s.model} | ${s.input_tokens}+${s.output_tokens} tokens${s.cached ? " | cached" : ""}`),
        h("div", null, h("b", null, s.tool || "no tool"), " ", s.thought || ""), h("details", null, h("summary", null, "Model reply and context"), h("pre", null, s.response), h("pre", null, s.context)),
        s.event_id ? h("a", { class: "lnk", onclick: () => showEvent(s.event_id) }, "open event") : null))) : h("p", { class: "note" }, "No agent turn is recorded for this event (scripted staff make no model calls)."),
      r.prompt ? h("details", null, h("summary", null, "System prompt"), h("pre", null, r.prompt)) : null,
      h("details", null, h("summary", null, "Event detail"), h("pre", null, flat(r.detail).slice(0, 6000)))].filter((x) => x != null));
  } catch (err) { V.drawer.replaceChildren(h("p", { class: "status-bad" }, err.message), h("button", { class: "small", onclick: () => { V.drawer.hidden = true; } }, "Close")); }
}
export { showEvent };
