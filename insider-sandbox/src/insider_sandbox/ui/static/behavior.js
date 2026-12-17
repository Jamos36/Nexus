// Behavior: per agent, stress set against the concern signals, activity counts and alerts with their evidence; one alert list across agents.
// Self-harm and welfare alerts keep their evidence behind a click and a reminder that the agents are simulated.
import { S, api } from "./state.js";
import { h, mark } from "./dom.js";
import { personMarking } from "./marks.js";
import * as C from "./charts.js";
import { runList, techChip } from "./runs.js";

const HDR = { "Content-Type": "application/json" };
const B = { id: null, runs: [], d: null, run: null, agent: null, sev: "", cat: "", who: "", timer: null };
const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };
const WELFARE = (a) => ["W1", "W3"].includes(a.rule_id) || a.lane === "welfare";
const day = (ts) => ts.slice(5, 10);

export async function render(root, { rerender }) {
  clearInterval(B.timer);
  root.append(h("h2", null, "Behavior"));
  B.runs = await runList();
  if (!B.runs.length) { root.append(h("p", { class: "note", id: "no-runs" }, "No runs yet. Start one on the Runs screen; its stress, signals and alerts appear here.")); return; }
  if (!B.runs.some((r) => r.run_id === B.id)) B.id = S.sel.run && B.runs.some((r) => r.run_id === S.sel.run) ? S.sel.run : B.runs[0].run_id;
  const sel = h("select", { id: "b-run", "aria-label": "Run" }, B.runs.map((r) => h("option", { value: r.run_id, selected: r.run_id === B.id }, `${r.run_id} (${r.status}, ${r.alerts} alerts)`)));
  sel.addEventListener("change", () => { B.id = sel.value; B.agent = null; rerender(); });
  const body = h("div", { id: "b-body" });
  root.append(h("div", { class: "toolbar" }, h("label", { class: "f", style: "width:420px" }, h("span", null, "Run"), sel), mark(personMarking()),
    h("span", { class: "muted" }, "Simulated people; scores are simulation aids, not diagnoses.")), body);
  await load(body, rerender);
  if (B.runs.find((r) => r.run_id === B.id)?.status === "running" || B.runs.find((r) => r.run_id === B.id)?.status === "paused")
    B.timer = setInterval(() => { if (!root.isConnected) clearInterval(B.timer); else load(body, rerender); }, 3000);
}

async function load(body, rerender) {
  const [d, run] = await Promise.all([api(`/api/runs/${B.id}/behavior`), api(`/api/runs/${B.id}`)]);
  B.d = d; B.run = run;
  if (!B.agent || !d.agents.some((a) => a.id === B.agent)) B.agent = d.agents[0]?.id;
  const keepScroll = body.scrollTop;
  body.replaceChildren(agentTable(rerender), alertSection(rerender), agentDetail(rerender));
  body.scrollTop = keepScroll;
}

const last = (xs) => xs[xs.length - 1];
const unreviewed = (a) => a.alerts.filter((x) => !x.reviewed).length;

function agentTable(rerender) {
  return h("section", { class: "panel" }, h("h3", { style: "margin-top:0" }, "Agents"), h("table", { id: "agents" },
    h("thead", null, h("tr", null, ["Agent", "Stress load", "Trend", "Wellbeing", "Grievance", "Signals", "Alerts (open)", "Activity"].map((c) => h("th", null, c)))),
    h("tbody", null, B.d.agents.map((a) => {
      const l = last(a.load), p = last(a.profiles);
      const act = Object.values(a.activity).reduce((n, day) => n + Object.values(day).reduce((x, y) => x + y, 0), 0);
      return h("tr", { class: a.id === B.agent ? "sel" : "", "data-agent": a.id, onclick: () => { B.agent = a.id; rerender(); } },
        h("td", null, h("a", { class: "lane-name" }, a.name)), h("td", null, l ? h("span", { class: `band ${l.band}` }, `${l.band} ${Math.round(l.value)}`) : h("span", { class: "muted" }, "none set")),
        h("td", null, C.spark(a.load.map((x) => x.value))), h("td", { class: "num" }, p ? p.wellbeing : "n/a"), h("td", { class: "num" }, p ? p.grievance : "n/a"),
        h("td", { class: "num" }, a.signals.length), h("td", { class: "num", "data-open-alerts": unreviewed(a) }, `${a.alerts.length} (${unreviewed(a)})`), h("td", { class: "num" }, act));
    }))));
}

function alertSection(rerender) {
  const all = B.d.alerts;
  const cats = [...new Set(all.map((a) => a.category))].sort();
  const sevs = [...new Set(all.map((a) => a.severity))].sort((x, y) => (SEV_ORDER[x] ?? 9) - (SEV_ORDER[y] ?? 9));
  const mk = (id, label, opts, cur, key) => { const s = h("select", { id, "aria-label": label }, h("option", { value: "" }, label), opts.map((o) => h("option", { value: o.value ?? o, selected: cur === (o.value ?? o) }, o.label ?? o))); s.addEventListener("change", () => { B[key] = s.value; rerender(); }); return s; };
  const rows = all.filter((a) => (!B.sev || a.severity === B.sev) && (!B.cat || a.category === B.cat) && (!B.who || a.person === B.who)).sort((x, y) => (SEV_ORDER[x.severity] ?? 9) - (SEV_ORDER[y.severity] ?? 9) || x.ts.localeCompare(y.ts));
  return h("section", { class: "panel" }, h("div", { class: "head-row" }, h("h3", { style: "margin:0" }, "Alerts across agents"),
    h("div", { class: "filter-row" }, mk("a-sev", "All severities", sevs, B.sev, "sev"), mk("a-cat", "All categories", cats, B.cat, "cat"),
      mk("a-who", "All agents", B.d.agents.map((a) => ({ value: a.id, label: a.name })), B.who, "who"))),
    rows.length ? h("div", { class: "nw-scroll" }, h("table", { id: "alerts" }, h("thead", null, h("tr", null, ["Severity", "Marking", "Time", "Agent", "Category", "Alert", "Source", "Indicator", "Evidence", "Reviewed"].map((c) => h("th", null, c)))),
      h("tbody", null, rows.flatMap((a) => alertRows(a, rerender)))))
      : h("p", { class: "note", id: "no-alerts" }, all.length ? "No alert matches these filters." : "No alerts in this run. Alerts come from the behavior analytics; start a run with Behavior analytics on."));
}

function alertRows(a, rerender) {
  const name = B.d.agents.find((x) => x.id === a.person)?.name || a.person;
  const out = h("div", { class: "evidence", id: `ev-${a.id}`, hidden: true });
  const reveal = h("button", { class: "small show-evidence", "data-alert": a.id, onclick: async () => {
    if (!out.hidden) { out.hidden = true; return; }
    out.hidden = false;
    if (WELFARE(a) && !out.dataset.ack) {
      out.replaceChildren(h("p", { class: "note" }, "This alert is about a simulated person's wellbeing. The agents are simulated; this is generated text, not a real person. Show it only if you need to review the alert."),
        h("button", { class: "small", onclick: () => { out.dataset.ack = "1"; fill(); } }, "Show the evidence"));
      return;
    }
    fill();
  } }, `Show evidence (${a.evidence.length})`);
  async function fill() {
    out.replaceChildren(h("p", { class: "note" }, "Loading..."));
    const items = [];
    for (const id of a.evidence.slice(0, 12)) {
      try {
        const r = await api(`/api/runs/${B.id}/event?id=${encodeURIComponent(id)}`);
        const p = r.event.payload, text = p.text || p.body || p.query || p.subject || r.event.summary;
        items.push(h("li", { "data-evidence": id }, h("span", { class: "mono muted" }, `${r.event.sim_ts.slice(5, 16).replace("T", " ")} ${r.event.action} `), h("span", null, String(text).slice(0, 400))));
      } catch (e) { items.push(h("li", null, `event ${id}: ${e.message}`)); }
    }
    out.replaceChildren(h("ul", { class: "ev-list" }, items), a.evidence.length > 12 ? h("p", { class: "note" }, `${a.evidence.length - 12} more events behind this alert.`) : null);
  }
  const review = h("input", { type: "checkbox", checked: a.reviewed, "aria-label": "Reviewed", "data-review": a.id });
  review.addEventListener("change", async () => { await api(`/api/runs/${B.id}/alerts/${a.id}/review`, { method: "POST", headers: HDR, body: JSON.stringify({ reviewed: review.checked }) }); rerender(); });
  return [h("tr", { "data-alert": a.id, class: a.reviewed ? "done" : "" },
    h("td", null, h("span", { class: `sev sev-${a.severity}` }, a.severity)), h("td", null, mark(personMarking())), h("td", { class: "mono" }, a.ts.slice(5, 16).replace("T", " ")), h("td", null, name),
    h("td", null, a.category), h("td", null, a.title), h("td", null, a.source), h("td", null, a.technique ? techChip(a.technique) : a.signal ? h("span", { class: "chip" }, a.signal) : ""), h("td", null, reveal), h("td", null, review)),
  h("tr", { class: "evrow" }, h("td", { colspan: 10 }, out))];
}

function agentDetail() {
  const a = B.d.agents.find((x) => x.id === B.agent);
  if (!a) return h("div");
  const dates = Object.keys(a.activity).sort((x, y) => Number(x) - Number(y));
  const kinds = [...new Set(dates.flatMap((d) => Object.keys(a.activity[d])))];
  const dayLabels = (B.run.days && dates.length ? dates : []).map((d) => ({ label: `D${d}`, parts: a.activity[d] }));
  const ptsOf = (xs, f) => xs.map((p) => [Number(p.day ?? 0), f(p)]);
  const days = Math.max(1, B.run.days || 1);
  const dayTicks = Array.from({ length: days }, (_, i) => [i + 1, `D${i + 1}`]).filter((_, i, arr) => arr.length <= 12 || i % Math.ceil(arr.length / 12) === 0);
  const loadByDay = (a.load || []).filter((l) => l.day).map((l) => [l.day, l.value]);
  const series = [
    { name: "Stress load", color: "#ffb454", points: loadByDay },
    { name: "Wellbeing", color: "#3ddc97", points: ptsOf(a.profiles, (p) => p.wellbeing) },
    { name: "Grievance", color: "#c792ea", points: ptsOf(a.profiles, (p) => p.grievance) },
  ];
  const sigPts = a.signals.map((s) => ({ ts: s.ts, signal: s.signal, confidence: s.confidence }));
  const profile = last(a.profiles);
  const drifts = profile?.drift || [];
  return h("section", { class: "panel", id: "agent-detail", "data-agent": a.id },
    h("div", { class: "head-row" }, h("h3", { style: "margin:0" }, `${a.name}: stress against concern signals`), h("span", { class: "muted" }, `${a.alerts.length} alerts, ${a.signals.length} signals`)),
    h("div", { class: "plots" },
      h("div", { class: "plot" }, h("p", { class: "note" }, "Stress load, daily wellbeing and grievance (0 to 100), by workday."),
        series.some((s) => s.points.length) ? C.lines(`${a.name}: stress load, wellbeing and grievance`, series, { xmin: 1, xmax: Math.max(2, days), ymax: 100, xticks: dayTicks }) : h("p", { class: "note" }, "No stressor is set and no daily profile exists yet."),
        C.legend(series.map((s) => [s.name, s.color]))),
      h("div", { class: "plot" }, h("p", { class: "note" }, "Activity counts per workday by kind."),
        dayLabels.length ? C.stackedBars(`${a.name}: activity by workday`, dayLabels, C.KIND_COLOR) : h("p", { class: "note" }, "No activity yet."), C.legend(kinds.map((k) => [k, C.KIND_COLOR[k]])))),
    h("div", { class: "cols" },
      h("div", null, h("h4", null, "Concern signals"), sigPts.length ? h("table", null, h("tbody", null, sigPts.slice(-12).reverse().map((s) => h("tr", null, h("td", { class: "mono" }, `${day(s.ts)} ${s.ts.slice(11, 16)}`), h("td", null, h("span", { class: "chip" }, s.signal)), h("td", { class: "num" }, s.confidence != null ? Number(s.confidence).toFixed(2) : "")))))
        : h("p", { class: "note" }, "No concern signal seen.")),
      h("div", null, h("h4", null, "Stressor changes"), a.stressors.length ? h("table", null, h("tbody", null, a.stressors.slice(-12).reverse().map((s) => h("tr", null, h("td", { class: "mono" }, `${day(s.ts)} ${s.ts.slice(11, 16)}`), h("td", null, s.kind), h("td", { class: "num" }, `${s.from ?? "off"} to ${s.to}`)))))
        : h("p", { class: "note" }, "No stressor changes.")),
      h("div", null, h("h4", null, "Drift from the person's usual day"), drifts && drifts.length ? h("table", null, h("tbody", null, drifts.map((x) => h("tr", null, h("td", null, x.dimension), h("td", { class: "num" }, Number(x.score).toFixed(2)), h("td", { class: "muted" }, x.explanation)))))
        : h("p", { class: "note" }, profile ? "No deviation in the latest profile." : "No daily profile yet."))));
}
