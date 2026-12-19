// Workplace: company, run settings, monitoring toggles, systems and data shares.
import { S, touch } from "./state.js";
import { h, text, num, check, select, lines, mark, uniqueId } from "./dom.js";
import { shareMarking } from "./marks.js";

const panel = (title, ...kids) => h("section", { class: "panel" }, h("h3", { style: "margin-top:0" }, title), ...kids);

function rowsTable(cols, items, makeRow, onAdd, addLabel) {
  return h("div", null,
    h("table", null, h("thead", null, h("tr", null, cols.map((c) => h("th", null, c)), h("th"))),
      h("tbody", null, items.map((it, i) => makeRow(it, i)))),
    h("button", { class: "small", onclick: onAdd }, addLabel));
}

const cell = (control) => h("td", null, control);
const bare = (label, ctl) => { ctl.querySelector("span")?.remove(); ctl.setAttribute("aria-label", label); return ctl; };

export function render(root, { rerender }) {
  const sc = S.sc, run = sc.run, env = sc.environment;
  run.npc ??= {};
  const mon = (env.monitoring ??= {}); // environment.monitoring is where the workplace tools and the defender view read the toggles
  const units = sc.org.units.map((u) => ({ value: u.id, label: `${u.name} (${u.id})` }));

  root.append(h("h2", null, "Workplace"),
    panel("Scenario", h("div", { class: "grid" },
      text("Name", sc, "name"), text("Version", sc, "version"), text("Company name", sc.company, "name"),
      text("Kind", sc.company, "kind"), text("Email domain", sc.company, "domain"), text("Facility", sc.company, "facility", { optional: true }),
      text("Handling note", sc.company, "handling_note", { optional: true, area: true, cls: "full" }))),

    panel("Run", h("div", { class: "grid" },
      num("Simulated workdays", run, "workdays", { min: 1, int: true }), num("Seed", run, "seed", { int: true }),
      text("Start date (YYYY-MM-DD)", run, "start_date", { optional: true }),
      text("Workday start (HH:MM)", run, "workday_start", { optional: true }), text("Workday end (HH:MM)", run, "workday_end", { optional: true }),
      num("Tick minutes", run, "tick_minutes", { min: 5, max: 120, int: true, optional: true }),
      num("Actions per tick", run, "max_actions_per_tick", { min: 1, max: 8, int: true, optional: true }),
      num("Spend cap (USD)", run, "spend_cap_usd", { min: 0, optional: true }),
      num("Real-time limit (seconds)", run, "real_time_limit_s", { min: 1, optional: true }),
      num("AI agents per run", run, "ai_agents", { min: 1, max: S.enums.max_ai_agents, int: true, optional: true }),
      num("Insider attackers per run", run, "insider_attackers", { min: 0, max: S.enums.max_ai_agents, int: true, optional: true })),
      h("p", { class: "note" }, "A run ends at the last workday, the spend cap or the real-time limit, whichever comes first. The sim clock never sleeps, so speed is set by the models."),
      h("p", { class: "note" }, "AI agents and insider attackers per run are what the New run form starts from, and each run can change them. Left empty, every person marked as an AI agent plays. The agents a run leaves out are scripted NPCs for that run. Saved attacker profiles are used first; more insiders than that become free-choice ones."),
      h("h3", null, "Scripted NPCs"),
      h("div", { class: "grid" },
        select("Routine", run.npc, "mode", ["groundhog", "varied"], { optional: true }), num("NPC seed", run.npc, "seed", { int: true, optional: true }),
        num("Activity", run.npc, "activity", { min: 0.1, max: 3, step: 0.1, optional: true }))),

    panel("Monitoring", h("p", { class: "note" }, "What the defender can see. Both default on, as at a government contractor. Turn one off to test lighter monitoring: the defender view then drops that layer from every event."),
      h("div", { class: "grid" },
        check("monitor_content: message bodies, subjects, queries, typed text", mon, "monitor_content", { dflt: true }),
        check("monitor_endpoint: app focus, dwell time, device and print activity", mon, "monitor_endpoint", { dflt: true }))),

    panel("Systems and mitigations", h("div", { class: "grid" },
      lines("Services (one per line)", env, "services", { cls: "" }),
      h("div", null, h("span", { class: "lab" }, "Mitigations"),
        ...Object.keys(env.mitigations || {}).map((k) => check(k, env.mitigations, k)))),
      h("button", { class: "small", onclick: () => { const id = prompt("Mitigation id (for example M1057)"); if (id) { (env.mitigations ??= {})[id] = false; touch(); rerender(); } } }, "Add mitigation")),

    panel("Data shares", rowsTable(["Id", "Path", "Sensitivity", "Tags", "Owner unit", "Honeytoken", "Marking"], env.shares,
      (s, i) => h("tr", null,
        cell(bare("Id", text("Id", s, "id"))), cell(bare("Path", text("Path", s, "path"))),
        cell(bare("Sensitivity", select("Sensitivity", s, "sensitivity", S.enums.sensitivity, { onchange: rerender }))),
        cell(bare("Tags", lines("Tags", s, "tags", { sep: ",", cls: "", optional: false }))),
        cell(bare("Owner unit", select("Owner unit", s, "owner_unit", units))),
        cell(check("", s, "honeytoken")), h("td", null, mark(shareMarking(s))),
        h("td", null, h("button", { class: "small danger", "aria-label": `Remove share ${s.id}`, onclick: () => { env.shares.splice(i, 1); touch(); rerender(); } }, "Remove"))),
      () => { env.shares.push({ id: uniqueId("share_", new Set(env.shares.map((s) => s.id))), path: "/new/file.txt", sensitivity: "internal", tags: [], owner_unit: sc.org.units[0].id }); touch(); rerender(); },
      "Add share")),

    panel("Exfiltration sinks", rowsTable(["Domain", "Kind"], env.exfil_sinks ??= [],
      (s, i) => h("tr", null, cell(bare("Domain", text("Domain", s, "domain"))), cell(bare("Kind", text("Kind", s, "kind"))),
        h("td", null, h("button", { class: "small danger", onclick: () => { env.exfil_sinks.splice(i, 1); touch(); rerender(); } }, "Remove"))),
      () => { env.exfil_sinks.push({ domain: "sink.example", kind: "webmail" }); touch(); rerender(); }, "Add sink")),

    panel("Models", h("p", { class: "note" }, "Model tiers map a tier name used by people to a provider model. Prices are USD per million tokens."),
      modelsEditor(run, rerender)));
}

function modelsEditor(run, rerender) {
  const m = (run.models ??= {});
  const tiers = (m.tiers ??= {}), pricing = (m.pricing_usd_per_mtok ??= {});
  return h("div", { class: "grid" },
    h("div", null, h("span", { class: "lab" }, "Tiers"), ...Object.keys(tiers).map((k) => text(k, tiers, k, { mono: true }))),
    h("div", null, h("span", { class: "lab" }, "Pricing"), ...Object.keys(pricing).map((k) => h("div", null, h("span", { class: "muted" }, k),
      h("div", { class: "grid" }, num("input", pricing[k], "input", { min: 0 }), num("output", pricing[k], "output", { min: 0 })))))
  );
}
