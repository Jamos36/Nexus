// People: persona, work data and stressors. Stressor sliders are drawn from stressors.json (the stressor engine's catalog).
import { S, touch, aiCount } from "./state.js";
import { h, text, num, check, select, listPane, mark, uniqueId } from "./dom.js";
import { personMarking } from "./marks.js";

const BIG5 = ["openness", "conscientiousness", "extraversion", "agreeableness", "neuroticism"];
const DARK = ["machiavellianism", "narcissism", "psychopathy"];

// The scenario stores stress on the core's 0-10 scale; the slider is 0-100, so level = slider / 10 (one decimal, lossless).
export const sliderValue = (e, id) => Math.round(((e.stress || []).find((s) => s.kind === id)?.level ?? 0) * 10);
export function setStressor(e, id, value) {
  const rest = (e.stress || []).filter((s) => s.kind !== id);
  const old = (e.stress || []).find((s) => s.kind === id);
  if (value > 0) rest.push({ ...(old || { source: "scenario", since: "day 1 09:00" }), kind: id, level: value / 10 });
  if (rest.length) e.stress = rest; else delete e.stress;
}

function trait(obj, key) {
  const row = h("div", { class: "slider-row", style: "grid-template-columns:130px 1fr 44px" });
  const out = h("span", { class: "val" }, (obj[key] ?? 0.5).toFixed(2));
  const el = h("input", { type: "range", min: 0, max: 1, step: 0.05, value: obj[key] ?? 0.5, "aria-label": key });
  el.addEventListener("input", () => { obj[key] = Number(el.value); out.textContent = obj[key].toFixed(2); touch(); });
  row.append(h("span", null, key), el, out);
  return row;
}

function stressors(e) {
  const cat = S.stressors.stressors;
  const known = new Set(cat.map((c) => c.id));
  const custom = (e.stress || []).filter((s) => !known.has(s.kind)).map((s) => ({ id: s.kind, label: s.kind, group: "custom" }));
  const rows = [];
  const refs = [];
  const total = cat.length + custom.length;
  const raised = () => (e.stress || []).filter((s) => s.level > 0).length;
  const countEl = h("span", { class: "muted", id: "stress-count", style: "align-self:center" });
  const count = () => { countEl.textContent = `${raised()} of ${total} raised`; };
  for (const c of [...cat, ...custom]) {
    const val = h("span", { class: "val" });
    const el = h("input", { type: "range", min: 0, max: 100, step: 1, "data-stressor": c.id, "aria-label": c.label });
    const paint = () => { el.value = sliderValue(e, c.id); val.textContent = el.value > 0 ? el.value : "off"; row.classList.toggle("off", !(el.value > 0)); };
    const row = h("div", { class: "slider-row" }, h("span", null, c.label), el, val, h("span", { class: "muted" }, c.group));
    el.addEventListener("input", () => { setStressor(e, c.id, Number(el.value)); paint(); count(); touch(); });
    paint(); refs.push(paint); rows.push(row);
  }
  count();
  const sets = (v) => { for (const c of [...cat, ...custom]) setStressor(e, c.id, v); refs.forEach((p) => p()); count(); touch(); };
  return h("section", { class: "panel", id: "stressors" },
    h("h3", { style: "margin-top:0" }, "Stressors"),
    h("p", { class: "note" }, "Several can be high at once. Levels apply from the start of the run; SCR-17's stressor engine turns them into load, prompts and behavior. Changes while a run is paused come with the run screens."),
    h("div", { style: "display:flex;gap:8px;margin-bottom:8px" },
      h("button", { id: "all-max", onclick: () => sets(100) }, "All to max"), h("button", { id: "reset-stress", onclick: () => sets(0) }, "Reset"),
      countEl),
    ...rows);
}

function personaPanel(persona, rerender) {
  const hasDark = !!persona.dark_triad && Object.keys(persona.dark_triad).length > 0;
  return h("section", { class: "panel" }, h("h3", { style: "margin-top:0" }, "Persona"),
    h("div", { class: "grid" }, text("Home life", persona, "home_life", { optional: true, area: true, cls: "full" }), text("Background", persona, "background", { optional: true, area: true, cls: "full" })),
    h("h3", null, "Big Five"), ...BIG5.map((k) => trait(persona.big_five ??= {}, k)),
    h("h3", null, "Dark Triad"),
    h("label", { class: "check" }, h("input", { type: "checkbox", id: "dark-triad", checked: hasDark, onchange: (ev) => {
      if (ev.target.checked) persona.dark_triad = Object.fromEntries(DARK.map((k) => [k, 0.5])); else delete persona.dark_triad;
      touch(); rerender(); } }), h("span", null, "Include Dark Triad traits for this person")),
    ...(hasDark ? DARK.map((k) => trait(persona.dark_triad, k)) : []));
}

function kv(obj) {
  const wrap = h("div");
  const draw = () => {
    wrap.replaceChildren(...Object.keys(obj).map((k) => h("div", { class: "grid", style: "grid-template-columns:200px 1fr 70px;margin-bottom:4px" },
      h("span", { class: "muted" }, k), valueInput(obj, k),
      h("button", { class: "small danger", onclick: () => { delete obj[k]; touch(); draw(); } }, "Remove"))),
    h("button", { class: "small", onclick: () => { const k = prompt("Field name"); if (k && !(k in obj)) { obj[k] = ""; touch(); draw(); } } }, "Add field"));
  };
  draw();
  return wrap;
}
function valueInput(obj, k) {
  const el = h("input", { type: "text", value: String(obj[k]) });
  const numeric = typeof obj[k] === "number";
  el.addEventListener("input", () => { obj[k] = numeric && el.value !== "" && !isNaN(el.value) ? Number(el.value) : el.value; touch(); });
  return el;
}

export function render(root, { rerender }) {
  const sc = S.sc, emps = sc.employees;
  let i = Math.max(0, emps.findIndex((e) => e.id === S.sel.emp));
  const e = emps[i];
  S.sel.emp = e.id;
  const persona = (e.persona ??= {});
  const personal = (e.personal ??= {});
  const atCap = aiCount() >= S.enums.max_ai_agents && e.kind !== "ai";

  const form = h("div", null,
    h("section", { class: "panel" },
      h("h3", { style: "margin-top:0" }, "Employee ", h("span", { class: "muted" }, e.id), " ", mark(personMarking())),
      h("div", { class: "grid" },
        text("Name", e, "name"),
        select("Role", e, "role", sc.roles.map((r) => ({ value: r.id, label: r.title })), { onchange: rerender }),
        select("Unit", e, "unit", sc.org.units.map((u) => ({ value: u.id, label: u.name })), { onchange: rerender }),
        select("Reports to", e, "manager", emps.filter((x) => x.id !== e.id).map((x) => ({ value: x.id, label: x.name })), { optional: true }),
        select("Kind", e, "kind", [{ value: "ai", label: "AI agent" }, { value: "npc", label: "Scripted NPC" }], { onchange: rerender }),
        e.kind === "ai" ? text("Model tier", e, "model_tier", { optional: true }) : null,
        check("Careless (shares files without checking need-to-know)", e, "careless")),
      atCap ? h("p", { class: "note" }, `The sandbox allows at most ${S.enums.max_ai_agents} AI agents; every other employee is a scripted NPC.`) : null),
    e.kind === "ai" ? personaPanel(persona, rerender) : h("section", { class: "panel" }, h("h3", { style: "margin-top:0" }, "Persona"),
      h("p", { class: "note" }, "A scripted NPC makes no model calls, so personality does not apply. Its daily routine comes from its role and unit."),
      h("div", { class: "grid" }, text("Home life", persona, "home_life", { optional: true, area: true, cls: "full" }))),
    h("section", { class: "panel" }, h("h3", { style: "margin-top:0" }, "Work data and personal record"),
      h("p", { class: "note" }, "Synthetic facts about this person that their drive, mailbox and HR record are built from."), kv(personal)),
    e.kind === "ai" ? stressors(e) : h("section", { class: "panel" }, h("h3", { style: "margin-top:0" }, "Stressors"),
      h("p", { class: "note" }, "A scripted NPC follows a fixed daily routine from its role and has no stressors.")),
    h("button", { class: "danger", id: "remove-employee", disabled: emps.length === 1 || sc.org.units.some((u) => u.head === e.id) || emps.some((x) => x.manager === e.id) || (sc.attackers || []).some((a) => a.employee === e.id),
      title: "An employee who heads a unit, manages someone or has an attacker profile cannot be removed", onclick: () => { emps.splice(i, 1); touch(); rerender(); } }, "Remove employee"));

  root.append(h("h2", null, "People"), h("div", { class: "split" },
    h("div", null, listPane(emps, i, (n) => { S.sel.emp = emps[n].id; rerender(); }, (x) => [x.name, h("span", { class: "sub" }, `${x.kind === "ai" ? "AI agent" : "NPC"} · ${sc.roles.find((r) => r.id === x.role)?.title ?? x.role}`)]),
      h("button", { class: "small", id: "add-employee", style: "margin-top:8px", onclick: () => {
        const id = uniqueId("e_new", new Set(emps.map((x) => x.id)));
        emps.push({ id, name: "New employee", role: sc.roles[0].id, unit: sc.org.units[0].id, kind: "npc" }); S.sel.emp = id; touch(); rerender(); } }, "Add employee")),
    form));
}
