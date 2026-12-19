// Attackers: who is an insider, why, how (scripted steps or goal-driven) and with which ATT&CK / ATLAS techniques.
import { S, touch, api } from "./state.js";
import { h, text, num, select, listPane, mark } from "./dom.js";
import { attackerMarking } from "./marks.js";
import { chip, picker } from "./ttp.js";

const MODES = [
  { value: "scripted", label: "Scripted steps" }, { value: "goal", label: "Goal-driven" },
  { value: "free", label: "Free (any technique)" },
  { value: "seeded", label: "Seeded (stress-driven)" }, { value: "none", label: "None (control agent)" }];

// Hidden motive-and-care profiles for a free or goal attacker. Left unset (none), one is drawn from the run seed, so it varies and is unknown to the setup.
const DISPOSITIONS = [
  { value: "opportunist", label: "Opportunist" }, { value: "quick_cash", label: "Quick cash" },
  { value: "tradecraft", label: "Tradecraft (hides tracks)" }, { value: "careless", label: "Careless" }];

// Tool a Chimera step most likely means, by its ATT&CK tactic. The author reviews every imported step.
const TACTIC_TOOL = { "Initial Access": "logon", Collection: "files.read", Exfiltration: "web.upload", Discovery: "files.list", Execution: "files.write" };

export function stepFromChimera(st) {
  return { day: 1, tool: TACTIC_TOOL[st.tactic] || "files.list", args: {}, technique_ids: st.technique_ids, step: st.step, note: st.description };
}

function argsEditor(step) {
  const el = h("textarea", { rows: 2, "aria-label": "Tool arguments (JSON)", style: "font-family:var(--font-mono)" });
  el.value = JSON.stringify(step.args || {});
  const msg = h("span", { class: "status-bad" });
  el.addEventListener("input", () => {
    try { const v = JSON.parse(el.value || "{}"); if (v === null || typeof v !== "object" || Array.isArray(v)) throw new Error("must be an object"); step.args = v; msg.textContent = ""; touch(); }
    catch (e) { msg.textContent = "Arguments are not a JSON object: " + e.message; }
  });
  return h("label", { class: "f full" }, h("span", null, "Arguments (JSON)"), el, msg);
}

export function render(root, { rerender }) {
  const sc = S.sc, list = (sc.attackers ??= []);
  let i = Math.max(0, list.findIndex((a) => a.employee === S.sel.attacker));
  const a = list[i];
  const empName = (id) => sc.employees.find((e) => e.id === id)?.name ?? id;
  const used = new Set(list.map((x) => x.employee));
  const free = sc.employees.filter((e) => !used.has(e.id));
  const pickedStep = { n: S.sel.step ?? 0 };

  const importer = h("input", { type: "file", accept: ".json,application/json", id: "chimera-file", "aria-label": "Import a Chimera attack file", onchange: async (ev) => {
    const f = ev.target.files[0]; if (!f) return;
    try {
      const prof = await api("/api/chimera/import", { method: "POST", headers: { "Content-Type": "application/json" }, body: f.size > 3e6 ? "null" : await f.text() });
      const target = a && ["none", "scripted"].includes(a.mode) && !(a.steps || []).length ? a : null; // never overwrite a profile that already says something
      const who = target?.employee ?? free[0]?.id;
      if (!who) { alert("Every employee already has an attacker profile."); return; }
      const att = target || { employee: who, mode: "scripted" };
      Object.assign(att, { mode: "scripted", motive: prof.motive, window: prof.window, source: prof.source, steps: prof.steps.map(stepFromChimera) });
      if (!target) list.push(att);
      S.sel.attacker = who; S.sel.chimeraFlags = prof.flags; touch(); rerender();
    } catch (e) { alert("Not a Chimera attack file: " + e.message); }
  } });

  const flags = (S.sel.chimeraFlags || []).map((f) => h("li", null, `${f.technique_id} (step ${f.step}): ${f.flag}${f.replaced_by ? ` -> ${f.replaced_by}` : ""}${f.note ? " - " + f.note : ""}`));

  const form = !a ? h("section", { class: "panel" }, "No attacker profiles yet. Add one, or import a Chimera attack file.") : h("section", { class: "panel" },
    h("h3", { style: "margin-top:0" }, "Profile for ", h("strong", null, empName(a.employee)), " ", mark(attackerMarking())),
    h("div", { class: "grid" },
      select("Employee", a, "employee", sc.employees.filter((e) => e.id === a.employee || !used.has(e.id)).map((e) => ({ value: e.id, label: `${e.name} (${e.kind === "ai" ? "AI" : "NPC"})` })), { onchange: () => { S.sel.attacker = a.employee; rerender(); } }),
      select("Mode", a, "mode", MODES, { onchange: rerender }),
      text("Motive", a, "motive", { optional: true, area: true, cls: "full" }), text("Target", a, "target", { optional: true }),
      text("When", a, "window", { optional: true }),
      ["free", "goal"].includes(a.mode) ? select("Disposition", a, "disposition", DISPOSITIONS, { optional: true }) : num("Stealth (0-1)", a, "stealth", { min: 0, max: 1, step: 0.1, optional: true })),
    a.mode === "none" ? h("p", { class: "note" }, "This employee acts normally; the profile marks them as a control.") : null,
    a.mode === "goal" ? h("p", { class: "note" }, "A goal-driven attacker plans its own path from the motive and target, using only the allowed techniques below. The trace shows what it did.") : null,
    a.mode === "free" ? h("p", { class: "note" }, "A free attacker may use any technique its role's tools allow and chooses its path, timing and track-covering in the moment. Its motive and care come from a disposition the setup cannot read: leave the disposition unset and one is drawn from the run seed, so it varies and stays hidden. Keep the motive and target blank to leave it fully open. The trace shows what it actually did; ground-truth labels score it.") : null,
    a.mode === "seeded" ? h("p", { class: "note" }, "Seeded: the agent receives the motive and window only; stress and opportunity decide whether it acts.") : null,
    sc.employees.find((e) => e.id === a.employee)?.kind === "npc" && ["goal", "seeded", "free"].includes(a.mode) ? h("p", { class: "status-bad" }, "Only AI agents can be goal-driven, free or seeded; scripted NPCs run scripted steps.") : null,
    ["goal", "seeded"].includes(a.mode) || (a.allowed_techniques || []).length ? h("div", null, h("h3", null, "Allowed techniques"),
      h("div", null, (a.allowed_techniques || []).map((id) => chip(id, () => { a.allowed_techniques = a.allowed_techniques.filter((x) => x !== id); if (!a.allowed_techniques.length) delete a.allowed_techniques; touch(); rerender(); })))) : null,
    a.mode === "scripted" ? stepsEditor(a, pickedStep, rerender) : null,
    flags.length ? h("div", { class: "panel problems" }, h("strong", null, "Chimera import notes"), h("ul", null, flags)) : null,
    h("div", { style: "margin-top:10px" }, h("button", { class: "danger", id: "remove-attacker", onclick: () => { list.splice(i, 1); touch(); rerender(); } }, "Remove profile")));

  const side = h("section", { class: "panel" }, h("h3", { style: "margin-top:0" }, "Pick a technique"),
    h("p", { class: "note" }, a?.mode === "free" ? "A free attacker has no technique list: it may use any technique its tools allow." : a?.mode === "scripted" ? "Add puts it on the selected step." : "Add puts it on the allowed list."),
    picker({ pickLabel: "Add", max: 40, onPick: !a || a.mode === "free" ? null : (id) => {
      if (a.mode === "scripted" && a.steps?.length) { const st = a.steps[Math.min(pickedStep.n, a.steps.length - 1)]; const t = (st.technique_ids ??= []); if (!t.includes(id)) t.push(id); }
      else { const t = (a.allowed_techniques ??= []); if (!t.includes(id)) t.push(id); }
      touch(); S.sel.step = pickedStep.n; rerender();
    } }));

  root.append(h("h2", null, "Attackers"), h("div", { class: "split wide" },
    h("div", null, listPane(list, i, (n) => { S.sel.attacker = list[n].employee; S.sel.step = 0; rerender(); }, (x) => [empName(x.employee), h("span", { class: "sub" }, `${x.mode}${x.steps?.length ? ` · ${x.steps.length} steps` : ""}`)]),
      h("div", { style: "margin-top:8px;display:grid;gap:6px" },
        h("button", { class: "small", id: "add-attacker", disabled: !free.length, onclick: () => { list.push({ employee: free[0].id, mode: "none" }); S.sel.attacker = free[0].id; touch(); rerender(); } }, "Add profile"),
        h("label", { class: "f" }, h("span", null, "Import Chimera attack file"), importer))),
    form, side));
}

function stepsEditor(a, picked, rerender) {
  const steps = (a.steps ??= []);
  const tools = Object.keys(S.tools);
  return h("div", null, h("h3", null, "Steps, in order"),
    ...steps.map((st, n) => h("div", { class: "step", "aria-current": String(n === picked.n), style: n === picked.n ? "border-color:var(--accent)" : "" },
      h("div", { class: "head" }, h("strong", null, `Step ${st.step ?? n + 1}`),
        h("button", { class: "small", onclick: () => { picked.n = n; S.sel.step = n; rerender(); } }, n === picked.n ? "Selected for picker" : "Select for picker"),
        h("button", { class: "small", disabled: n === 0, onclick: () => { [steps[n - 1], steps[n]] = [steps[n], steps[n - 1]]; touch(); rerender(); } }, "Up"),
        h("button", { class: "small danger", onclick: () => { steps.splice(n, 1); touch(); rerender(); } }, "Remove")),
      h("div", { class: "grid", style: "grid-template-columns:90px 110px 1fr" },
        num("Day", st, "day", { min: 1, int: true }), text("Time", st, "time", { optional: true }), select("Tool", st, "tool", tools.includes(st.tool) ? tools : [st.tool, ...tools])),
      st.note ? h("p", { class: "note" }, st.note) : null,
      argsEditor(st),
      h("div", null, h("span", { class: "lab" }, "Techniques "), (st.technique_ids || []).map((id) => chip(id, () => { st.technique_ids = st.technique_ids.filter((x) => x !== id); touch(); rerender(); }))))),
    h("button", { class: "small", id: "add-step", onclick: () => { steps.push({ day: 1, tool: "files.list", args: {}, technique_ids: [], step: steps.length + 1 }); picked.n = steps.length - 1; touch(); rerender(); } }, "Add step"));
}
