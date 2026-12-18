// TTP library: ATT&CK Enterprise and ATLAS techniques, searchable; also the picker the attacker editor embeds.
import { S, touch } from "./state.js";
import { h, mark } from "./dom.js";
import { publicMarking } from "./marks.js";

export function framework(id) { return id.startsWith("AML.") ? "atlas" : "attack"; }

export function lookup(id) {
  const fw = S.lib[framework(id)];
  return fw.techniques.find((t) => t.id === id) || null;
}

export function chip(id, onRemove) {
  const known = lookup(id);
  return h("span", { class: `chip ${known ? framework(id) : "bad"}`, title: known ? known.name : "Not in the loaded ATT&CK or ATLAS data", "data-technique": id },
    id, known ? h("span", { class: "muted" }, known.name) : "?", onRemove ? h("button", { "aria-label": `Remove ${id}`, onclick: onRemove }, "×") : null);
}

// Matches id, name or description, every word, case-insensitive.
export function search(query, fw, tactic) {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  const lib = S.lib[fw];
  return lib.techniques.filter((t) => (!tactic || t.tactics.includes(tactic)) &&
    words.every((w) => `${t.id} ${t.name} ${t.desc}`.toLowerCase().includes(w)));
}

export function picker({ onPick, pickLabel = "Add", fw0 = "attack", max = 60 }) {
  const st = { fw: fw0, q: "", tactic: "" };
  const box = h("div"), results = h("div", { class: "ttp-list", id: "ttp-results" });
  const draw = () => {
    const lib = S.lib[st.fw];
    const tactics = Object.fromEntries(lib.tactics.map((t) => [t.id, t.name]));
    const hits = search(st.q, st.fw, st.tactic);
    results.replaceChildren(...[...hits.slice(0, max).map((t) => h("div", { class: "ttp-item" + (t.parent ? " sub" : "") },
      h("span", { class: "id" }, t.id),
      h("div", null, h("strong", null, t.name), " ", h("span", { class: "tac" }, t.tactics.map((x) => tactics[x] || x).join(" · ")), h("div", { class: "desc" }, t.desc)),
      onPick ? h("button", { class: "small", "data-add": t.id, onclick: () => onPick(t.id) }, pickLabel) : null)),
      hits.length > max ? h("div", { class: "ttp-item muted" }, `Showing ${max} of ${hits.length}. Narrow the search.`) : null,
      hits.length === 0 ? h("div", { class: "ttp-item muted" }, "No technique matches.") : null].filter(Boolean));
    count.textContent = `${hits.length} of ${lib.techniques.length}`;
  };
  const tabs = h("div", { class: "tabs" }, ["attack", "atlas"].map((fw) => h("button", { "aria-pressed": String(fw === st.fw), "data-fw": fw, onclick: (e) => {
    st.fw = fw; st.tactic = ""; tabs.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.fw === fw)));
    fillTactics(); draw(); } }, `${S.lib[fw].name.replace("MITRE ", "")} ${S.lib[fw].version}`)));
  const q = h("input", { type: "text", placeholder: "Search name, ID or text", "aria-label": "Search techniques", id: "ttp-search", oninput: (e) => { st.q = e.target.value; draw(); } });
  const tac = h("select", { "aria-label": "Tactic", id: "ttp-tactic", onchange: (e) => { st.tactic = e.target.value; draw(); } });
  const count = h("span", { class: "muted", id: "ttp-count", style: "white-space:nowrap" });
  const fillTactics = () => tac.replaceChildren(h("option", { value: "" }, "All tactics"), ...S.lib[st.fw].tactics.map((t) => h("option", { value: t.id }, t.name)));
  fillTactics();
  box.append(tabs, h("div", { style: "display:grid;gap:6px;margin-bottom:8px" }, q, h("div", { style: "display:flex;gap:8px;align-items:center" }, tac, count)), results);
  draw();
  return box;
}

export function render(root) {
  const atks = (S.sc.attackers || []).filter((a) => a.mode !== "none");
  const cur = atks.find((a) => a.employee === S.sel.attacker) || atks[0];
  const name = (id) => S.sc.employees.find((e) => e.id === id)?.name ?? id;
  const allowed = h("div", { id: "allowed-list" });
  const paint = () => allowed.replaceChildren(...(cur.allowed_techniques || []).map((id) => chip(id, () => { cur.allowed_techniques = cur.allowed_techniques.filter((x) => x !== id); if (!cur.allowed_techniques.length) delete cur.allowed_techniques; touch(); paint(); })));
  if (cur) paint();
  root.append(...[h("h2", null, "TTP library ", mark(publicMarking())),
    h("p", { class: "note" }, `MITRE ATT&CK Enterprise ${S.lib.attack.version} and MITRE ATLAS ${S.lib.atlas.version}. ${S.lib.notice}`),
    cur ? h("p", { class: "note" }, "Allow puts a technique on the allowed list of ", h("strong", null, name(cur.employee)), "'s attacker profile (goal-driven profiles plan within it).") : h("p", { class: "note" }, "Create an attacker profile to allow techniques for it."),
    picker({ pickLabel: "Allow", onPick: cur ? (id) => { const a = (cur.allowed_techniques ??= []); if (!a.includes(id)) a.push(id); touch(); paint(); } : null }),
    cur ? h("div", { class: "panel", style: "margin-top:10px" }, h("span", { class: "lab" }, "Allowed for " + name(cur.employee)), allowed) : null].filter(Boolean));
}
