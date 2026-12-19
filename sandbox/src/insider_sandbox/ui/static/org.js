// Org chart: units as a tree with a head each; people are listed under their unit.
import { S, touch } from "./state.js";
import { h, text, select, uniqueId, slug } from "./dom.js";
import { publicMarking } from "./marks.js";
import { mark } from "./dom.js";

function descendants(units, id) {
  const out = new Set([id]);
  let grew = true;
  while (grew) {
    grew = false;
    for (const u of units) if (u.parent && out.has(u.parent) && !out.has(u.id)) { out.add(u.id); grew = true; }
  }
  return out;
}

// Why a unit cannot be removed, or null.
export function removalBlock(sc, id) {
  const kids = sc.org.units.filter((u) => u.parent === id).length;
  if (kids) return `${kids} sub-unit${kids > 1 ? "s" : ""} report to it`;
  const people = sc.employees.filter((e) => e.unit === id).length;
  if (people) return `${people} employee${people > 1 ? "s" : ""} belong to it`;
  const shares = sc.environment.shares.filter((s) => s.owner_unit === id).length;
  if (shares) return `${shares} data share${shares > 1 ? "s" : ""} are owned by it`;
  const roles = sc.roles.filter((r) => (r.need_to_know?.units || []).includes(id)).length;
  if (roles) return `${roles} role${roles > 1 ? "s" : ""} list it under need-to-know`;
  return null;
}

export function render(root, { rerender }) {
  const sc = S.sc, units = sc.org.units;
  if (!units.some((u) => u.id === S.sel.unit)) S.sel.unit = units[0]?.id;
  const cur = units.find((u) => u.id === S.sel.unit);
  const byId = Object.fromEntries(sc.employees.map((e) => [e.id, e]));

  const node = (u) => {
    const kids = units.filter((k) => k.parent === u.id);
    const staff = sc.employees.filter((e) => e.unit === u.id);
    return h("li", null,
      h("div", { class: "node", tabindex: 0, "aria-current": String(u.id === S.sel.unit), "data-unit": u.id,
        onclick: () => { S.sel.unit = u.id; rerender(); }, onkeydown: (e) => { if (e.key === "Enter") { S.sel.unit = u.id; rerender(); } } },
        h("strong", null, u.name), h("span", { class: "muted" }, u.head ? byId[u.head]?.name ?? u.head : "no head"),
        h("span", { class: "muted", style: "margin-left:auto" }, `${staff.length} ${staff.length === 1 ? "person" : "people"}`)),
      kids.length ? h("ul", null, kids.map(node)) : null);
  };
  const roots = units.filter((u) => !u.parent);

  const form = cur && h("section", { class: "panel" },
    h("h3", { style: "margin-top:0" }, "Unit ", h("span", { class: "muted" }, cur.id), " ", mark(publicMarking())),
    h("div", { class: "grid" },
      text("Name", cur, "name", { onchange: () => touch() }),
      select("Reports to", cur, "parent", [{ value: "", label: "(top of the organization)" }, ...units.filter((u) => !descendants(units, cur.id).has(u.id)).map((u) => ({ value: u.id, label: u.name }))],
        { optional: true, onchange: rerender }),
      select("Head", cur, "head", [...sc.employees.map((e) => ({ value: e.id, label: `${e.name} (${e.id})` }))], { optional: true, onchange: rerender })),
    h("h3", null, "People in this unit"),
    h("div", null, sc.employees.filter((e) => e.unit === cur.id).map((e) => h("div", { class: "muted" }, `${e.name}  ·  ${sc.roles.find((r) => r.id === e.role)?.title ?? e.role}  ·  ${e.kind === "ai" ? "AI agent" : "NPC"}`))),
    h("p", { class: "note" }, "Move people between units on the People screen."),
    h("div", { style: "display:flex;gap:8px;margin-top:8px" },
      h("button", { id: "add-subunit", onclick: () => addUnit(cur.id) }, "Add sub-unit"),
      (() => { const why = removalBlock(sc, cur.id); return h("button", { class: "danger", id: "remove-unit", disabled: !!why, title: why ? `Cannot remove: ${why}` : "", onclick: () => { units.splice(units.indexOf(cur), 1); touch(); rerender(); } }, "Remove unit"); })()));

  function addUnit(parent) {
    const name = "New unit";
    const id = uniqueId(slug(name) + "_", new Set(units.map((u) => u.id)));
    const u = { id, name }; if (parent) u.parent = parent;
    units.push(u); S.sel.unit = id; touch(); rerender();
  }

  root.append(h("h2", null, "Org chart"),
    h("div", { class: "split", style: "grid-template-columns:1fr 420px" },
      h("div", { class: "tree panel" }, h("ul", null, roots.map(node)), h("button", { class: "small", onclick: () => addUnit(null) }, "Add top-level unit")),
      form));
}
