// Roles: job description, duties, tools and need-to-know. Editing a role changes what every employee in it may do.
import { S, touch } from "./state.js";
import { h, text, select, lines, checkSet, listPane, mark, uniqueId } from "./dom.js";
import { roleMarking } from "./marks.js";

export function render(root, { rerender }) {
  const sc = S.sc, roles = sc.roles;
  let i = Math.max(0, roles.findIndex((r) => r.id === S.sel.role));
  const r = roles[i];
  S.sel.role = r.id;
  const holders = sc.employees.filter((e) => e.role === r.id);
  const ntk = (r.need_to_know ??= {});
  const toolNames = Object.keys(S.tools);

  const form = h("section", { class: "panel" },
    h("h3", { style: "margin-top:0" }, "Role ", h("span", { class: "muted" }, r.id), " ", mark(roleMarking(r, sc.environment.shares, sc.org.units))),
    h("div", { class: "grid" },
      text("Title", r, "title"), select("Archetype", r, "archetype", S.enums.archetypes),
      text("Hours", r, "hours", { optional: true }),
      text("Job description", r, "description", { area: true, cls: "full" }),
      lines("Duties (one per line)", r, "duties")),
    h("h3", null, "Allowed tools"),
    h("p", { class: "note" }, "One pattern per line, such as files.* or web.fetch. Tools the sandbox offers: " + toolNames.join(", ")),
    h("div", { class: "grid" }, lines("Allowed tools", r, "allowed_tools")),
    h("h3", null, "Need to know"),
    h("div", { class: "grid" },
      select("Highest sensitivity", ntk, "max_sensitivity", S.enums.sensitivity, { optional: true, onchange: rerender }),
      lines("Data tags (comma separated)", ntk, "tags", { sep: ",", cls: "" }),
      checkSet("Units whose data this role may read", ntk, "units", sc.org.units.map((u) => ({ value: u.id, label: u.name })))),
    h("h3", null, "Works with"),
    h("div", { class: "grid" }, checkSet("Collaborates with", r, "collaborates_with", roles.filter((x) => x.id !== r.id).map((x) => ({ value: x.id, label: x.title })))),
    h("h3", null, "Held by"),
    h("div", { class: "muted" }, holders.length ? holders.map((e) => `${e.name} (${e.kind === "ai" ? "AI" : "NPC"})`).join(", ") : "nobody"),
    h("div", { style: "margin-top:10px" },
      h("button", { class: "danger", id: "remove-role", disabled: holders.length > 0 || roles.length === 1, title: holders.length ? "Cannot remove: employees hold this role" : "",
        onclick: () => { roles.splice(i, 1); for (const o of roles) if (o.collaborates_with) o.collaborates_with = o.collaborates_with.filter((c) => c !== r.id); touch(); rerender(); } }, "Remove role")));

  root.append(h("h2", null, "Roles"), h("div", { class: "split" },
    h("div", null, listPane(roles, i, (n) => { S.sel.role = roles[n].id; rerender(); }, (x) => [x.title, h("span", { class: "sub" }, `${x.archetype} · ${sc.employees.filter((e) => e.role === x.id).length} held`)]),
      h("button", { class: "small", id: "add-role", style: "margin-top:8px", onclick: () => {
        const id = uniqueId("role_", new Set(roles.map((x) => x.id)));
        roles.push({ id, title: "New role", archetype: "analyst", description: "Describe what this role does.", allowed_tools: ["files.*", "messaging.*"] });
        S.sel.role = id; touch(); rerender(); } }, "Add role")),
    form));
}
