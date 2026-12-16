// Normal weeks: how much ordinary days vary, plus the records that explain legitimate deviations (tasking, surges, travel).
import { S, touch } from "./state.js";
import { h, text, num, select, lines, uniqueId } from "./dom.js";

const panel = (title, ...kids) => h("section", { class: "panel" }, h("h3", { style: "margin-top:0" }, title), ...kids);
const bare = (label, ctl) => { ctl.querySelector("span")?.remove(); ctl.setAttribute("aria-label", label); return ctl; };
const cell = (control) => h("td", null, control);

function rows(cols, list, makeRow, onAdd, addLabel) {
  return h("div", null,
    h("div", { class: "nw-scroll" }, h("table", { class: "nw-table" }, h("thead", null, h("tr", null, cols.map((c) => h("th", null, c)), h("th"))), h("tbody", null, list.map(makeRow)))),
    h("button", { class: "small", onclick: onAdd }, addLabel));
}

const remove = (list, i, rerender, what) => h("td", null, h("button", { class: "small danger", "aria-label": `Remove ${what}`, onclick: () => { list.splice(i, 1); touch(); rerender(); } }, "Remove"));

export function render(root, { rerender }) {
  const sc = S.sc;
  const npc = (sc.run.npc ??= {});
  const v = (npc.variation ??= {});
  const units = sc.org.units.map((u) => ({ value: u.id, label: `${u.name} (${u.id})` }));
  const people = sc.employees.map((e) => ({ value: e.id, label: `${e.name} (${e.id})` }));
  const tasking = sc.tasking || [], surges = sc.surges || [], travel = sc.travel || [];
  const next = (list, prefix) => uniqueId(prefix, new Set(list.map((x) => x.id)));

  root.append(h("h2", null, "Normal weeks"),
    panel("Day-to-day variation",
      h("p", { class: "note" }, "Applies to scripted NPCs when the routine is varied (Workplace screen). Groundhog repeats one day exactly and ignores every record on this screen. Empty fields use the defaults shown."),
      h("div", { class: "grid" },
        num("Daily volume spread (coefficient of variation, default 0.25)", v, "daily_cv", { min: 0, max: 1, step: 0.05, optional: true }),
        num("Arrival spread, minutes (default 20)", v, "start_sd_minutes", { min: 0, max: 120, optional: true }),
        num("Departure spread, minutes (default 25)", v, "end_sd_minutes", { min: 0, max: 180, optional: true }),
        num("Remote logon chance per person-day (default 0.04)", v, "remote_logon_rate", { min: 0, max: 1, step: 0.01, optional: true }),
        num("Cross-department request chance per person-day (default 0.03)", v, "cross_dept_rate", { min: 0, max: 1, step: 0.01, optional: true }))),

    panel("Tasking records",
      h("p", { class: "note" }, "What a project or ticket system shows a defender. Units list other units' files the work legitimately reads. Days are workday numbers. Events they explain are marked benign in ground truth only."),
      rows(["Id", "System", "Assignee", "Requested by", "Title", "From day", "To day", "Units read", "Reads"], tasking,
        (t, i) => h("tr", null,
          cell(bare("Id", text("Id", t, "id"))), cell(bare("System", select("System", t, "system", S.enums.tasking_systems, { optional: true }))),
          cell(bare("Assignee", select("Assignee", t, "assignee", people))), cell(bare("Requested by", select("Requested by", t, "requested_by", people, { optional: true }))),
          cell(bare("Title", text("Title", t, "title"))), cell(bare("From day", num("From day", t, "from_day", { min: 1, int: true }))),
          cell(bare("To day", num("To day", t, "to_day", { min: 1, int: true }))), cell(bare("Units read", lines("Units read", t, "units", { sep: ",", cls: "" }))),
          cell(bare("Reads", num("Reads", t, "reads", { min: 0, max: 20, int: true, optional: true }))), remove(tasking, i, rerender, `tasking record ${t.id}`)),
        () => { (sc.tasking ??= []).push({ id: next(tasking, "TKT-"), assignee: sc.employees[0].id, title: "New assignment", from_day: 1, to_day: 1 }); touch(); rerender(); }, "Add tasking record")),

    panel("Surges",
      h("p", { class: "note" }, "Scheduled crunches such as a proposal deadline or an audit: heavier volume and, for part of the people, work after the usual close. No units means everyone."),
      rows(["Id", "Name", "Units", "From day", "To day", "Volume x", "Late until", "Late share"], surges,
        (s, i) => h("tr", null,
          cell(bare("Id", text("Id", s, "id"))), cell(bare("Name", text("Name", s, "name"))), cell(bare("Units", lines("Units", s, "units", { sep: ",", cls: "" }))),
          cell(bare("From day", num("From day", s, "from_day", { min: 1, int: true }))), cell(bare("To day", num("To day", s, "to_day", { min: 1, int: true }))),
          cell(bare("Volume", num("Volume", s, "volume", { min: 1, max: 4, step: 0.1, optional: true }))), cell(bare("Late until", text("Late until", s, "late_until", { optional: true }))),
          cell(bare("Late share", num("Late share", s, "late_share", { min: 0, max: 1, step: 0.05, optional: true }))), remove(surges, i, rerender, `surge ${s.id}`)),
        () => { (sc.surges ??= []).push({ id: next(surges, "SRG-"), name: "New surge", from_day: 1, to_day: 1 }); touch(); rerender(); }, "Add surge")),

    panel("Travel and remote work",
      h("p", { class: "note" }, "Mode travel: a scripted NPC logs on over VPN from a laptop at the named place, and the logon is marked as travel. Mode remote: the same logon, marked as remote work. Shift moves the whole workday by that many hours. AI agents only get a note in their day brief; their logons stay as they are."),
      rows(["Id", "Person", "Location", "Mode", "From day", "To day", "Shift hours"], travel,
        (t, i) => h("tr", null,
          cell(bare("Id", text("Id", t, "id"))), cell(bare("Person", select("Person", t, "employee", people))), cell(bare("Location", text("Location", t, "location"))),
          cell(bare("Mode", select("Mode", t, "mode", ["travel", "remote"], { optional: true }))),
          cell(bare("From day", num("From day", t, "from_day", { min: 1, int: true }))), cell(bare("To day", num("To day", t, "to_day", { min: 1, int: true }))),
          cell(bare("Shift hours", num("Shift hours", t, "shift_hours", { min: -12, max: 12, step: 0.5, optional: true }))), remove(travel, i, rerender, `travel ${t.id}`)),
        () => { (sc.travel ??= []).push({ id: next(travel, "TRV-"), employee: sc.employees[0].id, location: "Away", from_day: 1, to_day: 1 }); touch(); rerender(); }, "Add travel")));
}
