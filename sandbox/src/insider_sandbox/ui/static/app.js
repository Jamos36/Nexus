import { S, load, save, onChange, bumpVersion, aiCount } from "./state.js";
import { h } from "./dom.js";
import { bannerMarking } from "./marks.js";
import * as workplace from "./workplace.js";
import * as org from "./org.js";
import * as roles from "./roles.js";
import * as people from "./people.js";
import * as attackers from "./attackers.js";
import * as ttp from "./ttp.js";
import * as normalweeks from "./normalweeks.js";
import * as runs from "./runs.js";
import * as behavior from "./behavior.js";
import * as usage from "./usage.js";

const SCREENS = [
  { id: "workplace", label: "Workplace", mod: workplace },
  { id: "org", label: "Org chart", mod: org, count: () => S.sc.org.units.length },
  { id: "roles", label: "Roles", mod: roles, count: () => S.sc.roles.length },
  { id: "people", label: "People", mod: people, count: () => S.sc.employees.length },
  { id: "normalweeks", label: "Normal weeks", mod: normalweeks, count: () => (S.sc.tasking || []).length + (S.sc.surges || []).length + (S.sc.travel || []).length },
  { id: "attackers", label: "Attackers", mod: attackers, count: () => (S.sc.attackers || []).filter((a) => a.mode !== "none").length },
  { id: "ttp", label: "TTP library", mod: ttp },
  { id: "runs", label: "Runs", mod: runs },
  { id: "behavior", label: "Behavior", mod: behavior },
  { id: "usage", label: "Model usage", mod: usage }, // pinned to the bottom of the rail (app.css)
];

const el = {
  top: h("div", { class: "banner", id: "banner-top" }),
  bot: h("div", { class: "banner bottom", id: "banner-bottom" }),
  head: h("header", { class: "bar" }),
  nav: h("nav", { class: "rail", "aria-label": "Screens" }),
  main: h("main", { id: "screen" }),
};

function banner() {
  const m = S.banner || bannerMarking(S.sc);
  for (const b of [el.top, el.bot]) b.replaceChildren(m, h("span", null, "  //  SYNTHETIC DATA  //  FICTIONAL ORGANIZATION  //  NOT A REAL SYSTEM"));
}

function problemsPanel() {
  const box = document.getElementById("problems");
  if (!box) return;
  box.replaceChildren();
  if (S.problems.length) box.append(h("div", { class: "panel problems", role: "alert" }, h("strong", null, `${S.problems.length} problem${S.problems.length > 1 ? "s" : ""} to fix before saving`), h("ul", null, S.problems.map((p) => h("li", null, p)))));
}

function header() {
  const status = S.problems.length ? h("span", { class: "status-bad" }, `${S.problems.length} problem${S.problems.length > 1 ? "s" : ""}`)
    : S.dirty ? h("span", { class: "status-dirty" }, "Unsaved changes") : h("span", { class: "status-ok" }, S.status || "Saved");
  el.head.replaceChildren(
    h("h1", null, "Insider Sandbox"),
    h("span", { class: "meta" }, `${S.sc.company.name}  ·  ${S.sc.name} v${S.sc.version}  ·  ${aiCount()} of ${S.enums.max_ai_agents} AI agents  ·  ${S.sc.employees.length - aiCount()} NPCs`),
    h("span", { class: "spacer" }), status,
    h("button", { id: "bump", title: "Increase the patch number of this scenario's version", onclick: bumpVersion }, "Bump version"),
    h("button", { class: "primary", id: "save", disabled: !S.dirty || S.problems.length > 0, onclick: async () => { const err = await save(); if (err) toast(err, true); } }, "Save scenario"));
}

function nav() {
  el.nav.replaceChildren(...SCREENS.map((s) => h("a", { role: "link", tabindex: 0, "aria-current": s.id === S.view ? "page" : false, "data-screen": s.id,
    onclick: () => go(s.id), onkeydown: (e) => { if (e.key === "Enter" || e.key === " ") go(s.id); } }, s.label, s.count ? h("span", { class: "count" }, s.count()) : null)),
);
}

export function toast(msg, err) {
  const t = h("div", { class: "toast" + (err ? " err" : ""), role: "status" }, msg);
  document.body.append(t);
  setTimeout(() => t.remove(), 5000);
}

export function go(id) { S.view = id; location.hash = id; render(); }
S.go = go;
S.refreshBanner = () => banner();

export function render() {
  const screen = SCREENS.find((s) => s.id === S.view) || SCREENS[0];
  const pane = h("div");
  S.banner = null;
  const wasDirty = S.dirty;
  screen.mod.render(pane, { rerender: render })?.catch?.((e) => pane.append(h("p", { class: "status-bad", role: "alert" }, "Cannot draw this screen: " + e.message)));
  if (!wasDirty) S.saved = JSON.stringify(S.sc); // rendering fills empty containers; that is not an edit
  el.main.replaceChildren(h("div", { id: "problems" }), pane);
  banner(); header(); nav(); problemsPanel();
}

onChange(() => { header(); nav(); banner(); problemsPanel(); });

window.addEventListener("beforeunload", (e) => { if (S.dirty) e.preventDefault(); });

document.body.append(el.top, el.head, el.nav, el.main, el.bot);
load().then(() => { const [v, id] = (location.hash.slice(1) || "workplace").split("/"); S.view = v; if (v === "runs") runs.openFromHash(id, () => {}); render(); }).catch((e) => { el.main.textContent = "Cannot load the scenario: " + e.message; });
