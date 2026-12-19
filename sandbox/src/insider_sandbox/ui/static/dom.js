// Tiny DOM and form-binding helpers. Text always goes through textContent, so scenario text can never inject markup.
import { S, touch } from "./state.js";

export function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else if (k in el && k !== "list") el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  return el;
}

const wrap = (label, control, cls = "") => h("label", { class: "f " + cls }, h("span", null, label), control);

// obj[key] <-> text input. Empty means "not set" for optional keys, so the saved file stays minimal.
export function text(label, obj, key, { optional = false, area = false, cls = "", mono = false, onchange } = {}) {
  const el = h(area ? "textarea" : "input", area ? null : { type: "text", value: obj[key] ?? "" });
  if (area) el.value = obj[key] ?? "";
  el.addEventListener("input", () => {
    if (optional && el.value === "") delete obj[key]; else obj[key] = el.value;
    touch();
    onchange?.(el.value);
  });
  return wrap(label, el, cls);
}

export function num(label, obj, key, { min, max, step, optional = false, int = false, cls = "" } = {}) {
  const el = h("input", { type: "number", min, max, step: step ?? (int ? 1 : "any"), value: obj[key] ?? "" });
  el.addEventListener("input", () => {
    if (el.value === "") { if (optional) delete obj[key]; else obj[key] = 0; }
    else obj[key] = int ? Math.trunc(Number(el.value)) : Number(el.value);
    touch();
  });
  return wrap(label, el, cls);
}

export function check(label, obj, key, { dflt = false, onchange } = {}) {
  const el = h("input", { type: "checkbox", checked: obj[key] ?? dflt });
  el.addEventListener("change", () => { obj[key] = el.checked; touch(); onchange?.(el.checked); });
  return h("label", { class: "check" }, el, h("span", null, label));
}

export function select(label, obj, key, options, { optional = false, cls = "", onchange } = {}) {
  const opts = options.map((o) => (typeof o === "string" ? { value: o, label: o } : o));
  const el = h("select", null, optional ? h("option", { value: "" }, "(none)") : null,
    opts.map((o) => h("option", { value: o.value, selected: obj[key] === o.value }, o.label)));
  if (optional && obj[key] == null) el.value = "";
  el.addEventListener("change", () => {
    if (optional && el.value === "") delete obj[key]; else obj[key] = el.value;
    touch();
    onchange?.(el.value);
  });
  return wrap(label, el, cls);
}

// Array of strings <-> one item per line (or comma separated).
export function lines(label, obj, key, { sep = "\n", cls = "full", optional = true } = {}) {
  const el = h("textarea", { rows: 3 });
  el.value = (obj[key] || []).join(sep);
  el.addEventListener("input", () => {
    const v = el.value.split(sep === "\n" ? /\n/ : /\s*,\s*/).map((x) => x.trim()).filter(Boolean);
    if (!v.length && optional) delete obj[key]; else obj[key] = v;
    touch();
  });
  return wrap(label, el, cls);
}

export function checkSet(label, obj, key, options, { cls = "full" } = {}) {
  const cur = new Set(obj[key] || []);
  return h("fieldset", { class: "f " + cls, style: "border:0;padding:0;margin:0" },
    h("legend", { class: "lab" }, label),
    h("div", { style: "display:flex;flex-wrap:wrap;gap:4px 14px" }, options.map((o) => {
      const el = h("input", { type: "checkbox", checked: cur.has(o.value) });
      el.addEventListener("change", () => {
        el.checked ? cur.add(o.value) : cur.delete(o.value);
        const v = options.map((x) => x.value).filter((x) => cur.has(x));
        if (v.length) obj[key] = v; else delete obj[key];
        touch();
      });
      return h("label", { class: "check" }, el, h("span", null, o.label));
    })));
}

export function mark(m) { return h("span", { class: "mark" + (m === "UNCLASSIFIED" ? " u" : ""), title: "Marking (fictional data)" }, m === "UNCLASSIFIED" ? "U" : m); }

export function listPane(items, current, onPick, render) {
  return h("div", { class: "list", role: "listbox" }, items.map((it, i) =>
    h("button", { class: "row", "aria-current": String(i === current), onclick: () => onPick(i) }, render(it))));
}

export function uniqueId(prefix, taken) {
  let n = 1;
  while (taken.has(`${prefix}${n}`)) n++;
  return `${prefix}${n}`;
}

export function slug(s) { return String(s).toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, ""); }
