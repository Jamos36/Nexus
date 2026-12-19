// Small SVG charts for the run and behavior screens. Each chart is a plain function of its data; text goes through textContent.
const NS = "http://www.w3.org/2000/svg";

function svg(tag, attrs, ...kids) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v != null && v !== false) el.setAttribute(k, v);
  for (const kid of kids.flat()) if (kid != null) el.append(typeof kid === "string" ? document.createTextNode(kid) : kid);
  return el;
}

export const KIND_COLOR = {
  logon: "#6b7a93", email: "#3fc1ff", chat: "#3ddc97", search: "#ffb454", browse: "#c792ea", file: "#82aaff", print: "#f78c6c", draft: "#ffd866",
  meeting: "#89ddff", task: "#8fa0ba", access: "#ff9cac", command: "#ff6b6b", stressor: "#ff6b6b", patch: "#ffffff", signal: "#b3a1e6", alert: "#ff6b6b", system: "#4a5a78",
};
export const BAND_COLOR = { calm: "#3ddc97", strained: "#ffb454", high: "#ff8a5c", crisis: "#ff6b6b" };

const W = 520, H = 170, M = { l: 34, r: 8, t: 8, b: 22 };

function frame(title, desc) {
  const root = svg("svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", role: "img", "aria-label": title, class: "chart" }, svg("title", null, title), svg("desc", null, desc || title));
  return root;
}

function axes(root, ymax, ylabels, xticks) {
  const iw = W - M.l - M.r, ih = H - M.t - M.b;
  for (let i = 0; i <= 4; i++) {
    const y = M.t + ih - (ih * i) / 4;
    root.append(svg("line", { x1: M.l, x2: W - M.r, y1: y, y2: y, stroke: "#22304a", "stroke-width": 1 }),
      svg("text", { x: M.l - 4, y: y + 3, "text-anchor": "end", class: "tick" }, ylabels(ymax * i / 4)));
  }
  for (const [frac, label] of xticks) root.append(svg("text", { x: M.l + iw * frac, y: H - 6, "text-anchor": "middle", class: "tick" }, label));
}

const fmt = (v) => (v >= 100 ? Math.round(v) : v >= 10 ? Math.round(v * 10) / 10 : Math.round(v * 100) / 100);

// Stacked columns: data = [{label, parts: {key: n}}], colors by key.
export function stackedBars(title, data, colors, { xticks } = {}) {
  const root = frame(title);
  const iw = W - M.l - M.r, ih = H - M.t - M.b;
  const totals = data.map((d) => Object.values(d.parts).reduce((a, b) => a + b, 0));
  const ymax = Math.max(1, ...totals);
  axes(root, ymax, (v) => String(Math.round(v)), xticks || data.map((d, i) => [(i + 0.5) / data.length, d.label]).filter((_, i, a) => a.length <= 12 || i % Math.ceil(a.length / 12) === 0));
  const bw = iw / Math.max(1, data.length);
  data.forEach((d, i) => {
    let y = M.t + ih;
    for (const [k, n] of Object.entries(d.parts)) {
      if (!n) continue;
      const hh = (n / ymax) * ih;
      y -= hh;
      root.append(svg("rect", { x: M.l + i * bw + 1, y, width: Math.max(1, bw - 2), height: hh, fill: colors[k] || "#8fa0ba", "data-key": k, "data-n": n }, svg("title", null, `${d.label} ${k}: ${n}`)));
    }
  });
  return root;
}

// Lines: series = [{name, color, points: [[x, y]]}], x and y in data units.
export function lines(title, series, { xmin, xmax, ymax = 100, xticks = [], yfmt = fmt, markers = [], dots = true } = {}) {
  const root = frame(title);
  const iw = W - M.l - M.r, ih = H - M.t - M.b;
  axes(root, ymax, (v) => String(yfmt(v)), xticks.map(([x, l]) => [(x - xmin) / (xmax - xmin || 1), l]));
  const px = (x) => M.l + ((x - xmin) / (xmax - xmin || 1)) * iw, py = (y) => M.t + ih - (Math.min(y, ymax) / ymax) * ih;
  for (const s of series) {
    if (!s.points.length) continue;
    // step line: a level holds until the next change
    let d = "";
    s.points.forEach(([x, y], i) => { d += (i ? `H${px(x).toFixed(1)}V${py(y).toFixed(1)}` : `M${px(x).toFixed(1)} ${py(y).toFixed(1)}`); });
    d += `H${px(xmax).toFixed(1)}`;
    root.append(svg("path", { d, fill: "none", stroke: s.color, "stroke-width": 1.6, "data-series": s.name }, svg("title", null, s.name)));
    if (dots) for (const [x, y] of s.points) root.append(svg("circle", { cx: px(x), cy: py(y), r: 2.2, fill: s.color }));
  }
  for (const m of markers) root.append(svg("line", { x1: px(m.x), x2: px(m.x), y1: M.t, y2: M.t + ih, stroke: m.color || "#ff6b6b", "stroke-dasharray": "3 3", "stroke-width": 1 }, svg("title", null, m.label || "")));
  return root;
}

// A row of bars with their values, for counts by day.
export function bars(title, data, { color = "#3fc1ff" } = {}) {
  return stackedBars(title, data.map((d) => ({ label: d.label, parts: { v: d.value } })), { v: color });
}

export function legend(items) {
  const el = document.createElement("div");
  el.className = "legend";
  for (const [label, color] of items) {
    const s = document.createElement("span");
    const i = document.createElement("i");
    i.style.background = color;
    s.append(i, label);
    el.append(s);
  }
  return el;
}

export function spark(values, { color = "#3fc1ff", max = 100, w = 90, h = 22 } = {}) {
  const root = svg("svg", { viewBox: `0 0 ${w} ${h}`, width: w, height: h, class: "spark", role: "img", "aria-label": `trend of ${values.length} values` });
  if (values.length > 1) {
    const pts = values.map((v, i) => `${((i / (values.length - 1)) * (w - 2) + 1).toFixed(1)},${(h - 2 - (Math.min(v, max) / max) * (h - 4)).toFixed(1)}`);
    root.append(svg("polyline", { points: pts.join(" "), fill: "none", stroke: color, "stroke-width": 1.5 }));
  }
  return root;
}
