// Shared editor state: the scenario being edited, what the server last saved, and the validation result.
export const S = {
  sc: null, hash: null, saved: null, problems: [], dirty: false, lib: null, tools: {}, enums: null, stressors: null,
  view: "workplace", sel: {}, listeners: new Set(), status: "",
  banner: null, go: null, // banner: the marking a run was frozen under, shown instead of the editable scenario's own while a run is open
};

const JSON_HDR = { "Content-Type": "application/json" };
let timer = null;
let seq = 0;

export async function api(path, opts) {
  const r = await fetch(path, opts);
  const body = await r.json();
  if (!r.ok) { const e = new Error(body.error || r.statusText); e.status = r.status; e.body = body; throw e; }
  return body;
}

export function onChange(fn) { S.listeners.add(fn); }
const emit = () => S.listeners.forEach((fn) => fn());

// Called after every edit. Validation is debounced and answered by the same code the file is saved through.
export function touch() {
  S.dirty = JSON.stringify(S.sc) !== S.saved;
  emit();
  clearTimeout(timer);
  timer = setTimeout(validate, 250);
}

export async function validate() {
  const mine = ++seq;
  const r = await api("/api/validate", { method: "POST", headers: JSON_HDR, body: JSON.stringify({ scenario: S.sc }) });
  if (mine !== seq) return;
  S.problems = r.problems;
  emit();
}

export async function load() {
  const [cur, lib, tools, enums, stressors] = await Promise.all([
    api("/api/scenario"), api("/ttp_library.json"), api("/api/tools"), api("/api/enums"), api("/stressors.json")]);
  Object.assign(S, { sc: cur.scenario, hash: cur.hash, saved: JSON.stringify(cur.scenario), lib, tools, enums, stressors, dirty: false });
  await validate();
}

// Screens create empty containers (persona.big_five, personal, run.npc, environment.monitoring) so inputs have somewhere to write; none of them belongs in the file.
export function prune(node, key) {
  if (Array.isArray(node)) node.forEach((x) => prune(x));
  else if (node && typeof node === "object") {
    for (const k of Object.keys(node)) {
      prune(node[k], k);
      if (k !== "args" && node[k] && typeof node[k] === "object" && !Array.isArray(node[k]) && Object.keys(node[k]).length === 0) delete node[k];
    }
  }
}

export async function save() {
  // Prune a copy: screens keep writing into the containers they created, so the live scenario must keep them.
  const out = JSON.parse(JSON.stringify(S.sc));
  prune(out);
  try {
    const r = await api("/api/scenario", { method: "PUT", headers: JSON_HDR, body: JSON.stringify({ scenario: out, base_hash: S.hash }) });
    S.hash = r.hash; S.saved = JSON.stringify(S.sc); S.dirty = false; S.status = `Saved version ${r.version} (${r.hash})`;
    await validate();
    return null;
  } catch (e) {
    if (e.body?.problems) S.problems = e.body.problems;
    emit();
    return e.message;
  }
}

export function bumpVersion() {
  const m = /^(\d+)\.(\d+)\.(\d+)(.*)$/.exec(S.sc.version);
  S.sc.version = m ? `${m[1]}.${m[2]}.${Number(m[3]) + 1}${m[4]}` : S.sc.version + ".1";
  touch();
}

export const aiCount = () => S.sc.employees.filter((e) => e.kind === "ai").length;
