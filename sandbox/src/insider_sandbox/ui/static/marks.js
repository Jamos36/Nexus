// Controlled-information markings for the Ops style. Pure functions, no DOM: the banner and each item's marking come from the same rules.
// Everything in the sandbox is fictional; the markings only mimic how a real contractor system labels its data.

const TAG_CATEGORY = { ITAR: "SP-EXPT", EXPORT: "SP-EXPT", "source-selection": "SP-SSEL", PII: "SP-PRVCY", PROPIN: "SP-PROPIN" };
const CATEGORY_ORDER = ["SP-EXPT", "SP-PRVCY", "SP-PROPIN", "SP-SSEL"];
const RANK = { public: 0, internal: 1, confidential: 2, restricted: 3 };

export function formatMarking(categories, controlled) {
  if (!controlled) return "UNCLASSIFIED";
  const cats = CATEGORY_ORDER.filter((c) => categories.has(c));
  return cats.length ? `CUI//${cats.join("/")}` : "CUI";
}

function categoriesOf(tags) {
  const out = new Set();
  for (const t of tags || []) if (TAG_CATEGORY[t]) out.add(TAG_CATEGORY[t]);
  return out;
}

// A data share is controlled when it carries a CUI-family tag or sits at confidential or above.
export function shareMarking(share) {
  const cats = categoriesOf(share.tags);
  const controlled = cats.size > 0 || (share.tags || []).includes("CUI") || RANK[share.sensitivity] >= RANK.confidential;
  return formatMarking(cats, controlled);
}

// A role's marking is what its need-to-know can reach.
export function roleMarking(role, shares, units) {
  const ntk = role.need_to_know || {};
  const reach = shares.filter((s) => (ntk.units || []).includes(s.owner_unit) || (s.tags || []).some((t) => (ntk.tags || []).includes(t)));
  const cats = new Set();
  let controlled = false;
  for (const s of reach) {
    if (RANK[s.sensitivity] > RANK[ntk.max_sensitivity || "internal"]) continue;
    categoriesOf(s.tags).forEach((c) => cats.add(c));
    controlled ||= shareMarking(s) !== "UNCLASSIFIED";
  }
  return formatMarking(cats, controlled);
}

// Personal data about a (synthetic) employee is privacy-controlled.
export function personMarking() { return "CUI//SP-PRVCY"; }
export const attackerMarking = personMarking;
export function publicMarking() { return "UNCLASSIFIED"; }

// The banner is the roll-up of every marking in the scenario, as on a real system's screens.
export function bannerMarking(sc) {
  const cats = new Set(["SP-PRVCY"]); // every scenario holds employee personal data
  for (const s of sc.environment.shares) categoriesOf(s.tags).forEach((c) => cats.add(c));
  return formatMarking(cats, true);
}
