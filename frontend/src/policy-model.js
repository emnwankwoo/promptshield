// Guard policy schema, validation, and change review — no DOM, so it is unit-tested
// with `node --test` (frontend/tests). Mirrors backend/app/guards/policy.py; the
// server stays the source of truth and re-validates everything (422).

export const PII_ENTITIES = [
  { id: "EMAIL_ADDRESS", label: "Email address", group: "pattern" },
  { id: "PHONE_NUMBER", label: "Phone number", group: "pattern" },
  { id: "CREDIT_CARD", label: "Credit card", group: "pattern" },
  { id: "US_SSN", label: "US Social Security no.", group: "pattern" },
  { id: "US_ITIN", label: "US ITIN", group: "pattern" },
  { id: "US_PASSPORT", label: "US passport", group: "pattern" },
  { id: "US_BANK_NUMBER", label: "US bank account", group: "pattern" },
  { id: "IBAN_CODE", label: "IBAN", group: "pattern" },
  { id: "IP_ADDRESS", label: "IP address", group: "pattern" },
  { id: "MAC_ADDRESS", label: "MAC address", group: "pattern" },
  { id: "CRYPTO", label: "Crypto wallet", group: "pattern" },
  { id: "SECRET", label: "API keys and secrets", group: "pattern" },
  { id: "PERSON", label: "Person name", group: "ner" },
  { id: "LOCATION", label: "Place", group: "ner" },
];

export const LIMITS = {
  block_threshold: { min: 0.3, max: 0.99, step: 0.01 },
  flag_threshold: { min: 0.1, max: 0.95, step: 0.01 },
  pii_score_threshold: { min: 0.2, max: 0.95, step: 0.01 },
  domains: 50,
};

export const MODES = [
  { value: "block", label: "Block" },
  { value: "log_only", label: "Log only" },
];

export const PII_MODES = [
  { value: "redact", label: "Redact" },
  { value: "block", label: "Block" },
  { value: "log_only", label: "Log only" },
  { value: "off", label: "Off" },
];

// Higher = stricter. Moving to a lower rank weakens protection.
const PII_MODE_RANK = { block: 3, redact: 2, log_only: 1, off: 0 };

export const FIELD_LABELS = {
  mode: "Injection mode",
  block_threshold: "Block threshold",
  flag_threshold: "Flag threshold",
  use_classifier: "ML classifier",
  scan_assistant_messages: "Scan assistant turns",
  expose_findings: "Expose findings to callers",
  pii_mode: "PII mode",
  pii_entities: "PII entity types",
  pii_score_threshold: "PII confidence threshold",
  redact_output_pii: "Mask PII in model output",
  restore_pii_in_output: "Restore user's own values",
  sanitize_output: "Output sanitization",
  image_domain_allowlist: "Image domain allowlist",
  link_domain_allowlist: "Link domain allowlist",
};

export const FIELD_ORDER = Object.keys(FIELD_LABELS);

// Same rule as the server's _DOMAIN regex: bare ASCII/punycode domain, 2+ labels.
const DOMAIN_RE =
  /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

export function normalizeDomain(raw) {
  return String(raw).trim().toLowerCase().replace(/\.$/, "");
}

export function domainError(raw, existing = []) {
  const d = normalizeDomain(raw);
  if (!d) return "Enter a domain.";
  if (/^[a-z]+:\/\//.test(d) || d.includes("/")) return "Use a bare domain, without https:// or a path.";
  if (d.includes("*")) return "Wildcards aren't needed; subdomains are already included.";
  if (!DOMAIN_RE.test(d)) return "That isn't a valid domain name.";
  if (existing.includes(d)) return "Already on the list.";
  if (existing.length >= LIMITS.domains) return `The list is limited to ${LIMITS.domains} domains.`;
  return null;
}

export function clonePolicy(p) {
  return JSON.parse(JSON.stringify(p));
}

function round2(n) {
  return Math.round(n * 100) / 100;
}

/** Field-level validation. Returns { field: message }. */
export function validate(p) {
  const errors = {};
  for (const key of ["block_threshold", "flag_threshold", "pii_score_threshold"]) {
    const { min, max } = LIMITS[key];
    const v = p[key];
    if (typeof v !== "number" || Number.isNaN(v)) errors[key] = "Enter a number.";
    else if (v < min || v > max) errors[key] = `Must be between ${min} and ${max}.`;
  }
  if (!errors.flag_threshold && !errors.block_threshold && p.flag_threshold >= p.block_threshold) {
    errors.flag_threshold = "Flag threshold must be lower than the block threshold.";
  }
  if (!Array.isArray(p.pii_entities) || p.pii_entities.length === 0) {
    errors.pii_entities = "Select at least one entity type.";
  }
  return errors;
}

function sameValue(a, b) {
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && [...a].sort().join("\n") === [...b].sort().join("\n");
  }
  if (typeof a === "number" && typeof b === "number") return round2(a) === round2(b);
  return a === b;
}

/** Why a single field change reduces protection, or null if it doesn't. */
export function weakeningReason(field, before, after) {
  switch (field) {
    case "mode":
      return before === "block" && after === "log_only" ? "Attacks are logged but no longer blocked." : null;
    case "block_threshold":
      return after > before ? "Higher threshold: fewer requests get blocked." : null;
    case "flag_threshold":
      return after > before ? "Higher threshold: fewer requests get flagged." : null;
    case "pii_score_threshold":
      return after > before ? "Higher threshold: less PII gets detected." : null;
    case "pii_mode":
      return PII_MODE_RANK[after] < PII_MODE_RANK[before]
        ? after === "off"
          ? "PII is sent to the model provider unredacted."
          : "Less strict PII handling."
        : null;
    case "pii_entities": {
      const removed = before.filter((e) => !after.includes(e));
      return removed.length ? `Stops detecting: ${removed.join(", ")}.` : null;
    }
    case "use_classifier":
      return before && !after ? "Only pattern rules will run." : null;
    case "scan_assistant_messages":
      return before && !after ? "Forged assistant turns won't be scanned." : null;
    case "expose_findings":
      return !before && after ? "Callers learn which rules fired, which helps attackers." : null;
    case "redact_output_pii":
      return before && !after ? "PII the model produces reaches the caller." : null;
    case "restore_pii_in_output":
      return !before && after ? "Original values reappear in answers." : null;
    case "sanitize_output":
      return before && !after ? "HTML, scripts and tracking images pass through." : null;
    case "image_domain_allowlist":
    case "link_domain_allowlist": {
      const added = after.filter((d) => !before.includes(d));
      return added.length ? `Content can now load from: ${added.join(", ")}.` : null;
    }
    default:
      return null;
  }
}

/** Ordered list of changed fields with a weakening flag. */
export function diffPolicy(before, after) {
  const changes = [];
  for (const field of FIELD_ORDER) {
    if (sameValue(before[field], after[field])) continue;
    const reason = weakeningReason(field, before[field], after[field]);
    changes.push({ field, label: FIELD_LABELS[field], before: before[field], after: after[field], weakens: Boolean(reason), reason });
  }
  return changes;
}

/** Human-readable value for the review table. */
export function formatValue(field, v) {
  if (typeof v === "boolean") return v ? "On" : "Off";
  if (typeof v === "number") return v.toFixed(2);
  if (field === "mode") return MODES.find((m) => m.value === v)?.label ?? v;
  if (field === "pii_mode") return PII_MODES.find((m) => m.value === v)?.label ?? v;
  if (Array.isArray(v)) return v.length ? v.join(", ") : "None";
  return String(v);
}

/** Map a FastAPI 422 body to { field: message }; "_form" for model-level errors. */
export function mapServerErrors(body) {
  const out = {};
  const detail = Array.isArray(body?.detail) ? body.detail : [];
  for (const err of detail) {
    const loc = Array.isArray(err.loc) ? err.loc.filter((x) => x !== "body") : [];
    const field = typeof loc[0] === "string" && FIELD_LABELS[loc[0]] ? loc[0] : "_form";
    const msg = String(err.msg || "Invalid value.").replace(/^Value error, /, "");
    const target = field === "_form" && /flag_threshold/.test(msg) ? "flag_threshold" : field;
    out[target] = out[target] ? `${out[target]} ${msg}` : msg;
  }
  if (!detail.length && typeof body?.detail === "string") out._form = body.detail;
  return out;
}

/** Short summary used for each section's status pill. */
export function sectionStatus(p) {
  return {
    injection: p.mode === "block" ? { tone: "ok", text: "Enforcing" } : { tone: "warn", text: "Log only" },
    pii:
      p.pii_mode === "off"
        ? { tone: "danger", text: "Off" }
        : p.pii_mode === "log_only"
          ? { tone: "warn", text: "Log only" }
          : { tone: "ok", text: p.pii_mode === "block" ? "Blocking" : "Redacting" },
    output: p.sanitize_output ? { tone: "ok", text: "Sanitizing" } : { tone: "danger", text: "Off" },
  };
}
