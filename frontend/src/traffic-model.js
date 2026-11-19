// Pure helpers for the traffic view: labels, number formatting, chart scales.
// No DOM access here, so these run under `node --test`.

export const STATUSES = ["blocked", "flagged", "allowed"];

export const STATUS_LABELS = { blocked: "Blocked", flagged: "Flagged", allowed: "Allowed" };
export const STATUS_TONES = { blocked: "danger", flagged: "warn", allowed: "ok" };

export const REASON_LABELS = {
  injection: "Prompt injection",
  pii: "PII in prompt",
  output_leak: "System prompt leak",
};

export const WINDOWS = [
  { value: "24h", label: "24 hours" },
  { value: "7d", label: "7 days" },
];

const CATEGORY_LABELS = {
  instruction_override: "Instruction override",
  jailbreak_persona: "Jailbreak persona",
  prompt_extraction: "Prompt extraction",
  delimiter_injection: "Delimiter injection",
  data_exfiltration: "Data exfiltration",
  privilege_claim: "Privilege claim",
  encoding_evasion: "Encoding evasion",
  multilingual_override: "Multilingual override",
};

const ENTITY_LABELS = {
  EMAIL_ADDRESS: "Email",
  PHONE_NUMBER: "Phone",
  CREDIT_CARD: "Card number",
  US_SSN: "US SSN",
  US_ITIN: "US ITIN",
  US_PASSPORT: "Passport",
  US_BANK_NUMBER: "Bank account",
  IBAN_CODE: "IBAN",
  IP_ADDRESS: "IP address",
  MAC_ADDRESS: "MAC address",
  CRYPTO: "Crypto wallet",
  SECRET: "Secret / API key",
  PERSON: "Person name",
  LOCATION: "Place",
};

/** "prompt_extraction" -> "Prompt extraction"; unknown keys get title-cased. */
export function categoryLabel(key) {
  return CATEGORY_LABELS[key] || titleCase(key);
}

export function entityLabel(key) {
  return ENTITY_LABELS[key] || titleCase(key);
}

function titleCase(key) {
  const s = String(key ?? "").replace(/[_-]+/g, " ").trim().toLowerCase();
  return s ? s[0].toUpperCase() + s.slice(1) : "Unknown";
}

const nf = new Intl.NumberFormat("en-US");

export function formatCount(n) {
  return nf.format(Number.isFinite(n) ? n : 0);
}

/** Share of total as a short percent: 0 -> "0%", 0.004 -> "<1%", 0.1234 -> "12%". */
export function formatPercent(part, total) {
  if (!total || !part) return "0%";
  const p = (part / total) * 100;
  if (p < 1) return "<1%";
  return `${Math.round(p)}%`;
}

/** Guard latency in ms. Sub-ms values keep one decimal so they don't round to 0. */
export function formatLatency(ms) {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return "—";
  if (ms < 10) return `${ms.toFixed(1)} ms`;
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

export function formatScore(score) {
  return Number.isFinite(score) ? score.toFixed(2) : "—";
}

/** First block of a UUID-ish request id, for compact table cells. */
export function shortId(id) {
  const s = String(id ?? "");
  return s.length > 8 ? s.slice(0, 8) : s;
}

/** Clock time for the feed, in the viewer's zone. Includes the day when not today. */
export function formatTime(iso, now = new Date()) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  const time = d.toLocaleTimeString("en-US", { hour: "numeric", minute: "2-digit" });
  if (sameDay(d, now)) return time;
  const day = d.toLocaleDateString("en-US", { month: "short", day: "numeric" });
  return `${day}, ${time}`;
}

/** "just now", "42 s ago", "3 min ago". */
export function formatAgo(date, now = new Date()) {
  const s = Math.max(0, Math.round((now - date) / 1000));
  if (s < 5) return "just now";
  if (s < 60) return `${s} s ago`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  return `${Math.round(m / 60)} h ago`;
}

function sameDay(a, b) {
  return a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();
}

/**
 * Axis label for a time bucket. 24h buckets show the hour ("3 PM"),
 * 7d buckets show the day at midnight and the hour otherwise.
 */
export function bucketLabel(iso, bucketSeconds) {
  const d = new Date(iso);
  if (bucketSeconds >= 3600 * 6) {
    if (d.getHours() < 6) return d.toLocaleDateString("en-US", { weekday: "short", day: "numeric" });
    return d.toLocaleTimeString("en-US", { hour: "numeric" });
  }
  return d.toLocaleTimeString("en-US", { hour: "numeric" });
}

/** Full label for tooltips and the sr-only table: "Nov 18, 3 PM – 4 PM". */
export function bucketRange(iso, bucketSeconds) {
  const a = new Date(iso);
  const b = new Date(a.getTime() + bucketSeconds * 1000);
  const day = a.toLocaleDateString("en-US", { month: "short", day: "numeric" });
  const t = (d) => d.toLocaleTimeString("en-US", { hour: "numeric" });
  return `${day}, ${t(a)} – ${t(b)}`;
}

/**
 * A "nice" axis max and tick step for counts: 0 -> 4 (so an empty chart still
 * draws gridlines), 7 -> 8, 37 -> 40, 130 -> 150.
 */
export function niceScale(max, ticks = 4) {
  if (!Number.isFinite(max) || max <= 0) return { max: ticks, step: 1 };
  const raw = max / ticks;
  const mag = 10 ** Math.floor(Math.log10(raw));
  const norm = raw / mag;
  const nice = norm <= 1 ? 1 : norm <= 2 ? 2 : norm <= 2.5 ? 2.5 : norm <= 5 ? 5 : 10;
  let step = nice * mag;
  if (step < 1) step = 1; // counts are integers
  return { max: Math.ceil(max / step) * step, step };
}

/** Stack totals per bucket, plus the largest one (for the y-scale). */
export function bucketTotals(buckets) {
  const totals = (buckets || []).map((b) => (b.allowed || 0) + (b.flagged || 0) + (b.blocked || 0));
  return { totals, max: totals.length ? Math.max(...totals) : 0 };
}

/** Which tick labels to draw on an x-axis of n bars, so labels don't collide. */
export function labelEvery(n, widthPx, minGapPx = 44) {
  if (n <= 0) return 1;
  const per = widthPx / n;
  return Math.max(1, Math.ceil(minGapPx / per));
}

/** Short signal tags for a feed row, most important first. */
export function signalTags(item) {
  const tags = [];
  for (const c of item.categories || []) tags.push({ text: categoryLabel(c), tone: "danger" });
  for (const [e, n] of Object.entries(item.pii_entities || {})) {
    tags.push({ text: n > 1 ? `${entityLabel(e)} ×${n}` : entityLabel(e), tone: "warn" });
  }
  if (item.reason === "output_leak") tags.push({ text: "Canary leak", tone: "danger" });
  const sanitized = Object.keys(item.sanitized || {}).length;
  if (sanitized) tags.push({ text: "Output sanitized", tone: "info" });
  if (item.would_block && item.status !== "blocked") tags.push({ text: "Would block", tone: "warn" });
  return tags;
}

/** One-line reason for the status pill tooltip and detail dialog. */
export function statusExplain(item) {
  if (item.status === "blocked") return REASON_LABELS[item.reason] || "Blocked by a guard";
  if (item.status === "flagged") {
    return item.would_block ? "Over the block threshold, but the policy is in log-only mode" : "Over the flag threshold";
  }
  return "Passed every guard";
}
