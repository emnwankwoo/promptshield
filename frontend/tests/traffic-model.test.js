import assert from "node:assert/strict";
import { test } from "node:test";
import {
  bucketTotals,
  categoryLabel,
  entityLabel,
  formatAgo,
  formatLatency,
  formatPercent,
  labelEvery,
  niceScale,
  shortId,
  signalTags,
  statusExplain,
} from "../src/traffic-model.js";

test("niceScale picks round axis maxima and never a zero-height axis", () => {
  assert.deepEqual(niceScale(0), { max: 4, step: 1 });
  assert.deepEqual(niceScale(7), { max: 8, step: 2 });
  assert.deepEqual(niceScale(37), { max: 40, step: 10 });
  assert.deepEqual(niceScale(130), { max: 150, step: 50 });
  assert.equal(niceScale(3).step, 1); // integers only
  assert.deepEqual(niceScale(Number.NaN), { max: 4, step: 1 });
});

test("bucketTotals stacks the three statuses", () => {
  const { totals, max } = bucketTotals([
    { allowed: 3, flagged: 1, blocked: 2 },
    { allowed: 0, flagged: 0, blocked: 0 },
  ]);
  assert.deepEqual(totals, [6, 0]);
  assert.equal(max, 6);
  assert.equal(bucketTotals([]).max, 0);
});

test("labelEvery thins x labels on narrow charts", () => {
  assert.equal(labelEvery(24, 960), 2);
  assert.equal(labelEvery(24, 320), 4);
  assert.equal(labelEvery(4, 960), 1);
  assert.equal(labelEvery(0, 300), 1);
});

test("percent and latency formatting", () => {
  assert.equal(formatPercent(0, 10), "0%");
  assert.equal(formatPercent(1, 0), "0%");
  assert.equal(formatPercent(1, 400), "<1%");
  assert.equal(formatPercent(37, 300), "12%");
  assert.equal(formatLatency(0.42), "0.4 ms");
  assert.equal(formatLatency(42.4), "42 ms");
  assert.equal(formatLatency(1530), "1.53 s");
  assert.equal(formatLatency(null), "—");
});

test("labels fall back gracefully for unknown keys", () => {
  assert.equal(categoryLabel("prompt_extraction"), "Prompt extraction");
  assert.equal(categoryLabel("new_rule_family"), "New rule family");
  assert.equal(entityLabel("US_SSN"), "US SSN");
  assert.equal(entityLabel(undefined), "Unknown");
});

test("shortId and formatAgo", () => {
  assert.equal(shortId("3f2a9c1e-0000-4000-8000-000000000000"), "3f2a9c1e");
  assert.equal(shortId(null), "");
  const now = new Date("2026-11-18T12:00:00Z");
  assert.equal(formatAgo(new Date("2026-11-18T11:59:58Z"), now), "just now");
  assert.equal(formatAgo(new Date("2026-11-18T11:59:18Z"), now), "42 s ago");
  assert.equal(formatAgo(new Date("2026-11-18T11:57:00Z"), now), "3 min ago");
});

test("signal tags explain why a row matters", () => {
  const tags = signalTags({
    status: "flagged",
    would_block: true,
    categories: ["instruction_override"],
    pii_entities: { EMAIL_ADDRESS: 2 },
    sanitized: { images_removed: 1 },
  });
  assert.deepEqual(
    tags.map((t) => t.text),
    ["Instruction override", "Email ×2", "Output sanitized", "Would block"],
  );
  assert.deepEqual(signalTags({ status: "allowed" }), []);
  assert.equal(signalTags({ status: "blocked", reason: "output_leak" })[0].text, "Canary leak");
});

test("statusExplain covers each status", () => {
  assert.equal(statusExplain({ status: "blocked", reason: "pii" }), "PII in prompt");
  assert.match(statusExplain({ status: "flagged", would_block: true }), /log-only/);
  assert.equal(statusExplain({ status: "allowed" }), "Passed every guard");
});
