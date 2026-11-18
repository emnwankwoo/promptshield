// Run with: cd frontend && node --test tests/*.test.js
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  diffPolicy,
  domainError,
  mapServerErrors,
  validate,
  weakeningReason,
} from "../src/policy-model.js";

const BASE = {
  mode: "block",
  block_threshold: 0.7,
  flag_threshold: 0.4,
  use_classifier: true,
  scan_assistant_messages: true,
  expose_findings: false,
  pii_mode: "redact",
  pii_entities: ["EMAIL_ADDRESS", "PERSON"],
  pii_score_threshold: 0.4,
  redact_output_pii: true,
  restore_pii_in_output: true,
  sanitize_output: true,
  image_domain_allowlist: [],
  link_domain_allowlist: ["docs.acme.com"],
};

const edit = (patch) => ({ ...structuredClone(BASE), ...patch });

test("no changes means an empty diff", () => {
  assert.deepEqual(diffPolicy(BASE, structuredClone(BASE)), []);
});

test("float noise and list order are not changes", () => {
  assert.deepEqual(diffPolicy(BASE, edit({ block_threshold: 0.7000001, pii_entities: ["PERSON", "EMAIL_ADDRESS"] })), []);
});

test("weakening changes are flagged", () => {
  const cases = [
    { mode: "log_only" },
    { block_threshold: 0.9 },
    { flag_threshold: 0.5 },
    { pii_mode: "off" },
    { pii_mode: "log_only" },
    { pii_entities: ["EMAIL_ADDRESS"] },
    { pii_score_threshold: 0.6 },
    { use_classifier: false },
    { scan_assistant_messages: false },
    { expose_findings: true },
    { redact_output_pii: false },
    { sanitize_output: false },
    { image_domain_allowlist: ["cdn.example.com"] },
    { link_domain_allowlist: ["docs.acme.com", "evil.example"] },
  ];
  for (const patch of cases) {
    const [change] = diffPolicy(BASE, edit(patch));
    assert.ok(change?.weakens, `expected weakening for ${JSON.stringify(patch)}`);
  }
});

test("strengthening changes are not flagged", () => {
  const cases = [
    { block_threshold: 0.6 },
    { pii_mode: "block" },
    { pii_entities: ["EMAIL_ADDRESS", "PERSON", "LOCATION"] },
    { link_domain_allowlist: [] },
    { expose_findings: false },
  ];
  for (const patch of cases) {
    for (const change of diffPolicy(BASE, edit(patch))) {
      assert.equal(change.weakens, false, `unexpected weakening for ${JSON.stringify(patch)}`);
    }
  }
});

test("restoring PII from off to on is flagged", () => {
  assert.ok(weakeningReason("restore_pii_in_output", false, true));
});

test("validation mirrors the server", () => {
  assert.deepEqual(validate(BASE), {});
  assert.match(validate(edit({ flag_threshold: 0.7 })).flag_threshold, /lower/);
  assert.match(validate(edit({ block_threshold: 1.2 })).block_threshold, /between/);
  assert.ok(validate(edit({ pii_entities: [] })).pii_entities);
});

test("domain rules match the server regex", () => {
  assert.equal(domainError("Img.Example.com."), null);
  assert.match(domainError("https://example.com"), /bare domain/);
  assert.match(domainError("example.com/path"), /bare domain/);
  assert.match(domainError("*.example.com"), /Wildcards/);
  assert.match(domainError("localhost"), /valid/);
  assert.match(domainError("example.com", ["example.com"]), /Already/);
  assert.equal(domainError("xn--bcher-kva.example"), null);
});

test("422 errors map to fields", () => {
  const body = {
    detail: [
      { loc: ["body", "image_domain_allowlist", 0], msg: "Value error, not a bare domain name" },
      { loc: ["body"], msg: "Value error, flag_threshold must be lower than block_threshold" },
      { loc: ["body", "unknown"], msg: "Extra inputs are not permitted" },
    ],
  };
  const out = mapServerErrors(body);
  assert.equal(out.image_domain_allowlist, "not a bare domain name");
  assert.match(out.flag_threshold, /lower/);
  assert.match(out._form, /Extra inputs/);
});
