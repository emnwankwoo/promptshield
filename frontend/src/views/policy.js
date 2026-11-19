import { apiFetch } from "../api.js";
import { clear, h, icon, uid } from "../dom.js";
import {
  LIMITS,
  MODES,
  PII_ENTITIES,
  PII_MODES,
  clonePolicy,
  diffPolicy,
  domainError,
  formatValue,
  mapServerErrors,
  normalizeDomain,
  sectionStatus,
  validate,
} from "../policy-model.js";
import { toast } from "../toast.js";

/**
 * Guard policy view.
 *  - admin   (policy:write): edit, review diff, save with If-Match.
 *  - analyst (policy:read):  same view, read-only.
 *  - others: a no-access state (the API would return 403 anyway).
 */
export function renderPolicy(container, me) {
  const canRead = me.permissions.includes("policy:read");
  const canWrite = me.permissions.includes("policy:write");
  if (!canRead) return renderNoAccess(container, me);

  const state = { server: null, etag: null, draft: null, errors: {}, loaded: false };
  const view = h("div", { class: "policy" });
  container.replaceChildren(view);

  async function load() {
    renderSkeleton(view);
    let result;
    try {
      result = await apiFetch("/admin/policy");
    } catch (err) {
      return renderLoadError(view, err.message, load);
    }
    const { res, data } = result;
    if (res.status === 401) return; // session-expired handler takes over
    if (res.status === 403) return renderNoAccess(container, me);
    if (!res.ok || !data) return renderLoadError(view, `The API returned ${res.status}.`, load);
    state.server = data;
    state.etag = res.headers.get("ETag");
    state.draft = clonePolicy(data);
    state.errors = {};
    state.loaded = true;
    build();
  }

  // ---------- full build (once per load) ----------
  let refs = {};
  function build() {
    refs = { errorSlots: {}, pills: {}, controls: [] };
    const ro = !canWrite;

    const header = h(
      "header",
      { class: "page-head" },
      h(
        "div",
        {},
        h("h1", {}, "Guard policy"),
        h("p", { class: "muted" }, "Applies to every chat request from your tenant, in the order shown."),
      ),
      h(
        "div",
        { class: "page-head-meta" },
        h("span", { class: "meta-label" }, "Version"),
        (refs.version = h("code", { class: "mono version", title: "ETag of the saved policy" }, shortTag(state.etag))),
        h(
          "button",
          { type: "button", class: "btn btn-ghost btn-sm", onclick: () => confirmDiscard() && load() },
          icon("refresh"),
          h("span", {}, "Reload"),
        ),
      ),
    );

    const banner = ro
      ? h(
          "div",
          { class: "callout callout-info", role: "note" },
          icon("eye"),
          h(
            "p",
            {},
            h("strong", {}, "Read-only. "),
            `Your role (${me.role}) can review the guard policy but not change it. Ask a tenant admin for edits.`,
          ),
        )
      : null;

    refs.formError = h("div", { class: "callout callout-danger", role: "alert", hidden: true });

    const pipeline = h(
      "ol",
      { class: "pipeline", "aria-label": "Guard pipeline order" },
      ["Injection scan", "PII redaction", "Model provider", "Leak check", "Output sanitizer"].map((s, i) =>
        h("li", { class: i === 2 ? "is-provider" : "" }, h("span", { class: "mono step-no" }, String(i + 1)), s),
      ),
    );

    view.replaceChildren(...[
      header,
      pipeline,
      banner,
      refs.formError,
      injectionSection(ro),
      piiSection(ro),
      leakSection(),
      outputSection(ro),
      canWrite ? saveBar() : null,
    ].filter(Boolean));
    update();
  }

  // ---------- sections ----------
  function injectionSection(ro) {
    const d = state.draft;
    return section("injection", "Prompt injection", "Scores every user and assistant turn with pattern rules and an optional classifier.", [
      row("Mode", "Log only records would-be blocks without stopping them. Use it to measure false positives first.", "mode",
        segmented("mode", MODES, ro)),
      thresholdRow(ro),
      row("ML classifier", "Adds a fine-tuned model score on top of the pattern rules.", "use_classifier",
        toggle("use_classifier", ro)),
      row("Scan assistant turns", "Clients can forge \"assistant\" messages, so these are scanned too.", "scan_assistant_messages",
        toggle("scan_assistant_messages", ro)),
      row("Expose findings to callers", "Returns matched rule IDs in API errors. Useful for demos, but it helps attackers tune payloads.", "expose_findings",
        toggle("expose_findings", ro, { risky: true })),
    ], d);
  }

  function piiSection(ro) {
    return section("pii", "PII redaction", "Detected values are swapped for placeholders before the provider sees them.", [
      row("Mode", "Redact replaces values, Block rejects the request, Log only records findings, Off skips detection.", "pii_mode",
        segmented("pii_mode", PII_MODES, ro)),
      entitiesRow(ro),
      sliderRow("pii_score_threshold", "Confidence threshold", "Findings below this score are ignored. Lower catches more but over-redacts.", ro),
      row("Mask PII in model output", "Redacts PII the model produces that the user never sent.", "redact_output_pii",
        toggle("redact_output_pii", ro)),
      row("Restore user's own values", "Puts the user's original values back in place of placeholders in the answer.", "restore_pii_in_output",
        toggle("restore_pii_in_output", ro)),
    ]);
  }

  function leakSection() {
    const pill = h("span", { class: "pill pill-ok" }, "Always on");
    return h(
      "section",
      { class: "card", "aria-labelledby": "sec-leak" },
      h(
        "div",
        { class: "card-head" },
        h("div", {}, h("h2", { id: "sec-leak" }, "Leak check"),
          h("p", { class: "muted" }, "A per-request canary token and system-prompt fragments are checked in every answer.")),
        pill,
      ),
      h(
        "div",
        { class: "row row-static" },
        h("div", { class: "row-text" },
          h("p", { class: "row-label" }, "No off switch"),
          h("p", { class: "row-help" }, "There is no legitimate reason to send a leaked system prompt to a client, so a leak always returns 502.")),
        h("span", { class: "lock-tag" }, icon("lock"), "Enforced by server"),
      ),
    );
  }

  function outputSection(ro) {
    return section("output", "Output sanitization", "Strips HTML, scripts and off-allowlist images and links from model answers.", [
      row("Sanitize output", "Turn off only for API clients that never render answers as markdown or HTML.", "sanitize_output",
        toggle("sanitize_output", ro, { risky: true, riskOn: false })),
      domainRow("image_domain_allowlist", "Image domains", "Markdown images may load only from these domains (subdomains included). Empty blocks all external images, which stops image-based exfiltration.", ro),
      domainRow("link_domain_allowlist", "Link domains", "Links to other domains are shown as plain text instead of clickable links.", ro),
    ]);
  }

  function section(key, title, desc, rows) {
    const id = `sec-${key}`;
    refs.pills[key] = h("span", { class: "pill" });
    return h(
      "section",
      { class: "card", "aria-labelledby": id },
      h("div", { class: "card-head" },
        h("div", {}, h("h2", { id }, title), h("p", { class: "muted" }, desc)),
        refs.pills[key]),
      rows,
    );
  }

  function row(label, help, field, control, { labelFor } = {}) {
    const labelId = uid("lbl");
    const helpId = uid("help");
    const err = errorSlot(field);
    if (control.dataset) {
      control.setAttribute("aria-labelledby", labelId);
      control.setAttribute("aria-describedby", `${helpId} ${err.id}`);
    }
    return h(
      "div",
      { class: "row", dataset: { field } },
      h("div", { class: "row-text" },
        labelFor ? h("label", { class: "row-label", id: labelId, for: labelFor }, label) : h("p", { class: "row-label", id: labelId }, label),
        h("p", { class: "row-help", id: helpId }, help),
        err),
      h("div", { class: "row-control" }, control),
    );
  }

  function errorSlot(field) {
    const el = h("p", { class: "field-error", id: uid("err"), hidden: true });
    (refs.errorSlots[field] ||= []).push(el);
    return el;
  }

  // ---------- controls ----------
  function segmented(field, options, ro) {
    const name = uid(field);
    const group = h("div", { class: "segmented", role: "radiogroup" });
    for (const opt of options) {
      const input = h("input", {
        type: "radio",
        name,
        value: opt.value,
        id: uid("opt"),
        checked: state.draft[field] === opt.value,
        disabled: ro,
        onchange: () => {
          state.draft[field] = opt.value;
          changed(field);
        },
      });
      group.append(h("label", { class: "segment", for: input.id }, input, h("span", {}, opt.label)));
      refs.controls.push(() => (input.checked = state.draft[field] === opt.value));
    }
    return group;
  }

  function toggle(field, ro, { risky = false, riskOn = true } = {}) {
    const input = h("input", {
      type: "checkbox",
      role: "switch",
      class: "switch-input",
      checked: state.draft[field],
      disabled: ro,
      onchange: () => {
        state.draft[field] = input.checked;
        changed(field);
      },
    });
    const text = h("span", { class: "switch-text" });
    const wrap = h("label", { class: "switch" }, input, h("span", { class: "switch-track", "aria-hidden": "true" }), text);
    const sync = () => {
      input.checked = state.draft[field];
      text.textContent = input.checked ? "On" : "Off";
      wrap.classList.toggle("is-risky", risky && input.checked === riskOn);
    };
    refs.controls.push(sync);
    sync();
    return proxyA11y(wrap, input);
  }

  // row() sets aria on the element it receives; forward it to the real input.
  function proxyA11y(wrap, input) {
    const set = wrap.setAttribute.bind(wrap);
    wrap.setAttribute = (k, v) => (k.startsWith("aria-") ? input.setAttribute(k, v) : set(k, v));
    return wrap;
  }

  function numberPair(field, ro, onInput) {
    const { min, max, step } = LIMITS[field];
    const range = h("input", { type: "range", min, max, step, value: String(state.draft[field]), disabled: ro, class: "range" });
    const num = h("input", { type: "number", min, max, step, value: state.draft[field].toFixed(2), disabled: ro, class: "num mono", inputmode: "decimal" });
    range.addEventListener("input", () => {
      state.draft[field] = Number(range.value);
      num.value = Number(range.value).toFixed(2);
      onInput?.();
      changed(field);
    });
    num.addEventListener("input", () => {
      const v = num.value === "" ? NaN : Number(num.value);
      state.draft[field] = v;
      if (!Number.isNaN(v)) range.value = String(v);
      onInput?.();
      changed(field);
    });
    num.addEventListener("blur", () => {
      if (!Number.isNaN(state.draft[field])) num.value = state.draft[field].toFixed(2);
    });
    refs.controls.push(() => {
      range.value = String(state.draft[field]);
      if (document.activeElement !== num) num.value = Number.isNaN(state.draft[field]) ? "" : state.draft[field].toFixed(2);
    });
    return { range, num };
  }

  function sliderRow(field, label, help, ro) {
    const { range, num } = numberPair(field, ro);
    num.id = uid("num");
    range.setAttribute("aria-label", `${label} slider`);
    const control = h("div", { class: "slider" }, range, num);
    return row(label, help, field, proxyA11y(control, num), { labelFor: num.id });
  }

  function thresholdRow(ro) {
    const band = {
      allow: h("div", { class: "band-seg band-allow" }),
      flag: h("div", { class: "band-seg band-flag" }),
      block: h("div", { class: "band-seg band-block" }),
      flagMark: h("span", { class: "band-mark mono" }),
      blockMark: h("span", { class: "band-mark mono" }),
      blockLabel: h("span", {}),
    };
    refs.band = band;
    const flag = numberPair("flag_threshold", ro);
    const block = numberPair("block_threshold", ro);
    flag.num.id = uid("num");
    block.num.id = uid("num");
    flag.range.setAttribute("aria-label", "Flag threshold slider");
    block.range.setAttribute("aria-label", "Block threshold slider");

    const flagErr = errorSlot("flag_threshold");
    const blockErr = errorSlot("block_threshold");

    return h(
      "div",
      { class: "row row-stack", dataset: { field: "block_threshold" } },
      h("div", { class: "row-text" },
        h("p", { class: "row-label" }, "Risk thresholds"),
        h("p", { class: "row-help" }, "Each request gets a risk score from 0 to 1. Lower thresholds catch more attacks and more false positives.")),
      h(
        "div",
        { class: "band-wrap" },
        h("div", { class: "band", "aria-hidden": "true" }, band.allow, band.flag, band.block),
        h("div", { class: "band-legend", "aria-hidden": "true" },
          h("span", { class: "legend legend-allow" }, "Allow"),
          h("span", { class: "legend legend-flag" }, "Flag for audit"),
          h("span", { class: "legend legend-block" }, band.blockLabel)),
      ),
      h(
        "div",
        { class: "threshold-grid" },
        h("div", { class: "threshold" },
          h("label", { for: flag.num.id }, "Flag at or above"),
          h("div", { class: "slider" }, flag.range, flag.num), flagErr),
        h("div", { class: "threshold" },
          h("label", { for: block.num.id }, "Block at or above"),
          h("div", { class: "slider" }, block.range, block.num), blockErr),
      ),
    );
  }

  function entitiesRow(ro) {
    const groups = { pattern: [], ner: [] };
    for (const ent of PII_ENTITIES) {
      const input = h("input", {
        type: "checkbox",
        id: uid("ent"),
        value: ent.id,
        checked: state.draft.pii_entities.includes(ent.id),
        disabled: ro,
        onchange: () => {
          const set = new Set(state.draft.pii_entities);
          input.checked ? set.add(ent.id) : set.delete(ent.id);
          state.draft.pii_entities = PII_ENTITIES.map((e) => e.id).filter((id) => set.has(id));
          changed("pii_entities");
        },
      });
      refs.controls.push(() => (input.checked = state.draft.pii_entities.includes(ent.id)));
      groups[ent.group].push(
        h("label", { class: "check", for: input.id }, input,
          h("span", { class: "check-text" }, h("span", {}, ent.label), h("code", { class: "mono check-code" }, ent.id))),
      );
    }
    const all = h("button", {
      type: "button",
      class: "btn btn-ghost btn-sm",
      disabled: ro,
      onclick: () => {
        state.draft.pii_entities = PII_ENTITIES.map((e) => e.id);
        changed("pii_entities");
      },
    }, "Select all");
    const err = errorSlot("pii_entities");
    return h(
      "div",
      { class: "row row-stack", dataset: { field: "pii_entities" } },
      h("div", { class: "row-text row-text-split" },
        h("div", {},
          h("p", { class: "row-label", id: "lbl-entities" }, "Entity types"),
          h("p", { class: "row-help" }, "Pattern types use checksums and context words. Names and places need the optional spaCy NER model on the server."),
          err),
        all),
      h("fieldset", { class: "check-group", "aria-labelledby": "lbl-entities" },
        h("legend", { class: "group-title" }, "Pattern-based"),
        h("div", { class: "check-grid" }, groups.pattern)),
      h("fieldset", { class: "check-group" },
        h("legend", { class: "group-title" }, "Named entities (NER)"),
        h("div", { class: "check-grid" }, groups.ner)),
    );
  }

  function domainRow(field, label, help, ro) {
    const inputId = uid("dom");
    const list = h("ul", { class: "chips", "aria-label": `${label} list` });
    const input = h("input", {
      id: inputId,
      type: "text",
      class: "mono",
      placeholder: "cdn.example.com",
      autocomplete: "off",
      spellcheck: "false",
      disabled: ro,
      "aria-describedby": "",
    });
    const localErr = h("p", { class: "field-error", id: uid("err"), hidden: true, role: "alert" });
    input.setAttribute("aria-describedby", localErr.id);
    const add = () => {
      const msg = domainError(input.value, state.draft[field]);
      localErr.textContent = msg || "";
      localErr.hidden = !msg;
      input.setAttribute("aria-invalid", String(Boolean(msg)));
      if (msg) return;
      state.draft[field] = [...state.draft[field], normalizeDomain(input.value)];
      input.value = "";
      renderChips();
      changed(field);
    };
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        add();
      }
    });
    input.addEventListener("input", () => {
      localErr.hidden = true;
      input.removeAttribute("aria-invalid");
    });
    const addBtn = h("button", { type: "button", class: "btn btn-secondary btn-sm", disabled: ro, onclick: add }, "Add");
    const count = h("span", { class: "count mono" });

    function renderChips() {
      clear(list);
      const items = state.draft[field];
      count.textContent = `${items.length} / ${LIMITS.domains}`;
      if (!items.length) {
        list.append(h("li", { class: "chips-empty" }, field.startsWith("image") ? "No external images allowed" : "No external links allowed"));
        return;
      }
      const added = new Set(items.filter((d) => !state.server[field].includes(d)));
      for (const d of items) {
        list.append(
          h("li", { class: `chip${added.has(d) ? " is-new" : ""}` },
            h("span", { class: "mono" }, d),
            ro ? null : h("button", {
              type: "button",
              class: "chip-x",
              "aria-label": `Remove ${d}`,
              onclick: () => {
                state.draft[field] = state.draft[field].filter((x) => x !== d);
                renderChips();
                changed(field);
                input.focus();
              },
            }, icon("x"))),
        );
      }
    }
    refs.controls.push(renderChips);
    renderChips();

    const err = errorSlot(field);
    return h(
      "div",
      { class: "row row-stack", dataset: { field } },
      h("div", { class: "row-text row-text-split" },
        h("div", {},
          h("label", { class: "row-label", for: inputId }, label),
          h("p", { class: "row-help" }, help),
          err),
        count),
      ro ? null : h("div", { class: "domain-add" }, input, addBtn),
      localErr,
      list,
    );
  }

  // ---------- save bar + review ----------
  function saveBar() {
    refs.saveSummary = h("p", { class: "savebar-text", role: "status", "aria-live": "polite" });
    refs.reviewBtn = h("button", { type: "button", class: "btn btn-primary", onclick: openReview }, "Review changes");
    refs.saveBar = h(
      "div",
      { class: "savebar", hidden: true },
      h("div", { class: "savebar-inner" },
        refs.saveSummary,
        h("div", { class: "savebar-actions" },
          h("button", { type: "button", class: "btn btn-ghost", onclick: discard }, "Discard"),
          refs.reviewBtn)),
    );
    return refs.saveBar;
  }

  function changed(field) {
    // Clear a server error for this field once the user edits it.
    if (state.errors[field]) delete state.errors[field];
    if (field === "block_threshold") delete state.errors.flag_threshold;
    update();
  }

  function update() {
    if (!state.loaded) return;
    for (const sync of refs.controls) sync();
    const local = validate(state.draft);
    const errs = { ...state.errors, ...local };
    for (const [field, slots] of Object.entries(refs.errorSlots)) {
      for (const slot of slots) {
        slot.textContent = errs[field] || "";
        slot.hidden = !errs[field];
      }
      document.querySelectorAll(`[data-field="${field}"] input:not([type=checkbox]):not([type=radio])`).forEach((el) =>
        errs[field] ? el.setAttribute("aria-invalid", "true") : el.removeAttribute("aria-invalid"));
    }
    refs.formError.hidden = !state.errors._form;
    refs.formError.replaceChildren(icon("alert"), h("p", {}, state.errors._form || ""));

    const st = sectionStatus(state.draft);
    for (const key of ["injection", "pii", "output"]) {
      refs.pills[key].className = `pill pill-${st[key].tone}`;
      refs.pills[key].textContent = st[key].text;
    }
    updateBand();

    if (!refs.saveBar) return;
    const changes = diffPolicy(state.server, state.draft);
    const weak = changes.filter((c) => c.weakens).length;
    refs.saveBar.hidden = changes.length === 0;
    refs.saveSummary.replaceChildren(
      ...[
        h("strong", {}, `${changes.length} unsaved ${changes.length === 1 ? "change" : "changes"}`),
        weak ? h("span", { class: "savebar-warn" }, icon("alert"), `${weak} ${weak === 1 ? "weakens" : "weaken"} protection`) : null,
      ].filter(Boolean),
    );
    const invalid = Object.keys(local).length > 0;
    refs.reviewBtn.disabled = invalid;
    refs.reviewBtn.title = invalid ? "Fix the highlighted fields first" : "";
    document.body.classList.toggle("has-savebar", changes.length > 0);
  }

  function updateBand() {
    const b = refs.band;
    const f = clamp(state.draft.flag_threshold);
    const k = clamp(state.draft.block_threshold);
    const lo = Math.min(f, k);
    b.allow.style.width = `${lo * 100}%`;
    b.flag.style.width = `${Math.max(0, k - f) * 100}%`;
    b.block.style.width = `${(1 - Math.max(lo, k)) * 100}%`;
    const logOnly = state.draft.mode === "log_only";
    b.block.classList.toggle("is-log", logOnly);
    b.blockLabel.textContent = logOnly ? "Would block (logged only)" : "Block";
  }

  function discard() {
    state.draft = clonePolicy(state.server);
    state.errors = {};
    update();
    toast("Changes discarded.");
  }

  function confirmDiscard() {
    if (!state.loaded || !diffPolicy(state.server, state.draft).length) return true;
    // eslint-disable-next-line no-alert
    return window.confirm("Discard your unsaved policy changes?");
  }

  function openReview() {
    const changes = diffPolicy(state.server, state.draft);
    if (!changes.length) return;
    const weak = changes.filter((c) => c.weakens);
    const ack = h("input", { type: "checkbox", id: uid("ack") });
    const saveBtn = h("button", { type: "button", class: `btn ${weak.length ? "btn-danger" : "btn-primary"}`, disabled: weak.length > 0 }, "Save policy");
    ack.addEventListener("change", () => (saveBtn.disabled = !ack.checked));
    const cancel = h("button", { type: "button", class: "btn btn-ghost", onclick: () => dlg.close() }, "Cancel");
    const status = h("p", { class: "dialog-status", role: "status" });

    const rows = changes.map((c) =>
      h("tr", { class: c.weakens ? "is-weak" : "" },
        h("th", { scope: "row" }, c.label,
          c.weakens ? h("span", { class: "weak-tag" }, icon("alert"), "Weakens") : null,
          c.reason ? h("span", { class: "weak-reason" }, c.reason) : null),
        h("td", { class: "mono" }, formatValue(c.field, c.before)),
        h("td", { class: "mono" }, formatValue(c.field, c.after))),
    );

    const body = h(
      "div",
      { class: "dialog-body" },
      h("h2", { id: "review-title" }, "Review policy changes"),
      h("p", { class: "muted" }, "Changes apply to the next request and are recorded in the audit log with before and after values."),
      h("div", { class: "table-wrap" },
        h("table", { class: "diff" },
          h("thead", {}, h("tr", {}, h("th", { scope: "col" }, "Setting"), h("th", { scope: "col" }, "Current"), h("th", { scope: "col" }, "New"))),
          h("tbody", {}, rows))),
      weak.length
        ? h("div", { class: "callout callout-warn" },
            icon("alert"),
            h("div", {},
              h("p", {}, h("strong", {}, `${weak.length} ${weak.length === 1 ? "change reduces" : "changes reduce"} protection. `),
                "Attacks or personal data that are stopped today may get through."),
              h("label", { class: "ack", for: ack.id }, ack, h("span", {}, "I understand and want to apply these changes"))))
        : null,
      status,
    );
    const dlg = h("dialog", { class: "dialog", "aria-labelledby": "review-title" },
      body, h("div", { class: "dialog-actions" }, cancel, saveBtn));
    dlg.addEventListener("close", () => dlg.remove());
    document.body.append(dlg);
    dlg.showModal();
    (weak.length ? ack : saveBtn).focus();

    saveBtn.addEventListener("click", async () => {
      saveBtn.disabled = true;
      cancel.disabled = true;
      saveBtn.setAttribute("aria-busy", "true");
      saveBtn.textContent = "Saving…";
      status.textContent = "";
      try {
        await save(dlg);
      } finally {
        if (dlg.open) {
          saveBtn.disabled = weak.length > 0 && !ack.checked;
          cancel.disabled = false;
          saveBtn.removeAttribute("aria-busy");
          saveBtn.textContent = "Save policy";
        }
      }
    });

    async function save() {
      let result;
      try {
        result = await apiFetch("/admin/policy", {
          method: "PUT",
          headers: { "Content-Type": "application/json", "If-Match": state.etag || "" },
          body: JSON.stringify(state.draft), // PUT replaces the whole policy
        });
      } catch (err) {
        status.textContent = err.message;
        return;
      }
      const { res, data } = result;
      if (res.ok && data) {
        state.server = data;
        state.draft = clonePolicy(data);
        state.etag = res.headers.get("ETag");
        state.errors = {};
        refs.version.textContent = shortTag(state.etag);
        dlg.close();
        update();
        toast(`Policy saved. Version ${shortTag(state.etag)}.`, "ok");
        return;
      }
      if (res.status === 412) return showConflict(dlg);
      if (res.status === 422) {
        state.errors = mapServerErrors(data);
        dlg.close();
        update();
        focusFirstError();
        return;
      }
      if (res.status === 403) {
        status.textContent = "Your role can no longer change the policy. Reload to see the current state.";
        return;
      }
      if (res.status === 401) return;
      status.textContent = `Save failed (${res.status}). Your changes are still here; try again.`;
    }
  }

  function showConflict(dlg) {
    const reload = h("button", { type: "button", class: "btn btn-primary", onclick: async () => {
      dlg.close();
      await load();
      toast("Loaded the latest policy. Re-apply your changes if still needed.");
    } }, "Load latest policy");
    const keep = h("button", { type: "button", class: "btn btn-ghost", onclick: () => dlg.close() }, "Keep my edits");
    dlg.replaceChildren(
      h("div", { class: "dialog-body" },
        h("h2", { id: "review-title" }, "Someone else saved first"),
        h("p", {}, "The policy changed after you loaded it. Saving now would silently undo their change, so it was not saved."),
        h("p", { class: "muted" }, "Load the latest version and re-apply your edits. Your unsaved changes will be discarded.")),
      h("div", { class: "dialog-actions" }, keep, reload),
    );
    reload.focus();
  }

  function focusFirstError() {
    const field = Object.keys(state.errors).find((f) => f !== "_form");
    const target = field && view.querySelector(`[data-field="${field}"] input:not([disabled])`);
    (target || refs.formError).scrollIntoView({ block: "center", behavior: "smooth" });
    target?.focus({ preventScroll: true });
  }

  window.addEventListener("beforeunload", (e) => {
    if (state.loaded && canWrite && diffPolicy(state.server, state.draft).length) e.preventDefault();
  });

  load();
  return {
    hasUnsaved: () => state.loaded && canWrite && diffPolicy(state.server, state.draft).length > 0,
    destroy: () => document.body.classList.remove("has-savebar"),
  };
}

function clamp(n) {
  return Number.isNaN(n) ? 0 : Math.min(1, Math.max(0, n));
}

function shortTag(etag) {
  return etag ? etag.replace(/"/g, "").slice(0, 8) : "—";
}

function renderSkeleton(view) {
  const block = (cls) => h("div", { class: `skel ${cls}` });
  view.replaceChildren(
    h("div", { class: "page-head", "aria-hidden": "true" }, h("div", {}, block("skel-title"), block("skel-line"))),
    ...[3, 4, 2].map((n) =>
      h("div", { class: "card", "aria-hidden": "true" },
        h("div", { class: "card-head" }, h("div", {}, block("skel-h2"), block("skel-line"))),
        Array.from({ length: n }, () => h("div", { class: "row" }, h("div", { class: "row-text" }, block("skel-label"), block("skel-line")), block("skel-ctl"))))),
    h("p", { class: "sr-only", role: "status" }, "Loading guard policy…"),
  );
}

function renderLoadError(view, message, retry) {
  view.replaceChildren(
    h("div", { class: "state" },
      h("div", { class: "state-icon state-danger" }, icon("alert")),
      h("h1", {}, "Couldn't load the guard policy"),
      h("p", { class: "muted" }, message),
      h("button", { type: "button", class: "btn btn-secondary", onclick: retry }, icon("refresh"), h("span", {}, "Try again"))),
  );
}

function renderNoAccess(container, me) {
  container.replaceChildren(
    h("div", { class: "state" },
      h("div", { class: "state-icon" }, icon("lock")),
      h("h1", {}, "No access to guard policy"),
      h("p", { class: "muted" },
        `Your role (${me.role}) can send chat requests through PromptShield but can't view tenant security settings.`),
      h("p", { class: "muted" }, "If you need access, ask a tenant admin to assign you the analyst or admin role.")),
  );
}
