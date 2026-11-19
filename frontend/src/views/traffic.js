import { apiFetch } from "../api.js";
import { h, icon, svg } from "../dom.js";
import {
  REASON_LABELS,
  STATUS_LABELS,
  STATUS_TONES,
  WINDOWS,
  bucketLabel,
  bucketRange,
  bucketTotals,
  categoryLabel,
  entityLabel,
  formatAgo,
  formatCount,
  formatLatency,
  formatPercent,
  formatScore,
  formatTime,
  labelEvery,
  niceScale,
  shortId,
  signalTags,
  statusExplain,
} from "../traffic-model.js";
import { toast } from "../toast.js";

/**
 * Traffic view: what the guard pipeline did with recent chat requests.
 *
 * Everything here is built from audit events, which hold scores, rule ids, entity
 * counts and SHA-256 hashes but never prompt or completion text (T-19, C-30). So
 * the dashboard can't leak a prompt even if an analyst account is compromised.
 * Data is tenant-scoped on the server (T-20); this view only renders it.
 */

const POLL_MS = 15_000;
const PAGE_SIZE = 25;
const FILTERS = [
  { value: "", label: "All" },
  { value: "blocked", label: "Blocked" },
  { value: "flagged", label: "Flagged" },
  { value: "allowed", label: "Allowed" },
];

export function renderTraffic(container, me) {
  if (!me.permissions.includes("audit:read")) {
    renderNoAccess(container, me);
    return { hasUnsaved: () => false, destroy() {} };
  }

  const state = {
    window: "24h",
    filter: "",
    summary: null,
    items: [],
    cursor: null,
    thresholds: { flag: 0.4, block: 0.7, mode: "block" },
    updatedAt: null,
    live: true,
    pollError: false,
    destroyed: false,
  };
  const timers = [];
  const observers = [];
  const view = h("div", { class: "traffic" });
  container.replaceChildren(view);

  // ---------- data ----------
  async function getJson(path) {
    const { res, data } = await apiFetch(path);
    if (res.status === 401) throw Object.assign(new Error("session"), { silent: true });
    if (res.status === 403) throw Object.assign(new Error("forbidden"), { forbidden: true });
    if (!res.ok || !data) throw new Error(`The API returned ${res.status}.`);
    return data;
  }

  function feedPath(cursor) {
    const q = new URLSearchParams({ limit: String(PAGE_SIZE) });
    if (state.filter) q.set("status", state.filter);
    if (cursor) q.set("cursor", cursor);
    return `/admin/traffic/requests?${q}`;
  }

  async function loadPolicy() {
    if (!me.permissions.includes("policy:read")) return;
    try {
      const p = await getJson("/admin/policy");
      state.thresholds = { flag: p.flag_threshold, block: p.block_threshold, mode: p.mode };
    } catch {
      // Thresholds are a nice-to-have overlay; keep the defaults if this fails.
    }
  }

  async function load() {
    renderSkeleton(view);
    try {
      const [summary, feed] = await Promise.all([
        getJson(`/admin/traffic/summary?window=${state.window}`),
        getJson(feedPath()),
        loadPolicy(),
      ]);
      state.summary = summary;
      state.items = feed.items;
      state.cursor = feed.next_cursor;
      state.updatedAt = new Date();
    } catch (err) {
      if (err.silent || state.destroyed) return;
      if (err.forbidden) return renderNoAccess(container, me);
      return renderLoadError(view, err.message, load);
    }
    if (state.destroyed) return;
    build();
  }

  /** Background refresh: new summary, and any rows newer than what's on screen. */
  async function poll() {
    if (state.destroyed || !state.live || document.hidden || !refs.feedBody) return;
    try {
      const [summary, feed] = await Promise.all([
        getJson(`/admin/traffic/summary?window=${state.window}`),
        getJson(feedPath()),
      ]);
      if (state.destroyed) return;
      const known = new Set(state.items.map((i) => i.request_id));
      const fresh = feed.items.filter((i) => !known.has(i.request_id));
      state.summary = summary;
      state.updatedAt = new Date();
      state.pollError = false;
      if (fresh.length) {
        const wasEmpty = state.items.length === 0;
        state.items = [...fresh, ...state.items];
        if (wasEmpty) state.cursor = feed.next_cursor;
        prependRows(fresh);
      }
      renderSummary();
    } catch (err) {
      if (err.silent) return;
      state.pollError = true;
    }
    renderUpdated();
  }

  async function reloadSummary() {
    refs.summaryRegion.setAttribute("aria-busy", "true");
    refs.summaryRegion.classList.add("is-loading");
    try {
      state.summary = await getJson(`/admin/traffic/summary?window=${state.window}`);
      state.updatedAt = new Date();
      state.pollError = false;
      renderSummary();
    } catch (err) {
      if (!err.silent) toast(`Couldn't load the ${state.window} summary. ${err.message}`);
    } finally {
      refs.summaryRegion.removeAttribute("aria-busy");
      refs.summaryRegion.classList.remove("is-loading");
      renderUpdated();
    }
  }

  async function reloadFeed() {
    refs.feedCard.setAttribute("aria-busy", "true");
    try {
      const feed = await getJson(feedPath());
      state.items = feed.items;
      state.cursor = feed.next_cursor;
      renderFeedRows();
    } catch (err) {
      if (!err.silent) toast(`Couldn't load requests. ${err.message}`);
    } finally {
      refs.feedCard.removeAttribute("aria-busy");
    }
  }

  async function loadMore() {
    if (!state.cursor) return;
    refs.more.disabled = true;
    refs.more.lastChild.textContent = "Loading…";
    try {
      const feed = await getJson(feedPath(state.cursor));
      const known = new Set(state.items.map((i) => i.request_id));
      const add = feed.items.filter((i) => !known.has(i.request_id));
      state.items = [...state.items, ...add];
      state.cursor = feed.next_cursor;
      for (const item of add) refs.feedBody.append(feedRow(item));
    } catch (err) {
      if (!err.silent) toast(`Couldn't load more requests. ${err.message}`);
    } finally {
      refs.more.disabled = false;
      refs.more.lastChild.textContent = "Load more";
      renderFeedFoot();
    }
  }

  // ---------- full build ----------
  let refs = {};
  function build() {
    refs = {};
    const s = state.summary;
    // The feed isn't windowed, so an empty feed means this tenant has no traffic at all.
    if (s.totals.requests === 0 && state.items.length === 0 && !state.filter) {
      return renderEmpty();
    }

    const windowControl = h(
      "div",
      { class: "segmented segmented-sm", role: "radiogroup", "aria-label": "Time window" },
      WINDOWS.map((w) => {
        const input = h("input", {
          type: "radio",
          name: "traffic-window",
          value: w.value,
          checked: state.window === w.value,
          onchange: () => {
            state.window = w.value;
            reloadSummary();
          },
        });
        return h("label", { class: "segment" }, input, h("span", {}, w.label));
      }),
    );

    refs.liveBtn = h(
      "button",
      {
        type: "button",
        class: "btn btn-ghost btn-sm live-btn",
        "aria-pressed": String(state.live),
        title: "Refresh every 15 seconds while this tab is visible",
        onclick: () => {
          state.live = !state.live;
          refs.liveBtn.setAttribute("aria-pressed", String(state.live));
          refs.liveBtn.lastChild.textContent = state.live ? "Live" : "Paused";
          if (state.live) poll();
          renderUpdated();
        },
      },
      h("span", { class: "live-dot", "aria-hidden": "true" }),
      h("span", {}, state.live ? "Live" : "Paused"),
    );
    refs.updated = h("span", { class: "updated muted" });

    const header = h(
      "header",
      { class: "page-head" },
      h("div", {},
        h("h1", {}, "Traffic"),
        h("p", { class: "muted" }, "What the guard pipeline did with your tenant's chat requests.")),
      h("div", { class: "page-head-meta" },
        refs.updated,
        refs.liveBtn,
        windowControl),
    );

    refs.summaryRegion = h("div", { class: "summary-region" });
    refs.feedCard = buildFeed();
    view.replaceChildren(header, refs.summaryRegion, refs.feedCard);
    renderSummary();
    renderUpdated();
  }

  // ---------- summary: KPIs + charts ----------
  function renderSummary() {
    if (!refs.summaryRegion) return;
    for (const o of observers.splice(0)) o.disconnect();
    const s = state.summary;
    const t = s.totals;
    const winLabel = WINDOWS.find((w) => w.value === s.window)?.label || s.window;

    const notes = [];
    if (s.truncated) {
      notes.push(
        h("div", { class: "callout callout-warn" }, icon("alert"),
          h("p", {}, "This window has more audit events than the dashboard reads at once, so the oldest part of the chart is incomplete.")),
      );
    }
    if (t.requests === 0) {
      notes.push(
        h("div", { class: "callout callout-info" }, icon("eye"),
          h("p", {}, `No requests in the last ${winLabel}. `,
            s.window === "24h" ? h("button", { type: "button", class: "link-btn", onclick: () => switchWindow("7d") }, "Show 7 days") : null)),
      );
    }

    const kpis = h(
      "section",
      { class: "kpis", "aria-label": `Totals for the last ${winLabel}` },
      kpi("Requests", formatCount(t.requests), `last ${winLabel}`),
      kpi("Blocked", formatCount(t.blocked), `${formatPercent(t.blocked, t.requests)} of requests`, t.blocked ? "danger" : null),
      kpi("Flagged", formatCount(t.flagged), t.would_block ? `${formatCount(t.would_block)} would block` : "allowed, kept for review", t.flagged ? "warn" : null),
      kpi("PII redacted", formatCount(t.pii_requests), "requests with PII"),
      kpi("Output sanitized", formatCount(t.sanitized), "responses cleaned"),
      kpi("Guard p95", formatLatency(s.latency_ms.p95), `p50 ${formatLatency(s.latency_ms.p50)}`),
    );

    const timeline = chartCard(
      "Requests over time",
      `${s.bucket_seconds >= 21600 ? "6-hour" : "1-hour"} buckets, your local time`,
      legend([["blocked", "Blocked"], ["flagged", "Flagged"], ["allowed", "Allowed"]]),
      (wrap) => mountTimeline(wrap, s),
      "chart-wide",
    );

    const reasons = Object.entries(s.block_reasons).map(([k, v]) => ({ name: REASON_LABELS[k] || k, count: v }));
    const reasonsCard = listCard("Why requests were blocked", `${formatCount(t.blocked)} blocked`, reasons, "danger",
      "Nothing was blocked in this window.");

    const histCard = chartCard(
      "Risk score distribution",
      state.thresholds.mode === "log_only" ? "Log-only mode: nothing over the line is blocked" : "Injection score per request",
      legend([["flag-line", `Flag ${formatScore(state.thresholds.flag)}`], ["block-line", `Block ${formatScore(state.thresholds.block)}`]]),
      (wrap) => mountHistogram(wrap, s),
    );

    const cats = listCard("Attack techniques", "rule categories that fired",
      s.categories.map((c) => ({ name: categoryLabel(c.name), count: c.count })), "danger",
      "No injection rules fired in this window.");
    const ents = listCard("PII types found", "requests containing each type",
      s.pii_entities.map((c) => ({ name: entityLabel(c.name), count: c.count })), "warn",
      "No PII was found in this window.");

    refs.summaryRegion.replaceChildren(
      ...notes,
      kpis,
      timeline,
      h("div", { class: "chart-grid" }, histCard, reasonsCard),
      h("div", { class: "chart-grid" }, cats, ents),
    );
  }

  function switchWindow(value) {
    state.window = value;
    const radio = view.querySelector(`input[name="traffic-window"][value="${value}"]`);
    if (radio) radio.checked = true;
    reloadSummary();
  }

  function renderUpdated() {
    if (!refs.updated) return;
    const ago = state.updatedAt ? formatAgo(state.updatedAt) : "";
    refs.updated.textContent = state.pollError ? `Refresh failed · updated ${ago}` : `Updated ${ago}`;
    refs.updated.classList.toggle("is-error", state.pollError);
    refs.liveBtn?.classList.toggle("is-paused", !state.live);
  }

  // ---------- charts ----------
  /** Re-draw a chart whenever its plot area (content box, no padding) changes width. */
  function responsive(plot, draw) {
    let last = 0;
    const run = () => {
      const w = Math.floor(plot.clientWidth);
      if (!w || w === last) return;
      last = w;
      draw(w);
    };
    const ro = new ResizeObserver(run);
    ro.observe(plot);
    observers.push(ro);
    requestAnimationFrame(run);
  }

  function mountTimeline(wrap, s) {
    const buckets = s.buckets;
    const { totals, max } = bucketTotals(buckets);
    const tip = tooltip(wrap);
    const plot = h("div", { class: "chart-plot" });
    wrap.append(plot, srTable(
      `Requests per ${s.bucket_seconds >= 21600 ? "6 hours" : "hour"}`,
      ["Time", "Blocked", "Flagged", "Allowed"],
      buckets.map((b) => [bucketRange(b.start, s.bucket_seconds), b.blocked, b.flagged, b.allowed]),
    ));

    let active = -1;
    let geo = null;
    function show(i) {
      active = i;
      for (const el of plot.querySelectorAll(".bar-col")) el.classList.toggle("is-active", Number(el.dataset.i) === i);
      if (i < 0 || !geo) return tip.hide();
      const b = buckets[i];
      tip.show(
        plot.offsetLeft + geo.x(i) + geo.bw / 2,
        plot.offsetTop + geo.y(totals[i]),
        bucketRange(b.start, s.bucket_seconds),
        [["blocked", "Blocked", b.blocked], ["flagged", "Flagged", b.flagged], ["allowed", "Allowed", b.allowed]],
      );
    }

    wrap.tabIndex = 0;
    wrap.setAttribute("role", "group");
    wrap.setAttribute("aria-label", "Requests over time chart. Use the left and right arrow keys to read each time bucket.");
    wrap.addEventListener("keydown", (e) => {
      if (!["ArrowLeft", "ArrowRight", "Home", "End", "Escape"].includes(e.key)) return;
      e.preventDefault();
      if (e.key === "Escape") return show(-1);
      const n = buckets.length;
      const next = e.key === "Home" ? 0 : e.key === "End" ? n - 1
        : Math.min(n - 1, Math.max(0, (active < 0 ? n : active) + (e.key === "ArrowLeft" ? -1 : 1)));
      show(next);
    });
    wrap.addEventListener("blur", () => show(-1));
    wrap.addEventListener("pointerleave", () => show(-1));

    responsive(plot, (width) => {
      const H = width < 480 ? 180 : 220;
      const m = { t: 12, r: 4, b: 26, l: 34 };
      const iw = width - m.l - m.r;
      const ih = H - m.t - m.b;
      const n = Math.max(1, buckets.length);
      const band = iw / n;
      const bw = Math.max(2, Math.min(28, band * 0.68));
      const scale = niceScale(max);
      const y = (v) => m.t + ih - (v / scale.max) * ih;
      const x = (i) => m.l + i * band + (band - bw) / 2;
      geo = { x, y, bw };

      const g = svg("svg", { width, height: H, viewBox: `0 0 ${width} ${H}`, class: "chart-svg", "aria-hidden": "true" });
      for (let v = 0; v <= scale.max; v += scale.step) {
        g.append(
          svg("line", { x1: m.l, x2: width - m.r, y1: y(v), y2: y(v), class: v === 0 ? "axis-base" : "grid" }),
          svg("text", { x: m.l - 8, y: y(v) + 4, class: "tick", "text-anchor": "end" }, formatCount(v)),
        );
      }
      const every = labelEvery(n, iw, width < 480 ? 52 : 46);
      buckets.forEach((b, i) => {
        const col = svg("g", { class: "bar-col", "data-i": i });
        let acc = 0;
        for (const key of ["blocked", "flagged", "allowed"]) {
          const v = b[key] || 0;
          if (!v) continue;
          const y0 = y(acc);
          const y1 = y(acc + v);
          col.append(svg("rect", { x: x(i), y: y1, width: bw, height: Math.max(1, y0 - y1 - (acc ? 1 : 0)), class: `seg seg-${key}`, rx: 1.5 }));
          acc += v;
        }
        col.append(svg("rect", { x: m.l + i * band, y: m.t, width: band, height: ih, class: "hit" }));
        col.addEventListener("pointerenter", () => show(i));
        g.append(col);
        if (i % every === 0) {
          g.append(svg("text", { x: x(i) + bw / 2, y: H - 8, class: "tick", "text-anchor": "middle" }, bucketLabel(b.start, s.bucket_seconds)));
        }
      });
      plot.replaceChildren(g);
      if (active >= 0) show(active);
    });
  }

  function mountHistogram(wrap, s) {
    const bins = s.score_histogram;
    const th = state.thresholds;
    const tip = tooltip(wrap);
    const plot = h("div", { class: "chart-plot" });
    const binLabel = (i) => `${(i / 10).toFixed(1)}–${((i + 1) / 10).toFixed(1)}`;
    wrap.append(plot, srTable("Requests by injection risk score", ["Score", "Requests"], bins.map((c, i) => [binLabel(i), c])));
    const zone = (i) => ((i + 1) / 10 > th.block ? "blocked" : (i + 1) / 10 > th.flag ? "flagged" : "allowed");

    let geo = null;
    let active = -1;
    function show(i) {
      active = i;
      for (const el of plot.querySelectorAll(".bar-col")) el.classList.toggle("is-active", Number(el.dataset.i) === i);
      if (i < 0 || !geo) return tip.hide();
      tip.show(plot.offsetLeft + geo.x(i) + geo.bw / 2, plot.offsetTop + geo.y(bins[i]), `Score ${binLabel(i)}`, [[zone(i), "Requests", bins[i]]]);
    }
    wrap.tabIndex = 0;
    wrap.setAttribute("role", "group");
    wrap.setAttribute("aria-label", "Risk score histogram. Use the left and right arrow keys to read each score range.");
    wrap.addEventListener("keydown", (e) => {
      if (!["ArrowLeft", "ArrowRight", "Escape"].includes(e.key)) return;
      e.preventDefault();
      if (e.key === "Escape") return show(-1);
      show(Math.min(9, Math.max(0, (active < 0 ? 0 : active + (e.key === "ArrowLeft" ? -1 : 1)))));
    });
    wrap.addEventListener("blur", () => show(-1));
    wrap.addEventListener("pointerleave", () => show(-1));

    responsive(plot, (width) => {
      const H = 200;
      const m = { t: 22, r: 8, b: 26, l: 8 };
      const iw = width - m.l - m.r;
      const ih = H - m.t - m.b;
      const band = iw / 10;
      const bw = band - 3;
      const max = Math.max(1, ...bins);
      // sqrt keeps the long tail of risky requests visible next to the benign spike;
      // exact counts are printed on every bar, so nothing is hidden by the scale.
      const y = (v) => m.t + ih - (Math.sqrt(v) / Math.sqrt(max)) * ih;
      const x = (i) => m.l + i * band + 1.5;
      const sx = (score) => m.l + score * iw;
      geo = { x, y, bw };

      const g = svg("svg", { width, height: H, viewBox: `0 0 ${width} ${H}`, class: "chart-svg", "aria-hidden": "true" });
      g.append(svg("line", { x1: m.l, x2: width - m.r, y1: m.t + ih, y2: m.t + ih, class: "axis-base" }));
      bins.forEach((c, i) => {
        const col = svg("g", { class: "bar-col", "data-i": i });
        if (c) {
          col.append(svg("rect", { x: x(i), y: y(c), width: bw, height: m.t + ih - y(c), class: `seg seg-${zone(i)}`, rx: 2 }));
          if (bw >= 18) col.append(svg("text", { x: x(i) + bw / 2, y: y(c) - 5, class: "bar-value", "text-anchor": "middle" }, formatCount(c)));
        }
        col.append(svg("rect", { x: m.l + i * band, y: m.t, width: band, height: ih, class: "hit" }));
        col.addEventListener("pointerenter", () => show(i));
        g.append(col);
      });
      for (const v of [0, 0.5, 1]) {
        g.append(svg("text", { x: sx(v), y: H - 8, class: "tick", "text-anchor": v === 0 ? "start" : v === 1 ? "end" : "middle" }, v.toFixed(1)));
      }
      for (const [score, cls] of [[th.flag, "flag-line"], [th.block, "block-line"]]) {
        g.append(svg("line", { x1: sx(score), x2: sx(score), y1: 4, y2: m.t + ih, class: `threshold-line ${cls}` }));
      }
      plot.replaceChildren(g);
      if (active >= 0) show(active);
    });
  }

  // ---------- feed ----------
  function buildFeed() {
    refs.filterBtns = FILTERS.map((f) =>
      h("button", {
        type: "button",
        class: "filter-chip",
        "aria-pressed": String(state.filter === f.value),
        onclick: () => {
          if (state.filter === f.value) return;
          state.filter = f.value;
          for (const [i, b] of refs.filterBtns.entries()) b.setAttribute("aria-pressed", String(FILTERS[i].value === f.value));
          reloadFeed();
        },
      }, f.label));

    refs.feedBody = h("tbody");
    refs.more = h("button", { type: "button", class: "btn btn-secondary btn-sm", onclick: loadMore }, h("span", {}, "Load more"));
    refs.feedFoot = h("div", { class: "feed-foot" });

    const card = h(
      "section",
      { class: "card feed-card", "aria-labelledby": "feed-title" },
      h("div", { class: "card-head" },
        h("div", {},
          h("h2", { id: "feed-title" }, "Latest requests"),
          h("p", { class: "muted" }, "Newest first. Prompts are never stored, so rows show scores, signals and hashes only.")),
        h("div", { class: "filters", role: "group", "aria-label": "Filter by status" }, refs.filterBtns)),
      h("div", { class: "feed-scroll" },
        h("table", { class: "feed" },
          h("caption", { class: "sr-only" }, "Latest chat requests and guard decisions"),
          h("thead", {},
            h("tr", {},
              h("th", { scope: "col" }, "Time"),
              h("th", { scope: "col" }, "Request"),
              h("th", { scope: "col", class: "col-user" }, "User"),
              h("th", { scope: "col" }, "Status"),
              h("th", { scope: "col" }, "Risk"),
              h("th", { scope: "col", class: "col-signals" }, "Signals"),
              h("th", { scope: "col", class: "col-num col-latency" }, "Guard"))),
          refs.feedBody)),
      refs.feedFoot,
    );
    renderFeedRows();
    return card;
  }

  function renderFeedRows() {
    refs.feedBody.replaceChildren(...state.items.map(feedRow));
    renderFeedFoot();
  }

  function prependRows(items) {
    const rows = items.map((it) => {
      const tr = feedRow(it);
      tr.classList.add("is-new");
      return tr;
    });
    refs.feedBody.prepend(...rows);
    renderFeedFoot();
  }

  function renderFeedFoot() {
    if (state.items.length === 0) {
      const what = state.filter ? `${STATUS_LABELS[state.filter].toLowerCase()} ` : "";
      refs.feedFoot.replaceChildren(h("p", { class: "muted feed-empty" }, `No ${what}requests yet.`));
      return;
    }
    refs.feedFoot.replaceChildren(
      h("span", { class: "muted" }, `Showing ${formatCount(state.items.length)}`),
      state.cursor ? refs.more : h("span", { class: "muted" }, "· end of history"),
    );
  }

  function feedRow(item) {
    const open = () => openDetail(item);
    const tags = signalTags(item);
    const shown = tags.slice(0, 2);
    const tr = h(
      "tr",
      { class: `feed-row is-${item.status}`, onclick: (e) => { if (!e.target.closest("button")) open(); } },
      h("td", { class: "col-time" }, h("time", { datetime: item.created_at, title: new Date(item.created_at).toLocaleString() }, formatTime(item.created_at))),
      h("td", {}, h("button", { type: "button", class: "id-btn mono", onclick: open, "aria-label": `Open request ${shortId(item.request_id)}` }, shortId(item.request_id))),
      h("td", { class: "col-user" }, h("span", { class: "user-cell", title: item.user_email || "" }, item.user_email || "deleted user")),
      h("td", {}, statusPill(item)),
      h("td", {}, scoreBar(item.score)),
      h("td", { class: "col-signals" },
        h("div", { class: "tags" },
          shown.map((t) => h("span", { class: `tag tag-${t.tone}` }, t.text)),
          tags.length > shown.length ? h("span", { class: "tag tag-more", title: tags.slice(2).map((t) => t.text).join(", ") }, `+${tags.length - shown.length}`) : null,
          tags.length === 0 ? h("span", { class: "faint" }, "—") : null)),
      h("td", { class: "col-num col-latency mono" }, formatLatency(item.latency_ms)),
    );
    return tr;
  }

  function statusPill(item) {
    return h("span", { class: `pill pill-${STATUS_TONES[item.status]}`, title: statusExplain(item) }, STATUS_LABELS[item.status]);
  }

  function scoreBar(score) {
    const th = state.thresholds;
    const tone = score >= th.block ? "danger" : score >= th.flag ? "warn" : "ok";
    const fill = h("span", { class: `score-fill score-${tone}` });
    fill.style.width = `${Math.max(2, Math.min(100, score * 100))}%`;
    return h("span", { class: "score", title: `Injection risk score ${formatScore(score)}` },
      h("span", { class: "score-track", "aria-hidden": "true" }, fill),
      h("span", { class: "mono score-num" }, formatScore(score)));
  }

  // ---------- detail dialog ----------
  function openDetail(item) {
    const close = () => dlg.close();
    const entities = Object.entries(item.pii_entities || {});
    const outEntities = Object.entries(item.output_pii || {});
    const sanitized = Object.entries(item.sanitized || {});
    const field = (label, ...value) => [h("dt", {}, label), h("dd", {}, ...value)];
    const list = (pairs, fmt) => pairs.length
      ? h("div", { class: "tags" }, pairs.map(([k, n]) => h("span", { class: "tag" }, `${fmt(k)}${n > 1 ? ` ×${n}` : ""}`)))
      : h("span", { class: "faint" }, "None");

    const dlg = h(
      "dialog",
      { class: "dialog dialog-detail", "aria-labelledby": "detail-title" },
      h("div", { class: "dialog-body" },
        h("div", { class: "detail-head" },
          h("h2", { id: "detail-title" }, "Request ", h("span", { class: "mono" }, shortId(item.request_id))),
          statusPill(item)),
        h("p", { class: "muted" }, statusExplain(item)),
        h("dl", { class: "detail" },
          field("Request ID", copyable(item.request_id)),
          field("Time", new Date(item.created_at).toLocaleString()),
          field("User", item.user_email || "deleted user"),
          field("Policy mode", item.mode === "log_only" ? "Log only" : item.mode ? "Block" : "—"),
          field("Risk score", scoreBar(item.score)),
          field("Rules fired", item.rule_ids.length
            ? h("div", { class: "tags" }, item.rule_ids.map((r) => h("span", { class: "tag mono" }, r)))
            : h("span", { class: "faint" }, "None")),
          field("Techniques", list(item.categories.map((c) => [c, 1]), categoryLabel)),
          field("PII in prompt", list(entities, entityLabel), item.pii_action ? h("span", { class: "faint" }, ` · ${item.pii_action}`) : null),
          field("PII in output", list(outEntities, entityLabel)),
          field("Output sanitizer", list(sanitized, (k) => k.replace(/_/g, " "))),
          field("Provider", item.provider || "—"),
          field("Guard latency", formatLatency(item.latency_ms)),
          field("Prompt SHA-256", item.content_sha256 ? copyable(item.content_sha256) : "—"),
          field("Output SHA-256", item.output_sha256 ? copyable(item.output_sha256) : h("span", { class: "faint" }, "No output (request stopped before the model replied)")),
        ),
        h("div", { class: "callout callout-info" }, icon("lock"),
          h("p", {}, "PromptShield never stores prompt or reply text. To check whether a specific prompt caused this row, hash it with SHA-256 and compare it with the value above."))),
      h("div", { class: "dialog-actions" },
        h("button", { type: "button", class: "btn btn-primary", onclick: close }, "Close")),
    );
    dlg.addEventListener("close", () => dlg.remove());
    dlg.addEventListener("click", (e) => { if (e.target === dlg) close(); });
    document.body.append(dlg);
    dlg.showModal();
  }

  function copyable(text) {
    const btn = h("button", {
      type: "button",
      class: "btn btn-ghost btn-sm copy-btn",
      "aria-label": "Copy",
      onclick: async () => {
        try {
          await navigator.clipboard.writeText(text);
          btn.lastChild.textContent = "Copied";
          setTimeout(() => (btn.lastChild.textContent = "Copy"), 1500);
        } catch {
          toast("Copy failed. Select the text and copy it manually.");
        }
      },
    }, h("span", {}, "Copy"));
    return h("span", { class: "copyable" }, h("code", { class: "mono hash" }, text), btn);
  }

  // ---------- states ----------
  function renderEmpty() {
    view.replaceChildren(
      h("div", { class: "state state-wide" },
        h("div", { class: "state-icon" }, icon("eye")),
        h("h1", {}, "No traffic yet"),
        h("p", { class: "muted" }, "Charts and the request feed fill in as soon as chat requests go through /v1/chat. To try the dashboard locally, send a realistic mix of benign, attack and PII requests through the real guard pipeline:"),
        h("pre", { class: "cmd mono" }, "cd backend\nuv run python -m app.scripts.seed_traffic \\\n  --email you@example.com --count 300"),
        h("button", { type: "button", class: "btn btn-secondary", onclick: load }, icon("refresh"), h("span", {}, "Check again"))),
    );
  }

  // ---------- lifecycle ----------
  timers.push(setInterval(poll, POLL_MS));
  timers.push(setInterval(renderUpdated, 5_000));
  const onVisible = () => {
    if (!document.hidden && state.updatedAt && Date.now() - state.updatedAt > POLL_MS) poll();
  };
  document.addEventListener("visibilitychange", onVisible);

  load();

  return {
    hasUnsaved: () => false,
    destroy() {
      state.destroyed = true;
      for (const t of timers) clearInterval(t);
      for (const o of observers) o.disconnect();
      document.removeEventListener("visibilitychange", onVisible);
    },
  };
}

// ---------- small builders ----------
function kpi(label, value, sub, tone) {
  return h("div", { class: `kpi${tone ? ` kpi-${tone}` : ""}` },
    h("span", { class: "kpi-label" }, label),
    h("span", { class: "kpi-value" }, value),
    h("span", { class: "kpi-sub muted" }, sub));
}

function chartCard(title, sub, legendEl, mount, extra = "") {
  const wrap = h("div", { class: "chart" });
  const card = h("section", { class: `card chart-card ${extra}`, "aria-label": title },
    h("div", { class: "card-head" },
      h("div", {}, h("h2", {}, title), h("p", { class: "muted" }, sub)),
      legendEl),
    wrap);
  mount(wrap);
  return card;
}

function legend(items) {
  return h("ul", { class: "chart-legend", "aria-hidden": "true" },
    items.map(([key, label]) => h("li", { class: `key key-${key}` }, label)));
}

function listCard(title, sub, rows, tone, emptyText) {
  const max = Math.max(0, ...rows.map((r) => r.count));
  const body = max === 0
    ? h("p", { class: "muted list-empty" }, emptyText)
    : h("ul", { class: "bar-list" },
      rows.map((r) => {
        const fill = h("span", { class: `bar-fill bar-${tone}` });
        fill.style.width = `${r.count ? Math.max(1.5, (r.count / max) * 100) : 0}%`;
        return h("li", {},
          h("span", { class: "bar-name" }, r.name),
          h("span", { class: "bar-count mono" }, formatCount(r.count)),
          h("span", { class: "bar-track", "aria-hidden": "true" }, fill));
      }));
  return h("section", { class: "card chart-card", "aria-label": title },
    h("div", { class: "card-head" }, h("div", {}, h("h2", {}, title), h("p", { class: "muted" }, sub))),
    body);
}

function tooltip(wrap) {
  const title = h("strong", {});
  const rows = h("ul", {});
  const el = h("div", { class: "chart-tip", role: "status", "aria-live": "polite", hidden: true }, title, rows);
  wrap.append(el);
  return {
    show(x, y, heading, items) {
      title.textContent = heading;
      rows.replaceChildren(...items.map(([key, label, v]) =>
        h("li", { class: `key key-${key}` }, h("span", {}, label), h("span", { class: "mono" }, formatCount(v)))));
      el.hidden = false;
      const w = el.offsetWidth;
      const max = wrap.clientWidth - w - 4;
      el.style.left = `${Math.max(4, Math.min(max, x - w / 2))}px`;
      el.style.top = `${Math.max(0, y - el.offsetHeight - 10)}px`;
    },
    hide() {
      el.hidden = true;
    },
  };
}

function srTable(caption, head, rows) {
  return h("table", { class: "sr-only" },
    h("caption", {}, caption),
    h("thead", {}, h("tr", {}, head.map((c) => h("th", { scope: "col" }, c)))),
    h("tbody", {}, rows.map((r) => h("tr", {}, r.map((c, i) => (i === 0 ? h("th", { scope: "row" }, c) : h("td", {}, String(c))))))));
}

function renderSkeleton(view) {
  const block = (cls) => h("div", { class: `skel ${cls}` });
  view.replaceChildren(
    h("div", { class: "page-head", "aria-hidden": "true" }, h("div", {}, block("skel-title"), block("skel-line"))),
    h("div", { class: "kpis", "aria-hidden": "true" },
      Array.from({ length: 6 }, () => h("div", { class: "kpi" }, block("skel-label"), block("skel-kpi")))),
    h("div", { class: "card", "aria-hidden": "true" },
      h("div", { class: "card-head" }, h("div", {}, block("skel-h2"), block("skel-line"))),
      h("div", { class: "chart" }, block("skel-chart"))),
    h("p", { class: "sr-only", role: "status" }, "Loading traffic…"),
  );
}

function renderLoadError(view, message, retry) {
  view.replaceChildren(
    h("div", { class: "state" },
      h("div", { class: "state-icon state-danger" }, icon("alert")),
      h("h1", {}, "Couldn't load traffic"),
      h("p", { class: "muted" }, message),
      h("button", { type: "button", class: "btn btn-secondary", onclick: retry }, icon("refresh"), h("span", {}, "Try again"))),
  );
}

function renderNoAccess(container, me) {
  container.replaceChildren(
    h("div", { class: "state" },
      h("div", { class: "state-icon" }, icon("lock")),
      h("h1", {}, "No access to traffic"),
      h("p", { class: "muted" },
        `Your role (${me.role}) can send chat requests through PromptShield but can't view tenant audit data.`),
      h("p", { class: "muted" }, "If you need access, ask a tenant admin to assign you the analyst or admin role.")),
  );
}
