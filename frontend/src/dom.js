// Tiny DOM builder. Text always goes through textContent / createTextNode and is
// never parsed as HTML, so server or model data can't run as script (T-33, C-35).
// CI fails if any HTML-parsing DOM sink or string-eval appears in frontend/src
// (see the "frontend" job in .github/workflows/ci.yml).

const SVG_NS = "http://www.w3.org/2000/svg";

/**
 * h("button", { class: "btn", type: "button", onclick: fn }, "Save")
 * Children may be strings, numbers, nodes, arrays, or null/false (skipped).
 */
export function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  applyAttrs(el, attrs);
  append(el, children);
  return el;
}

export function svg(tag, attrs = {}, ...children) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
  append(el, children);
  return el;
}

function applyAttrs(el, attrs) {
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key.startsWith("on") && typeof value === "function") {
      el.addEventListener(key.slice(2), value);
    } else if (key === "class") {
      el.className = value;
    } else if (key === "dataset") {
      Object.assign(el.dataset, value);
    } else if (key in el && typeof value !== "string") {
      el[key] = value; // properties like checked, disabled, value
    } else {
      el.setAttribute(key, value === true ? "" : String(value));
    }
  }
}

function append(el, children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
}

export function clear(el) {
  el.replaceChildren();
  return el;
}

let idCounter = 0;
export function uid(prefix = "f") {
  idCounter += 1;
  return `${prefix}-${idCounter}`;
}

/** The PromptShield mark: a shield with a check-slot, drawn at 20px. */
export function logoMark() {
  return svg(
    "svg",
    { viewBox: "0 0 24 24", width: 20, height: 20, fill: "none", "aria-hidden": "true", class: "mark" },
    svg("path", {
      d: "M12 2.5 4 5.5v6.2c0 4.6 3.3 8.6 8 9.8 4.7-1.2 8-5.2 8-9.8V5.5l-8-3Z",
      stroke: "currentColor",
      "stroke-width": 1.6,
      "stroke-linejoin": "round",
    }),
    svg("path", { d: "M8 12h8", stroke: "currentColor", "stroke-width": 1.6, "stroke-linecap": "round" }),
    svg("path", { d: "M10 15.5h4", stroke: "currentColor", "stroke-width": 1.6, "stroke-linecap": "round" }),
  );
}

export function icon(name) {
  const paths = {
    lock: ["M7 11V8a5 5 0 0 1 10 0v3", "M5.5 11h13v9.5h-13z"],
    eye: ["M2.5 12s3.5-6.5 9.5-6.5 9.5 6.5 9.5 6.5-3.5 6.5-9.5 6.5S2.5 12 2.5 12Z", "M12 9.5a2.5 2.5 0 1 1 0 5 2.5 2.5 0 0 1 0-5Z"],
    alert: ["M12 3.5 2.5 20h19L12 3.5Z", "M12 10v4.5", "M12 17.2v.3"],
    x: ["M6 6l12 12", "M18 6 6 18"],
    check: ["M5 12.5l4.5 4.5L19 7.5"],
    refresh: ["M20 11a8 8 0 1 0-2.3 5.7", "M20 4.5V11h-6.5"],
    out: ["M15 4.5h4.5v15H15", "M10.5 8 6.5 12l4 4", "M6.5 12H16"],
  };
  return svg(
    "svg",
    { viewBox: "0 0 24 24", width: 16, height: 16, fill: "none", "aria-hidden": "true", class: "icon" },
    ...(paths[name] || []).map((d) =>
      svg("path", { d, stroke: "currentColor", "stroke-width": 1.7, "stroke-linecap": "round", "stroke-linejoin": "round" }),
    ),
  );
}
