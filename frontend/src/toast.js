import { h, icon } from "./dom.js";

let region;

/** Polite, auto-dismissing status message. Text only (textContent). */
export function toast(message, tone = "info") {
  if (!region) {
    region = h("div", { class: "toasts", role: "status", "aria-live": "polite" });
    document.body.append(region);
  }
  const el = h("div", { class: `toast toast-${tone}` }, tone === "ok" ? icon("check") : null, h("span", {}, message));
  region.append(el);
  setTimeout(() => el.classList.add("is-leaving"), 3600);
  setTimeout(() => el.remove(), 4000);
}
