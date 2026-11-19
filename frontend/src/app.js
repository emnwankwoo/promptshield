import { apiFetch, logout, refresh, setSessionExpiredHandler } from "./api.js";
import { h, icon, logoMark } from "./dom.js";
import { renderLogin } from "./views/login.js";
import { renderPolicy } from "./views/policy.js";
import { renderTraffic } from "./views/traffic.js";

// All rendering goes through dom.js (createElement + textContent), never HTML strings,
// so server or model data can't execute as HTML/JS (threat model T-33, C-35).

const root = document.getElementById("app");
let current = null; // view handle: { hasUnsaved(), destroy?() }
let currentRoute = null;
let session = null; // { me, main, links }

// Hash routes. A link only appears if the role has the permission the API checks;
// the API still enforces it, this just avoids showing dead ends (C-37).
const ROUTES = {
  traffic: { label: "Traffic", permission: "audit:read", title: "Traffic", render: renderTraffic },
  policy: { label: "Guard policy", permission: "policy:read", title: "Guard policy", render: renderPolicy },
};

function allowedRoutes(me) {
  return Object.keys(ROUTES).filter((k) => me.permissions.includes(ROUTES[k].permission));
}

function routeFromHash(me) {
  const key = location.hash.replace(/^#/, "");
  const allowed = allowedRoutes(me);
  if (ROUTES[key]) return key; // a disallowed route renders its own no-access state
  return allowed[0] || "traffic";
}

function navigate({ focus = true } = {}) {
  if (!session) return;
  const next = routeFromHash(session.me);
  if (next === currentRoute) return;
  if (current?.hasUnsaved() && !window.confirm("Leave this page and discard unsaved policy changes?")) {
    history.replaceState(null, "", `#${currentRoute}`);
    return;
  }
  current?.destroy?.();
  currentRoute = next;
  for (const [key, link] of Object.entries(session.links)) {
    if (key === next) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  document.title = `${ROUTES[next].title} · PromptShield`;
  current = ROUTES[next].render(session.main, session.me);
  if (focus) session.main.focus();
}

// Only route hashes count; "#main" from the skip link must not switch views.
window.addEventListener("hashchange", () => {
  if (ROUTES[location.hash.replace(/^#/, "")]) navigate();
});

function showLogin(notice) {
  current?.destroy?.();
  current = null;
  currentRoute = null;
  session = null;
  document.body.classList.remove("has-savebar");
  document.title = "Sign in · PromptShield";
  renderLogin(root, { onSuccess: showApp, notice });
}

async function showApp() {
  const { res, data: me } = await apiFetch("/auth/me");
  if (!res.ok || !me) return showLogin();

  const links = Object.fromEntries(
    allowedRoutes(me).map((k) => [k, h("a", { href: `#${k}`, class: "topnav-link" }, ROUTES[k].label)]),
  );

  const signOut = h(
    "button",
    {
      type: "button",
      class: "btn btn-ghost btn-sm",
      onclick: async () => {
        if (current?.hasUnsaved() && !window.confirm("Sign out and discard unsaved policy changes?")) return;
        signOut.disabled = true;
        await logout();
        showLogin("You're signed out.");
      },
    },
    icon("out"),
    h("span", { class: "signout-label" }, "Sign out"),
  );

  const header = h(
    "header",
    { class: "topbar" },
    h("div", { class: "topbar-inner" },
      h("div", { class: "brand" }, logoMark(), h("span", {}, "PromptShield")),
      h("nav", { class: "topnav", "aria-label": "Primary" },
        Object.values(links)),
      h("div", { class: "who" },
        h("div", { class: "who-text" },
          h("span", { class: "who-email", title: me.email }, me.email),
          h("span", { class: "who-tenant mono", title: `Tenant ${me.tenant_id}` }, `tenant ${String(me.tenant_id).slice(0, 8)}`)),
        h("span", { class: `role role-${me.role}` }, me.role),
        signOut)),
  );

  const main = h("main", { class: "content", id: "main", tabindex: "-1" });
  root.replaceChildren(h("a", { href: "#main", class: "skip" }, "Skip to content"), header, main);
  session = { me, main, links };
  navigate({ focus: false });
}

setSessionExpiredHandler(() => showLogin("Your session expired. Sign in again."));

// Resume via the HttpOnly refresh cookie if one exists; otherwise show sign-in.
(async () => {
  if (await refresh()) await showApp();
  else showLogin();
})();
