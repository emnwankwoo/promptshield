import { apiFetch, logout, refresh, setSessionExpiredHandler } from "./api.js";
import { h, icon, logoMark } from "./dom.js";
import { renderLogin } from "./views/login.js";
import { renderPolicy } from "./views/policy.js";

// All rendering goes through dom.js (createElement + textContent), never HTML strings,
// so server or model data can't execute as HTML/JS (threat model T-33, C-35).

const root = document.getElementById("app");
let current = null; // view handle, used to warn about unsaved edits

function showLogin(notice) {
  current = null;
  document.body.classList.remove("has-savebar");
  document.title = "Sign in · PromptShield";
  renderLogin(root, { onSuccess: showApp, notice });
}

async function showApp() {
  const { res, data: me } = await apiFetch("/auth/me");
  if (!res.ok || !me) return showLogin();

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
    h("span", {}, "Sign out"),
  );

  const header = h(
    "header",
    { class: "topbar" },
    h("div", { class: "topbar-inner" },
      h("div", { class: "brand" }, logoMark(), h("span", {}, "PromptShield")),
      h("nav", { class: "topnav", "aria-label": "Primary" },
        h("a", { href: "#policy", class: "topnav-link", "aria-current": "page" }, "Guard policy")),
      h("div", { class: "who" },
        h("div", { class: "who-text" },
          h("span", { class: "who-email", title: me.email }, me.email),
          h("span", { class: "who-tenant mono", title: `Tenant ${me.tenant_id}` }, `tenant ${String(me.tenant_id).slice(0, 8)}`)),
        h("span", { class: `role role-${me.role}` }, me.role),
        signOut)),
  );

  const main = h("main", { class: "content", id: "main", tabindex: "-1" });
  root.replaceChildren(h("a", { href: "#main", class: "skip" }, "Skip to content"), header, main);
  document.title = "Guard policy · PromptShield";
  current = renderPolicy(main, me);
}

setSessionExpiredHandler(() => showLogin("Your session expired. Sign in again."));

// Resume via the HttpOnly refresh cookie if one exists; otherwise show sign-in.
(async () => {
  if (await refresh()) await showApp();
  else showLogin();
})();
