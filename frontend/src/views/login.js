import { login } from "../api.js";
import { h, icon, logoMark } from "../dom.js";

export function renderLogin(root, { onSuccess, notice }) {
  const error = h("p", { class: "form-error", id: "login-error", role: "alert", hidden: true });
  const email = h("input", {
    id: "email",
    name: "email",
    type: "email",
    required: true,
    autocomplete: "username",
    spellcheck: "false",
    "aria-describedby": "login-error",
  });
  const password = h("input", {
    id: "password",
    name: "password",
    type: "password",
    required: true,
    minLength: 12,
    autocomplete: "current-password",
    "aria-describedby": "login-error",
  });
  const reveal = h(
    "button",
    {
      type: "button",
      class: "input-affix",
      "aria-label": "Show password",
      "aria-pressed": "false",
      onclick: () => {
        const show = password.type === "password";
        password.type = show ? "text" : "password";
        reveal.setAttribute("aria-pressed", String(show));
        reveal.setAttribute("aria-label", show ? "Hide password" : "Show password");
      },
    },
    icon("eye"),
  );
  const submit = h("button", { type: "submit", class: "btn btn-primary btn-block" }, "Sign in");

  function showError(msg) {
    error.textContent = msg;
    error.hidden = !msg;
  }

  const form = h(
    "form",
    {
      class: "login-form",
      novalidate: true,
      onsubmit: async (event) => {
        event.preventDefault();
        if (!email.value.trim() || !email.checkValidity()) {
          showError("Enter your work email address.");
          email.focus();
          return;
        }
        if (password.value.length < 12) {
          showError("Passwords are at least 12 characters.");
          password.focus();
          return;
        }
        showError("");
        submit.disabled = true;
        submit.setAttribute("aria-busy", "true");
        submit.textContent = "Signing in…";
        try {
          await login(email.value.trim(), password.value);
          password.value = "";
          await onSuccess();
        } catch (err) {
          showError(err.message);
          password.select();
          password.focus();
        } finally {
          submit.disabled = false;
          submit.removeAttribute("aria-busy");
          submit.textContent = "Sign in";
        }
      },
    },
    h("div", { class: "field" }, h("label", { for: "email" }, "Email"), email),
    h(
      "div",
      { class: "field" },
      h("label", { for: "password" }, "Password"),
      h("div", { class: "input-group" }, password, reveal),
    ),
    error,
    submit,
  );

  const card = h(
    "section",
    { class: "login-card", "aria-labelledby": "login-title" },
    h("div", { class: "brand brand-lg" }, logoMark(), h("span", {}, "PromptShield")),
    h("h1", { id: "login-title", class: "login-title" }, "Sign in to the guard console"),
    h("p", { class: "muted" }, "Manage how your tenant's LLM traffic is screened."),
    notice ? h("p", { class: "notice", role: "status" }, notice) : null,
    form,
    h(
      "p",
      { class: "login-foot" },
      icon("lock"),
      h("span", {}, "Access token stays in memory; the refresh token is an HttpOnly cookie."),
    ),
  );

  root.replaceChildren(h("main", { class: "login-shell", id: "main" }, card));
  email.focus();
}
