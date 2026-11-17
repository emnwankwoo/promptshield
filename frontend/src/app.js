import { apiFetch, login, logout } from "./api.js";

const $ = (id) => document.getElementById(id);

// Always write server or model data with textContent, never innerHTML,
// so returned content can't execute as HTML/JS (threat model T-33, C-35).
function setStatus(msg) {
  $("status").textContent = msg;
}

async function showSession() {
  const res = await apiFetch("/auth/me");
  if (!res.ok) return;
  const me = await res.json();
  $("who").textContent = me.email;
  $("role").textContent = me.role;
  $("login-form").hidden = true;
  $("session").hidden = false;
}

$("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  setStatus("Signing in…");
  try {
    await login($("email").value, $("password").value);
    $("password").value = "";
    setStatus("");
    await showSession();
  } catch (err) {
    setStatus(err.message);
  }
});

$("logout").addEventListener("click", async () => {
  await logout();
  $("session").hidden = true;
  $("login-form").hidden = false;
  setStatus("Signed out.");
});

showSession(); // resumes a session via the refresh cookie if one exists
