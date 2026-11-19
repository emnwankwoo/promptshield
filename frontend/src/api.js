// API client with safe token handling for the dashboard.
//
// - The access token lives only in memory (never localStorage/sessionStorage), so a
//   script injected later can't read it from storage (threat model T-23, C-37).
// - The refresh token is an HttpOnly, SameSite=Strict cookie scoped to /auth that
//   JavaScript can't read at all.
// - Cookie-authenticated calls send the custom CSRF header the API requires.
// - The API origin comes from <meta name="ps-api-base">, and must also be listed in
//   the page's CSP connect-src, so the page can't be pointed at another host.

const meta = document.querySelector('meta[name="ps-api-base"]');
export const API_BASE = (meta?.content || "http://localhost:8000").replace(/\/$/, "");
const CSRF_HEADER = { "X-Requested-By": "promptshield-dashboard" };

let accessToken = null;
let onSessionExpired = () => {};

export class ApiError extends Error {
  constructor(status, body, message) {
    super(message);
    this.status = status;
    this.body = body;
  }
}

export function setSessionExpiredHandler(fn) {
  onSessionExpired = fn;
}

async function readJson(res) {
  const type = res.headers.get("content-type") || "";
  if (!type.includes("application/json")) return null;
  try {
    return await res.json();
  } catch {
    return null;
  }
}

async function send(url, init) {
  try {
    return await fetch(url, init);
  } catch {
    throw new ApiError(0, null, `Can't reach the PromptShield API at ${API_BASE}.`);
  }
}

export async function login(email, password) {
  const body = new URLSearchParams({ username: email, password });
  const res = await send(`${API_BASE}/auth/token`, { method: "POST", body, credentials: "include" });
  if (res.ok) {
    accessToken = (await res.json()).access_token;
    return;
  }
  const messages = {
    401: "Email or password is incorrect.",
    422: "Enter a valid email and a password of at least 12 characters.",
    429: "Too many sign-in attempts. Wait a minute, then try again.",
  };
  throw new ApiError(res.status, await readJson(res), messages[res.status] || "Sign-in failed. Try again.");
}

export async function refresh() {
  let res;
  try {
    res = await send(`${API_BASE}/auth/refresh`, { method: "POST", headers: CSRF_HEADER, credentials: "include" });
  } catch {
    return false;
  }
  if (!res.ok) {
    accessToken = null;
    return false;
  }
  accessToken = (await res.json()).access_token;
  return true;
}

/** Fetch with the bearer token; on 401, refresh once and retry. Returns { res, data }. */
export async function apiFetch(path, options = {}, retry = true) {
  const headers = { ...(options.headers || {}) };
  if (accessToken) headers.Authorization = `Bearer ${accessToken}`;
  const res = await send(`${API_BASE}${path}`, { ...options, headers });
  if (res.status === 401 && retry) {
    if (await refresh()) return apiFetch(path, options, false);
    onSessionExpired();
  }
  return { res, data: await readJson(res) };
}

export async function logout() {
  try {
    await send(`${API_BASE}/auth/logout`, { method: "POST", headers: CSRF_HEADER, credentials: "include" });
  } finally {
    accessToken = null;
  }
}

export function hasToken() {
  return accessToken !== null;
}
