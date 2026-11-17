// Minimal API client showing safe token handling for the dashboard.
//
// - The access token lives only in memory (never localStorage), so a script
//   injected later can't read it from storage (threat model T-23, C-37).
// - The refresh token is an HttpOnly cookie that JavaScript can't see at all.
// - Cookie-authenticated calls send the custom CSRF header the API requires.

export const API_BASE = "http://localhost:8000";
const CSRF_HEADER = { "X-Requested-By": "promptshield-dashboard" };

let accessToken = null;

export async function login(email, password) {
  const body = new URLSearchParams({ username: email, password });
  const res = await fetch(`${API_BASE}/auth/token`, {
    method: "POST",
    body,
    credentials: "include",
  });
  if (!res.ok) throw new Error(res.status === 429 ? "Too many attempts. Wait a minute." : "Sign-in failed.");
  accessToken = (await res.json()).access_token;
}

async function refresh() {
  const res = await fetch(`${API_BASE}/auth/refresh`, {
    method: "POST",
    headers: CSRF_HEADER,
    credentials: "include",
  });
  if (!res.ok) {
    accessToken = null;
    return false;
  }
  accessToken = (await res.json()).access_token;
  return true;
}

export async function apiFetch(path, options = {}, retry = true) {
  const headers = { ...(options.headers || {}) };
  if (accessToken) headers.Authorization = `Bearer ${accessToken}`;
  const res = await fetch(`${API_BASE}${path}`, { ...options, headers });
  if (res.status === 401 && retry && (await refresh())) {
    return apiFetch(path, options, false); // retry once with a fresh token
  }
  return res;
}

export async function logout() {
  await fetch(`${API_BASE}/auth/logout`, {
    method: "POST",
    headers: CSRF_HEADER,
    credentials: "include",
  });
  accessToken = null;
}
