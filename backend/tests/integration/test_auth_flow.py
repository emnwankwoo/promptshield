"""Login, lockout, refresh rotation, reuse detection, logout (T-02, T-03, T-04)."""

from app.security.roles import Role
from tests.conftest import CSRF, PASSWORD, bearer, login


def test_login_success_sets_hardened_refresh_cookie(client, make_user):
    make_user("admin@acme.test", Role.ADMIN)
    r = client.post("/auth/token", data={"username": "ADMIN@acme.test ", "password": PASSWORD})
    assert r.status_code == 200
    body = r.json()
    assert body["token_type"] == "bearer" and body["expires_in"] == 900
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "path=/auth" in cookie


def test_unknown_user_and_wrong_password_look_identical(client, make_user):
    make_user("a@acme.test", Role.CLIENT)
    wrong_pw = client.post("/auth/token", data={"username": "a@acme.test", "password": "nope"})
    unknown = client.post("/auth/token", data={"username": "x@acme.test", "password": "nope"})
    assert wrong_pw.status_code == unknown.status_code == 401
    assert wrong_pw.json() == unknown.json() == {"detail": "Incorrect email or password"}


def test_inactive_user_cannot_log_in(client, make_user):
    make_user("gone@acme.test", Role.CLIENT, active=False)
    r = client.post("/auth/token", data={"username": "gone@acme.test", "password": PASSWORD})
    assert r.status_code == 401


def test_account_locks_after_repeated_failures(client, make_user, monkeypatch):
    from app.security.rate_limit import limiter

    monkeypatch.setattr(limiter, "enabled", False)  # isolate lockout from rate limiting
    make_user("v@acme.test", Role.CLIENT)
    for _ in range(5):
        client.post("/auth/token", data={"username": "v@acme.test", "password": "wrong"})
    # Correct password is now refused because the account is locked.
    r = client.post("/auth/token", data={"username": "v@acme.test", "password": PASSWORD})
    assert r.status_code == 401


def test_login_is_rate_limited(client, make_user):
    make_user("r@acme.test", Role.CLIENT)
    codes = [
        client.post("/auth/token", data={"username": "r@acme.test", "password": "x"}).status_code
        for _ in range(6)
    ]
    assert codes[:5] == [401] * 5 and codes[5] == 429


def test_me_requires_valid_token(client, make_user):
    make_user("m@acme.test", Role.ANALYST)
    assert client.get("/auth/me").status_code == 401
    assert client.get("/auth/me", headers=bearer("garbage")).status_code == 401
    r = client.get("/auth/me", headers=bearer(login(client, "m@acme.test")))
    assert r.status_code == 200
    assert r.json()["role"] == "analyst"
    assert r.json()["permissions"] == ["audit:read", "policy:read"]


def test_refresh_rotates_token(client, make_user):
    make_user("f@acme.test", Role.CLIENT)
    login(client, "f@acme.test")
    first = client.cookies.get("ps_refresh")
    r = client.post("/auth/refresh", headers=CSRF)
    assert r.status_code == 200 and r.json()["access_token"]
    assert client.cookies.get("ps_refresh") != first


def test_refresh_requires_csrf_header(client, make_user):
    make_user("c@acme.test", Role.CLIENT)
    login(client, "c@acme.test")
    assert client.post("/auth/refresh").status_code == 403


def test_refresh_token_reuse_revokes_whole_family(client, make_user):
    make_user("s@acme.test", Role.CLIENT)
    login(client, "s@acme.test")
    stolen = client.cookies.get("ps_refresh")

    assert client.post("/auth/refresh", headers=CSRF).status_code == 200  # legit rotation
    legit_new = client.cookies.get("ps_refresh")

    client.cookies.set("ps_refresh", stolen, path="/auth")  # attacker replays the old one
    assert client.post("/auth/refresh", headers=CSRF).status_code == 401

    client.cookies.set("ps_refresh", legit_new, path="/auth")  # family is now dead too
    assert client.post("/auth/refresh", headers=CSRF).status_code == 401


def test_logout_revokes_refresh_token(client, make_user):
    make_user("l@acme.test", Role.CLIENT)
    login(client, "l@acme.test")
    token = client.cookies.get("ps_refresh")
    assert client.post("/auth/logout", headers=CSRF).status_code == 204
    client.cookies.set("ps_refresh", token, path="/auth")
    assert client.post("/auth/refresh", headers=CSRF).status_code == 401


def test_security_headers_present(client):
    r = client.get("/health")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-request-id"]


def test_cors_rejects_unknown_origin(client):
    r = client.options(
        "/auth/token",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"},
    )
    assert "access-control-allow-origin" not in r.headers
