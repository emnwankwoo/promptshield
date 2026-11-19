"""Policy ETag / If-Match: a stale save is rejected instead of overwriting (T-21, C-38)."""

from app.security.roles import Role
from tests.conftest import bearer, login


def _admin(client, make_user, email="admin@acme.test"):
    make_user(email, Role.ADMIN)
    return bearer(login(client, email))


def test_get_policy_returns_stable_etag(client, make_user):
    h = _admin(client, make_user)
    a = client.get("/admin/policy", headers=h)
    b = client.get("/admin/policy", headers=h)
    assert a.status_code == 200
    assert a.headers["ETag"].startswith('"') and a.headers["ETag"] == b.headers["ETag"]
    assert a.headers["Cache-Control"] == "no-store"


def test_put_with_matching_etag_succeeds_and_returns_new_etag(client, make_user):
    h = _admin(client, make_user)
    r = client.get("/admin/policy", headers=h)
    policy, etag = r.json(), r.headers["ETag"]
    policy["block_threshold"] = 0.8
    put = client.put("/admin/policy", json=policy, headers={**h, "If-Match": etag})
    assert put.status_code == 200, put.text
    assert put.headers["ETag"] != etag
    assert client.get("/admin/policy", headers=h).headers["ETag"] == put.headers["ETag"]


def test_stale_etag_is_rejected_with_412(client, make_user):
    h1 = _admin(client, make_user, "a1@acme.test")
    h2 = _admin(client, make_user, "a2@acme.test")
    first = client.get("/admin/policy", headers=h1)
    second = client.get("/admin/policy", headers=h2)

    # Admin 1 saves a change.
    p1 = first.json() | {"mode": "log_only"}
    assert (
        client.put("/admin/policy", json=p1, headers={**h1, "If-Match": first.headers["ETag"]})
    ).status_code == 200

    # Admin 2 saves from their older copy: must not silently undo admin 1.
    p2 = second.json() | {"block_threshold": 0.9}
    r = client.put("/admin/policy", json=p2, headers={**h2, "If-Match": second.headers["ETag"]})
    assert r.status_code == 412
    assert r.json()["code"] == "policy_conflict"
    assert r.headers["ETag"] != second.headers["ETag"]
    assert client.get("/admin/policy", headers=h1).json()["mode"] == "log_only"


def test_put_without_if_match_still_allowed_for_scripts(client, make_user):
    h = _admin(client, make_user)
    r = client.put("/admin/policy", json={"mode": "block"}, headers=h)
    assert r.status_code == 200


def test_cors_exposes_etag_and_allows_if_match(client):
    r = client.options(
        "/admin/policy",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "PUT",
            "Access-Control-Request-Headers": "if-match,authorization,content-type",
        },
    )
    assert r.status_code == 200
    assert "if-match" in r.headers["access-control-allow-headers"].lower()
