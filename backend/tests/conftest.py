import os

# Configure the app for tests *before* importing it.
os.environ.update(
    {
        "PS_ENV": "test",
        "PS_DATABASE_URL": "sqlite://",
        "PS_JWT_SECRET": "test-secret-that-is-at-least-32-characters-long",
        "PS_COOKIE_SECURE": "false",  # TestClient talks plain HTTP
        "PS_LOGIN_RATE_LIMIT": "5/minute",
    }
)

from collections.abc import Callable, Iterator

import pytest
from fastapi.testclient import TestClient

from app.db.models import Base, Tenant, User
from app.db.session import SessionLocal, engine
from app.main import app
from app.security.passwords import hash_password
from app.security.rate_limit import limiter
from app.security.roles import Role

PASSWORD = "correct-horse-battery-staple"
CSRF = {"X-Requested-By": "promptshield-dashboard"}


@pytest.fixture(autouse=True)
def _fresh_db() -> Iterator[None]:
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    limiter.reset()
    yield


@pytest.fixture
def client() -> Iterator[TestClient]:
    with TestClient(app) as c:
        yield c


@pytest.fixture
def make_user() -> Callable[..., User]:
    def _make(email: str, role: Role, tenant: str = "acme", active: bool = True) -> User:
        with SessionLocal() as db:
            t = db.query(Tenant).filter_by(name=tenant).one_or_none()
            if t is None:
                t = Tenant(name=tenant)
                db.add(t)
                db.flush()
            u = User(
                tenant_id=t.id,
                email=email,
                password_hash=hash_password(PASSWORD),
                role=role.value,
                is_active=active,
            )
            db.add(u)
            db.commit()
            return u

    return _make


def login(client: TestClient, email: str, password: str = PASSWORD) -> str:
    r = client.post("/auth/token", data={"username": email, "password": password})
    assert r.status_code == 200, r.text
    return str(r.json()["access_token"])


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}
