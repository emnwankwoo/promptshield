"""Bootstrap the first tenant and admin user.

    python -m app.scripts.create_admin --tenant acme --email admin@acme.test

The password is read from PS_BOOTSTRAP_ADMIN_PASSWORD or prompted securely;
it is never accepted as a command-line argument (which would land in shell history).
"""

import argparse
import getpass
import os
import sys

from sqlalchemy import select

from app.db.models import Base, Tenant, User
from app.db.session import SessionLocal, engine
from app.security.passwords import hash_password
from app.security.roles import Role


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--email", required=True)
    args = parser.parse_args()

    password = os.environ.get("PS_BOOTSTRAP_ADMIN_PASSWORD") or getpass.getpass("Password: ")
    if len(password) < 12:
        print("Password must be at least 12 characters.", file=sys.stderr)
        return 1

    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        tenant = db.scalar(select(Tenant).where(Tenant.name == args.tenant))
        if tenant is None:
            tenant = Tenant(name=args.tenant)
            db.add(tenant)
            db.flush()
        if db.scalar(select(User).where(User.email == args.email.lower())):
            print("User already exists.", file=sys.stderr)
            return 1
        db.add(
            User(
                tenant_id=tenant.id,
                email=args.email.lower(),
                password_hash=hash_password(password),
                role=Role.ADMIN.value,
            )
        )
        db.commit()
    print(f"Created admin {args.email} in tenant {args.tenant}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
