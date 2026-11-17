"""Load and save per-tenant guard policies."""

from sqlalchemy.orm import Session

from app.db.models import TenantPolicy, utcnow
from app.guards.policy import DEFAULT_POLICY, GuardPolicy


def get_policy(db: Session, tenant_id: str) -> GuardPolicy:
    row = db.get(TenantPolicy, tenant_id)
    # Re-validate on read, so a hand-edited row can't smuggle in unsafe values.
    return GuardPolicy.model_validate(row.policy) if row else DEFAULT_POLICY


def set_policy(db: Session, tenant_id: str, policy: GuardPolicy, updated_by: str) -> None:
    row = db.get(TenantPolicy, tenant_id)
    data = policy.model_dump(mode="json")
    if row is None:
        db.add(TenantPolicy(tenant_id=tenant_id, policy=data, updated_by=updated_by))
    else:
        row.policy = data
        row.updated_by = updated_by
        row.updated_at = utcnow()
    db.commit()
