"""Role-based access control: roles map to explicit permissions.

Routes check *permissions*, not role names, so adding a role later never
requires touching route code. Anything not granted is denied (C-13).
"""

from enum import StrEnum


class Role(StrEnum):
    ADMIN = "admin"  # manages users, keys, and policies for their tenant
    ANALYST = "analyst"  # reviews audit logs and policies, read-only
    CLIENT = "client"  # application identity that calls the LLM gateway


class Permission(StrEnum):
    CHAT_INVOKE = "chat:invoke"
    AUDIT_READ = "audit:read"
    POLICY_READ = "policy:read"
    POLICY_WRITE = "policy:write"
    USERS_READ = "users:read"
    USERS_WRITE = "users:write"


ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.ADMIN: frozenset(Permission),
    Role.ANALYST: frozenset({Permission.AUDIT_READ, Permission.POLICY_READ}),
    Role.CLIENT: frozenset({Permission.CHAT_INVOKE}),
}


def permissions_for(role: Role) -> frozenset[Permission]:
    return ROLE_PERMISSIONS.get(role, frozenset())
