"""Password hashing with Argon2id (C-05)."""

from pwdlib import PasswordHash

_hasher = PasswordHash.recommended()  # Argon2id with OWASP-recommended parameters

# Verifying against this when a user doesn't exist keeps response timing similar
# for "unknown email" and "wrong password", which makes account enumeration harder.
DUMMY_HASH = _hasher.hash("not-a-real-password-used-for-timing-only")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    return _hasher.verify(password, password_hash)
