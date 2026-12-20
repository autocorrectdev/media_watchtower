"""Media Watchtower authentication helpers.

Passwords are stored as bcrypt hashes. Hashes created by older Watchtower
versions used a salted SHA-256 scheme ("<salt>$<hex>"); those still verify
here and are flagged for upgrade so the caller can re-hash with bcrypt on
the next successful login.
"""

import hashlib
import hmac

try:
    import bcrypt
except ImportError:  # pragma: no cover - requirements.txt installs bcrypt
    bcrypt = None


def hash_password(password):
    """Hash a plaintext password with bcrypt."""
    if bcrypt is None:
        raise RuntimeError("bcrypt is not installed; run: pip install bcrypt")
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def _verify_legacy(stored, password):
    try:
        salt, hashed = stored.split("$", 1)
    except ValueError:
        return False
    candidate = hashlib.sha256(password.encode() + salt.encode()).hexdigest()
    return hmac.compare_digest(candidate, hashed)


def verify_password(stored, password):
    """Return (ok, needs_upgrade) for a stored hash against a candidate."""
    if not stored or password is None:
        return False, False
    if stored.startswith("$2"):  # bcrypt ($2a$ / $2b$ / $2y$)
        if bcrypt is None:
            return False, False
        try:
            return bcrypt.checkpw(password.encode(), stored.encode()), False
        except ValueError:
            return False, False
    if "$" in stored:  # legacy salted SHA-256
        ok = _verify_legacy(stored, password)
        return ok, ok  # upgrade to bcrypt after a successful legacy login
    return False, False


def password_policy_error(password):
    """Return a human readable policy violation, or None when acceptable."""
    if password is None or len(password) < 8:
        return "Password requires at least 8 characters."
    if not any(c.isdigit() for c in password):
        return "Password requires at least 1 standard numeral."
    return None
