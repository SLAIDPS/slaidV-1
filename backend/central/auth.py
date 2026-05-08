"""SLAID Authentication utilities — password hashing, JWT, random ID generation."""
from __future__ import annotations
import secrets
import hashlib
from datetime import datetime, timedelta, timezone


def hash_password(password: str) -> str:
    """Hash password with SHA-256 (bcrypt if available)."""
    try:
        import bcrypt
        return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    except ImportError:
        # Fallback if bcrypt not installed
        salt = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
        return f"sha256${salt}${hashlib.sha256(f'{salt}{password}'.encode()).hexdigest()}"


def verify_password(password: str, hashed: str) -> bool:
    """Verify password against hash."""
    if hashed.startswith("sha256$"):
        _, salt, _ = hashed.split("$", 2)
        computed = f"sha256${salt}${hashlib.sha256(f'{salt}{password}'.encode()).hexdigest()}"
        return secrets.compare_digest(computed, hashed)
    try:
        import bcrypt
        return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))
    except ImportError:
        return False


def create_jwt_token(user_id: str, username: str, role: str, secret: str,
                      algorithm: str = "HS256", expire_minutes: int = 60) -> str:
    """Create a JWT token."""
    try:
        import jwt
        payload = {
            "sub": user_id,
            "username": username,
            "role": role,
            "exp": datetime.now(timezone.utc) + timedelta(minutes=expire_minutes),
            "iat": datetime.now(timezone.utc),
        }
        return jwt.encode(payload, secret, algorithm=algorithm)
    except ImportError:
        import base64, json
        # Fallback: simple token (NOT for production)
        token_data = f"{user_id}:{username}:{role}:{secrets.token_hex(16)}"
        return base64.urlsafe_b64encode(token_data.encode()).decode()


def verify_jwt_token(token: str, secret: str, algorithm: str = "HS256") -> dict | None:
    """Verify and decode a JWT token. Returns payload or None."""
    try:
        import jwt
        return jwt.decode(token, secret, algorithms=[algorithm])
    except ImportError:
        import base64
        try:
            data = base64.urlsafe_b64decode(token).decode()
            parts = data.split(":")
            return {"sub": parts[0], "username": parts[1], "role": parts[2]}
        except Exception:
            return None
    except Exception:
        return None


def random_id(prefix: str = "") -> str:
    """Generate a random ID with optional prefix."""
    return f"{prefix}_{secrets.token_hex(8)}"