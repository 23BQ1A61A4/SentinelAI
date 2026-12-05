"""
SentinelAI Security Utilities
Provides memory-hard salted password hashing (Argon2/bcrypt if installed, else stdlib scrypt)
and RFC 7519 HS256 signed, expiring JWT token generation/verification.
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..config import DATABASE_PATH, JWT_EXPIRE_SECONDS, JWT_SECRET_PATH

# Optional strong third-party KDF libraries
try:
    from argon2 import PasswordHasher as _Argon2Hasher
    _ARGON2 = _Argon2Hasher()
except Exception:
    _ARGON2 = None

try:
    import bcrypt as _bcrypt
except Exception:
    _bcrypt = None


def _get_jwt_secret() -> bytes:
    """
    Loads JWT signing key from SENTINEL_JWT_SECRET environment variable or a
    gitignored local runtime secret file (never hardcoded in source).
    """
    env_secret = os.getenv("SENTINEL_JWT_SECRET", "").strip()
    if env_secret:
        return env_secret.encode("utf-8")

    secret_file = Path(JWT_SECRET_PATH)
    secret_file.parent.mkdir(parents=True, exist_ok=True)
    if secret_file.exists():
        stored = secret_file.read_text(encoding="utf-8").strip()
        if len(stored) >= 32:
            return stored.encode("utf-8")

    generated = secrets.token_urlsafe(48)
    secret_file.write_text(generated, encoding="utf-8")
    try:
        os.chmod(secret_file, 0o600)
    except Exception:
        pass
    return generated.encode("utf-8")


def is_strong_password_hash(stored_hash: str) -> bool:
    """Returns True if stored hash uses a salted adaptive/memory-hard KDF."""
    if not stored_hash:
        return False
    return stored_hash.startswith(("$argon2", "$2a$", "$2b$", "$2y$", "scrypt$", "pbkdf2_sha256$"))


def hash_password(password: str) -> str:
    """
    Hashes password with Argon2 (if available), bcrypt (if available),
    or stdlib salted scrypt (n=16384, r=8, p=1) with a per-user 16-byte random salt.
    """
    if _ARGON2 is not None:
        return _ARGON2.hash(password)

    if _bcrypt is not None:
        return _bcrypt.hashpw(password.encode("utf-8"), _bcrypt.gensalt(rounds=12)).decode("utf-8")

    salt = secrets.token_bytes(16)
    if hasattr(hashlib, "scrypt"):
        n, r, p = 16384, 8, 1
        dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32)
        salt_b64 = base64.b64encode(salt).decode("ascii")
        dk_b64 = base64.b64encode(dk).decode("ascii")
        return f"scrypt${n}${r}${p}${salt_b64}${dk_b64}"

    iterations = 600000
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=32)
    salt_b64 = base64.b64encode(salt).decode("ascii")
    dk_b64 = base64.b64encode(dk).decode("ascii")
    return f"pbkdf2_sha256${iterations}${salt_b64}${dk_b64}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verifies plaintext password against stored strong hash in constant time."""
    if not password or not stored_hash:
        return False

    try:
        if stored_hash.startswith("$argon2") and _ARGON2 is not None:
            return bool(_ARGON2.verify(stored_hash, password))

        if stored_hash.startswith(("$2a$", "$2b$", "$2y$")) and _bcrypt is not None:
            return bool(_bcrypt.checkpw(password.encode("utf-8"), stored_hash.encode("utf-8")))

        if stored_hash.startswith("scrypt$"):
            parts = stored_hash.split("$")
            if len(parts) != 6:
                return False
            _, n_s, r_s, p_s, salt_b64, expected_b64 = parts
            salt = base64.b64decode(salt_b64.encode("ascii"))
            expected = base64.b64decode(expected_b64.encode("ascii"))
            derived = hashlib.scrypt(
                password.encode("utf-8"),
                salt=salt,
                n=int(n_s),
                r=int(r_s),
                p=int(p_s),
                dklen=len(expected),
            )
            return hmac.compare_digest(derived, expected)

        if stored_hash.startswith("pbkdf2_sha256$"):
            parts = stored_hash.split("$")
            if len(parts) != 4:
                return False
            _, iter_s, salt_b64, expected_b64 = parts
            salt = base64.b64decode(salt_b64.encode("ascii"))
            expected = base64.b64decode(expected_b64.encode("ascii"))
            derived = hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                salt,
                int(iter_s),
                dklen=len(expected),
            )
            return hmac.compare_digest(derived, expected)
    except Exception:
        return False

    return False


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode((segment + padding).encode("ascii"))


def create_access_token(
    username: str,
    role: str,
    user_id: int,
    expires_seconds: Optional[int] = None,
) -> str:
    """Creates a signed, expiring HS256 JWT token."""
    ttl = expires_seconds if expires_seconds is not None else JWT_EXPIRE_SECONDS
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": username,
        "uid": user_id,
        "role": role,
        "iat": now,
        "exp": now + ttl,
        "jti": secrets.token_hex(12),
    }
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = hmac.new(_get_jwt_secret(), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(signature)}"


def verify_access_token(token: str) -> Optional[Dict[str, Any]]:
    """Verifies HS256 JWT signature and expiration. Returns payload dict or None."""
    if not token or not isinstance(token, str):
        return None

    parts = token.strip().split(".")
    if len(parts) != 3:
        return None

    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        if header.get("alg") != "HS256":
            return None

        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(_get_jwt_secret(), signing_input, hashlib.sha256).digest()
        provided_sig = _b64url_decode(sig_b64)
        if not hmac.compare_digest(expected_sig, provided_sig):
            return None

        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        exp = int(payload.get("exp", 0))
        if exp <= int(time.time()):
            return None
        if not payload.get("sub") or not payload.get("role"):
            return None
        return payload
    except Exception:
        return None


# ---------------- Temporary Sliding-Window Login Rate Limiter ----------------
LOGIN_RATE_LIMIT_MAX_ATTEMPTS = 5
LOGIN_RATE_LIMIT_WINDOW_SECONDS = 60
LOGIN_RATE_LIMIT_COOLDOWN_SECONDS = 120

_login_rate_lock = threading.Lock()
_login_attempts: Dict[str, List[float]] = {}
_login_blocked_until: Dict[str, float] = {}


def _rate_db_connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DATABASE_PATH, timeout=5.0)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS login_rate_limits (
            identifier TEXT PRIMARY KEY,
            failures_json TEXT NOT NULL,
            blocked_until REAL NOT NULL DEFAULT 0.0
        )
    """)
    return conn


def _load_rate_state(key: str) -> Tuple[List[float], float]:
    try:
        conn = _rate_db_connect()
        cur = conn.cursor()
        cur.execute("SELECT failures_json, blocked_until FROM login_rate_limits WHERE identifier = ?", (key,))
        row = cur.fetchone()
        conn.close()
        if row:
            failures = json.loads(row[0] or "[]")
            return [float(x) for x in failures], float(row[1] or 0.0)
        return [], 0.0
    except Exception:
        return list(_login_attempts.get(key, [])), float(_login_blocked_until.get(key, 0.0))


def _save_rate_state(key: str, failures: List[float], blocked_until: float) -> None:
    if failures:
        _login_attempts[key] = failures
    else:
        _login_attempts.pop(key, None)
    if blocked_until > 0.0:
        _login_blocked_until[key] = blocked_until
    else:
        _login_blocked_until.pop(key, None)

    try:
        conn = _rate_db_connect()
        if not failures and blocked_until <= 0.0:
            conn.execute("DELETE FROM login_rate_limits WHERE identifier = ?", (key,))
        else:
            conn.execute(
                """
                INSERT INTO login_rate_limits (identifier, failures_json, blocked_until)
                VALUES (?, ?, ?)
                ON CONFLICT(identifier) DO UPDATE SET
                    failures_json = excluded.failures_json,
                    blocked_until = excluded.blocked_until
                """,
                (key, json.dumps(failures), float(blocked_until)),
            )
        conn.commit()
        conn.close()
    except Exception:
        pass


def check_login_rate_limit(identifier: str, now: Optional[float] = None) -> Tuple[bool, int]:
    """
    Checks whether a login identifier (e.g. client_ip:username) is currently in a
    temporary rate-limit cooldown (SQLite-backed across workers). Never permanently locks accounts.
    Returns (allowed, retry_after_seconds).
    """
    key = (identifier or "anonymous").strip().lower()
    ts = float(now if now is not None else time.time())
    with _login_rate_lock:
        failures, blocked_until = _load_rate_state(key)
        if blocked_until > ts:
            return False, max(1, int(blocked_until - ts))
        cutoff = ts - LOGIN_RATE_LIMIT_WINDOW_SECONDS
        recent = [t for t in failures if t >= cutoff]
        if blocked_until > 0.0 or len(recent) != len(failures):
            _save_rate_state(key, recent, 0.0)
        return True, 0


def record_failed_login(identifier: str, now: Optional[float] = None) -> Tuple[bool, int]:
    """
    Records a failed login attempt inside the sliding window and activates a temporary
    cooldown once LOGIN_RATE_LIMIT_MAX_ATTEMPTS is reached.
    Returns (is_now_throttled, retry_after_seconds).
    """
    key = (identifier or "anonymous").strip().lower()
    ts = float(now if now is not None else time.time())
    with _login_rate_lock:
        failures, existing_blocked = _load_rate_state(key)
        cutoff = ts - LOGIN_RATE_LIMIT_WINDOW_SECONDS
        recent = [t for t in failures if t >= cutoff]
        recent.append(ts)
        if len(recent) >= LOGIN_RATE_LIMIT_MAX_ATTEMPTS:
            blocked_until = ts + LOGIN_RATE_LIMIT_COOLDOWN_SECONDS
            _save_rate_state(key, recent, blocked_until)
            return True, LOGIN_RATE_LIMIT_COOLDOWN_SECONDS
        _save_rate_state(key, recent, existing_blocked if existing_blocked > ts else 0.0)
        return False, 0


def clear_login_failures(identifier: str) -> None:
    """Clears recent failed attempts after a valid authentication."""
    key = (identifier or "anonymous").strip().lower()
    with _login_rate_lock:
        _save_rate_state(key, [], 0.0)


def reset_all_login_rate_limits() -> None:
    """Clears all rate-limit counters in memory and SQLite (intended for isolated test suites)."""
    with _login_rate_lock:
        _login_attempts.clear()
        _login_blocked_until.clear()
        try:
            conn = _rate_db_connect()
            conn.execute("DELETE FROM login_rate_limits")
            conn.commit()
            conn.close()
        except Exception:
            pass
