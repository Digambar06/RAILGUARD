"""Password hashing (Argon2id), HMAC session cookies, CSRF tokens, and RBAC helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any, Dict, Optional

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError

from app.core.config import get_settings


SESSION_COOKIE_NAME = "rg_session"
CSRF_COOKIE_NAME = "rg_csrf"
CSRF_HEADER_NAME = "X-CSRF-Token"

_ph = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _ph.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    try:
        return _ph.check_needs_rehash(password_hash)
    except Exception:
        return True


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(val: str) -> bytes:
    padding = "=" * (-len(val) % 4)
    return base64.urlsafe_b64decode(val + padding)


def create_session_token(user_id: int, username: str, role: str, ttl_minutes: Optional[int] = None) -> str:
    settings = get_settings()
    secret = settings.resolve_session_secret().encode("utf-8")
    now = int(time.time())
    exp = now + (ttl_minutes or settings.railguard_session_expire_minutes) * 60
    payload = {
        "uid": user_id,
        "usr": username,
        "role": role,
        "iat": now,
        "exp": exp,
        "jti": secrets.token_hex(8),
    }
    body = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = _b64url_encode(hmac.new(secret, body.encode("ascii"), hashlib.sha256).digest())
    return f"{body}.{sig}"


def verify_session_token(token: str) -> Optional[Dict[str, Any]]:
    if not token or "." not in token:
        return None
    parts = token.split(".")
    if len(parts) != 2:
        return None
    body, sig_b64 = parts
    settings = get_settings()
    secret = settings.resolve_session_secret().encode("utf-8")
    expected_sig = _b64url_encode(hmac.new(secret, body.encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(sig_b64, expected_sig):
        return None
    try:
        payload = json.loads(_b64url_decode(body).decode("utf-8"))
    except Exception:
        return None
    if not isinstance(payload, dict):
        return None
    if int(payload.get("exp", 0)) <= int(time.time()):
        return None
    return payload


def generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def verify_csrf_tokens(cookie_token: Optional[str], header_token: Optional[str]) -> bool:
    if not cookie_token or not header_token:
        return False
    return hmac.compare_digest(cookie_token, header_token)


def mask_passenger_name(name: str) -> str:
    """Redact passenger name for logs / low-privilege audit displays."""
    clean = (name or "").strip()
    if not clean:
        return "***"
    parts = clean.split()
    masked = []
    for p in parts:
        if len(p) <= 1:
            masked.append("*")
        elif len(p) == 2:
            masked.append(p[0] + "*")
        else:
            masked.append(p[0] + "*" * min(len(p) - 2, 4) + p[-1])
    return " ".join(masked)
