"""Ed25519 digital signature engine, canonical JSON serialization, and strict payload validation.

Security guarantees:
- Private keys are loaded ONLY from environment variables or a dev-only local key file.
- Private keys are NEVER written to the database, API responses, QR codes, frontend, or logs.
- Payloads are serialized with canonical sorted-key ASCII JSON before signing/verifying.
- Strict schema validation rejects extra keys, wrong issuer/version, malformed timestamps, etc.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from app.core.config import BASE_DIR, get_settings

logger = logging.getLogger("railguard.crypto")

TOKEN_PREFIX = "RG1"
SNAPSHOT_TOKEN_PREFIX = "RGS1"
SCHEMA_VERSION = "1.0"
SNAPSHOT_SCHEMA_VERSION = "1.0"
ALLOWED_CLASSES = {"SL", "3A", "2A", "1A", "CC", "EC", "2S"}
BASE32_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # omits ambiguous 0/O/1/I


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(data: str) -> bytes:
    if not isinstance(data, str) or not data:
        raise ValueError("Empty base64url string")
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


def canonical_json_bytes(obj: Dict[str, Any]) -> bytes:
    """Deterministic canonical JSON representation for signing and verification."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def generate_ticket_id(now: Optional[datetime] = None) -> str:
    """Cryptographically random unique ticket ID (~60 bits entropy, readable crockford-like alphabet)."""
    dt = now or datetime.now(timezone.utc)
    rand_bytes = secrets.token_bytes(12)
    chars = "".join(BASE32_ALPHABET[b % len(BASE32_ALPHABET)] for b in rand_bytes)
    return f"RG-{dt.strftime('%Y%m%d')}-{chars[:4]}-{chars[4:8]}-{chars[8:12]}"


def format_serial_number(seq_num: int, year: Optional[int] = None) -> str:
    yr = year or datetime.now(timezone.utc).year
    return f"RG-SER-{yr}-{seq_num:06d}"


def utc_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc_iso(value: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ValueError("Timestamp must be UTC ISO-8601 ending in 'Z'")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def compute_public_key_fingerprint(raw_pub: bytes) -> str:
    digest = hashlib.sha256(raw_pub).hexdigest().upper()
    return ":".join(digest[i : i + 4] for i in range(0, 32, 4))


class CanonicalTicketPayload(BaseModel):
    """Strict schema for the signed ticket payload inside every QR code."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    v: str = Field(..., pattern=r"^1\.0$")
    iss: str = Field(..., min_length=3, max_length=64)
    kid: str = Field(..., min_length=3, max_length=64)
    tid: str = Field(..., pattern=r"^RG-\d{8}-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$")
    ser: str = Field(..., pattern=r"^RG-SER-\d{4}-\d{6}$")
    pnm: str = Field(..., min_length=2, max_length=80)  # Synthetic passenger name
    pid: str = Field(..., min_length=4, max_length=24)  # Masked synthetic ID (e.g., DEMO-****-4821)
    org: str = Field(..., pattern=r"^[A-Z]{2,5}$")
    dst: str = Field(..., pattern=r"^[A-Z]{2,5}$")
    trn: str = Field(..., pattern=r"^[0-9A-Z]{4,6}$")
    cls: str = Field(..., min_length=2, max_length=3)
    cch: str = Field(..., min_length=1, max_length=6)
    brt: str = Field(..., min_length=1, max_length=8)
    dep: str
    iat: str
    exp: str
    far: int = Field(..., ge=0, le=100000)  # Fare in INR integer
    dmo: bool = Field(default=True)  # Always true for prototype demo tickets

    @field_validator("cls")
    @classmethod
    def validate_class(cls, v: str) -> str:
        if v not in ALLOWED_CLASSES:
            raise ValueError(f"Invalid travel class: {v}")
        return v

    @field_validator("dep", "iat", "exp")
    @classmethod
    def validate_iso_ts(cls, v: str) -> str:
        parse_utc_iso(v)
        return v

    @field_validator("dmo")
    @classmethod
    def validate_demo_flag(cls, v: bool) -> bool:
        if v is not True:
            raise ValueError("Demo prototype tickets must have dmo=true")
        return v


class CanonicalRevocationSnapshotPayload(BaseModel):
    """Strict schema for signed revocation snapshots cached by offline inspectors."""

    model_config = ConfigDict(extra="forbid")

    v: str = Field(..., pattern=r"^1\.0$")
    iss: str = Field(..., min_length=3, max_length=64)
    kid: str = Field(..., min_length=3, max_length=64)
    sid: str = Field(..., min_length=6, max_length=64)
    ver: int = Field(..., ge=1)
    gen: str
    exp: str
    cancelled_ids: list[str]
    used_ids: list[str]

    @field_validator("gen", "exp")
    @classmethod
    def validate_ts(cls, v: str) -> str:
        parse_utc_iso(v)
        return v


@dataclass(frozen=True)
class LoadedSigningKey:
    key_id: str
    private_key: Ed25519PrivateKey
    public_key: Ed25519PublicKey
    public_key_raw: bytes
    public_key_b64: str
    public_key_pem: str
    fingerprint: str


def _parse_private_key_material(raw_str: str) -> Ed25519PrivateKey:
    """Accept base64-encoded PKCS8 PEM, plain PEM, or base64-encoded raw 32-byte Ed25519 seed."""
    cleaned = raw_str.strip()
    if cleaned.startswith("-----BEGIN"):
        loaded = serialization.load_pem_private_key(cleaned.encode("utf-8"), password=None)
        if not isinstance(loaded, Ed25519PrivateKey):
            raise ValueError("Configured private key is not Ed25519")
        return loaded

    try:
        decoded = base64.b64decode(cleaned)
    except Exception as exc:
        raise ValueError("RAILGUARD_ED25519_PRIVATE_KEY_B64 is not valid base64") from exc

    if len(decoded) == 32:
        return Ed25519PrivateKey.from_private_bytes(decoded)

    if decoded.startswith(b"-----BEGIN"):
        loaded = serialization.load_pem_private_key(decoded, password=None)
        if not isinstance(loaded, Ed25519PrivateKey):
            raise ValueError("Decoded PEM private key is not Ed25519")
        return loaded

    # Attempt DER PKCS8
    loaded = serialization.load_der_private_key(decoded, password=None)
    if not isinstance(loaded, Ed25519PrivateKey):
        raise ValueError("Decoded DER private key is not Ed25519")
    return loaded


def load_active_signing_key() -> LoadedSigningKey:
    """Load the active Ed25519 signing key according to strict environment rules."""
    settings = get_settings()
    private_key: Optional[Ed25519PrivateKey] = None

    if settings.railguard_ed25519_private_key_b64.strip():
        private_key = _parse_private_key_material(settings.railguard_ed25519_private_key_b64)
    elif settings.is_production:
        raise RuntimeError(
            "RAILGUARD_ED25519_PRIVATE_KEY_B64 must be set in production. Refusing to start without a signing key."
        )
    else:
        key_path = Path(settings.railguard_ed25519_private_key_path)
        if not key_path.is_absolute():
            key_path = BASE_DIR / key_path
        if key_path.exists():
            pem_data = key_path.read_text(encoding="utf-8")
            private_key = _parse_private_key_material(pem_data)
        else:
            # Generate a local dev-only keypair outside git
            key_path.parent.mkdir(parents=True, exist_ok=True)
            private_key = Ed25519PrivateKey.generate()
            pem_bytes = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            key_path.write_bytes(pem_bytes)
            pub_path = key_path.parent / "ed25519_public.pem"
            pub_bytes = private_key.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            pub_path.write_bytes(pub_bytes)
            try:
                os.chmod(key_path, 0o600)
            except OSError:
                pass
            logger.warning(
                "Generated DEVELOPMENT-ONLY Ed25519 signing key at %s (ignored by git). "
                "Do NOT use this key in production.",
                key_path.name,
            )

    public_key = private_key.public_key()
    raw_pub = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")

    return LoadedSigningKey(
        key_id=settings.railguard_key_id,
        private_key=private_key,
        public_key=public_key,
        public_key_raw=raw_pub,
        public_key_b64=base64.b64encode(raw_pub).decode("ascii"),
        public_key_pem=pub_pem,
        fingerprint=compute_public_key_fingerprint(raw_pub),
    )


def sign_ticket_payload(payload: CanonicalTicketPayload, key: LoadedSigningKey) -> Tuple[str, str, str]:
    """Return (canonical_json_str, signature_b64, qr_token)."""
    raw_bytes = canonical_json_bytes(payload.model_dump())
    signature = key.private_key.sign(raw_bytes)
    sig_b64 = b64url_encode(signature)
    token = f"{TOKEN_PREFIX}.{b64url_encode(raw_bytes)}.{sig_b64}"
    return raw_bytes.decode("utf-8"), sig_b64, token


def sign_revocation_snapshot(
    payload: CanonicalRevocationSnapshotPayload,
    key: LoadedSigningKey,
) -> Tuple[str, str, str]:
    """Return (canonical_json_str, signature_b64, snapshot_token)."""
    raw_bytes = canonical_json_bytes(payload.model_dump())
    signature = key.private_key.sign(raw_bytes)
    sig_b64 = b64url_encode(signature)
    token = f"{SNAPSHOT_TOKEN_PREFIX}.{b64url_encode(raw_bytes)}.{sig_b64}"
    return raw_bytes.decode("utf-8"), sig_b64, token


def public_key_from_b64_raw(pub_b64: str) -> Ed25519PublicKey:
    raw = base64.b64decode(pub_b64.strip())
    if len(raw) != 32:
        raise ValueError("Ed25519 raw public key must be 32 bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


def parse_and_verify_ticket_token(
    token: str,
    trusted_keys: Dict[str, Tuple[Ed25519PublicKey, str]],
    expected_issuer: str,
) -> Tuple[Optional[CanonicalTicketPayload], Optional[str], Optional[str]]:
    """Parse QR token and verify format, canonical JSON, schema, issuer, key status, and Ed25519 signature.

    trusted_keys maps key_id -> (Ed25519PublicKey, status) where status in {ACTIVE, RETIRED, REVOKED}.
    Returns (payload, error_code, error_message).
    """
    if not isinstance(token, str):
        return None, "INVALID_SCHEMA", "Token must be a string."
    token = token.strip()
    if len(token) > 4096:
        return None, "INVALID_SCHEMA", "Token exceeds maximum allowed length."

    parts = token.split(".")
    if len(parts) != 3 or parts[0] != TOKEN_PREFIX:
        return None, "INVALID_SCHEMA", "Unrecognized QR token format (expected RG1.<payload>.<signature>)."

    try:
        payload_bytes = b64url_decode(parts[1])
        sig_bytes = b64url_decode(parts[2])
    except Exception:
        return None, "INVALID_SCHEMA", "Malformed base64url encoding in QR token."

    if len(sig_bytes) != 64:
        return None, "INVALID_SIGNATURE", "Ed25519 signature length is invalid."

    try:
        raw_obj = json.loads(payload_bytes.decode("utf-8"))
    except Exception:
        return None, "INVALID_SCHEMA", "Ticket payload is not valid UTF-8 JSON."

    if not isinstance(raw_obj, dict):
        return None, "INVALID_SCHEMA", "Ticket payload must be a JSON object."

    # Enforce strict canonical serialization match (blocks malleability / whitespace tricks)
    if canonical_json_bytes(raw_obj) != payload_bytes:
        return None, "INVALID_SCHEMA", "Ticket payload is not canonically serialized."

    try:
        payload = CanonicalTicketPayload.model_validate(raw_obj)
    except ValidationError as exc:
        first_err = exc.errors()[0]["msg"] if exc.errors() else "Schema validation failed"
        return None, "INVALID_SCHEMA", f"Ticket schema validation failed: {first_err}"

    if payload.iss != expected_issuer:
        return None, "INVALID_SCHEMA", f"Untrusted issuer: {payload.iss}"

    key_entry = trusted_keys.get(payload.kid)
    if not key_entry:
        return payload, "UNKNOWN_KEY", f"Signing key ID '{payload.kid}' is not trusted."

    pub_key, key_status = key_entry
    if key_status == "REVOKED":
        return payload, "UNKNOWN_KEY", f"Signing key ID '{payload.kid}' has been revoked."

    try:
        pub_key.verify(sig_bytes, payload_bytes)
    except InvalidSignature:
        return payload, "INVALID_SIGNATURE", "Ed25519 signature verification failed — ticket may be forged or tampered."

    return payload, None, None
