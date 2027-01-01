"""Signing key lifecycle metadata management (public keys only)."""

from __future__ import annotations

import json
import logging
from typing import Dict, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.crypto import (
    LoadedSigningKey,
    compute_public_key_fingerprint,
    load_active_signing_key,
    public_key_from_b64_raw,
)
from app.models import SigningKey

logger = logging.getLogger("railguard.keys")

_ACTIVE_KEY: LoadedSigningKey | None = None


def get_active_key() -> LoadedSigningKey:
    global _ACTIVE_KEY
    if _ACTIVE_KEY is None:
        _ACTIVE_KEY = load_active_signing_key()
    return _ACTIVE_KEY


def reset_active_key_cache() -> None:
    """Used by tests when rotating or swapping environment keys."""
    global _ACTIVE_KEY
    _ACTIVE_KEY = None


def sync_signing_keys_metadata(db: Session) -> LoadedSigningKey:
    """Ensure the active public key metadata (and optional rotated public keys) exist in DB."""
    active = get_active_key()
    existing = db.scalar(select(SigningKey).where(SigningKey.key_id == active.key_id))
    if not existing:
        db.add(
            SigningKey(
                key_id=active.key_id,
                algorithm="Ed25519",
                public_key_b64=active.public_key_b64,
                public_key_pem=active.public_key_pem,
                fingerprint=active.fingerprint,
                status="ACTIVE",
                notes="Active Ed25519 signing key (public metadata only; private key kept in env/secret store).",
            )
        )
        db.commit()
    elif existing.public_key_b64 != active.public_key_b64:
        # Public key changed under same key_id — refuse silent mismatch in production
        settings = get_settings()
        if settings.is_production:
            raise RuntimeError(
                f"Active signing key mismatch for key_id={active.key_id}. Rotate RAILGUARD_KEY_ID when replacing keys."
            )
        logger.warning(
            "Updating local dev public key metadata for key_id=%s (private key changed locally).",
            active.key_id,
        )
        existing.public_key_b64 = active.public_key_b64
        existing.public_key_pem = active.public_key_pem
        existing.fingerprint = active.fingerprint
        existing.status = "ACTIVE"
        db.commit()

    # Optional additional trusted public keys from env var (for seamless rotation)
    settings = get_settings()
    if settings.railguard_trusted_public_keys_json.strip():
        try:
            extra_list = json.loads(settings.railguard_trusted_public_keys_json)
            if isinstance(extra_list, list):
                for item in extra_list:
                    kid = str(item.get("key_id", "")).strip()
                    pub_b64 = str(item.get("public_key_b64", "")).strip()
                    status = str(item.get("status", "RETIRED")).upper()
                    if not kid or not pub_b64 or status not in {"ACTIVE", "RETIRED", "REVOKED"}:
                        continue
                    if db.scalar(select(SigningKey).where(SigningKey.key_id == kid)):
                        continue
                    pub_obj = public_key_from_b64_raw(pub_b64)
                    from cryptography.hazmat.primitives import serialization

                    raw_pub = pub_obj.public_bytes(
                        encoding=serialization.Encoding.Raw,
                        format=serialization.PublicFormat.Raw,
                    )
                    pub_pem = pub_obj.public_bytes(
                        encoding=serialization.Encoding.PEM,
                        format=serialization.PublicFormat.SubjectPublicKeyInfo,
                    ).decode("ascii")
                    db.add(
                        SigningKey(
                            key_id=kid,
                            algorithm="Ed25519",
                            public_key_b64=pub_b64,
                            public_key_pem=pub_pem,
                            fingerprint=compute_public_key_fingerprint(raw_pub),
                            status=status,
                            notes="Imported from RAILGUARD_TRUSTED_PUBLIC_KEYS_JSON",
                        )
                    )
                db.commit()
        except Exception as exc:
            logger.error("Failed to parse RAILGUARD_TRUSTED_PUBLIC_KEYS_JSON: %s", exc)

    return active


def load_trusted_public_keys(db: Session) -> Dict[str, Tuple[Ed25519PublicKey, str]]:
    """Return mapping key_id -> (Ed25519PublicKey, status)."""
    keys = db.scalars(select(SigningKey)).all()
    result: Dict[str, Tuple[Ed25519PublicKey, str]] = {}
    for k in keys:
        try:
            result[k.key_id] = (public_key_from_b64_raw(k.public_key_b64), k.status)
        except Exception:
            logger.warning("Skipping invalid public key entry for key_id=%s", k.key_id)
    return result
