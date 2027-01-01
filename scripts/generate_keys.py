"""Generate an Ed25519 signing keypair for RAILGUARD.

Usage:
  python scripts/generate_keys.py

Saves private/public PEM files into .local_keys/ (git-ignored) and prints
base64 values suitable for setting RAILGUARD_ED25519_PRIVATE_KEY_B64 in Render
or your local .env file. NEVER commit the private key.
"""

from __future__ import annotations

import base64
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.core.crypto import compute_public_key_fingerprint

BASE_DIR = Path(__file__).resolve().parent.parent
KEY_DIR = BASE_DIR / ".local_keys"


def main() -> None:
    KEY_DIR.mkdir(parents=True, exist_ok=True)
    priv_path = KEY_DIR / "ed25519_private.pem"
    pub_path = KEY_DIR / "ed25519_public.pem"

    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    raw_pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    priv_path.write_bytes(priv_pem)
    pub_path.write_bytes(pub_pem)
    try:
        os.chmod(priv_path, 0o600)
    except OSError:
        pass

    priv_b64 = base64.b64encode(priv_pem).decode("ascii")
    pub_b64 = base64.b64encode(raw_pub).decode("ascii")
    fp = compute_public_key_fingerprint(raw_pub)

    print("=== RAILGUARD Ed25519 Keypair Generated ===")
    print(f"Private PEM saved (git-ignored): {priv_path}")
    print(f"Public PEM saved:                {pub_path}")
    print(f"Public key fingerprint (SHA256): {fp}")
    print("")
    print("Set this SECRET env var in Render / .env (NEVER commit or share):")
    print(f"RAILGUARD_ED25519_PRIVATE_KEY_B64={priv_b64}")
    print("")
    print("Public key (safe to publish / embed in PWA):")
    print(f"PUBLIC_KEY_RAW_B64={pub_b64}")


if __name__ == "__main__":
    main()
