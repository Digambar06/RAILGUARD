"""Security audit logging helper (strictly redacts secrets and passenger PII)."""

from __future__ import annotations

import json
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.models import AuditLog, User

# Keys that must NEVER appear inside audit metadata
FORBIDDEN_KEYS = {
    "password",
    "password_hash",
    "private_key",
    "secret",
    "token",
    "session",
    "csrf",
    "passenger_name",
    "qr_token",
    "signature",
}


def sanitize_metadata(meta: Optional[Dict[str, Any]]) -> Optional[str]:
    if not meta:
        return None
    cleaned: Dict[str, Any] = {}
    for k, v in meta.items():
        if any(bad in k.lower() for bad in FORBIDDEN_KEYS):
            continue
        cleaned[k] = v
    return json.dumps(cleaned, sort_keys=True, default=str)[:2000]


def log_audit(
    db: Session,
    event_type: str,
    *,
    actor: Optional[User] = None,
    actor_username: Optional[str] = None,
    actor_role: Optional[str] = None,
    target_ref: Optional[str] = None,
    outcome: str = "SUCCESS",
    ip_address: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> AuditLog:
    entry = AuditLog(
        actor_user_id=actor.id if actor else None,
        actor_username=(actor.username if actor else (actor_username or "system"))[:50],
        actor_role=(actor.role if actor else (actor_role or "SYSTEM"))[:20],
        event_type=event_type[:50],
        target_ref=target_ref[:80] if target_ref else None,
        outcome=outcome[:24],
        ip_address=ip_address[:64] if ip_address else None,
        metadata_json=sanitize_metadata(metadata),
    )
    db.add(entry)
    return entry
