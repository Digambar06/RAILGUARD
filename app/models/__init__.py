"""SQLAlchemy ORM models for RAILGUARD.

Tables:
- users
- signing_keys (public metadata only — NEVER private keys)
- tickets
- ticket_redemptions (unique FK on ticket_id enforces single-use atomically)
- cancellations
- verification_events
- revocation_snapshots
- audit_logs (security audit trail without PII or secrets)
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(50), unique=True, nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(120), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(100), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint("role IN ('ADMIN', 'OPERATOR', 'INSPECTOR')", name="ck_users_role"),
    )


class SigningKey(Base):
    """Public signing key metadata only. Private keys are strictly forbidden here."""

    __tablename__ = "signing_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    key_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    algorithm: Mapped[str] = mapped_column(String(20), nullable=False, default="Ed25519")
    public_key_b64: Mapped[str] = mapped_column(String(128), nullable=False)
    public_key_pem: Mapped[str] = mapped_column(Text, nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="ACTIVE", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    retired_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    notes: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    __table_args__ = (
        CheckConstraint("status IN ('ACTIVE', 'RETIRED', 'REVOKED')", name="ck_signing_keys_status"),
    )


class Ticket(Base):
    __tablename__ = "tickets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ticket_id: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    serial_number: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    issuer: Mapped[str] = mapped_column(String(64), nullable=False)
    key_id: Mapped[str] = mapped_column(String(64), ForeignKey("signing_keys.key_id"), nullable=False, index=True)
    schema_version: Mapped[str] = mapped_column(String(10), nullable=False, default="1.0")

    # Synthetic passenger & journey fields (demo only)
    passenger_name: Mapped[str] = mapped_column(String(80), nullable=False)
    passenger_id_masked: Mapped[str] = mapped_column(String(24), nullable=False)
    origin_code: Mapped[str] = mapped_column(String(5), nullable=False, index=True)
    origin_name: Mapped[str] = mapped_column(String(80), nullable=False)
    destination_code: Mapped[str] = mapped_column(String(5), nullable=False, index=True)
    destination_name: Mapped[str] = mapped_column(String(80), nullable=False)
    train_number: Mapped[str] = mapped_column(String(10), nullable=False, index=True)
    train_name: Mapped[str] = mapped_column(String(80), nullable=False)
    travel_class: Mapped[str] = mapped_column(String(4), nullable=False)
    coach: Mapped[str] = mapped_column(String(8), nullable=False)
    berth: Mapped[str] = mapped_column(String(10), nullable=False)
    departure_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    fare_inr: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    status: Mapped[str] = mapped_column(String(16), nullable=False, default="ACTIVE", index=True)
    canonical_payload: Mapped[str] = mapped_column(Text, nullable=False)
    signature_b64: Mapped[str] = mapped_column(String(128), nullable=False)
    qr_token: Mapped[str] = mapped_column(Text, nullable=False)

    created_by: Mapped[Optional[int]] = mapped_column(Integer, ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    redemption: Mapped[Optional["TicketRedemption"]] = relationship(back_populates="ticket", uselist=False)
    cancellation: Mapped[Optional["Cancellation"]] = relationship(back_populates="ticket", uselist=False)
    creator: Mapped[Optional["User"]] = relationship(foreign_keys=[created_by])

    __table_args__ = (
        CheckConstraint("status IN ('ACTIVE', 'USED', 'CANCELLED')", name="ck_tickets_status"),
        Index("ix_tickets_status_expires", "status", "expires_at"),
        Index("ix_tickets_route_dep", "origin_code", "destination_code", "departure_at"),
    )


class TicketRedemption(Base):
    """Single-use redemption record — UNIQUE(ticket_pk) prevents double redemption at DB level."""

    __tablename__ = "ticket_redemptions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ticket_pk: Mapped[int] = mapped_column(
        Integer, ForeignKey("tickets.id", ondelete="RESTRICT"), nullable=False, unique=True, index=True
    )
    redeemed_by: Mapped[Optional[int]] = mapped_column(Integer, ForeignKey("users.id"), nullable=True)
    device_id: Mapped[str] = mapped_column(String(64), nullable=False, default="web-inspector")
    station_code: Mapped[str] = mapped_column(String(10), nullable=False, default="NDLS")
    verification_mode: Mapped[str] = mapped_column(String(20), nullable=False, default="ONLINE")
    conflict_flag: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    notes: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    redeemed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    ticket: Mapped["Ticket"] = relationship(back_populates="redemption")
    inspector: Mapped[Optional["User"]] = relationship(foreign_keys=[redeemed_by])

    __table_args__ = (
        CheckConstraint("verification_mode IN ('ONLINE', 'OFFLINE_SYNC')", name="ck_redemptions_mode"),
    )


class Cancellation(Base):
    __tablename__ = "cancellations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ticket_pk: Mapped[int] = mapped_column(
        Integer, ForeignKey("tickets.id", ondelete="RESTRICT"), nullable=False, unique=True, index=True
    )
    cancelled_by: Mapped[Optional[int]] = mapped_column(Integer, ForeignKey("users.id"), nullable=True)
    reason: Mapped[str] = mapped_column(String(255), nullable=False)
    cancelled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    ticket: Mapped["Ticket"] = relationship(back_populates="cancellation")
    actor: Mapped[Optional["User"]] = relationship(foreign_keys=[cancelled_by])


class VerificationEvent(Base):
    """History of every online and synced-offline verification attempt (no sensitive PII)."""

    __tablename__ = "verification_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ticket_id_raw: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    ticket_pk: Mapped[Optional[int]] = mapped_column(Integer, ForeignKey("tickets.id", ondelete="SET NULL"), nullable=True)
    checked_by: Mapped[Optional[int]] = mapped_column(Integer, ForeignKey("users.id"), nullable=True)
    device_id: Mapped[str] = mapped_column(String(64), nullable=False, default="web-inspector")
    station_code: Mapped[str] = mapped_column(String(10), nullable=False, default="NDLS")
    mode: Mapped[str] = mapped_column(String(20), nullable=False, default="ONLINE", index=True)
    action: Mapped[str] = mapped_column(String(20), nullable=False, default="VERIFY")
    outcome: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    details_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    client_event_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, unique=True)
    verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    synced_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    checker: Mapped[Optional["User"]] = relationship(foreign_keys=[checked_by])

    __table_args__ = (
        CheckConstraint("mode IN ('ONLINE', 'OFFLINE_SYNC')", name="ck_verif_mode"),
        CheckConstraint("action IN ('VERIFY', 'REDEEM')", name="ck_verif_action"),
        Index("ix_verif_outcome_time", "outcome", "verified_at"),
    )


class RevocationSnapshot(Base):
    """Signed point-in-time snapshot of cancelled and already-used ticket IDs for offline cache."""

    __tablename__ = "revocation_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    snapshot_id: Mapped[str] = mapped_column(String(48), unique=True, nullable=False, index=True)
    version: Mapped[int] = mapped_column(Integer, unique=True, nullable=False, index=True)
    key_id: Mapped[str] = mapped_column(String(64), ForeignKey("signing_keys.key_id"), nullable=False)
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    cancelled_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    used_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)
    signature_b64: Mapped[str] = mapped_column(String(128), nullable=False)
    snapshot_token: Mapped[str] = mapped_column(Text, nullable=False)
    created_by: Mapped[Optional[int]] = mapped_column(Integer, ForeignKey("users.id"), nullable=True)


class AuditLog(Base):
    """Immutable-style security audit trail (never stores passwords, private keys, or full PII)."""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    actor_user_id: Mapped[Optional[int]] = mapped_column(Integer, ForeignKey("users.id"), nullable=True)
    actor_username: Mapped[str] = mapped_column(String(50), nullable=False, default="system")
    actor_role: Mapped[str] = mapped_column(String(20), nullable=False, default="SYSTEM")
    event_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    target_ref: Mapped[Optional[str]] = mapped_column(String(80), nullable=True, index=True)
    outcome: Mapped[str] = mapped_column(String(24), nullable=False, default="SUCCESS")
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    metadata_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    __table_args__ = (
        UniqueConstraint("id", name="uq_audit_logs_id"),
    )
