"""Initial RAILGUARD database schema (all 8 tables & indexes).

Revision ID: 0001_initial_schema
Revises: 
Create Date: 2027-01-01 00:00:00
"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0001_initial_schema"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("username", sa.String(length=50), nullable=False),
        sa.Column("email", sa.String(length=120), nullable=False),
        sa.Column("full_name", sa.String(length=100), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("role", sa.String(length=20), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("is_demo", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("role IN ('ADMIN', 'OPERATOR', 'INSPECTOR')", name="ck_users_role"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("email"),
        sa.UniqueConstraint("username"),
    )
    op.create_index("ix_users_username", "users", ["username"], unique=True)
    op.create_index("ix_users_email", "users", ["email"], unique=True)
    op.create_index("ix_users_role", "users", ["role"], unique=False)

    op.create_table(
        "signing_keys",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("key_id", sa.String(length=64), nullable=False),
        sa.Column("algorithm", sa.String(length=20), nullable=False),
        sa.Column("public_key_b64", sa.String(length=128), nullable=False),
        sa.Column("public_key_pem", sa.Text(), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("notes", sa.String(length=255), nullable=True),
        sa.CheckConstraint("status IN ('ACTIVE', 'RETIRED', 'REVOKED')", name="ck_signing_keys_status"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("key_id"),
    )
    op.create_index("ix_signing_keys_key_id", "signing_keys", ["key_id"], unique=True)
    op.create_index("ix_signing_keys_fingerprint", "signing_keys", ["fingerprint"], unique=False)
    op.create_index("ix_signing_keys_status", "signing_keys", ["status"], unique=False)

    op.create_table(
        "tickets",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("ticket_id", sa.String(length=40), nullable=False),
        sa.Column("serial_number", sa.String(length=32), nullable=False),
        sa.Column("issuer", sa.String(length=64), nullable=False),
        sa.Column("key_id", sa.String(length=64), nullable=False),
        sa.Column("schema_version", sa.String(length=10), nullable=False),
        sa.Column("passenger_name", sa.String(length=80), nullable=False),
        sa.Column("passenger_id_masked", sa.String(length=24), nullable=False),
        sa.Column("origin_code", sa.String(length=5), nullable=False),
        sa.Column("origin_name", sa.String(length=80), nullable=False),
        sa.Column("destination_code", sa.String(length=5), nullable=False),
        sa.Column("destination_name", sa.String(length=80), nullable=False),
        sa.Column("train_number", sa.String(length=10), nullable=False),
        sa.Column("train_name", sa.String(length=80), nullable=False),
        sa.Column("travel_class", sa.String(length=4), nullable=False),
        sa.Column("coach", sa.String(length=8), nullable=False),
        sa.Column("berth", sa.String(length=10), nullable=False),
        sa.Column("departure_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("fare_inr", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("canonical_payload", sa.Text(), nullable=False),
        sa.Column("signature_b64", sa.String(length=128), nullable=False),
        sa.Column("qr_token", sa.Text(), nullable=False),
        sa.Column("created_by", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("status IN ('ACTIVE', 'USED', 'CANCELLED')", name="ck_tickets_status"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["key_id"], ["signing_keys.key_id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("serial_number"),
        sa.UniqueConstraint("ticket_id"),
    )
    op.create_index("ix_tickets_ticket_id", "tickets", ["ticket_id"], unique=True)
    op.create_index("ix_tickets_serial_number", "tickets", ["serial_number"], unique=True)
    op.create_index("ix_tickets_key_id", "tickets", ["key_id"], unique=False)
    op.create_index("ix_tickets_origin_code", "tickets", ["origin_code"], unique=False)
    op.create_index("ix_tickets_destination_code", "tickets", ["destination_code"], unique=False)
    op.create_index("ix_tickets_train_number", "tickets", ["train_number"], unique=False)
    op.create_index("ix_tickets_departure_at", "tickets", ["departure_at"], unique=False)
    op.create_index("ix_tickets_expires_at", "tickets", ["expires_at"], unique=False)
    op.create_index("ix_tickets_status", "tickets", ["status"], unique=False)
    op.create_index("ix_tickets_created_at", "tickets", ["created_at"], unique=False)
    op.create_index("ix_tickets_status_expires", "tickets", ["status", "expires_at"], unique=False)
    op.create_index("ix_tickets_route_dep", "tickets", ["origin_code", "destination_code", "departure_at"], unique=False)

    op.create_table(
        "ticket_redemptions",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("ticket_pk", sa.Integer(), nullable=False),
        sa.Column("redeemed_by", sa.Integer(), nullable=True),
        sa.Column("device_id", sa.String(length=64), nullable=False),
        sa.Column("station_code", sa.String(length=10), nullable=False),
        sa.Column("verification_mode", sa.String(length=20), nullable=False),
        sa.Column("conflict_flag", sa.Boolean(), nullable=False),
        sa.Column("notes", sa.String(length=255), nullable=True),
        sa.Column("redeemed_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("verification_mode IN ('ONLINE', 'OFFLINE_SYNC')", name="ck_redemptions_mode"),
        sa.ForeignKeyConstraint(["redeemed_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["ticket_pk"], ["tickets.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("ticket_pk"),
    )
    op.create_index("ix_ticket_redemptions_ticket_pk", "ticket_redemptions", ["ticket_pk"], unique=True)
    op.create_index("ix_ticket_redemptions_redeemed_at", "ticket_redemptions", ["redeemed_at"], unique=False)

    op.create_table(
        "cancellations",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("ticket_pk", sa.Integer(), nullable=False),
        sa.Column("cancelled_by", sa.Integer(), nullable=True),
        sa.Column("reason", sa.String(length=255), nullable=False),
        sa.Column("cancelled_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["cancelled_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["ticket_pk"], ["tickets.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("ticket_pk"),
    )
    op.create_index("ix_cancellations_ticket_pk", "cancellations", ["ticket_pk"], unique=True)
    op.create_index("ix_cancellations_cancelled_at", "cancellations", ["cancelled_at"], unique=False)

    op.create_table(
        "verification_events",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("ticket_id_raw", sa.String(length=64), nullable=False),
        sa.Column("ticket_pk", sa.Integer(), nullable=True),
        sa.Column("checked_by", sa.Integer(), nullable=True),
        sa.Column("device_id", sa.String(length=64), nullable=False),
        sa.Column("station_code", sa.String(length=10), nullable=False),
        sa.Column("mode", sa.String(length=20), nullable=False),
        sa.Column("action", sa.String(length=20), nullable=False),
        sa.Column("outcome", sa.String(length=32), nullable=False),
        sa.Column("details_json", sa.Text(), nullable=True),
        sa.Column("client_event_id", sa.String(length=64), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("synced_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("mode IN ('ONLINE', 'OFFLINE_SYNC')", name="ck_verif_mode"),
        sa.CheckConstraint("action IN ('VERIFY', 'REDEEM')", name="ck_verif_action"),
        sa.ForeignKeyConstraint(["checked_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["ticket_pk"], ["tickets.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("client_event_id"),
    )
    op.create_index("ix_verification_events_ticket_id_raw", "verification_events", ["ticket_id_raw"], unique=False)
    op.create_index("ix_verification_events_mode", "verification_events", ["mode"], unique=False)
    op.create_index("ix_verification_events_outcome", "verification_events", ["outcome"], unique=False)
    op.create_index("ix_verification_events_verified_at", "verification_events", ["verified_at"], unique=False)
    op.create_index("ix_verif_outcome_time", "verification_events", ["outcome", "verified_at"], unique=False)

    op.create_table(
        "revocation_snapshots",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("snapshot_id", sa.String(length=48), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("key_id", sa.String(length=64), nullable=False),
        sa.Column("generated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("cancelled_count", sa.Integer(), nullable=False),
        sa.Column("used_count", sa.Integer(), nullable=False),
        sa.Column("payload_json", sa.Text(), nullable=False),
        sa.Column("signature_b64", sa.String(length=128), nullable=False),
        sa.Column("snapshot_token", sa.Text(), nullable=False),
        sa.Column("created_by", sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["key_id"], ["signing_keys.key_id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("snapshot_id"),
        sa.UniqueConstraint("version"),
    )
    op.create_index("ix_revocation_snapshots_snapshot_id", "revocation_snapshots", ["snapshot_id"], unique=True)
    op.create_index("ix_revocation_snapshots_version", "revocation_snapshots", ["version"], unique=True)
    op.create_index("ix_revocation_snapshots_generated_at", "revocation_snapshots", ["generated_at"], unique=False)

    op.create_table(
        "audit_logs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("actor_user_id", sa.Integer(), nullable=True),
        sa.Column("actor_username", sa.String(length=50), nullable=False),
        sa.Column("actor_role", sa.String(length=20), nullable=False),
        sa.Column("event_type", sa.String(length=50), nullable=False),
        sa.Column("target_ref", sa.String(length=80), nullable=True),
        sa.Column("outcome", sa.String(length=24), nullable=False),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column("metadata_json", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["actor_user_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("id", name="uq_audit_logs_id"),
    )
    op.create_index("ix_audit_logs_event_type", "audit_logs", ["event_type"], unique=False)
    op.create_index("ix_audit_logs_target_ref", "audit_logs", ["target_ref"], unique=False)
    op.create_index("ix_audit_logs_created_at", "audit_logs", ["created_at"], unique=False)


def downgrade() -> None:
    op.drop_table("audit_logs")
    op.drop_table("revocation_snapshots")
    op.drop_table("verification_events")
    op.drop_table("cancellations")
    op.drop_table("ticket_redemptions")
    op.drop_table("tickets")
    op.drop_table("signing_keys")
    op.drop_table("users")
