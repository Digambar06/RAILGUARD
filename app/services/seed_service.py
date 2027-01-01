"""Seed script helpers: dev-only demo accounts and realistic fictional sample tickets."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import hash_password
from app.models import Cancellation, Ticket, TicketRedemption, User, VerificationEvent
from app.schemas import TicketCreateRequest
from app.services.ticket_service import (
    create_signed_ticket,
    generate_revocation_snapshot,
    verify_and_optionally_redeem,
)

logger = logging.getLogger("railguard.seed")

# Clearly labelled DEVELOPMENT-ONLY demo credentials (never used in production)
DEV_DEMO_ACCOUNTS = [
    ("admin_demo", "admin.demo@railguard.local", "Aarav Deshmukh (Demo Admin)", "ADMIN", "RailGuard@Admin2027!"),
    ("operator_demo", "operator.demo@railguard.local", "Priya Kulkarni (Demo Operator)", "OPERATOR", "RailGuard@Oper2027!"),
    ("inspector_demo", "inspector.demo@railguard.local", "Rohan Iyer (Demo Inspector)", "INSPECTOR", "RailGuard@Insp2027!"),
]


def seed_users(db: Session) -> dict[str, User]:
    settings = get_settings()
    users: dict[str, User] = {}

    if settings.is_production:
        # In production, NEVER seed hardcoded demo credentials. Require env vars.
        env_specs = [
            (settings.railguard_admin_username, settings.railguard_admin_email, "System Administrator", "ADMIN", settings.railguard_admin_password),
            (settings.railguard_operator_username, settings.railguard_operator_email, "Ticket Operator", "OPERATOR", settings.railguard_operator_password),
            (settings.railguard_inspector_username, settings.railguard_inspector_email, "Ticket Inspector", "INSPECTOR", settings.railguard_inspector_password),
        ]
        for username, email, full_name, role, password in env_specs:
            if not (username and email and password):
                continue
            existing = db.scalar(select(User).where(User.username == username))
            if existing:
                users[role] = existing
                continue
            u = User(
                username=username,
                email=email,
                full_name=full_name,
                password_hash=hash_password(password),
                role=role,
                is_active=True,
                is_demo=False,
            )
            db.add(u)
            db.commit()
            db.refresh(u)
            users[role] = u
        return users

    if not settings.railguard_seed_demo:
        return users

    for username, email, full_name, role, password in DEV_DEMO_ACCOUNTS:
        existing = db.scalar(select(User).where(User.username == username))
        if existing:
            users[role] = existing
            continue
        u = User(
            username=username,
            email=email,
            full_name=full_name,
            password_hash=hash_password(password),
            role=role,
            is_active=True,
            is_demo=True,
        )
        db.add(u)
        db.commit()
        db.refresh(u)
        users[role] = u
    return users


def seed_sample_data(db: Session, users: dict[str, User]) -> None:
    """Populate realistic but completely fictional sample tickets & events if DB is empty."""
    settings = get_settings()
    if settings.is_production or not settings.railguard_seed_demo:
        return

    existing_count = db.scalar(select(func.count(Ticket.id))) or 0
    if existing_count > 0:
        return

    operator = users.get("OPERATOR") or users.get("ADMIN")
    inspector = users.get("INSPECTOR") or users.get("ADMIN")
    admin = users.get("ADMIN")
    now = datetime.now(timezone.utc)

    samples = [
        # Active valid tickets
        ("Ananya Sharma", "4821", "NDLS", "New Delhi", "CSMT", "Mumbai CSMT", "12952", "Tejas Rajdhani (Demo)", "2A", "A1", "14-LB", now + timedelta(hours=18), 36, 2890, "ACTIVE"),
        ("Vikram Nair", "7304", "SBC", "KSR Bengaluru", "MAS", "MGR Chennai Central", "12008", "Shatabdi Express (Demo)", "CC", "C4", "32-WS", now + timedelta(hours=10), 24, 1140, "ACTIVE"),
        ("Meera Joshi", "1956", "PUNE", "Pune Junction", "ADI", "Ahmedabad Junction", "12216", "Duronto Demo Express", "3A", "B2", "09-UB", now + timedelta(hours=30), 48, 1765, "ACTIVE"),
        ("Kabir Malhotra", "8842", "HWH", "Howrah Junction", "NDLS", "New Delhi", "12301", "Kolkata Rajdhani (Demo)", "1A", "H1", "02-LB", now + timedelta(hours=44), 48, 4950, "ACTIVE"),
        ("Sneha Reddy", "6219", "SC", "Secunderabad", "VSKP", "Visakhapatnam", "20834", "Vande Demo Express", "EC", "E1", "18-AS", now + timedelta(hours=6), 24, 2410, "ACTIVE"),
        # Used (redeemed) ticket
        ("Arjun Verma", "3095", "JP", "Jaipur Junction", "NDLS", "New Delhi", "12016", "Ajmer Shatabdi (Demo)", "CC", "C2", "11-WS", now - timedelta(hours=2), 24, 980, "USED"),
        # Cancelled ticket
        ("Kavita Menon", "5510", "ERS", "Ernakulam Junction", "SBC", "KSR Bengaluru", "12678", "Intercity Demo Express", "SL", "S5", "41-MB", now + timedelta(hours=14), 36, 520, "CANCELLED"),
        # Expired ticket
        ("Siddharth Rao", "9417", "NGP", "Nagpur Junction", "BPL", "Bhopal Junction", "12621", "Grand Trunk Demo", "3A", "B6", "27-SL", now - timedelta(hours=72), 24, 1080, "EXPIRED"),
    ]

    for row in samples:
        name, last4, org, org_n, dst, dst_n, trn, trn_n, cls, coach, berth, dep, valid_h, fare, target_state = row
        t = create_signed_ticket(
            db,
            TicketCreateRequest(
                passenger_name=name,
                passenger_id_last4=last4,
                origin_code=org,
                origin_name=org_n,
                destination_code=dst,
                destination_name=dst_n,
                train_number=trn,
                train_name=trn_n,
                travel_class=cls,
                coach=coach,
                berth=berth,
                departure_at=dep,
                valid_hours=valid_h,
                fare_inr=fare,
            ),
            creator=operator,
            now=now - timedelta(hours=80 if target_state == "EXPIRED" else 4),
        )

        if target_state == "USED":
            verify_and_optionally_redeem(
                db,
                qr_token=t.qr_token,
                checker=inspector,
                station_code=org,
                device_id="demo-handheld-01",
                redeem=True,
                now=now - timedelta(hours=1),
            )
            # Also log one duplicate reuse attempt for realistic dashboard stats
            verify_and_optionally_redeem(
                db,
                qr_token=t.qr_token,
                checker=inspector,
                station_code=dst,
                device_id="demo-handheld-02",
                redeem=True,
                now=now - timedelta(minutes=25),
            )
        elif target_state == "CANCELLED":
            t.status = "CANCELLED"
            db.add(
                Cancellation(
                    ticket_pk=t.id,
                    cancelled_by=operator.id if operator else None,
                    reason="Synthetic passenger itinerary change (demo sample).",
                    cancelled_at=now - timedelta(hours=2),
                )
            )
            db.commit()
            verify_and_optionally_redeem(
                db,
                qr_token=t.qr_token,
                checker=inspector,
                station_code=org,
                device_id="demo-handheld-03",
                redeem=False,
                now=now - timedelta(minutes=45),
            )
        elif target_state == "EXPIRED":
            # Signed payload already has departure = now-72h and expires = now-48h
            pass
        elif name == "Ananya Sharma":
            # One valid verify-only scan
            verify_and_optionally_redeem(
                db,
                qr_token=t.qr_token,
                checker=inspector,
                station_code=org,
                device_id="demo-handheld-01",
                redeem=False,
                now=now - timedelta(minutes=15),
            )

    # One forged/tampered signature attempt for realistic audit visibility
    verify_and_optionally_redeem(
        db,
        qr_token="RG1.eyJmb28iOiJiYXIifQ.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        checker=inspector,
        station_code="NDLS",
        device_id="demo-handheld-04",
        redeem=False,
        now=now - timedelta(minutes=5),
    )

    # Generate initial signed revocation snapshot
    generate_revocation_snapshot(db, creator=admin)
    logger.info("Seeded %d synthetic demo tickets and initial revocation snapshot.", len(samples))
