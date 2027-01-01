"""Ticket issuance, verification, atomic redemption, cancellation, snapshots, and offline sync."""

from __future__ import annotations

import io
import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

import qrcode
from qrcode.constants import ERROR_CORRECT_M
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.crypto import (
    SNAPSHOT_SCHEMA_VERSION,
    CanonicalRevocationSnapshotPayload,
    CanonicalTicketPayload,
    SCHEMA_VERSION,
    format_serial_number,
    generate_ticket_id,
    parse_and_verify_ticket_token,
    sign_revocation_snapshot,
    sign_ticket_payload,
    utc_iso,
)
from app.models import (
    Cancellation,
    RevocationSnapshot,
    Ticket,
    TicketRedemption,
    User,
    VerificationEvent,
)
from app.schemas import (
    OfflineScanEventItem,
    OfflineSyncResultItem,
    TicketCreateRequest,
    VerifyResponse,
)
from app.services.audit import log_audit
from app.services.key_service import get_active_key, load_trusted_public_keys


def ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def compute_effective_status(ticket: Ticket, now: Optional[datetime] = None) -> str:
    if ticket.status == "CANCELLED":
        return "CANCELLED"
    if ticket.status == "USED":
        return "USED"
    ref = ensure_utc(now) if now else datetime.now(timezone.utc)
    if ensure_utc(ticket.expires_at) <= ref:
        return "EXPIRED"
    return "ACTIVE"


def next_serial_number(db: Session, year: int) -> str:
    max_id = db.scalar(select(func.max(Ticket.id))) or 0
    return format_serial_number(max_id + 1, year=year)


def create_signed_ticket(
    db: Session,
    req: TicketCreateRequest,
    creator: Optional[User] = None,
    *,
    now: Optional[datetime] = None,
    ip_address: Optional[str] = None,
) -> Ticket:
    settings = get_settings()
    active_key = get_active_key()
    issued_at = ensure_utc(now or datetime.now(timezone.utc))
    departure_at = ensure_utc(req.departure_at)
    expires_at = departure_at + timedelta(hours=req.valid_hours)

    if expires_at <= issued_at:
        expires_at = issued_at + timedelta(hours=max(1, req.valid_hours))

    masked_id = f"DEMO-****-{req.passenger_id_last4.upper()}"

    last_err: Optional[IntegrityError] = None
    for _attempt in range(5):
        ticket_id = generate_ticket_id(issued_at)
        serial_number = next_serial_number(db, year=issued_at.year)

        payload = CanonicalTicketPayload(
            v=SCHEMA_VERSION,
            iss=settings.railguard_issuer,
            kid=active_key.key_id,
            tid=ticket_id,
            ser=serial_number,
            pnm=req.passenger_name,
            pid=masked_id,
            org=req.origin_code.upper(),
            dst=req.destination_code.upper(),
            trn=req.train_number.upper(),
            cls=req.travel_class,
            cch=req.coach.upper(),
            brt=req.berth.upper(),
            dep=utc_iso(departure_at),
            iat=utc_iso(issued_at),
            exp=utc_iso(expires_at),
            far=req.fare_inr,
            dmo=True,
        )

        canonical_json, sig_b64, qr_token = sign_ticket_payload(payload, active_key)

        ticket = Ticket(
            ticket_id=ticket_id,
            serial_number=serial_number,
            issuer=settings.railguard_issuer,
            key_id=active_key.key_id,
            schema_version=SCHEMA_VERSION,
            passenger_name=req.passenger_name,
            passenger_id_masked=masked_id,
            origin_code=req.origin_code.upper(),
            origin_name=req.origin_name,
            destination_code=req.destination_code.upper(),
            destination_name=req.destination_name,
            train_number=req.train_number.upper(),
            train_name=req.train_name,
            travel_class=req.travel_class,
            coach=req.coach.upper(),
            berth=req.berth.upper(),
            departure_at=departure_at,
            expires_at=expires_at,
            fare_inr=req.fare_inr,
            status="ACTIVE",
            canonical_payload=canonical_json,
            signature_b64=sig_b64,
            qr_token=qr_token,
            created_by=creator.id if creator else None,
            created_at=issued_at,
        )
        db.add(ticket)
        log_audit(
            db,
            "TICKET_CREATED",
            actor=creator,
            target_ref=ticket_id,
            outcome="SUCCESS",
            ip_address=ip_address,
            metadata={
                "serial_number": serial_number,
                "route": f"{ticket.origin_code}-{ticket.destination_code}",
                "train": ticket.train_number,
                "key_id": active_key.key_id,
            },
        )
        try:
            db.commit()
            db.refresh(ticket)
            return ticket
        except IntegrityError as exc:
            db.rollback()
            last_err = exc

    raise RuntimeError("Failed to allocate unique ticket serial number after retries.") from last_err


def generate_qr_png_bytes(qr_token: str, box_size: int = 8, border: int = 3) -> bytes:
    qr = qrcode.QRCode(
        version=None,
        error_correction=ERROR_CORRECT_M,
        box_size=box_size,
        border=border,
    )
    qr.add_data(qr_token)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0B1F3A", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _record_verification_event(
    db: Session,
    *,
    ticket_id_raw: str,
    ticket_pk: Optional[int],
    checker: Optional[User],
    device_id: str,
    station_code: str,
    mode: str,
    action: str,
    outcome: str,
    details: Optional[Dict[str, Any]] = None,
    client_event_id: Optional[str] = None,
    verified_at: Optional[datetime] = None,
    synced_at: Optional[datetime] = None,
) -> VerificationEvent:
    ev = VerificationEvent(
        ticket_id_raw=(ticket_id_raw or "UNKNOWN")[:64],
        ticket_pk=ticket_pk,
        checked_by=checker.id if checker else None,
        device_id=device_id[:64],
        station_code=station_code[:10],
        mode=mode,
        action=action,
        outcome=outcome,
        details_json=json.dumps(details, sort_keys=True, default=str)[:1500] if details else None,
        client_event_id=client_event_id,
        verified_at=ensure_utc(verified_at or datetime.now(timezone.utc)),
        synced_at=ensure_utc(synced_at) if synced_at else None,
    )
    db.add(ev)
    return ev


def _lock_ticket_for_update(db: Session, ticket_id: str) -> Optional[Ticket]:
    dialect = db.bind.dialect.name if db.bind is not None else "sqlite"
    stmt = select(Ticket).where(Ticket.ticket_id == ticket_id)
    if dialect == "postgresql":
        stmt = stmt.with_for_update()
    return db.scalar(stmt)


def _format_redemption(redemption: Optional[TicketRedemption]) -> Optional[Dict[str, Any]]:
    if not redemption:
        return None
    return {
        "redeemed_at": utc_iso(redemption.redeemed_at),
        "station_code": redemption.station_code,
        "device_id": redemption.device_id,
        "verification_mode": redemption.verification_mode,
        "conflict_flag": redemption.conflict_flag,
    }


def _format_cancellation(cancellation: Optional[Cancellation]) -> Optional[Dict[str, Any]]:
    if not cancellation:
        return None
    return {
        "cancelled_at": utc_iso(cancellation.cancelled_at),
        "reason": cancellation.reason,
    }


def verify_and_optionally_redeem(
    db: Session,
    *,
    qr_token: str,
    checker: Optional[User],
    station_code: str = "NDLS",
    device_id: str = "web-inspector",
    redeem: bool = False,
    ip_address: Optional[str] = None,
    now: Optional[datetime] = None,
) -> VerifyResponse:
    """Strictly verify Ed25519 signature + DB status, and atomically redeem if requested."""
    settings = get_settings()
    checked_at = ensure_utc(now or datetime.now(timezone.utc))
    trusted_keys = load_trusted_public_keys(db)

    payload, err_code, err_msg = parse_and_verify_ticket_token(
        qr_token,
        trusted_keys=trusted_keys,
        expected_issuer=settings.railguard_issuer,
    )

    if err_code is not None:
        raw_tid = payload.tid if payload else "UNPARSED"
        ev = _record_verification_event(
            db,
            ticket_id_raw=raw_tid,
            ticket_pk=None,
            checker=checker,
            device_id=device_id,
            station_code=station_code,
            mode="ONLINE",
            action="REDEEM" if redeem else "VERIFY",
            outcome=err_code,
            details={"reason": err_msg},
            verified_at=checked_at,
        )
        log_audit(
            db,
            "TICKET_VERIFY_FAILED",
            actor=checker,
            target_ref=raw_tid,
            outcome=err_code,
            ip_address=ip_address,
            metadata={"station": station_code, "device_id": device_id},
        )
        db.commit()
        db.refresh(ev)
        return VerifyResponse(
            outcome=err_code,
            server_status="REJECTED",
            signature_valid=False,
            message=err_msg or "Verification failed.",
            redeemed_now=False,
            ticket_id=payload.tid if payload else None,
            serial_number=payload.ser if payload else None,
            key_id=payload.kid if payload else None,
            issuer=payload.iss if payload else None,
            payload=payload.model_dump() if payload else None,
            checked_at=checked_at,
            verification_event_id=ev.id,
        )

    assert payload is not None
    # Check DB record inside a transaction for atomic redemption
    dialect = db.bind.dialect.name if db.bind is not None else "sqlite"
    if redeem and dialect == "sqlite":
        # Acquire write lock immediately on SQLite to avoid race conditions
        if db.in_transaction():
            db.commit()
        db.execute(text("BEGIN IMMEDIATE"))

    ticket_pk: Optional[int] = None
    ticket_meta = {
        "tid": payload.tid,
        "ser": payload.ser,
        "kid": payload.kid,
        "iss": payload.iss,
    }
    try:
        ticket = _lock_ticket_for_update(db, payload.tid)

        if ticket is None:
            ev = _record_verification_event(
                db,
                ticket_id_raw=payload.tid,
                ticket_pk=None,
                checker=checker,
                device_id=device_id,
                station_code=station_code,
                mode="ONLINE",
                action="REDEEM" if redeem else "VERIFY",
                outcome="NOT_FOUND",
                details={"reason": "Signature is valid but ticket ID does not exist in database."},
                verified_at=checked_at,
            )
            db.commit()
            db.refresh(ev)
            return VerifyResponse(
                outcome="NOT_FOUND",
                server_status="UNKNOWN_RECORD",
                signature_valid=True,
                message="Signature valid, but ticket ID was not found in the central ledger.",
                ticket_id=payload.tid,
                serial_number=payload.ser,
                key_id=payload.kid,
                issuer=payload.iss,
                payload=payload.model_dump(),
                checked_at=checked_at,
                verification_event_id=ev.id,
            )

        ticket_pk = ticket.id
        ticket_meta = {
            "tid": ticket.ticket_id,
            "ser": ticket.serial_number,
            "kid": ticket.key_id,
            "iss": ticket.issuer,
        }

        # Ensure the signed token matches the exact stored signature (blocks replay of mutated envelopes)
        if ticket.signature_b64 != qr_token.strip().split(".")[2]:
            ev = _record_verification_event(
                db,
                ticket_id_raw=payload.tid,
                ticket_pk=ticket.id,
                checker=checker,
                device_id=device_id,
                station_code=station_code,
                mode="ONLINE",
                action="REDEEM" if redeem else "VERIFY",
                outcome="INVALID_SIGNATURE",
                details={"reason": "Signature does not match issued ledger record."},
                verified_at=checked_at,
            )
            db.commit()
            db.refresh(ev)
            return VerifyResponse(
                outcome="INVALID_SIGNATURE",
                server_status="TAMPERED",
                signature_valid=False,
                message="Signature mismatch against issued ticket ledger.",
                ticket_id=ticket.ticket_id,
                serial_number=ticket.serial_number,
                key_id=ticket.key_id,
                issuer=ticket.issuer,
                payload=payload.model_dump(),
                checked_at=checked_at,
                verification_event_id=ev.id,
            )

        if ticket.status == "CANCELLED":
            canc = db.scalar(select(Cancellation).where(Cancellation.ticket_pk == ticket.id))
            ev = _record_verification_event(
                db,
                ticket_id_raw=ticket.ticket_id,
                ticket_pk=ticket.id,
                checker=checker,
                device_id=device_id,
                station_code=station_code,
                mode="ONLINE",
                action="REDEEM" if redeem else "VERIFY",
                outcome="CANCELLED",
                details={"station": station_code},
                verified_at=checked_at,
            )
            db.commit()
            db.refresh(ev)
            return VerifyResponse(
                outcome="CANCELLED",
                server_status="CANCELLED",
                signature_valid=True,
                message="Ticket signature is authentic, but this ticket has been CANCELLED.",
                ticket_id=ticket.ticket_id,
                serial_number=ticket.serial_number,
                key_id=ticket.key_id,
                issuer=ticket.issuer,
                payload=payload.model_dump(),
                checked_at=checked_at,
                cancellation=_format_cancellation(canc),
                verification_event_id=ev.id,
            )

        if ticket.status == "USED":
            prev = db.scalar(select(TicketRedemption).where(TicketRedemption.ticket_pk == ticket.id))
            ev = _record_verification_event(
                db,
                ticket_id_raw=ticket.ticket_id,
                ticket_pk=ticket.id,
                checker=checker,
                device_id=device_id,
                station_code=station_code,
                mode="ONLINE",
                action="REDEEM" if redeem else "VERIFY",
                outcome="ALREADY_USED",
                details={"station": station_code, "duplicate_attempt": True},
                verified_at=checked_at,
            )
            log_audit(
                db,
                "TICKET_REUSE_DETECTED",
                actor=checker,
                target_ref=ticket.ticket_id,
                outcome="BLOCKED",
                ip_address=ip_address,
                metadata={"station": station_code, "device_id": device_id},
            )
            db.commit()
            db.refresh(ev)
            return VerifyResponse(
                outcome="ALREADY_USED",
                server_status="USED",
                signature_valid=True,
                message="Duplicate/reuse detected! This ticket was already redeemed.",
                ticket_id=ticket.ticket_id,
                serial_number=ticket.serial_number,
                key_id=ticket.key_id,
                issuer=ticket.issuer,
                payload=payload.model_dump(),
                checked_at=checked_at,
                previous_redemption=_format_redemption(prev),
                verification_event_id=ev.id,
            )

        if ensure_utc(ticket.expires_at) <= checked_at:
            ev = _record_verification_event(
                db,
                ticket_id_raw=ticket.ticket_id,
                ticket_pk=ticket.id,
                checker=checker,
                device_id=device_id,
                station_code=station_code,
                mode="ONLINE",
                action="REDEEM" if redeem else "VERIFY",
                outcome="EXPIRED",
                details={"expires_at": utc_iso(ticket.expires_at)},
                verified_at=checked_at,
            )
            db.commit()
            db.refresh(ev)
            return VerifyResponse(
                outcome="EXPIRED",
                server_status="EXPIRED",
                signature_valid=True,
                message="Ticket signature is authentic, but validity window has EXPIRED.",
                ticket_id=ticket.ticket_id,
                serial_number=ticket.serial_number,
                key_id=ticket.key_id,
                issuer=ticket.issuer,
                payload=payload.model_dump(),
                checked_at=checked_at,
                verification_event_id=ev.id,
            )

        # Valid ticket! Perform atomic conditional redemption if requested
        if redeem:
            result = db.execute(
                update(Ticket)
                .where(Ticket.id == ticket.id, Ticket.status == "ACTIVE")
                .values(status="USED")
            )
            if result.rowcount != 1:
                db.rollback()
                prev = db.scalar(select(TicketRedemption).where(TicketRedemption.ticket_pk == ticket_pk))
                ev = _record_verification_event(
                    db,
                    ticket_id_raw=ticket_meta["tid"],
                    ticket_pk=ticket_pk,
                    checker=checker,
                    device_id=device_id,
                    station_code=station_code,
                    mode="ONLINE",
                    action="REDEEM",
                    outcome="ALREADY_USED",
                    details={"race_prevented": True},
                    verified_at=checked_at,
                )
                log_audit(
                    db,
                    "TICKET_REUSE_DETECTED",
                    actor=checker,
                    target_ref=ticket_meta["tid"],
                    outcome="BLOCKED",
                    ip_address=ip_address,
                    metadata={"station": station_code, "device_id": device_id, "race_prevented": True},
                )
                db.commit()
                db.refresh(ev)
                return VerifyResponse(
                    outcome="ALREADY_USED",
                    server_status="USED",
                    signature_valid=True,
                    message="Concurrent redemption blocked! Ticket was just redeemed elsewhere.",
                    ticket_id=ticket_meta["tid"],
                    serial_number=ticket_meta["ser"],
                    key_id=ticket_meta["kid"],
                    issuer=ticket_meta["iss"],
                    payload=payload.model_dump(),
                    checked_at=checked_at,
                    previous_redemption=_format_redemption(prev),
                    verification_event_id=ev.id,
                )

            redemption = TicketRedemption(
                ticket_pk=ticket.id,
                redeemed_by=checker.id if checker else None,
                device_id=device_id[:64],
                station_code=station_code[:10],
                verification_mode="ONLINE",
                conflict_flag=False,
                redeemed_at=checked_at,
            )
            db.add(redemption)
            ev = _record_verification_event(
                db,
                ticket_id_raw=ticket.ticket_id,
                ticket_pk=ticket.id,
                checker=checker,
                device_id=device_id,
                station_code=station_code,
                mode="ONLINE",
                action="REDEEM",
                outcome="VALID",
                details={"redeemed": True, "station": station_code},
                verified_at=checked_at,
            )
            log_audit(
                db,
                "TICKET_REDEEMED",
                actor=checker,
                target_ref=ticket.ticket_id,
                outcome="SUCCESS",
                ip_address=ip_address,
                metadata={"station": station_code, "device_id": device_id},
            )
            db.commit()
            db.refresh(ev)
            return VerifyResponse(
                outcome="VALID",
                server_status="USED_NOW",
                signature_valid=True,
                redeemed_now=True,
                message="Ticket verified and atomically redeemed for single-use boarding.",
                ticket_id=ticket.ticket_id,
                serial_number=ticket.serial_number,
                key_id=ticket.key_id,
                issuer=ticket.issuer,
                payload=payload.model_dump(),
                checked_at=checked_at,
                previous_redemption=_format_redemption(redemption),
                verification_event_id=ev.id,
            )

        # Verify-only (do not redeem)
        ev = _record_verification_event(
            db,
            ticket_id_raw=ticket.ticket_id,
            ticket_pk=ticket.id,
            checker=checker,
            device_id=device_id,
            station_code=station_code,
            mode="ONLINE",
            action="VERIFY",
            outcome="VALID",
            details={"redeemed": False, "station": station_code},
            verified_at=checked_at,
        )
        db.commit()
        db.refresh(ev)
        return VerifyResponse(
            outcome="VALID",
            server_status="ACTIVE",
            signature_valid=True,
            redeemed_now=False,
            message="Ed25519 signature valid and ticket is ACTIVE in central database.",
            ticket_id=ticket.ticket_id,
            serial_number=ticket.serial_number,
            key_id=ticket.key_id,
            issuer=ticket.issuer,
            payload=payload.model_dump(),
            checked_at=checked_at,
            verification_event_id=ev.id,
        )
    except IntegrityError:
        db.rollback()
        prev = (
            db.scalar(select(TicketRedemption).where(TicketRedemption.ticket_pk == ticket_pk))
            if ticket_pk is not None
            else None
        )
        ev = _record_verification_event(
            db,
            ticket_id_raw=ticket_meta["tid"],
            ticket_pk=ticket_pk,
            checker=checker,
            device_id=device_id,
            station_code=station_code,
            mode="ONLINE",
            action="REDEEM" if redeem else "VERIFY",
            outcome="ALREADY_USED",
            details={"unique_constraint_blocked": True},
            verified_at=checked_at,
        )
        log_audit(
            db,
            "TICKET_REUSE_DETECTED",
            actor=checker,
            target_ref=ticket_meta["tid"],
            outcome="BLOCKED",
            ip_address=ip_address,
            metadata={"station": station_code, "device_id": device_id, "unique_constraint_blocked": True},
        )
        db.commit()
        db.refresh(ev)
        return VerifyResponse(
            outcome="ALREADY_USED",
            server_status="USED",
            signature_valid=True,
            message="Atomic unique constraint prevented duplicate redemption.",
            ticket_id=ticket_meta["tid"],
            serial_number=ticket_meta["ser"],
            key_id=ticket_meta["kid"],
            issuer=ticket_meta["iss"],
            payload=payload.model_dump(),
            checked_at=checked_at,
            previous_redemption=_format_redemption(prev),
            verification_event_id=ev.id,
        )
    except Exception:
        db.rollback()
        raise


def cancel_ticket(
    db: Session,
    *,
    ticket: Ticket,
    reason: str,
    actor: User,
    ip_address: Optional[str] = None,
) -> Ticket:
    if ticket.status == "CANCELLED":
        raise ValueError("Ticket is already cancelled.")
    if ticket.status == "USED":
        raise ValueError("Cannot cancel a ticket that has already been redeemed.")

    ticket_id_str = ticket.ticket_id
    ticket_pk = ticket.id
    now = datetime.now(timezone.utc)
    result = db.execute(
        update(Ticket)
        .where(Ticket.id == ticket_pk, Ticket.status == "ACTIVE")
        .values(status="CANCELLED")
    )
    if result.rowcount != 1:
        db.rollback()
        raise ValueError("Ticket status changed concurrently; cancellation aborted.")

    canc = Cancellation(
        ticket_pk=ticket_pk,
        cancelled_by=actor.id,
        reason=reason.strip(),
        cancelled_at=now,
    )
    db.add(canc)
    log_audit(
        db,
        "TICKET_CANCELLED",
        actor=actor,
        target_ref=ticket_id_str,
        outcome="SUCCESS",
        ip_address=ip_address,
        metadata={"reason_len": len(reason.strip())},
    )
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ValueError("Ticket cancellation conflicted with another update.") from exc
    db.refresh(ticket)
    return ticket


def generate_revocation_snapshot(
    db: Session,
    *,
    creator: Optional[User] = None,
    ip_address: Optional[str] = None,
) -> RevocationSnapshot:
    """Create and Ed25519-sign a point-in-time snapshot of cancelled and used ticket IDs."""
    settings = get_settings()
    active_key = get_active_key()
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(hours=settings.railguard_snapshot_ttl_hours)

    cancelled_ids = sorted(
        db.scalars(select(Ticket.ticket_id).where(Ticket.status == "CANCELLED")).all()
    )
    used_ids = sorted(
        db.scalars(select(Ticket.ticket_id).where(Ticket.status == "USED")).all()
    )

    last_ver = db.scalar(select(func.max(RevocationSnapshot.version))) or 0
    new_ver = last_ver + 1
    snapshot_id = f"RGSNAP-{now.strftime('%Y%m%d')}-V{new_ver:04d}-{secrets.token_hex(3).upper()}"

    payload = CanonicalRevocationSnapshotPayload(
        v=SNAPSHOT_SCHEMA_VERSION,
        iss=settings.railguard_issuer,
        kid=active_key.key_id,
        sid=snapshot_id,
        ver=new_ver,
        gen=utc_iso(now),
        exp=utc_iso(expires_at),
        cancelled_ids=cancelled_ids,
        used_ids=used_ids,
    )
    payload_json, sig_b64, snapshot_token = sign_revocation_snapshot(payload, active_key)

    snap = RevocationSnapshot(
        snapshot_id=snapshot_id,
        version=new_ver,
        key_id=active_key.key_id,
        generated_at=now,
        expires_at=expires_at,
        cancelled_count=len(cancelled_ids),
        used_count=len(used_ids),
        payload_json=payload_json,
        signature_b64=sig_b64,
        snapshot_token=snapshot_token,
        created_by=creator.id if creator else None,
    )
    db.add(snap)
    log_audit(
        db,
        "SNAPSHOT_GENERATED",
        actor=creator,
        target_ref=snapshot_id,
        outcome="SUCCESS",
        ip_address=ip_address,
        metadata={"version": new_ver, "cancelled": len(cancelled_ids), "used": len(used_ids)},
    )
    db.commit()
    db.refresh(snap)
    return snap


def sync_offline_events(
    db: Session,
    *,
    events: List[OfflineScanEventItem],
    inspector: User,
    ip_address: Optional[str] = None,
) -> Tuple[List[OfflineSyncResultItem], Dict[str, int]]:
    """Process queued offline scan events idempotently and detect conflicts."""
    settings = get_settings()
    trusted_keys = load_trusted_public_keys(db)
    synced_at = datetime.now(timezone.utc)

    results: List[OfflineSyncResultItem] = []
    counts = {"synced": 0, "conflict": 0, "rejected": 0, "duplicate": 0}

    for item in events:
        # Idempotency check
        existing_ev = db.scalar(
            select(VerificationEvent).where(VerificationEvent.client_event_id == item.client_event_id)
        )
        if existing_ev:
            counts["duplicate"] += 1
            results.append(
                OfflineSyncResultItem(
                    client_event_id=item.client_event_id,
                    ticket_id=existing_ev.ticket_id_raw,
                    resolution="DUPLICATE_EVENT_IDEMPOTENT",
                    conflict=False,
                    message="Event was already synced previously.",
                    server_status=existing_ev.outcome,
                )
            )
            continue

        payload, err_code, err_msg = parse_and_verify_ticket_token(
            item.qr_token,
            trusted_keys=trusted_keys,
            expected_issuer=settings.railguard_issuer,
        )
        if err_code is not None or payload is None:
            _record_verification_event(
                db,
                ticket_id_raw=payload.tid if payload else "UNPARSED",
                ticket_pk=None,
                checker=inspector,
                device_id=item.device_id,
                station_code=item.station_code,
                mode="OFFLINE_SYNC",
                action=item.intended_action,
                outcome=err_code or "INVALID_SCHEMA",
                details={"offline_result": item.offline_result, "reason": err_msg},
                client_event_id=item.client_event_id,
                verified_at=item.scanned_at,
                synced_at=synced_at,
            )
            db.commit()
            counts["rejected"] += 1
            results.append(
                OfflineSyncResultItem(
                    client_event_id=item.client_event_id,
                    ticket_id=payload.tid if payload else None,
                    resolution="REJECTED_INVALID",
                    conflict=False,
                    message=err_msg or "Invalid offline ticket signature.",
                    server_status="REJECTED",
                )
            )
            continue

        scanned_at = ensure_utc(item.scanned_at)
        dialect = db.bind.dialect.name if db.bind is not None else "sqlite"
        if dialect == "sqlite":
            if db.in_transaction():
                db.commit()
            db.execute(text("BEGIN IMMEDIATE"))

        try:
            ticket = _lock_ticket_for_update(db, payload.tid)
            if ticket is None:
                _record_verification_event(
                    db,
                    ticket_id_raw=payload.tid,
                    ticket_pk=None,
                    checker=inspector,
                    device_id=item.device_id,
                    station_code=item.station_code,
                    mode="OFFLINE_SYNC",
                    action=item.intended_action,
                    outcome="NOT_FOUND",
                    details={"offline_sync": True},
                    client_event_id=item.client_event_id,
                    verified_at=scanned_at,
                    synced_at=synced_at,
                )
                db.commit()
                counts["rejected"] += 1
                results.append(
                    OfflineSyncResultItem(
                        client_event_id=item.client_event_id,
                        ticket_id=payload.tid,
                        resolution="REJECTED_NOT_FOUND",
                        conflict=True,
                        message="Signed ticket ID not found in central database.",
                        server_status="NOT_FOUND",
                    )
                )
                continue

            ticket_pk = ticket.id
            ticket_id_str = ticket.ticket_id

            # Ensure the offline QR token matches the exact stored signature (blocks re-signed/mutated replay)
            if ticket.signature_b64 != item.qr_token.strip().split(".")[2]:
                _record_verification_event(
                    db,
                    ticket_id_raw=ticket_id_str,
                    ticket_pk=ticket_pk,
                    checker=inspector,
                    device_id=item.device_id,
                    station_code=item.station_code,
                    mode="OFFLINE_SYNC",
                    action=item.intended_action,
                    outcome="INVALID_SIGNATURE",
                    details={"reason": "Signature does not match issued ledger record."},
                    client_event_id=item.client_event_id,
                    verified_at=scanned_at,
                    synced_at=synced_at,
                )
                log_audit(
                    db,
                    "TICKET_VERIFY_FAILED",
                    actor=inspector,
                    target_ref=ticket_id_str,
                    outcome="INVALID_SIGNATURE",
                    ip_address=ip_address,
                    metadata={"mode": "OFFLINE_SYNC", "device_id": item.device_id},
                )
                db.commit()
                counts["rejected"] += 1
                results.append(
                    OfflineSyncResultItem(
                        client_event_id=item.client_event_id,
                        ticket_id=ticket_id_str,
                        resolution="REJECTED_INVALID",
                        conflict=False,
                        message="Signature mismatch against issued ticket ledger.",
                        server_status="TAMPERED",
                    )
                )
                continue

            # Reject suspiciously backdated offline timestamps (device clock rollback before issuance)
            if scanned_at < ensure_utc(ticket.created_at) - timedelta(minutes=5):
                _record_verification_event(
                    db,
                    ticket_id_raw=ticket_id_str,
                    ticket_pk=ticket_pk,
                    checker=inspector,
                    device_id=item.device_id,
                    station_code=item.station_code,
                    mode="OFFLINE_SYNC",
                    action=item.intended_action,
                    outcome="OFFLINE_CONFLICT",
                    details={"conflict_type": "CLOCK_ROLLBACK_BEFORE_ISSUANCE"},
                    client_event_id=item.client_event_id,
                    verified_at=scanned_at,
                    synced_at=synced_at,
                )
                log_audit(
                    db,
                    "OFFLINE_SYNC_CONFLICT",
                    actor=inspector,
                    target_ref=ticket_id_str,
                    outcome="CONFLICT",
                    ip_address=ip_address,
                    metadata={"type": "CLOCK_ROLLBACK", "device_id": item.device_id},
                )
                db.commit()
                counts["conflict"] += 1
                results.append(
                    OfflineSyncResultItem(
                        client_event_id=item.client_event_id,
                        ticket_id=ticket_id_str,
                        resolution="CONFLICT_CLOCK_SKEW",
                        conflict=True,
                        message="Conflict: Offline scan timestamp precedes ticket issuance (check device clock).",
                        server_status=compute_effective_status(ticket, synced_at),
                    )
                )
                continue

            if ticket.status == "CANCELLED":
                _record_verification_event(
                    db,
                    ticket_id_raw=ticket_id_str,
                    ticket_pk=ticket_pk,
                    checker=inspector,
                    device_id=item.device_id,
                    station_code=item.station_code,
                    mode="OFFLINE_SYNC",
                    action=item.intended_action,
                    outcome="OFFLINE_CONFLICT",
                    details={"conflict_type": "CANCELLED_BEFORE_SYNC", "station": item.station_code},
                    client_event_id=item.client_event_id,
                    verified_at=scanned_at,
                    synced_at=synced_at,
                )
                log_audit(
                    db,
                    "OFFLINE_SYNC_CONFLICT",
                    actor=inspector,
                    target_ref=ticket_id_str,
                    outcome="CONFLICT",
                    ip_address=ip_address,
                    metadata={"type": "CANCELLED", "device_id": item.device_id},
                )
                db.commit()
                counts["conflict"] += 1
                results.append(
                    OfflineSyncResultItem(
                        client_event_id=item.client_event_id,
                        ticket_id=ticket_id_str,
                        resolution="CONFLICT_CANCELLED",
                        conflict=True,
                        message="Conflict: Ticket was CANCELLED on the server before this offline scan synced.",
                        server_status="CANCELLED",
                    )
                )
                continue

            if ticket.status == "USED":
                msg = (
                    "Conflict: Ticket was already redeemed elsewhere (possible copied QR scanned offline)."
                    if item.intended_action == "REDEEM"
                    else "Conflict: Ticket was already redeemed on the server before this offline check synced."
                )
                _record_verification_event(
                    db,
                    ticket_id_raw=ticket_id_str,
                    ticket_pk=ticket_pk,
                    checker=inspector,
                    device_id=item.device_id,
                    station_code=item.station_code,
                    mode="OFFLINE_SYNC",
                    action=item.intended_action,
                    outcome="OFFLINE_CONFLICT",
                    details={
                        "conflict_type": "ALREADY_USED_BEFORE_SYNC",
                        "intended_action": item.intended_action,
                        "station": item.station_code,
                    },
                    client_event_id=item.client_event_id,
                    verified_at=scanned_at,
                    synced_at=synced_at,
                )
                log_audit(
                    db,
                    "OFFLINE_SYNC_CONFLICT",
                    actor=inspector,
                    target_ref=ticket_id_str,
                    outcome="CONFLICT",
                    ip_address=ip_address,
                    metadata={"type": "ALREADY_USED", "device_id": item.device_id},
                )
                db.commit()
                counts["conflict"] += 1
                results.append(
                    OfflineSyncResultItem(
                        client_event_id=item.client_event_id,
                        ticket_id=ticket_id_str,
                        resolution="CONFLICT_ALREADY_USED",
                        conflict=True,
                        message=msg,
                        server_status="USED",
                    )
                )
                continue

            if ensure_utc(ticket.expires_at) <= scanned_at:
                _record_verification_event(
                    db,
                    ticket_id_raw=ticket_id_str,
                    ticket_pk=ticket_pk,
                    checker=inspector,
                    device_id=item.device_id,
                    station_code=item.station_code,
                    mode="OFFLINE_SYNC",
                    action=item.intended_action,
                    outcome="EXPIRED",
                    details={"offline_sync": True},
                    client_event_id=item.client_event_id,
                    verified_at=scanned_at,
                    synced_at=synced_at,
                )
                db.commit()
                counts["rejected"] += 1
                results.append(
                    OfflineSyncResultItem(
                        client_event_id=item.client_event_id,
                        ticket_id=ticket_id_str,
                        resolution="REJECTED_EXPIRED",
                        conflict=False,
                        message="Ticket was expired at the time of offline scan.",
                        server_status="EXPIRED",
                    )
                )
                continue

            # Active ticket — redeem atomically if intended_action == REDEEM
            if item.intended_action == "REDEEM":
                res = db.execute(
                    update(Ticket)
                    .where(Ticket.id == ticket_pk, Ticket.status == "ACTIVE")
                    .values(status="USED")
                )
                if res.rowcount != 1:
                    db.rollback()
                    _record_verification_event(
                        db,
                        ticket_id_raw=ticket_id_str,
                        ticket_pk=ticket_pk,
                        checker=inspector,
                        device_id=item.device_id,
                        station_code=item.station_code,
                        mode="OFFLINE_SYNC",
                        action="REDEEM",
                        outcome="OFFLINE_CONFLICT",
                        details={"conflict_type": "CONCURRENT_RACE_ON_SYNC", "station": item.station_code},
                        client_event_id=item.client_event_id,
                        verified_at=scanned_at,
                        synced_at=synced_at,
                    )
                    log_audit(
                        db,
                        "OFFLINE_SYNC_CONFLICT",
                        actor=inspector,
                        target_ref=ticket_id_str,
                        outcome="CONFLICT",
                        ip_address=ip_address,
                        metadata={"type": "CONCURRENT_RACE", "device_id": item.device_id},
                    )
                    db.commit()
                    counts["conflict"] += 1
                    results.append(
                        OfflineSyncResultItem(
                            client_event_id=item.client_event_id,
                            ticket_id=ticket_id_str,
                            resolution="CONFLICT_ALREADY_USED",
                            conflict=True,
                            message="Concurrent conflict detected during offline sync.",
                            server_status="USED",
                        )
                    )
                    continue
                db.add(
                    TicketRedemption(
                        ticket_pk=ticket_pk,
                        redeemed_by=inspector.id,
                        device_id=item.device_id[:64],
                        station_code=item.station_code[:10],
                        verification_mode="OFFLINE_SYNC",
                        conflict_flag=False,
                        notes=f"Synced from offline event {item.client_event_id}",
                        redeemed_at=scanned_at,
                    )
                )
                _record_verification_event(
                    db,
                    ticket_id_raw=ticket_id_str,
                    ticket_pk=ticket_pk,
                    checker=inspector,
                    device_id=item.device_id,
                    station_code=item.station_code,
                    mode="OFFLINE_SYNC",
                    action="REDEEM",
                    outcome="VALID",
                    details={"offline_sync_redeemed": True},
                    client_event_id=item.client_event_id,
                    verified_at=scanned_at,
                    synced_at=synced_at,
                )
                log_audit(
                    db,
                    "OFFLINE_SYNC_REDEEMED",
                    actor=inspector,
                    target_ref=ticket_id_str,
                    outcome="SUCCESS",
                    ip_address=ip_address,
                    metadata={"device_id": item.device_id, "station": item.station_code},
                )
                db.commit()
                counts["synced"] += 1
                results.append(
                    OfflineSyncResultItem(
                        client_event_id=item.client_event_id,
                        ticket_id=ticket_id_str,
                        resolution="SYNCED_REDEEMED",
                        conflict=False,
                        message="Offline scan verified and ticket redeemed on server.",
                        server_status="USED",
                    )
                )
            else:
                _record_verification_event(
                    db,
                    ticket_id_raw=ticket_id_str,
                    ticket_pk=ticket_pk,
                    checker=inspector,
                    device_id=item.device_id,
                    station_code=item.station_code,
                    mode="OFFLINE_SYNC",
                    action="VERIFY",
                    outcome="VALID",
                    details={"offline_sync_verify_only": True},
                    client_event_id=item.client_event_id,
                    verified_at=scanned_at,
                    synced_at=synced_at,
                )
                db.commit()
                counts["synced"] += 1
                results.append(
                    OfflineSyncResultItem(
                        client_event_id=item.client_event_id,
                        ticket_id=ticket_id_str,
                        resolution="SYNCED_VERIFIED",
                        conflict=False,
                        message="Offline verification event recorded.",
                        server_status="ACTIVE",
                    )
                )
        except IntegrityError:
            db.rollback()
            existing_after = db.scalar(
                select(VerificationEvent).where(VerificationEvent.client_event_id == item.client_event_id)
            )
            if existing_after:
                counts["duplicate"] += 1
                results.append(
                    OfflineSyncResultItem(
                        client_event_id=item.client_event_id,
                        ticket_id=existing_after.ticket_id_raw,
                        resolution="DUPLICATE_EVENT_IDEMPOTENT",
                        conflict=False,
                        message="Event was already synced concurrently.",
                        server_status=existing_after.outcome,
                    )
                )
            else:
                counts["conflict"] += 1
                results.append(
                    OfflineSyncResultItem(
                        client_event_id=item.client_event_id,
                        ticket_id=payload.tid,
                        resolution="CONFLICT_ALREADY_USED",
                        conflict=True,
                        message="Concurrent redemption conflict prevented by database constraint.",
                        server_status="USED",
                    )
                )
        except Exception:
            db.rollback()
            raise

    return results, counts
