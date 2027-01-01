"""All RAILGUARD REST API routes."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import desc, func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import (
    enforce_rate_limit,
    get_client_ip,
    get_current_user,
    get_current_user_optional,
    require_roles,
    verify_csrf,
)
from app.core.config import get_settings
from app.core.crypto import utc_iso
from app.core.security import (
    CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    create_session_token,
    generate_csrf_token,
    mask_passenger_name,
    needs_rehash,
    hash_password,
    verify_password,
)
from app.db.session import get_db
from app.models import (
    AuditLog,
    Cancellation,
    RevocationSnapshot,
    SigningKey,
    Ticket,
    TicketRedemption,
    User,
    VerificationEvent,
)
from app.schemas import (
    DashboardStatsResponse,
    LoginRequest,
    OfflineSyncBatchRequest,
    OfflineSyncBatchResponse,
    RevocationSnapshotPublic,
    SigningKeyPublic,
    TicketCancelRequest,
    TicketCreateRequest,
    TicketListItem,
    TicketResponse,
    UserPublic,
    VerifyRequest,
    VerifyResponse,
)
from app.services.audit import log_audit
from app.services.key_service import get_active_key
from app.services.pdf_service import render_ticket_pdf
from app.services.ticket_service import (
    cancel_ticket,
    compute_effective_status,
    create_signed_ticket,
    ensure_utc,
    generate_qr_png_bytes,
    generate_revocation_snapshot,
    sync_offline_events,
    verify_and_optionally_redeem,
)

router = APIRouter(prefix="/api", tags=["RAILGUARD API"])


def _ticket_to_response(db: Session, t: Ticket, *, redact_pii: bool = False) -> TicketResponse:
    red = db.scalar(select(TicketRedemption).where(TicketRedemption.ticket_pk == t.id))
    canc = db.scalar(select(Cancellation).where(Cancellation.ticket_pk == t.id))
    redeemed_by_name = None
    if red and red.redeemed_by:
        u = db.scalar(select(User).where(User.id == red.redeemed_by))
        redeemed_by_name = u.username if u else None

    return TicketResponse(
        id=t.id,
        ticket_id=t.ticket_id,
        serial_number=t.serial_number,
        issuer=t.issuer,
        key_id=t.key_id,
        passenger_name=mask_passenger_name(t.passenger_name) if redact_pii else t.passenger_name,
        passenger_id_masked=t.passenger_id_masked,
        origin_code=t.origin_code,
        origin_name=t.origin_name,
        destination_code=t.destination_code,
        destination_name=t.destination_name,
        train_number=t.train_number,
        train_name=t.train_name,
        travel_class=t.travel_class,
        coach=t.coach,
        berth=t.berth,
        departure_at=ensure_utc(t.departure_at),
        expires_at=ensure_utc(t.expires_at),
        fare_inr=t.fare_inr,
        status=t.status,
        effective_status=compute_effective_status(t),
        signature_b64=t.signature_b64,
        qr_token=t.qr_token,
        created_at=ensure_utc(t.created_at),
        redeemed_at=ensure_utc(red.redeemed_at) if red else None,
        redeemed_by=redeemed_by_name,
        redeemed_station=red.station_code if red else None,
        cancelled_at=ensure_utc(canc.cancelled_at) if canc else None,
        cancellation_reason=canc.reason if canc else None,
    )


def _user_to_public(u: User) -> UserPublic:
    return UserPublic(
        id=u.id,
        username=u.username,
        email=u.email,
        full_name=u.full_name,
        role=u.role,
        is_active=u.is_active,
        is_demo=u.is_demo,
        created_at=ensure_utc(u.created_at),
        last_login_at=ensure_utc(u.last_login_at) if u.last_login_at else None,
    )


# ---------------------------------------------------------------------
# Health & Public Metadata (NO secrets or private keys ever exposed)
# ---------------------------------------------------------------------
@router.get("/health", tags=["System"])
def health_check(db: Session = Depends(get_db)) -> Dict[str, Any]:
    db.execute(select(func.count(SigningKey.id)))
    settings = get_settings()
    active_key = get_active_key()
    return {
        "status": "ok",
        "service": settings.railguard_app_name,
        "environment": settings.railguard_env,
        "issuer": settings.railguard_issuer,
        "active_key_id": active_key.key_id,
        "demo_notice": "Student innovation prototype — NOT an official Indian Railways system.",
        "timestamp": utc_iso(datetime.now(timezone.utc)),
    }


@router.get("/public/keys", response_model=List[SigningKeyPublic], tags=["Public Verification"])
def get_public_keys(db: Session = Depends(get_db)) -> List[SigningKeyPublic]:
    """Public Ed25519 verification keys for PWA offline caching. NEVER includes private keys."""
    rows = db.scalars(select(SigningKey).order_by(desc(SigningKey.created_at))).all()
    return [
        SigningKeyPublic(
            key_id=r.key_id,
            algorithm=r.algorithm,
            public_key_b64=r.public_key_b64,
            public_key_pem=r.public_key_pem,
            fingerprint=r.fingerprint,
            status=r.status,
            created_at=ensure_utc(r.created_at),
            retired_at=ensure_utc(r.retired_at) if r.retired_at else None,
            notes=r.notes,
        )
        for r in rows
    ]


@router.get("/public/config", tags=["Public Verification"])
def get_public_config(db: Session = Depends(get_db)) -> Dict[str, Any]:
    settings = get_settings()
    active_key = get_active_key()
    return {
        "app_name": settings.railguard_app_name,
        "environment": settings.railguard_env,
        "issuer": settings.railguard_issuer,
        "active_key_id": active_key.key_id,
        "demo_accounts_enabled": settings.is_development and settings.railguard_seed_demo,
        "demo_notice": "NOT an official Indian Railways system. Demo tickets are NOT valid for travel.",
    }


# ---------------------------------------------------------------------
# Authentication & Session Management
# ---------------------------------------------------------------------
@router.post(
    "/auth/login",
    response_model=UserPublic,
    tags=["Auth"],
    dependencies=[Depends(enforce_rate_limit("login", lambda: get_settings().railguard_rate_limit_login_per_min))],
)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> UserPublic:
    settings = get_settings()
    ip = get_client_ip(request)
    user = db.scalar(select(User).where(User.username == payload.username.strip()))

    if not user or not user.is_active or not verify_password(payload.password, user.password_hash):
        log_audit(
            db,
            "AUTH_LOGIN_FAILED",
            actor_username=payload.username.strip()[:50],
            actor_role="UNKNOWN",
            outcome="FAILED",
            ip_address=ip,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password)

    user.last_login_at = datetime.now(timezone.utc)
    log_audit(db, "AUTH_LOGIN_SUCCESS", actor=user, outcome="SUCCESS", ip_address=ip)
    db.commit()
    db.refresh(user)

    session_token = create_session_token(user.id, user.username, user.role)
    csrf_token = generate_csrf_token()
    max_age = settings.railguard_session_expire_minutes * 60
    secure_flag = settings.resolved_cookie_secure

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=session_token,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        max_age=max_age,
        path="/",
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,  # Readable by JS for double-submit X-CSRF-Token header
        secure=secure_flag,
        samesite="lax",
        max_age=max_age,
        path="/",
    )
    return _user_to_public(user)


@router.post("/auth/logout", tags=["Auth"], dependencies=[Depends(verify_csrf)])
def logout(
    request: Request,
    response: Response,
    user: Optional[User] = Depends(get_current_user_optional),
    db: Session = Depends(get_db),
) -> Dict[str, str]:
    if user:
        log_audit(db, "AUTH_LOGOUT", actor=user, outcome="SUCCESS", ip_address=get_client_ip(request))
        db.commit()
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    response.delete_cookie(CSRF_COOKIE_NAME, path="/")
    return {"status": "logged_out"}


@router.get("/auth/me", response_model=UserPublic, tags=["Auth"])
def get_me(response: Response, request: Request, user: User = Depends(get_current_user)) -> UserPublic:
    # Ensure CSRF cookie is present on authenticated session loads
    if not request.cookies.get(CSRF_COOKIE_NAME):
        settings = get_settings()
        response.set_cookie(
            key=CSRF_COOKIE_NAME,
            value=generate_csrf_token(),
            httponly=False,
            secure=settings.resolved_cookie_secure,
            samesite="lax",
            max_age=settings.railguard_session_expire_minutes * 60,
            path="/",
        )
    return _user_to_public(user)


# ---------------------------------------------------------------------
# Dashboard & Analytics
# ---------------------------------------------------------------------
@router.get("/dashboard/stats", response_model=DashboardStatsResponse, tags=["Dashboard"])
def get_dashboard_stats(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DashboardStatsResponse:
    now = datetime.now(timezone.utc)
    tickets = db.scalars(select(Ticket).order_by(desc(Ticket.created_at))).all()
    total = len(tickets)
    active = used = cancelled = expired = 0
    for t in tickets:
        eff = compute_effective_status(t, now)
        if eff == "ACTIVE":
            active += 1
        elif eff == "USED":
            used += 1
        elif eff == "CANCELLED":
            cancelled += 1
        elif eff == "EXPIRED":
            expired += 1

    outcome_rows = db.execute(
        select(VerificationEvent.outcome, func.count(VerificationEvent.id)).group_by(VerificationEvent.outcome)
    ).all()
    by_outcome = {str(k): int(v) for k, v in outcome_rows}
    total_verif = sum(by_outcome.values())
    invalid_attempts = (
        by_outcome.get("INVALID_SIGNATURE", 0)
        + by_outcome.get("INVALID_SCHEMA", 0)
        + by_outcome.get("UNKNOWN_KEY", 0)
    )
    reuse_attempts = by_outcome.get("ALREADY_USED", 0)
    offline_conflicts = by_outcome.get("OFFLINE_CONFLICT", 0)

    latest_snap_ver = db.scalar(select(func.max(RevocationSnapshot.version)))
    recent_evs = db.scalars(
        select(VerificationEvent).order_by(desc(VerificationEvent.verified_at)).limit(10)
    ).all()

    return DashboardStatsResponse(
        total_tickets=total,
        active_tickets=active,
        used_tickets=used,
        cancelled_tickets=cancelled,
        expired_tickets=expired,
        total_verifications=total_verif,
        invalid_attempts=invalid_attempts,
        reuse_attempts=reuse_attempts,
        offline_conflicts=offline_conflicts,
        active_key_id=get_active_key().key_id,
        latest_snapshot_version=latest_snap_ver,
        verifications_by_outcome=by_outcome,
        recent_events=[
            {
                "id": e.id,
                "ticket_id_raw": e.ticket_id_raw,
                "mode": e.mode,
                "action": e.action,
                "outcome": e.outcome,
                "station_code": e.station_code,
                "device_id": e.device_id,
                "verified_at": utc_iso(e.verified_at),
            }
            for e in recent_evs
        ],
        recent_tickets=[
            {
                "ticket_id": t.ticket_id,
                "serial_number": t.serial_number,
                "route": f"{t.origin_code} → {t.destination_code}",
                "train_number": t.train_number,
                "travel_class": t.travel_class,
                "effective_status": compute_effective_status(t, now),
                "created_at": utc_iso(t.created_at),
                "passenger_display": (
                    mask_passenger_name(t.passenger_name)
                    if user.role == "INSPECTOR"
                    else t.passenger_name
                ),
            }
            for t in tickets[:8]
        ],
    )


# ---------------------------------------------------------------------
# Tickets (Issuance, Listing, Detail, QR PNG, Printable PDF, Cancel)
# ---------------------------------------------------------------------
@router.post(
    "/tickets",
    response_model=TicketResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["Tickets"],
    dependencies=[
        Depends(verify_csrf),
        Depends(enforce_rate_limit("api", lambda: get_settings().railguard_rate_limit_api_per_min)),
    ],
)
def create_ticket(
    req: TicketCreateRequest,
    request: Request,
    user: User = Depends(require_roles("ADMIN", "OPERATOR")),
    db: Session = Depends(get_db),
) -> TicketResponse:
    if req.origin_code == req.destination_code:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Origin and destination stations must be different.",
        )
    ticket = create_signed_ticket(db, req, creator=user, ip_address=get_client_ip(request))
    return _ticket_to_response(db, ticket)


@router.get("/tickets", response_model=List[TicketListItem], tags=["Tickets"])
def list_tickets(
    q: Optional[str] = Query(default=None, max_length=64),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[TicketListItem]:
    stmt = select(Ticket).order_by(desc(Ticket.created_at)).limit(limit)
    if q and q.strip():
        like = f"%{q.strip()}%"
        stmt = stmt.where(
            or_(
                Ticket.ticket_id.ilike(like),
                Ticket.serial_number.ilike(like),
                Ticket.train_number.ilike(like),
                Ticket.origin_code.ilike(like),
                Ticket.destination_code.ilike(like),
                Ticket.passenger_name.ilike(like) if user.role != "INSPECTOR" else False,
            )
        )
    rows = db.scalars(stmt).all()
    now = datetime.now(timezone.utc)
    out: List[TicketListItem] = []
    for t in rows:
        eff = compute_effective_status(t, now)
        if status_filter and status_filter.upper() != "ALL" and eff != status_filter.upper():
            continue
        out.append(
            TicketListItem(
                id=t.id,
                ticket_id=t.ticket_id,
                serial_number=t.serial_number,
                passenger_name_display=(
                    mask_passenger_name(t.passenger_name) if user.role == "INSPECTOR" else t.passenger_name
                ),
                origin_code=t.origin_code,
                destination_code=t.destination_code,
                train_number=t.train_number,
                train_name=t.train_name,
                travel_class=t.travel_class,
                coach=t.coach,
                berth=t.berth,
                departure_at=ensure_utc(t.departure_at),
                expires_at=ensure_utc(t.expires_at),
                fare_inr=t.fare_inr,
                status=t.status,
                effective_status=eff,
                created_at=ensure_utc(t.created_at),
            )
        )
    return out


@router.get("/tickets/{ticket_id}", response_model=TicketResponse, tags=["Tickets"])
def get_ticket_detail(
    ticket_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> TicketResponse:
    t = db.scalar(select(Ticket).where(Ticket.ticket_id == ticket_id))
    if not t:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ticket not found.")
    # Least-privilege: Inspector receives masked passenger name in registry view
    return _ticket_to_response(db, t, redact_pii=(user.role == "INSPECTOR"))


@router.get("/tickets/{ticket_id}/qr.png", tags=["Tickets"])
def get_ticket_qr_png(
    ticket_id: str,
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    t = db.scalar(select(Ticket).where(Ticket.ticket_id == ticket_id))
    if not t:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ticket not found.")
    png_bytes = generate_qr_png_bytes(t.qr_token)
    return Response(
        content=png_bytes,
        media_type="image/png",
        headers={"Cache-Control": "no-store"},
    )


@router.get("/tickets/{ticket_id}/pdf", tags=["Tickets"])
def download_ticket_pdf(
    ticket_id: str,
    _user: User = Depends(require_roles("ADMIN", "OPERATOR")),
    db: Session = Depends(get_db),
) -> Response:
    t = db.scalar(select(Ticket).where(Ticket.ticket_id == ticket_id))
    if not t:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ticket not found.")
    pdf_bytes = render_ticket_pdf(t)
    filename = f"RAILGUARD_{t.serial_number}_DEMO.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )


@router.post(
    "/tickets/{ticket_id}/cancel",
    response_model=TicketResponse,
    tags=["Tickets"],
    dependencies=[Depends(verify_csrf)],
)
def cancel_ticket_endpoint(
    ticket_id: str,
    req: TicketCancelRequest,
    request: Request,
    user: User = Depends(require_roles("ADMIN", "OPERATOR")),
    db: Session = Depends(get_db),
) -> TicketResponse:
    t = db.scalar(select(Ticket).where(Ticket.ticket_id == ticket_id))
    if not t:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ticket not found.")
    try:
        updated = cancel_ticket(db, ticket=t, reason=req.reason, actor=user, ip_address=get_client_ip(request))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return _ticket_to_response(db, updated)


# ---------------------------------------------------------------------
# Verification & Atomic Redemption
# ---------------------------------------------------------------------
@router.post(
    "/verify",
    response_model=VerifyResponse,
    tags=["Verification"],
    dependencies=[
        Depends(verify_csrf),
        Depends(enforce_rate_limit("verify", lambda: get_settings().railguard_rate_limit_verify_per_min)),
    ],
)
def verify_ticket(
    req: VerifyRequest,
    request: Request,
    user: User = Depends(require_roles("ADMIN", "INSPECTOR", "OPERATOR")),
    db: Session = Depends(get_db),
) -> VerifyResponse:
    # Only ADMIN and INSPECTOR may redeem tickets (least privilege)
    if req.redeem and user.role not in {"ADMIN", "INSPECTOR"}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only Inspector or Admin roles may redeem tickets.",
        )
    return verify_and_optionally_redeem(
        db,
        qr_token=req.qr_token,
        checker=user,
        station_code=req.station_code,
        device_id=req.device_id,
        redeem=req.redeem,
        ip_address=get_client_ip(request),
    )


@router.get("/verifications", tags=["Verification"])
def list_verification_history(
    outcome: Optional[str] = Query(default=None),
    mode: Optional[str] = Query(default=None),
    q: Optional[str] = Query(default=None, max_length=64),
    limit: int = Query(default=100, ge=1, le=300),
    _user: User = Depends(require_roles("ADMIN", "INSPECTOR", "OPERATOR")),
    db: Session = Depends(get_db),
) -> List[Dict[str, Any]]:
    stmt = select(VerificationEvent).order_by(desc(VerificationEvent.verified_at)).limit(limit)
    if outcome and outcome.upper() != "ALL":
        stmt = stmt.where(VerificationEvent.outcome == outcome.upper())
    if mode and mode.upper() != "ALL":
        stmt = stmt.where(VerificationEvent.mode == mode.upper())
    if q and q.strip():
        like = f"%{q.strip()}%"
        stmt = stmt.where(
            or_(
                VerificationEvent.ticket_id_raw.ilike(like),
                VerificationEvent.station_code.ilike(like),
                VerificationEvent.device_id.ilike(like),
            )
        )
    events = db.scalars(stmt).all()
    users_map = {u.id: u.username for u in db.scalars(select(User)).all()}
    return [
        {
            "id": e.id,
            "ticket_id_raw": e.ticket_id_raw,
            "checked_by": users_map.get(e.checked_by, "system") if e.checked_by else "system",
            "device_id": e.device_id,
            "station_code": e.station_code,
            "mode": e.mode,
            "action": e.action,
            "outcome": e.outcome,
            "details": json.loads(e.details_json) if e.details_json else {},
            "client_event_id": e.client_event_id,
            "verified_at": utc_iso(e.verified_at),
            "synced_at": utc_iso(e.synced_at) if e.synced_at else None,
        }
        for e in events
    ]


# ---------------------------------------------------------------------
# Revocation Snapshots & Offline Scan Sync
# ---------------------------------------------------------------------
@router.post(
    "/snapshots/generate",
    response_model=RevocationSnapshotPublic,
    tags=["Offline Sync"],
    dependencies=[Depends(verify_csrf)],
)
def create_snapshot(
    request: Request,
    user: User = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> RevocationSnapshotPublic:
    snap = generate_revocation_snapshot(db, creator=user, ip_address=get_client_ip(request))
    return RevocationSnapshotPublic(
        snapshot_id=snap.snapshot_id,
        version=snap.version,
        key_id=snap.key_id,
        generated_at=ensure_utc(snap.generated_at),
        expires_at=ensure_utc(snap.expires_at),
        cancelled_count=snap.cancelled_count,
        used_count=snap.used_count,
        payload=json.loads(snap.payload_json),
        signature_b64=snap.signature_b64,
        snapshot_token=snap.snapshot_token,
    )


@router.get("/snapshots/latest", response_model=RevocationSnapshotPublic, tags=["Offline Sync"])
def get_latest_snapshot(
    _user: User = Depends(require_roles("ADMIN", "INSPECTOR", "OPERATOR")),
    db: Session = Depends(get_db),
) -> RevocationSnapshotPublic:
    snap = db.scalar(select(RevocationSnapshot).order_by(desc(RevocationSnapshot.version)).limit(1))
    if not snap:
        snap = generate_revocation_snapshot(db)
    return RevocationSnapshotPublic(
        snapshot_id=snap.snapshot_id,
        version=snap.version,
        key_id=snap.key_id,
        generated_at=ensure_utc(snap.generated_at),
        expires_at=ensure_utc(snap.expires_at),
        cancelled_count=snap.cancelled_count,
        used_count=snap.used_count,
        payload=json.loads(snap.payload_json),
        signature_b64=snap.signature_b64,
        snapshot_token=snap.snapshot_token,
    )


@router.post(
    "/sync/offline-events",
    response_model=OfflineSyncBatchResponse,
    tags=["Offline Sync"],
    dependencies=[
        Depends(verify_csrf),
        Depends(enforce_rate_limit("sync", lambda: get_settings().railguard_rate_limit_api_per_min)),
    ],
)
def sync_offline_batch(
    req: OfflineSyncBatchRequest,
    request: Request,
    user: User = Depends(require_roles("ADMIN", "INSPECTOR")),
    db: Session = Depends(get_db),
) -> OfflineSyncBatchResponse:
    results, counts = sync_offline_events(
        db,
        events=req.events,
        inspector=user,
        ip_address=get_client_ip(request),
    )
    return OfflineSyncBatchResponse(
        synced_count=counts["synced"],
        conflict_count=counts["conflict"],
        rejected_count=counts["rejected"],
        duplicate_count=counts["duplicate"],
        results=results,
        synced_at=datetime.now(timezone.utc),
    )


# ---------------------------------------------------------------------
# Admin Security, Keys Metadata, Users & Audit Logs
# ---------------------------------------------------------------------
@router.get("/admin/audit-logs", tags=["Admin"])
def get_audit_logs(
    limit: int = Query(default=100, ge=1, le=300),
    _user: User = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> List[Dict[str, Any]]:
    rows = db.scalars(select(AuditLog).order_by(desc(AuditLog.created_at)).limit(limit)).all()
    return [
        {
            "id": r.id,
            "actor_username": r.actor_username,
            "actor_role": r.actor_role,
            "event_type": r.event_type,
            "target_ref": r.target_ref,
            "outcome": r.outcome,
            "ip_address": r.ip_address,
            "metadata": json.loads(r.metadata_json) if r.metadata_json else {},
            "created_at": utc_iso(r.created_at),
        }
        for r in rows
    ]


@router.get("/admin/users", response_model=List[UserPublic], tags=["Admin"])
def list_users(
    _user: User = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> List[UserPublic]:
    rows = db.scalars(select(User).order_by(User.role, User.username)).all()
    return [_user_to_public(u) for u in rows]
