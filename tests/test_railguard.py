"""Comprehensive automated test suite for RAILGUARD."""

from __future__ import annotations

import base64
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))


@pytest.fixture()
def env_setup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Isolated SQLite DB + fresh Ed25519 test key per test."""
    db_file = tmp_path / "test_railguard.db"
    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    priv_b64 = base64.b64encode(priv_pem).decode("ascii")

    monkeypatch.setenv("RAILGUARD_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("RAILGUARD_ED25519_PRIVATE_KEY_B64", priv_b64)
    monkeypatch.setenv("RAILGUARD_SESSION_SECRET", "test-session-secret-key-at-least-32-chars-long")
    monkeypatch.setenv("RAILGUARD_KEY_ID", "rg-test-k1")
    monkeypatch.setenv("RAILGUARD_SEED_DEMO", "true")

    # Reset cached settings and module-level engine/session
    from app.core.config import get_settings
    get_settings.cache_clear()

    from app.services.key_service import reset_active_key_cache
    reset_active_key_cache()

    import importlib
    import app.db.session as db_session_mod
    importlib.reload(db_session_mod)
    import app.models as models_mod
    importlib.reload(models_mod)
    import app.services.audit as audit_mod
    importlib.reload(audit_mod)
    import app.services.key_service as key_mod
    importlib.reload(key_mod)
    import app.services.ticket_service as ticket_mod
    importlib.reload(ticket_mod)
    import app.services.pdf_service as pdf_mod
    importlib.reload(pdf_mod)
    import app.services.seed_service as seed_mod
    importlib.reload(seed_mod)
    import app.api.deps as deps_mod
    importlib.reload(deps_mod)
    import app.api.routes as routes_mod
    importlib.reload(routes_mod)
    import app.main as main_mod
    importlib.reload(main_mod)

    db_session_mod.Base.metadata.create_all(bind=db_session_mod.engine)
    db = db_session_mod.SessionLocal()
    try:
        key_mod.sync_signing_keys_metadata(db)
        users = seed_mod.seed_users(db)
    finally:
        db.close()

    with TestClient(main_mod.app) as client:
        yield {
            "client": client,
            "db_session": db_session_mod.SessionLocal,
            "users": users,
            "priv": priv,
            "models": models_mod,
            "ticket_service": ticket_mod,
        }

    db_session_mod.engine.dispose()
    get_settings.cache_clear()
    reset_active_key_cache()


def _login(client: TestClient, username: str, password: str) -> str:
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    csrf = resp.cookies.get("rg_csrf")
    assert csrf
    return csrf


def _sample_ticket_req(hours_from_now: float = 24, valid_hours: int = 36):
    dep = (datetime.now(timezone.utc) + timedelta(hours=hours_from_now)).isoformat()
    return {
        "passenger_name": "Test Passenger",
        "passenger_id_last4": "4821",
        "origin_code": "NDLS",
        "origin_name": "New Delhi",
        "destination_code": "CSMT",
        "destination_name": "Mumbai CSMT",
        "train_number": "12952",
        "train_name": "Rajdhani Demo",
        "travel_class": "2A",
        "coach": "A1",
        "berth": "12-LB",
        "departure_at": dep,
        "valid_hours": valid_hours,
        "fare_inr": 2500,
    }


def test_health_and_no_private_key_leak(env_setup):
    client = env_setup["client"]
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"

    keys_resp = client.get("/api/public/keys")
    assert keys_resp.status_code == 200
    body_text = keys_resp.text.lower()
    assert "private_key" not in body_text
    assert "begin private key" not in body_text
    assert "begin ec private key" not in body_text
    assert len(keys_resp.json()) == 1
    assert keys_resp.json()[0]["algorithm"] == "Ed25519"
    assert "PUBLIC KEY" in keys_resp.json()[0]["public_key_pem"]


def test_rbac_csrf_and_auth_enforcement(env_setup):
    client = env_setup["client"]

    # Unauthenticated blocked
    assert client.get("/api/tickets").status_code == 401
    assert client.get("/api/admin/audit-logs").status_code == 401

    # Login as Inspector
    csrf_insp = _login(client, "inspector_demo", "RailGuard@Insp2027!")
    # Inspector cannot issue tickets or access admin logs
    assert client.post("/api/tickets", json=_sample_ticket_req(), headers={"X-CSRF-Token": csrf_insp}).status_code == 403
    assert client.get("/api/admin/audit-logs").status_code == 403

    # Missing CSRF blocked on state-changing endpoint
    assert client.post("/api/verify", json={"qr_token": "RG1.abc.def"}).status_code == 403

    # Login as Operator
    csrf_op = _login(client, "operator_demo", "RailGuard@Oper2027!")
    created = client.post("/api/tickets", json=_sample_ticket_req(), headers={"X-CSRF-Token": csrf_op})
    assert created.status_code == 201, created.text
    ticket = created.json()

    # Operator CANNOT redeem tickets (least privilege)
    redeem_attempt = client.post(
        "/api/verify",
        json={"qr_token": ticket["qr_token"], "redeem": True},
        headers={"X-CSRF-Token": csrf_op},
    )
    assert redeem_attempt.status_code == 403
    # Operator CAN verify-only
    verify_ok = client.post(
        "/api/verify",
        json={"qr_token": ticket["qr_token"], "redeem": False},
        headers={"X-CSRF-Token": csrf_op},
    )
    assert verify_ok.status_code == 200
    assert verify_ok.json()["outcome"] == "VALID"


def test_signature_tampering_and_canonical_rejection(env_setup):
    client = env_setup["client"]
    csrf = _login(client, "admin_demo", "RailGuard@Admin2027!")
    t = client.post("/api/tickets", json=_sample_ticket_req(), headers={"X-CSRF-Token": csrf}).json()
    parts = t["qr_token"].split(".")

    # Tamper payload (change berth) keeping old signature
    pad = "=" * (-len(parts[1]) % 4)
    raw_payload = json.loads(base64.urlsafe_b64decode(parts[1] + pad))
    raw_payload["brt"] = "99-XX"
    tampered_b64 = base64.urlsafe_b64encode(
        json.dumps(raw_payload, sort_keys=True, separators=(",", ":")).encode()
    ).rstrip(b"=").decode()
    tampered_token = f"{parts[0]}.{tampered_b64}.{parts[2]}"
    res = client.post("/api/verify", json={"qr_token": tampered_token}, headers={"X-CSRF-Token": csrf})
    assert res.status_code == 200
    assert res.json()["outcome"] == "INVALID_SIGNATURE"
    assert res.json()["signature_valid"] is False

    # Non-canonical JSON (extra whitespace) rejected even before signature
    spaced_b64 = base64.urlsafe_b64encode(
        json.dumps(raw_payload, indent=2).encode()
    ).rstrip(b"=").decode()
    res_nc = client.post(
        "/api/verify",
        json={"qr_token": f"{parts[0]}.{spaced_b64}.{parts[2]}"},
        headers={"X-CSRF-Token": csrf},
    )
    assert res_nc.json()["outcome"] == "INVALID_SCHEMA"

    # Extra unknown field rejected by strict schema
    extra_payload = dict(raw_payload)
    extra_payload["evil"] = "injected"
    extra_b64 = base64.urlsafe_b64encode(
        json.dumps(extra_payload, sort_keys=True, separators=(",", ":")).encode()
    ).rstrip(b"=").decode()
    res_ex = client.post(
        "/api/verify",
        json={"qr_token": f"{parts[0]}.{extra_b64}.{parts[2]}"},
        headers={"X-CSRF-Token": csrf},
    )
    assert res_ex.json()["outcome"] == "INVALID_SCHEMA"


def test_redeem_reuse_cancel_expiry_and_pdf_qr(env_setup):
    client = env_setup["client"]
    csrf = _login(client, "admin_demo", "RailGuard@Admin2027!")

    # Create valid ticket
    t = client.post("/api/tickets", json=_sample_ticket_req(), headers={"X-CSRF-Token": csrf}).json()

    # QR PNG works
    qr_r = client.get(f"/api/tickets/{t['ticket_id']}/qr.png")
    assert qr_r.status_code == 200
    assert qr_r.headers["content-type"] == "image/png"
    assert qr_r.content.startswith(b"\x89PNG")

    # PDF generation works & is valid PDF header
    pdf_r = client.get(f"/api/tickets/{t['ticket_id']}/pdf")
    assert pdf_r.status_code == 200
    assert pdf_r.headers["content-type"] == "application/pdf"
    assert pdf_r.content.startswith(b"%PDF-")
    assert len(pdf_r.content) > 2000

    # Redeem once -> VALID
    r1 = client.post(
        "/api/verify",
        json={"qr_token": t["qr_token"], "redeem": True, "station_code": "NDLS"},
        headers={"X-CSRF-Token": csrf},
    ).json()
    assert r1["outcome"] == "VALID"
    assert r1["redeemed_now"] is True

    # Redeem second time -> ALREADY_USED
    r2 = client.post(
        "/api/verify",
        json={"qr_token": t["qr_token"], "redeem": True, "station_code": "CSMT"},
        headers={"X-CSRF-Token": csrf},
    ).json()
    assert r2["outcome"] == "ALREADY_USED"
    assert r2["redeemed_now"] is False

    # Cannot cancel an already redeemed ticket
    c_fail = client.post(
        f"/api/tickets/{t['ticket_id']}/cancel",
        json={"reason": "Too late to cancel"},
        headers={"X-CSRF-Token": csrf},
    )
    assert c_fail.status_code == 409

    # Create and cancel a second ticket
    t2 = client.post("/api/tickets", json=_sample_ticket_req(), headers={"X-CSRF-Token": csrf}).json()
    c_ok = client.post(
        f"/api/tickets/{t2['ticket_id']}/cancel",
        json={"reason": "Passenger itinerary changed"},
        headers={"X-CSRF-Token": csrf},
    )
    assert c_ok.status_code == 200
    assert c_ok.json()["status"] == "CANCELLED"

    # Verify cancelled ticket -> CANCELLED
    r_canc = client.post(
        "/api/verify",
        json={"qr_token": t2["qr_token"], "redeem": True},
        headers={"X-CSRF-Token": csrf},
    ).json()
    assert r_canc["outcome"] == "CANCELLED"

    # Expired ticket (created in the past via service layer)
    db = env_setup["db_session"]()
    try:
        from app.schemas import TicketCreateRequest
        past_time = datetime.now(timezone.utc) - timedelta(hours=80)
        exp_t = env_setup["ticket_service"].create_signed_ticket(
            db,
            TicketCreateRequest(
                passenger_name="Expired Demo",
                passenger_id_last4="9999",
                origin_code="SBC",
                origin_name="Bengaluru",
                destination_code="MAS",
                destination_name="Chennai",
                train_number="12008",
                train_name="Shatabdi Demo",
                travel_class="CC",
                coach="C1",
                berth="05-WS",
                departure_at=past_time + timedelta(hours=2),
                valid_hours=12,
                fare_inr=900,
            ),
            now=past_time,
        )
        exp_token = exp_t.qr_token
    finally:
        db.close()

    r_exp = client.post(
        "/api/verify",
        json={"qr_token": exp_token, "redeem": True},
        headers={"X-CSRF-Token": csrf},
    ).json()
    assert r_exp["outcome"] == "EXPIRED"


def test_atomic_concurrent_redemption(env_setup):
    """Ensure exactly ONE concurrent redemption succeeds under simultaneous threads."""
    client = env_setup["client"]
    csrf = _login(client, "admin_demo", "RailGuard@Admin2027!")
    t = client.post("/api/tickets", json=_sample_ticket_req(), headers={"X-CSRF-Token": csrf}).json()
    token = t["qr_token"]

    def attempt(idx: int):
        db = env_setup["db_session"]()
        try:
            res = env_setup["ticket_service"].verify_and_optionally_redeem(
                db,
                qr_token=token,
                checker=env_setup["users"]["INSPECTOR"],
                station_code="NDLS",
                device_id=f"thread-{idx}",
                redeem=True,
            )
            return res.outcome, res.redeemed_now
        finally:
            db.close()

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(attempt, range(6)))

    redeemed = [r for r in results if r == ("VALID", True)]
    blocked = [r for r in results if r[0] == "ALREADY_USED"]
    assert len(redeemed) == 1
    assert len(blocked) == 5


def test_signed_revocation_snapshot_and_offline_sync_conflicts(env_setup):
    client = env_setup["client"]
    csrf = _login(client, "admin_demo", "RailGuard@Admin2027!")

    # Issue 2 tickets: one stays active, one gets cancelled
    t_active = client.post("/api/tickets", json=_sample_ticket_req(), headers={"X-CSRF-Token": csrf}).json()
    t_canc = client.post("/api/tickets", json=_sample_ticket_req(), headers={"X-CSRF-Token": csrf}).json()
    client.post(
        f"/api/tickets/{t_canc['ticket_id']}/cancel",
        json={"reason": "Demo cancel before sync"},
        headers={"X-CSRF-Token": csrf},
    )

    # Generate signed revocation snapshot and verify signature cryptographically
    snap = client.post("/api/snapshots/generate", headers={"X-CSRF-Token": csrf}).json()
    assert t_canc["ticket_id"] in snap["payload"]["cancelled_ids"]
    parts = snap["snapshot_token"].split(".")
    assert parts[0] == "RGS1"
    pad_p = "=" * (-len(parts[1]) % 4)
    pad_s = "=" * (-len(parts[2]) % 4)
    env_setup["priv"].public_key().verify(
        base64.urlsafe_b64decode(parts[2] + pad_s),
        base64.urlsafe_b64decode(parts[1] + pad_p),
    )

    # Now redeem t_active online FIRST (simulating copied QR used at gate A)
    client.post(
        "/api/verify",
        json={"qr_token": t_active["qr_token"], "redeem": True, "station_code": "NDLS"},
        headers={"X-CSRF-Token": csrf},
    )

    # Sync offline scans from gate B (should detect conflicts for BOTH + reject tampered + idempotency)
    now_iso = datetime.now(timezone.utc).isoformat()
    batch = {
        "events": [
            {
                "client_event_id": "evt-conflict-used-1",
                "qr_token": t_active["qr_token"],
                "scanned_at": now_iso,
                "station_code": "CSMT",
                "device_id": "offline-pad-b",
                "intended_action": "REDEEM",
                "offline_result": "OFFLINE_AUTHENTICITY_ONLY",
            },
            {
                "client_event_id": "evt-conflict-canc-1",
                "qr_token": t_canc["qr_token"],
                "scanned_at": now_iso,
                "station_code": "PUNE",
                "device_id": "offline-pad-c",
                "intended_action": "REDEEM",
                "offline_result": "OFFLINE_AUTHENTICITY_ONLY",
            },
            {
                "client_event_id": "evt-forged-1",
                "qr_token": "RG1.badpayload.badsig",
                "scanned_at": now_iso,
                "station_code": "SBC",
                "device_id": "offline-pad-d",
                "intended_action": "VERIFY",
                "offline_result": "INVALID_SCHEMA",
            },
        ]
    }
    sync_r = client.post("/api/sync/offline-events", json=batch, headers={"X-CSRF-Token": csrf}).json()
    assert sync_r["conflict_count"] == 2
    assert sync_r["rejected_count"] == 1
    res_map = {r["client_event_id"]: r["resolution"] for r in sync_r["results"]}
    assert res_map["evt-conflict-used-1"] == "CONFLICT_ALREADY_USED"
    assert res_map["evt-conflict-canc-1"] == "CONFLICT_CANCELLED"
    assert res_map["evt-forged-1"] == "REJECTED_INVALID"

    # Re-sending same batch is idempotent
    sync_r2 = client.post("/api/sync/offline-events", json=batch, headers={"X-CSRF-Token": csrf}).json()
    assert sync_r2["duplicate_count"] == 3


def test_rate_limiter_unit():
    from app.core.rate_limit import SlidingWindowRateLimiter

    rl = SlidingWindowRateLimiter()
    assert rl.allow("login", "10.0.0.1", limit=2, window_seconds=60)[0] is True
    assert rl.allow("login", "10.0.0.1", limit=2, window_seconds=60)[0] is True
    allowed, retry = rl.allow("login", "10.0.0.1", limit=2, window_seconds=60)
    assert allowed is False
    assert retry >= 1
    # Separate IP not impacted
    assert rl.allow("login", "10.0.0.2", limit=2, window_seconds=60)[0] is True


def test_ticket_service_edge_cases(env_setup):
    """Regression tests for bugs found while debugging ticket_service.py."""
    client = env_setup["client"]
    csrf = _login(client, "admin_demo", "RailGuard@Admin2027!")
    t = client.post("/api/tickets", json=_sample_ticket_req(), headers={"X-CSRF-Token": csrf}).json()

    # 1. compute_effective_status must handle naive datetime without TypeError
    db = env_setup["db_session"]()
    try:
        ticket_obj = db.query(env_setup["models"].Ticket).filter_by(ticket_id=t["ticket_id"]).one()
        naive_future = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(days=10)
        assert env_setup["ticket_service"].compute_effective_status(ticket_obj, now=naive_future) == "EXPIRED"
        naive_past = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=1)
        assert env_setup["ticket_service"].compute_effective_status(ticket_obj, now=naive_past) == "ACTIVE"
    finally:
        db.close()

    # 2. sync_offline_events must flag clock rollback before ticket issuance
    backdated = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    r_skew = client.post(
        "/api/sync/offline-events",
        json={
            "events": [
                {
                    "client_event_id": "evt-clock-rollback-1",
                    "qr_token": t["qr_token"],
                    "scanned_at": backdated,
                    "station_code": "NDLS",
                    "device_id": "offline-bad-clock",
                    "intended_action": "REDEEM",
                    "offline_result": "OFFLINE_AUTHENTICITY_ONLY",
                }
            ]
        },
        headers={"X-CSRF-Token": csrf},
    ).json()
    assert r_skew["conflict_count"] == 1
    assert r_skew["results"][0]["resolution"] == "CONFLICT_CLOCK_SKEW"

    # 3. Verify ticket stayed ACTIVE after rejected clock-rollback event
    v_ok = client.post(
        "/api/verify",
        json={"qr_token": t["qr_token"], "redeem": False},
        headers={"X-CSRF-Token": csrf},
    ).json()
    assert v_ok["outcome"] == "VALID"

    # 4. Concurrent duplicate offline sync with same client_event_id must be idempotent (no 500)
    now_iso = datetime.now(timezone.utc).isoformat()
    db_sess = env_setup["db_session"]
    from app.schemas import OfflineScanEventItem

    item = OfflineScanEventItem(
        client_event_id="evt-concurrent-idem-1",
        qr_token=t["qr_token"],
        scanned_at=now_iso,
        station_code="NDLS",
        device_id="pad-1",
        intended_action="REDEEM",
    )

    def sync_once(_i: int):
        s = db_sess()
        try:
            res, _counts = env_setup["ticket_service"].sync_offline_events(
                s,
                events=[item],
                inspector=env_setup["users"]["INSPECTOR"],
            )
            return res[0].resolution
        finally:
            s.close()

    with ThreadPoolExecutor(max_workers=4) as pool:
        resolutions = list(pool.map(sync_once, range(4)))

    assert resolutions.count("SYNCED_REDEEMED") == 1
    assert all(r in {"SYNCED_REDEEMED", "DUPLICATE_EVENT_IDEMPOTENT"} for r in resolutions)
