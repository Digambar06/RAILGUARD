"""Pydantic request/response schemas for RAILGUARD API."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


RoleType = Literal["ADMIN", "OPERATOR", "INSPECTOR"]
TravelClassType = Literal["SL", "3A", "2A", "1A", "CC", "EC", "2S"]


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(..., min_length=2, max_length=60)
    password: str = Field(..., min_length=4, max_length=128)


class UserPublic(BaseModel):
    id: int
    username: str
    email: str
    full_name: str
    role: str
    is_active: bool
    is_demo: bool
    created_at: datetime
    last_login_at: Optional[datetime] = None


class TicketCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    passenger_name: str = Field(..., min_length=2, max_length=80)
    passenger_id_last4: str = Field(..., pattern=r"^[A-Z0-9]{4}$", description="Last 4 chars of synthetic demo ID")
    origin_code: str = Field(..., pattern=r"^[A-Za-z]{2,5}$")
    origin_name: str = Field(..., min_length=2, max_length=80)
    destination_code: str = Field(..., pattern=r"^[A-Za-z]{2,5}$")
    destination_name: str = Field(..., min_length=2, max_length=80)
    train_number: str = Field(..., pattern=r"^[0-9A-Za-z]{4,6}$")
    train_name: str = Field(..., min_length=2, max_length=80)
    travel_class: TravelClassType
    coach: str = Field(..., min_length=1, max_length=6)
    berth: str = Field(..., min_length=1, max_length=8)
    departure_at: datetime
    valid_hours: int = Field(default=36, ge=1, le=720)
    fare_inr: int = Field(default=1250, ge=0, le=100000)

    @field_validator("origin_code", "destination_code", "train_number", "coach", "berth", "passenger_id_last4")
    @classmethod
    def upper_codes(cls, v: str) -> str:
        return v.upper()


class TicketCancelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    reason: str = Field(..., min_length=4, max_length=240)


class TicketResponse(BaseModel):
    id: int
    ticket_id: str
    serial_number: str
    issuer: str
    key_id: str
    passenger_name: str
    passenger_id_masked: str
    origin_code: str
    origin_name: str
    destination_code: str
    destination_name: str
    train_number: str
    train_name: str
    travel_class: str
    coach: str
    berth: str
    departure_at: datetime
    expires_at: datetime
    fare_inr: int
    status: str
    effective_status: str
    signature_b64: str
    qr_token: str
    created_at: datetime
    redeemed_at: Optional[datetime] = None
    redeemed_by: Optional[str] = None
    redeemed_station: Optional[str] = None
    cancelled_at: Optional[datetime] = None
    cancellation_reason: Optional[str] = None


class TicketListItem(BaseModel):
    id: int
    ticket_id: str
    serial_number: str
    passenger_name_display: str
    origin_code: str
    destination_code: str
    train_number: str
    train_name: str
    travel_class: str
    coach: str
    berth: str
    departure_at: datetime
    expires_at: datetime
    fare_inr: int
    status: str
    effective_status: str
    created_at: datetime


class VerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    qr_token: str = Field(..., min_length=10, max_length=4096)
    station_code: str = Field(default="NDLS", pattern=r"^[A-Za-z0-9]{2,10}$")
    device_id: str = Field(default="web-inspector", min_length=2, max_length=64)
    redeem: bool = Field(default=False)

    @field_validator("station_code")
    @classmethod
    def upper_station(cls, v: str) -> str:
        return v.upper()


class VerifyResponse(BaseModel):
    outcome: str
    server_status: str
    signature_valid: bool
    message: str
    redeemed_now: bool = False
    ticket_id: Optional[str] = None
    serial_number: Optional[str] = None
    key_id: Optional[str] = None
    issuer: Optional[str] = None
    payload: Optional[Dict[str, Any]] = None
    checked_at: datetime
    previous_redemption: Optional[Dict[str, Any]] = None
    cancellation: Optional[Dict[str, Any]] = None
    verification_event_id: Optional[int] = None


class OfflineScanEventItem(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    client_event_id: str = Field(..., min_length=6, max_length=64)
    qr_token: str = Field(..., min_length=10, max_length=4096)
    scanned_at: datetime
    station_code: str = Field(default="NDLS", pattern=r"^[A-Za-z0-9]{2,10}$")
    device_id: str = Field(default="pwa-offline", min_length=2, max_length=64)
    intended_action: Literal["VERIFY", "REDEEM"] = "REDEEM"
    offline_result: Optional[str] = Field(default=None, max_length=48)

    @field_validator("station_code")
    @classmethod
    def upper_station(cls, v: str) -> str:
        return v.upper()


class OfflineSyncBatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: List[OfflineScanEventItem] = Field(..., min_length=1, max_length=100)


class OfflineSyncResultItem(BaseModel):
    client_event_id: str
    ticket_id: Optional[str] = None
    resolution: str
    conflict: bool
    message: str
    server_status: str


class OfflineSyncBatchResponse(BaseModel):
    synced_count: int
    conflict_count: int
    rejected_count: int
    duplicate_count: int
    results: List[OfflineSyncResultItem]
    synced_at: datetime


class SigningKeyPublic(BaseModel):
    key_id: str
    algorithm: str
    public_key_b64: str
    public_key_pem: str
    fingerprint: str
    status: str
    created_at: datetime
    retired_at: Optional[datetime] = None
    notes: Optional[str] = None


class RevocationSnapshotPublic(BaseModel):
    snapshot_id: str
    version: int
    key_id: str
    generated_at: datetime
    expires_at: datetime
    cancelled_count: int
    used_count: int
    payload: Dict[str, Any]
    signature_b64: str
    snapshot_token: str


class DashboardStatsResponse(BaseModel):
    total_tickets: int
    active_tickets: int
    used_tickets: int
    cancelled_tickets: int
    expired_tickets: int
    total_verifications: int
    invalid_attempts: int
    reuse_attempts: int
    offline_conflicts: int
    active_key_id: str
    latest_snapshot_version: Optional[int] = None
    verifications_by_outcome: Dict[str, int]
    recent_events: List[Dict[str, Any]]
    recent_tickets: List[Dict[str, Any]]
