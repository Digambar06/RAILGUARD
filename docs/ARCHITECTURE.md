# RAILGUARD Architecture & Security Design

## System Architecture

```mermaid
flowchart LR
    subgraph Client["Web & Mobile PWA Client"]
        AdminUI["Admin / Operator Dashboard"]
        Scanner["Inspector Camera Scanner (jsQR + BarcodeDetector)"]
        Offline["Offline Verifier (tweetnacl Ed25519 + IndexedDB)"]
        SW["Service Worker (App Shell Cache)"]
    end

    subgraph Backend["FastAPI Backend (Least Privilege)"]
        Auth["Auth + Argon2id + CSRF + RBAC"]
        Rate["Sliding-Window Rate Limiter"]
        Crypto["Ed25519 Signing Engine (Env Private Key)"]
        PDF["ReportLab Security PDF Generator"]
        Verify["Verification & Atomic Redemption Service"]
        Sync["Offline Snapshot & Conflict Sync"]
    end

    subgraph DB["SQL Database (PostgreSQL / SQLite)"]
        T1["users & audit_logs"]
        T2["signing_keys (public only)"]
        T3["tickets & cancellations"]
        T4["ticket_redemptions (UNIQUE ticket_pk)"]
        T5["verification_events & revocation_snapshots"]
    end

    AdminUI -->|HTTPS + Cookie + CSRF| Auth
    Scanner -->|Online Verify/Redeem| Rate --> Verify
    Scanner -->|Offline Mode| Offline
    Offline -->|Queued Events on Reconnect| Sync
    Auth --> Crypto
    Crypto --> PDF
    Verify --> T4
    Verify --> T5
    Sync --> T4
    Sync --> T5
    Crypto --> T2
    Auth --> T1
    Crypto --> T3
```

## Atomic Single-Use Redemption Flow

```mermaid
sequenceDiagram
    participant I1 as Inspector Device A
    participant I2 as Inspector Device B
    participant API as FastAPI Verify Service
    participant DB as SQL Transaction (UNIQUE)

    par Simultaneous Scan of Same Valid QR
        I1->>API: POST /api/verify (redeem=true)
        I2->>API: POST /api/verify (redeem=true)
    end
    API->>DB: Verify Ed25519 signature + canonical schema
    DB->>DB: BEGIN IMMEDIATE / SELECT ... FOR UPDATE
    DB->>DB: UPDATE tickets SET status='USED' WHERE id=? AND status='ACTIVE'
    DB-->>I1: rowcount=1 -> INSERT ticket_redemptions -> VALID (Redeemed)
    DB-->>I2: rowcount=0 / UNIQUE conflict -> ALREADY_USED (Reuse Blocked!)
```

## Honest Offline Security Boundary

| Threat | Online Mode | Offline Mode |
|---|---|---|
| Forged QR payload / altered seat, date, or train | **Blocked** (`INVALID_SIGNATURE`) | **Blocked** (`INVALID_SIGNATURE`) |
| Non-canonical JSON / extra fields / unknown issuer | **Blocked** (`INVALID_SCHEMA`) | **Blocked** (`INVALID_SCHEMA`) |
| Untrusted or revoked signing key ID | **Blocked** (`UNKNOWN_KEY`) | **Blocked** (`UNKNOWN_KEY`, if keyring synced) |
| Expired ticket | **Blocked** (`EXPIRED`) | **Blocked** (`EXPIRED`, per device clock) |
| Previously cancelled/used ticket (before last snapshot) | **Blocked** (`CANCELLED` / `ALREADY_USED`) | **Flagged** (via signed snapshot cache) |
| **Copied valid QR redeemed elsewhere after last snapshot** | **Blocked** (atomic DB check) | **NOT detectable offline** — flagged as `OFFLINE_CONFLICT` when synced! |

This is why RAILGUARD explicitly shows **`OFFLINE AUTHENTICITY ONLY`** and **`SERVER STATUS: NOT CHECKED / UNKNOWN`** during offline scans.
