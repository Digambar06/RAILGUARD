# RAILGUARD API Documentation

Interactive OpenAPI documentation is available at `/api/docs` (Swagger UI) and `/api/redoc` when the server is running.

## Authentication & Security
- **Session Cookie**: `rg_session` (`HttpOnly`, `SameSite=Lax`, `Secure` in production).
- **CSRF Protection**: All state-changing endpoints (`POST`, except `/api/auth/login`) require header `X-CSRF-Token` matching the `rg_csrf` cookie.
- **Rate Limiting**: Enforced per client IP on login, verification, and API mutations.

## Signed Token Formats

### Ticket QR Token (`RG1`)
```
RG1.<base64url(canonical_json_bytes)>.<base64url(ed25519_signature_64_bytes)>
```
Canonical payload keys (sorted ASCII JSON, zero extra whitespace, strict schema):
`brt`, `cch`, `cls`, `dep`, `dmo` (`true`), `dst`, `exp`, `far`, `iat`, `iss`, `kid`, `org`, `pid`, `pnm`, `ser`, `tid`, `trn`, `v` (`"1.0"`).

### Signed Revocation Snapshot (`RGS1`)
```
RGS1.<base64url(canonical_json_bytes)>.<base64url(ed25519_signature_64_bytes)>
```
Contains `cancelled_ids`, `used_ids`, `ver`, `sid`, `gen`, `exp`, `iss`, `kid`, `v`.

## Endpoints & Role Matrix

| Method | Path | Roles | Description |
|---|---|---|---|
| `GET` | `/api/health` | Public | Health check & active public `key_id` |
| `GET` | `/api/public/config` | Public | Non-secret app config & issuer ID |
| `GET` | `/api/public/keys` | Public | Public Ed25519 verification keys & SHA-256 fingerprints |
| `POST` | `/api/auth/login` | Public | Authenticate & issue `rg_session` + `rg_csrf` cookies |
| `POST` | `/api/auth/logout` | Any | Clear cookies & log logout event (CSRF required) |
| `GET` | `/api/auth/me` | Auth | Return current authenticated user profile |
| `GET` | `/api/dashboard/stats` | Auth | KPI counts, breakdown & recent events |
| `POST` | `/api/tickets` | `ADMIN`, `OPERATOR` | Create & Ed25519-sign a synthetic ticket |
| `GET` | `/api/tickets` | Auth | Search/filter ticket registry (Inspector sees masked names) |
| `GET` | `/api/tickets/{ticket_id}` | Auth | Detailed ticket record + QR token |
| `GET` | `/api/tickets/{ticket_id}/qr.png` | Auth | Signed QR code PNG image |
| `GET` | `/api/tickets/{ticket_id}/pdf` | `ADMIN`, `OPERATOR` | Download printable security PDF with DEMO watermark |
| `POST` | `/api/tickets/{ticket_id}/cancel` | `ADMIN`, `OPERATOR` | Cancel an `ACTIVE` ticket with audit reason |
| `POST` | `/api/verify` | Auth (`redeem`: `ADMIN`, `INSPECTOR`) | Online Ed25519 + DB check; optional atomic single-use redemption |
| `GET` | `/api/verifications` | Auth | Searchable verification history |
| `GET` | `/api/snapshots/latest` | Auth | Latest signed revocation snapshot for offline cache |
| `POST` | `/api/snapshots/generate` | `ADMIN` | Generate & sign a new revocation snapshot |
| `POST` | `/api/sync/offline-events` | `ADMIN`, `INSPECTOR` | Idempotent offline batch sync & conflict detection |
| `GET` | `/api/admin/audit-logs` | `ADMIN` | PII-redacted security audit logs |
| `GET` | `/api/admin/users` | `ADMIN` | List users & roles (no password hashes) |
