# Screenshots Guide (For Academic Demo / Project Report)

Capture the following screenshots from `http://127.0.0.1:8000` (local dev server) to showcase every RAILGUARD feature:

1. **Login Screen** (`01_login.png`) — Full view showing the navy/railway-blue hero, prototype disclaimer banner, and dev-only role quick-fill buttons.
2. **Admin Dashboard** (`02_dashboard.png`) — KPI cards, Ticket Status Distribution chart, Verification Outcomes chart, recent tickets and scan events.
3. **Issue Ticket Form + QR Preview** (`03_issue_ticket.png`) — Filled synthetic passenger form alongside the generated Ed25519-signed QR preview card.
4. **Printable Security PDF** (`04_ticket_pdf.png`) — Open a downloaded PDF showing the guilloche background, microtext borders, QR stub, SHA-256 token checksum, and `DEMO – NOT VALID FOR TRAVEL` watermark.
5. **Tickets Registry & Detail Modal** (`05_ticket_modal.png`) — Click **Inspect** on an active ticket to show the QR code, metadata, Download PDF, and Cancel button.
6. **Inspector Scanner — Valid & Already Used** (`06_scan_valid.png`, `07_scan_reuse.png`) — Scan a ticket once (`VALID` + Redeemed) and scan again (`ALREADY USED`).
7. **Inspector Scanner — Tampered Signature** (`08_scan_invalid.png`) — Click **Tamper Token Test** → **Verify Ticket** to show `INVALID SIGNATURE`.
8. **Offline Mode Verification** (`09_scan_offline.png`) — Enable **Simulate Offline Mode**, scan an active ticket to capture **`OFFLINE AUTHENTICITY ONLY`** with **`SERVER STATUS: NOT CHECKED / UNKNOWN`** and the queued event counter.
9. **Sync & Conflict Resolution** (`10_offline_sync.png`) — Turn off Offline Mode and click **Sync Now** to capture conflict resolution badges.
10. **Security & Keys Page (Admin)** (`11_security_admin.png`) — Public key fingerprint table, signed revocation snapshot card, architecture SVG diagram, and audit log table.
11. **Mobile Inspector View** (`12_mobile_scanner.png`) — Browser DevTools responsive viewport (`390×844`) showing the mobile bottom navigation bar and scanner layout.
