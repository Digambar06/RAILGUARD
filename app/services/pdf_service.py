"""ReportLab printable security ticket PDF generator with guilloche background, microtext, QR code, and DEMO watermark."""

from __future__ import annotations

import hashlib
import io
import math

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.units import mm
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas

from app.models import Ticket
from app.services.ticket_service import compute_effective_status, generate_qr_png_bytes

NAVY = colors.HexColor("#0B1F3A")
RAIL_BLUE = colors.HexColor("#155E95")
RAIL_LIGHT = colors.HexColor("#EAF2F8")
ACCENT_TEAL = colors.HexColor("#0F766E")
SLATE = colors.HexColor("#475569")
BORDER = colors.HexColor("#CBD5E1")
WATERMARK_RED = colors.Color(0.75, 0.11, 0.15, alpha=0.14)
GUILLOCHE_BLUE = colors.Color(0.08, 0.37, 0.58, alpha=0.07)
GUILLOCHE_NAVY = colors.Color(0.04, 0.12, 0.23, alpha=0.05)


def _draw_guilloche_background(c: canvas.Canvas, x0: float, y0: float, w: float, h: float) -> None:
    """Draw subtle sinusoidal wave security pattern across the ticket face."""
    c.saveState()
    path_clip = c.beginPath()
    path_clip.rect(x0, y0, w, h)
    c.clipPath(path_clip, stroke=0, fill=0)

    c.setLineWidth(0.55)
    for row in range(0, int(h), 11):
        c.setStrokeColor(GUILLOCHE_BLUE if (row // 11) % 2 == 0 else GUILLOCHE_NAVY)
        p = c.beginPath()
        phase = row * 0.08
        for step in range(0, int(w) + 6, 6):
            yy = y0 + row + 4.5 * math.sin(step * 0.032 + phase)
            if step == 0:
                p.moveTo(x0 + step, yy)
            else:
                p.lineTo(x0 + step, yy)
        c.drawPath(p, stroke=1, fill=0)

    # Diagonal fine anti-copy hatch lines on right stub
    c.setStrokeColor(colors.Color(0.08, 0.37, 0.58, alpha=0.045))
    c.setLineWidth(0.4)
    for dx in range(-int(h), int(w), 14):
        c.line(x0 + dx, y0, x0 + dx + h * 0.45, y0 + h)

    c.restoreState()


def _draw_microtext_band(c: canvas.Canvas, x: float, y: float, width: float, text: str) -> None:
    c.saveState()
    c.setFont("Helvetica", 3.6)
    c.setFillColor(colors.HexColor("#1E3A5F"))
    unit = text + "   •   "
    repeated = (unit * (int(width / 30) + 4))[:340]
    c.drawString(x, y, repeated)
    c.restoreState()


def _draw_watermark(c: canvas.Canvas, cx: float, cy: float, text: str = "DEMO – NOT VALID FOR TRAVEL") -> None:
    c.saveState()
    c.translate(cx, cy)
    c.rotate(24)
    c.setFillColor(WATERMARK_RED)
    c.setFont("Helvetica-Bold", 34)
    c.drawCentredString(0, 12, text)
    c.setFont("Helvetica-Bold", 14)
    c.drawCentredString(0, -14, "STUDENT INNOVATION PROTOTYPE  •  NO REAL RAILWAY AUTHORITY")
    c.restoreState()


def render_ticket_pdf(ticket: Ticket) -> bytes:
    """Render a landscape A4 printable RAILGUARD demo e-ticket PDF."""
    buf = io.BytesIO()
    page_w, page_h = landscape(A4)
    c = canvas.Canvas(buf, pagesize=(page_w, page_h))
    c.setTitle(f"RAILGUARD Demo Ticket {ticket.serial_number}")
    c.setAuthor("RAILGUARD Student Innovation Prototype")
    c.setSubject("Signed Demo Railway Ticket - NOT VALID FOR TRAVEL")

    # Outer canvas
    c.setFillColor(colors.HexColor("#F1F5F9"))
    c.rect(0, 0, page_w, page_h, fill=1, stroke=0)

    # Ticket card dimensions
    tx, ty = 14 * mm, 20 * mm
    tw, th = page_w - 28 * mm, page_h - 40 * mm
    stub_x = tx + tw - 82 * mm

    # Drop shadow
    c.setFillColor(colors.Color(0.04, 0.12, 0.23, alpha=0.12))
    c.roundRect(tx + 2.5, ty - 2.5, tw, th, 8, fill=1, stroke=0)

    # Main white card
    c.setFillColor(colors.white)
    c.setStrokeColor(NAVY)
    c.setLineWidth(1.4)
    c.roundRect(tx, ty, tw, th, 8, fill=1, stroke=1)

    # Security guilloche pattern
    _draw_guilloche_background(c, tx + 2, ty + 2, tw - 4, th - 4)

    # Header bar
    header_h = 26 * mm
    c.saveState()
    header_clip = c.beginPath()
    header_clip.roundRect(tx, ty + th - header_h, tw, header_h, 8)
    c.clipPath(header_clip, stroke=0, fill=0)
    c.setFillColor(NAVY)
    c.rect(tx, ty + th - header_h, tw, header_h, fill=1, stroke=0)
    c.setFillColor(RAIL_BLUE)
    c.rect(tx, ty + th - header_h, tw, 4 * mm, fill=1, stroke=0)
    c.restoreState()

    # Logo emblem (original geometric shield — NOT an official Indian Railways logo)
    ex, ey = tx + 11 * mm, ty + th - 13 * mm
    c.setFillColor(colors.white)
    c.circle(ex, ey, 6.2 * mm, fill=1, stroke=0)
    c.setFillColor(RAIL_BLUE)
    c.circle(ex, ey, 4.7 * mm, fill=1, stroke=0)
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 7.5)
    c.drawCentredString(ex, ey - 2.5, "RG")

    # Header title
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 19)
    c.drawString(tx + 21 * mm, ty + th - 11.5 * mm, "RAILGUARD")
    c.setFont("Helvetica", 8.2)
    c.setFillColor(colors.HexColor("#CBD5E1"))
    c.drawString(
        tx + 21 * mm,
        ty + th - 16.5 * mm,
        "Railway Secure Ticket Authentication & Anti-Counterfeit System  •  Student Prototype",
    )

    # Demo banner pill in header
    c.setFillColor(colors.HexColor("#DC2626"))
    c.roundRect(tx + tw - 76 * mm, ty + th - 16.5 * mm, 68 * mm, 9 * mm, 4, fill=1, stroke=0)
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 8.5)
    c.drawCentredString(tx + tw - 42 * mm, ty + th - 13.2 * mm, "DEMO  –  NOT VALID FOR TRAVEL")

    # Microtext security borders (top below header & bottom above footer)
    micro = f"RAILGUARD DEMO PROTOTYPE • NOT VALID FOR TRAVEL • {ticket.serial_number} • {ticket.ticket_id} • ED25519 VERIFIED"
    _draw_microtext_band(c, tx + 6 * mm, ty + th - header_h - 3.6 * mm, tw - 12 * mm, micro)
    _draw_microtext_band(c, tx + 6 * mm, ty + 11.2 * mm, tw - 12 * mm, micro)

    # Perforation line separating main ticket & QR stub
    c.saveState()
    c.setStrokeColor(SLATE)
    c.setLineWidth(1)
    c.setDash(4, 3)
    c.line(stub_x, ty + 13 * mm, stub_x, ty + th - header_h - 5 * mm)
    c.restoreState()

    # Effective status pill
    eff_status = compute_effective_status(ticket)
    status_colors = {
        "ACTIVE": colors.HexColor("#047857"),
        "USED": colors.HexColor("#C2410C"),
        "CANCELLED": colors.HexColor("#B91C1C"),
        "EXPIRED": colors.HexColor("#B45309"),
    }
    badge_col = status_colors.get(eff_status, NAVY)
    left_x = tx + 10 * mm
    body_top = ty + th - header_h - 14 * mm

    c.setFillColor(SLATE)
    c.setFont("Helvetica-Bold", 7.2)
    c.drawString(left_x, body_top + 2 * mm, "CRYPTOGRAPHIC TICKET ID")
    c.setFillColor(NAVY)
    c.setFont("Courier-Bold", 11.5)
    c.drawString(left_x, body_top - 4 * mm, ticket.ticket_id)

    c.setFillColor(SLATE)
    c.setFont("Helvetica-Bold", 7.2)
    c.drawString(left_x + 96 * mm, body_top + 2 * mm, "SERIAL NUMBER")
    c.setFillColor(NAVY)
    c.setFont("Courier-Bold", 11)
    c.drawString(left_x + 96 * mm, body_top - 4 * mm, ticket.serial_number)

    # Status pill
    c.setFillColor(badge_col)
    c.roundRect(stub_x - 35 * mm, body_top - 5 * mm, 29 * mm, 8 * mm, 3, fill=1, stroke=0)
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 7.5)
    c.drawCentredString(stub_x - 20.5 * mm, body_top - 2.3 * mm, f"ISSUED: {eff_status}")

    # Route hero card
    route_y = body_top - 36 * mm
    route_w = stub_x - left_x - 8 * mm
    c.setFillColor(RAIL_LIGHT)
    c.setStrokeColor(BORDER)
    c.setLineWidth(0.8)
    c.roundRect(left_x, route_y, route_w, 27 * mm, 6, fill=1, stroke=1)

    c.setFillColor(NAVY)
    c.setFont("Helvetica-Bold", 24)
    c.drawString(left_x + 8 * mm, route_y + 11 * mm, ticket.origin_code)
    c.setFillColor(SLATE)
    c.setFont("Helvetica", 8.5)
    c.drawString(left_x + 8 * mm, route_y + 4.5 * mm, ticket.origin_name[:26])

    # Arrow track
    mid_x1 = left_x + 48 * mm
    mid_x2 = left_x + route_w - 48 * mm
    mid_y = route_y + 15 * mm
    c.setStrokeColor(RAIL_BLUE)
    c.setLineWidth(1.8)
    c.line(mid_x1, mid_y, mid_x2, mid_y)
    c.setFillColor(RAIL_BLUE)
    c.circle(mid_x1, mid_y, 2.5, fill=1, stroke=0)
    c.circle(mid_x2, mid_y, 2.5, fill=1, stroke=0)
    c.setFont("Helvetica-Bold", 8.5)
    c.drawCentredString((mid_x1 + mid_x2) / 2, mid_y + 4, f"TRAIN {ticket.train_number}")
    c.setFillColor(SLATE)
    c.setFont("Helvetica", 7.8)
    c.drawCentredString((mid_x1 + mid_x2) / 2, mid_y - 8, ticket.train_name[:34])

    c.setFillColor(NAVY)
    c.setFont("Helvetica-Bold", 24)
    c.drawRightString(left_x + route_w - 8 * mm, route_y + 11 * mm, ticket.destination_code)
    c.setFillColor(SLATE)
    c.setFont("Helvetica", 8.5)
    c.drawRightString(left_x + route_w - 8 * mm, route_y + 4.5 * mm, ticket.destination_name[:26])

    # Detail grid
    grid_y = route_y - 12 * mm
    fields = [
        ("PASSENGER (SYNTHETIC)", ticket.passenger_name),
        ("MASKED ID", ticket.passenger_id_masked),
        ("CLASS / COACH / BERTH", f"{ticket.travel_class}  •  {ticket.coach}  •  {ticket.berth}"),
        ("DEPARTURE (UTC)", ticket.departure_at.strftime("%Y-%m-%d %H:%M UTC")),
        ("EXPIRES AT (UTC)", ticket.expires_at.strftime("%Y-%m-%d %H:%M UTC")),
        ("DEMO FARE (INR)", f"INR {ticket.fare_inr:,}"),
    ]
    col_w = route_w / 3
    for idx, (label, val) in enumerate(fields):
        row = idx // 3
        col = idx % 3
        fx = left_x + col * col_w
        fy = grid_y - row * 19 * mm
        c.setFillColor(SLATE)
        c.setFont("Helvetica-Bold", 7)
        c.drawString(fx, fy, label)
        c.setFillColor(NAVY)
        c.setFont("Helvetica-Bold", 10)
        c.drawString(fx, fy - 6 * mm, str(val)[:26])
        c.setStrokeColor(colors.HexColor("#E2E8F0"))
        c.setLineWidth(0.5)
        c.line(fx, fy - 9.5 * mm, fx + col_w - 8 * mm, fy - 9.5 * mm)

    # Cryptographic provenance box
    sig_digest = hashlib.sha256(ticket.qr_token.encode("utf-8")).hexdigest().upper()
    box_y = ty + 20 * mm
    c.setFillColor(colors.HexColor("#F8FAFC"))
    c.setStrokeColor(BORDER)
    c.setLineWidth(0.8)
    c.roundRect(left_x, box_y, route_w, 29 * mm, 5, fill=1, stroke=1)

    c.setFillColor(RAIL_BLUE)
    c.setFont("Helvetica-Bold", 7.8)
    c.drawString(left_x + 5 * mm, box_y + 23 * mm, "CRYPTOGRAPHIC AUTHENTICATION METADATA (ED25519)")
    c.setFillColor(SLATE)
    c.setFont("Helvetica", 7.2)
    c.drawString(left_x + 5 * mm, box_y + 17 * mm, f"Issuer: {ticket.issuer}    |    Key ID: {ticket.key_id}    |    Schema: v{ticket.schema_version}")
    c.setFont("Courier", 6.8)
    c.setFillColor(NAVY)
    c.drawString(left_x + 5 * mm, box_y + 11.5 * mm, f"Token SHA-256: {sig_digest[:32]} {sig_digest[32:]}")
    c.drawString(left_x + 5 * mm, box_y + 6.5 * mm, f"Signature (b64u): {ticket.signature_b64[:66]}...")

    # Tamper-evident color strip
    strip_colors = [NAVY, RAIL_BLUE, ACCENT_TEAL, colors.HexColor("#D97706"), colors.HexColor("#DC2626")]
    sw = (route_w - 10 * mm) / len(strip_colors)
    for i, sc in enumerate(strip_colors):
        c.setFillColor(sc)
        c.rect(left_x + 5 * mm + i * sw, box_y + 1.8 * mm, sw, 2.2 * mm, fill=1, stroke=0)

    # Right QR Stub
    qr_png = generate_qr_png_bytes(ticket.qr_token, box_size=10, border=2)
    qr_size = 58 * mm
    qr_x = stub_x + (82 * mm - qr_size) / 2
    qr_y = ty + th - header_h - 74 * mm

    c.setFillColor(NAVY)
    c.setFont("Helvetica-Bold", 8.5)
    c.drawCentredString(stub_x + 41 * mm, qr_y + qr_size + 5 * mm, "SCAN WITH RAILGUARD INSPECTOR")

    c.setFillColor(colors.white)
    c.setStrokeColor(NAVY)
    c.setLineWidth(1.2)
    c.roundRect(qr_x - 3 * mm, qr_y - 3 * mm, qr_size + 6 * mm, qr_size + 6 * mm, 5, fill=1, stroke=1)
    c.drawImage(ImageReader(io.BytesIO(qr_png)), qr_x, qr_y, width=qr_size, height=qr_size)

    # Stub details
    c.setFillColor(SLATE)
    c.setFont("Helvetica", 7)
    c.drawCentredString(stub_x + 41 * mm, qr_y - 9 * mm, f"SERIAL: {ticket.serial_number}")
    c.setFont("Helvetica-Bold", 7.2)
    c.setFillColor(NAVY)
    c.drawCentredString(stub_x + 41 * mm, qr_y - 14.5 * mm, "SIGNED CANONICAL PAYLOAD (RG1)")

    c.setFillColor(colors.HexColor("#FEF3C7"))
    c.setStrokeColor(colors.HexColor("#F59E0B"))
    c.setLineWidth(0.7)
    c.roundRect(stub_x + 6 * mm, ty + 18 * mm, 70 * mm, 24 * mm, 4, fill=1, stroke=1)
    c.setFillColor(colors.HexColor("#92400E"))
    c.setFont("Helvetica-Bold", 6.8)
    c.drawCentredString(stub_x + 41 * mm, ty + 36.5 * mm, "OFFLINE VERIFICATION NOTICE")
    c.setFont("Helvetica", 6.1)
    c.drawCentredString(stub_x + 41 * mm, ty + 31.2 * mm, "Offline checks prove signature authenticity")
    c.drawCentredString(stub_x + 41 * mm, ty + 27 * mm, "ONLY. Copied valid QR codes cannot be")
    c.drawCentredString(stub_x + 41 * mm, ty + 22.8 * mm, "detected without server redemption check.")

    # Footer bar
    c.setFillColor(NAVY)
    c.roundRect(tx, ty, tw, 9.5 * mm, 4, fill=1, stroke=0)
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 7.2)
    c.drawCentredString(
        tx + tw / 2,
        ty + 3.4 * mm,
        "DISCLAIMER: STUDENT INNOVATION PROTOTYPE  •  NOT AN OFFICIAL INDIAN RAILWAYS DOCUMENT  •  NO LIVE DATA  •  NOT VALID FOR TRAVEL",
    )

    # Diagonal watermark over ticket face
    _draw_watermark(c, tx + (stub_x - tx) * 0.50, ty + th * 0.48)

    c.showPage()
    c.save()
    return buf.getvalue()
