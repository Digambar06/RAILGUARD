/* RAILGUARD Frontend Application (Zero External CDN, Strict XSS Escaping, CSRF-Protected) */
(function () {
  "use strict";

  const state = {
    user: null,
    config: null,
    currentView: "dashboard",
    simulateOffline: false,
    cameraStream: null,
    scanRafId: null,
    scannerActive: false,
    lastTicketFilter: "ALL",
    lastTicketQuery: "",
    lastHistoryOutcome: "ALL",
    lastHistoryMode: "ALL",
    lastHistoryQuery: "",
    stationPresets: [
      { code: "NDLS", name: "New Delhi" },
      { code: "CSMT", name: "Mumbai CSMT" },
      { code: "SBC", name: "KSR Bengaluru" },
      { code: "MAS", name: "MGR Chennai Central" },
      { code: "PUNE", name: "Pune Junction" },
      { code: "ADI", name: "Ahmedabad Junction" },
      { code: "HWH", name: "Howrah Junction" },
      { code: "SC", name: "Secunderabad" },
      { code: "JP", name: "Jaipur Junction" },
      { code: "ERS", name: "Ernakulam Junction" },
      { code: "VSKP", name: "Visakhapatnam" },
      { code: "NGP", name: "Nagpur Junction" },
      { code: "BPL", name: "Bhopal Junction" },
    ],
    syntheticNames: [
      "Riya Deshpande", "Arnav Chatterjee", "Neha Nair", "Devansh Patel",
      "Ishita Banerjee", "Pranav Kulkarni", "Tanvi Iyer", "Harshvardhan Rao",
      "Pooja Joshi", "Karan Malhotra", "Sanya Kapoor", "Varun Krishnan",
    ],
  };

  function escHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function getCookie(name) {
    const parts = document.cookie.split(";").map((s) => s.trim());
    for (const p of parts) {
      if (p.startsWith(name + "=")) {
        return decodeURIComponent(p.slice(name.length + 1));
      }
    }
    return "";
  }

  function isEffectivelyOffline() {
    return state.simulateOffline || !navigator.onLine;
  }

  function fmtDate(iso) {
    if (!iso) return "—";
    try {
      return new Date(iso).toLocaleString(undefined, {
        dateStyle: "medium",
        timeStyle: "short",
      });
    } catch (_e) {
      return iso;
    }
  }

  function badgeClass(status) {
    const s = String(status || "").toLowerCase();
    return `badge b-${s}`;
  }

  function outcomeDisplay(outcome) {
    const map = {
      VALID: { cls: "res-valid", icon: "✓", title: "VALID" },
      INVALID_SIGNATURE: { cls: "res-invalid", icon: "✕", title: "INVALID SIGNATURE" },
      INVALID_SCHEMA: { cls: "res-invalid", icon: "✕", title: "INVALID SCHEMA" },
      UNKNOWN_KEY: { cls: "res-invalid", icon: "⚠", title: "UNKNOWN / REVOKED KEY" },
      NOT_FOUND: { cls: "res-invalid", icon: "?", title: "NOT FOUND IN LEDGER" },
      CANCELLED: { cls: "res-cancelled", icon: "⊘", title: "CANCELLED" },
      EXPIRED: { cls: "res-expired", icon: "⏱", title: "EXPIRED" },
      ALREADY_USED: { cls: "res-used", icon: "↻", title: "ALREADY USED" },
      OFFLINE_AUTHENTICITY_ONLY: {
        cls: "res-offline",
        icon: "◈",
        title: "OFFLINE AUTHENTICITY ONLY",
      },
    };
    return map[outcome] || { cls: "res-invalid", icon: "!", title: outcome || "UNKNOWN" };
  }

  function toast(message, kind = "info") {
    const box = document.getElementById("toast-container");
    const el = document.createElement("div");
    el.className = `toast ${kind === "error" ? "err" : kind === "ok" ? "ok" : ""}`;
    el.textContent = message;
    box.appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  async function apiFetch(path, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = { ...(options.headers || {}) };
    if (options.body && !(options.body instanceof FormData)) {
      headers["Content-Type"] = "application/json";
    }
    if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
      headers["X-CSRF-Token"] = getCookie("rg_csrf");
    }
    const resp = await fetch(path, {
      ...options,
      method,
      headers,
      credentials: "same-origin",
    });
    if (resp.status === 401 && path !== "/api/auth/login" && path !== "/api/auth/me") {
      showLoginScreen();
      throw new Error("Session expired. Please sign in again.");
    }
    if (!resp.ok) {
      let detail = `HTTP ${resp.status}`;
      try {
        const err = await resp.json();
        detail = err.detail || detail;
      } catch (_e) {}
      throw new Error(detail);
    }
    if (resp.headers.get("content-type")?.includes("application/json")) {
      return await resp.json();
    }
    return resp;
  }

  function openModal(title, bodyHtml) {
    document.getElementById("modal-title").textContent = title;
    document.getElementById("modal-body").innerHTML = bodyHtml;
    document.getElementById("modal-backdrop").classList.remove("hidden");
  }

  function closeModal() {
    document.getElementById("modal-backdrop").classList.add("hidden");
    document.getElementById("modal-body").innerHTML = "";
  }

  async function updateNetworkUI() {
    const pill = document.getElementById("network-pill");
    const label = document.getElementById("network-label");
    const offline = isEffectivelyOffline();
    pill.className = `net-pill ${offline ? "offline" : "online"}`;
    label.textContent = state.simulateOffline
      ? "Simulated Offline"
      : offline
      ? "Offline Mode"
      : "Online";

    try {
      const q = await window.RailGuardOffline.getQueuedScans();
      const qBtn = document.getElementById("queue-indicator");
      if (q.length > 0) {
        qBtn.textContent = `${q.length} Offline Queued`;
        qBtn.classList.remove("hidden");
      } else {
        qBtn.classList.add("hidden");
      }
    } catch (_e) {}
  }

  async function refreshOfflineCache(silent = true) {
    if (isEffectivelyOffline()) return false;
    try {
      const [keys, cfg] = await Promise.all([
        apiFetch("/api/public/keys"),
        apiFetch("/api/public/config"),
      ]);
      await window.RailGuardOffline.cachePublicKeys(keys, cfg.issuer);
      if (state.user) {
        const snap = await apiFetch("/api/snapshots/latest");
        await window.RailGuardOffline.cacheSnapshot(snap);
      }
      if (!silent) toast("Cached public keys & signed revocation snapshot for offline verification.", "ok");
      return true;
    } catch (err) {
      if (!silent) toast(`Could not refresh offline cache: ${err.message}`, "error");
      return false;
    }
  }

  function stopCamera() {
    state.scannerActive = false;
    if (state.scanRafId) {
      cancelAnimationFrame(state.scanRafId);
      state.scanRafId = null;
    }
    if (state.cameraStream) {
      state.cameraStream.getTracks().forEach((t) => t.stop());
      state.cameraStream = null;
    }
  }

  function showLoginScreen() {
    stopCamera();
    state.user = null;
    document.getElementById("auth-screen").classList.remove("hidden");
    document.getElementById("app-shell").classList.add("hidden");
    document.getElementById("mobile-nav").classList.add("hidden");
  }

  function showAppShell(user) {
    state.user = user;
    document.getElementById("auth-screen").classList.add("hidden");
    document.getElementById("app-shell").classList.remove("hidden");
    document.getElementById("mobile-nav").classList.remove("hidden");
    document.getElementById("sidebar-user-name").textContent = user.full_name;
    document.getElementById("sidebar-user-role").textContent = user.role;

    const canIssue = user.role === "ADMIN" || user.role === "OPERATOR";
    const isAdmin = user.role === "ADMIN";
    document.querySelectorAll(".role-issuer").forEach((el) => el.classList.toggle("hidden", !canIssue));
    document.querySelectorAll(".role-admin").forEach((el) => el.classList.toggle("hidden", !isAdmin));

    refreshOfflineCache(true);
    updateNetworkUI();
    navigateTo(user.role === "INSPECTOR" ? "scanner" : "dashboard");
  }

  async function navigateTo(view) {
    if (view !== "scanner") stopCamera();
    state.currentView = view;

    const meta = {
      dashboard: ["Dashboard", "Signed ticket inventory, anti-counterfeit metrics, and recent scan events"],
      scanner: ["Inspector QR Scanner", "Online Ed25519 + DB redemption, or offline authenticity verification"],
      tickets: ["Tickets Registry", "Search, inspect QR payloads, download security PDFs, or cancel tickets"],
      issue: ["Issue Signed Ticket", "Create a synthetic demo ticket signed strictly on the backend with Ed25519"],
      history: ["Verification History", "Audit trail of online checks, atomic redemptions, and offline sync conflicts"],
      security: ["Security & Keys", "Public key metadata, signed revocation snapshots, audit logs, and architecture"],
    };
    const [title, sub] = meta[view] || ["RAILGUARD", ""];
    document.getElementById("page-title").textContent = title;
    document.getElementById("page-subtitle").textContent = sub;

    document.querySelectorAll(".view-section").forEach((sec) => {
      sec.classList.toggle("hidden", sec.id !== `view-${view}`);
    });
    document.querySelectorAll(".nav-btn, .mobile-nav button[data-view]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === view);
    });

    if (view === "dashboard") await renderDashboard();
    else if (view === "scanner") await renderScanner();
    else if (view === "tickets") await renderTickets();
    else if (view === "issue") renderIssueForm();
    else if (view === "history") await renderHistory();
    else if (view === "security") await renderSecurity();
  }

  /* ===================== DASHBOARD ===================== */
  async function renderDashboard() {
    const el = document.getElementById("view-dashboard");
    el.innerHTML = `<div class="card">Loading dashboard statistics...</div>`;
    if (isEffectivelyOffline()) {
      el.innerHTML = `<div class="alert alert-warn"><strong>Offline Mode:</strong> Live server dashboard metrics require connectivity. Switch to <strong>Inspector Scanner</strong> to verify tickets offline with your cached public key.</div>`;
      return;
    }
    try {
      const stats = await apiFetch("/api/dashboard/stats");
      const maxBar = Math.max(1, stats.active_tickets, stats.used_tickets, stats.cancelled_tickets, stats.expired_tickets);
      const outcomeEntries = Object.entries(stats.verifications_by_outcome || {});
      const maxOut = Math.max(1, ...outcomeEntries.map(([, v]) => v));

      el.innerHTML = `
        <div class="kpi-grid">
          <div class="kpi-card"><div class="kpi-label">Total Issued</div><div class="kpi-value">${stats.total_tickets}</div><div class="kpi-sub">Ed25519 signed tickets</div></div>
          <div class="kpi-card k-green"><div class="kpi-label">Active Valid</div><div class="kpi-value">${stats.active_tickets}</div><div class="kpi-sub">Ready for boarding check</div></div>
          <div class="kpi-card k-orange"><div class="kpi-label">Redeemed (Used)</div><div class="kpi-value">${stats.used_tickets}</div><div class="kpi-sub">Atomically locked single-use</div></div>
          <div class="kpi-card k-red"><div class="kpi-label">Invalid / Forged</div><div class="kpi-value">${stats.invalid_attempts}</div><div class="kpi-sub">Blocked signature/schema fails</div></div>
          <div class="kpi-card k-amber"><div class="kpi-label">Reuse Attempts</div><div class="kpi-value">${stats.reuse_attempts}</div><div class="kpi-sub">Duplicate scans detected</div></div>
          <div class="kpi-card k-indigo"><div class="kpi-label">Offline Conflicts</div><div class="kpi-value">${stats.offline_conflicts}</div><div class="kpi-sub">Flagged during sync</div></div>
        </div>

        <div class="grid-2" style="margin-bottom:18px;">
          <div class="card">
            <div class="card-header">
              <h3>Ticket Status Distribution</h3>
              <span class="badge b-mode">Snapshot v${stats.latest_snapshot_version ?? "—"}</span>
            </div>
            ${renderBar("Active", stats.active_tickets, maxBar, "#047857")}
            ${renderBar("Used (Redeemed)", stats.used_tickets, maxBar, "#C2410C")}
            ${renderBar("Cancelled", stats.cancelled_tickets, maxBar, "#9F1239")}
            ${renderBar("Expired", stats.expired_tickets, maxBar, "#B45309")}
            <div style="margin-top:14px;font-size:0.78rem;color:var(--text-muted);">
              Active Signing Key ID: <span class="mono" style="color:var(--navy);font-weight:700;">${escHtml(stats.active_key_id)}</span>
            </div>
          </div>

          <div class="card">
            <div class="card-header">
              <h3>Verification Outcomes</h3>
              <span class="badge b-mode">${stats.total_verifications} total scans</span>
            </div>
            ${outcomeEntries.length
              ? outcomeEntries
                  .map(([k, v]) => {
                    const color =
                      k === "VALID" ? "#047857" :
                      k === "ALREADY_USED" ? "#C2410C" :
                      k === "CANCELLED" ? "#9F1239" :
                      k === "EXPIRED" ? "#B45309" :
                      k === "OFFLINE_CONFLICT" ? "#3730A3" : "#B91C1C";
                    return renderBar(k.replaceAll("_", " "), v, maxOut, color);
                  })
                  .join("")
              : `<p style="color:var(--text-muted);font-size:0.86rem;">No verification events yet.</p>`}
          </div>
        </div>

        <div class="grid-2">
          <div class="card">
            <div class="card-header">
              <h3>Recent Issued Tickets</h3>
              <button class="btn btn-secondary btn-sm" id="dash-go-tickets">View All</button>
            </div>
            <div class="table-wrap">
              <table class="data-table">
                <thead><tr><th>Ticket ID</th><th>Route</th><th>Train</th><th>Status</th></tr></thead>
                <tbody>
                  ${stats.recent_tickets
                    .map(
                      (t) => `
                    <tr>
                      <td class="mono"><a href="#" data-open-ticket="${escHtml(t.ticket_id)}" style="color:var(--rail-blue);font-weight:600;text-decoration:none;">${escHtml(t.ticket_id)}</a></td>
                      <td>${escHtml(t.route)}</td>
                      <td>${escHtml(t.train_number)} (${escHtml(t.travel_class)})</td>
                      <td><span class="${badgeClass(t.effective_status)}">${escHtml(t.effective_status)}</span></td>
                    </tr>`
                    )
                    .join("")}
                </tbody>
              </table>
            </div>
          </div>

          <div class="card">
            <div class="card-header">
              <h3>Recent Verification Events</h3>
              <button class="btn btn-secondary btn-sm" id="dash-go-history">Full History</button>
            </div>
            <div class="table-wrap">
              <table class="data-table">
                <thead><tr><th>Ticket ID</th><th>Outcome</th><th>Mode</th><th>Station</th></tr></thead>
                <tbody>
                  ${stats.recent_events
                    .map(
                      (e) => `
                    <tr>
                      <td class="mono">${escHtml(e.ticket_id_raw)}</td>
                      <td><span class="${badgeClass(e.outcome)}">${escHtml(e.outcome.replaceAll("_", " "))}</span></td>
                      <td><span class="badge b-mode">${escHtml(e.mode)}</span></td>
                      <td>${escHtml(e.station_code)}</td>
                    </tr>`
                    )
                    .join("")}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      `;

      document.getElementById("dash-go-tickets")?.addEventListener("click", () => navigateTo("tickets"));
      document.getElementById("dash-go-history")?.addEventListener("click", () => navigateTo("history"));
      el.querySelectorAll("[data-open-ticket]").forEach((a) => {
        a.addEventListener("click", (ev) => {
          ev.preventDefault();
          openTicketDetailModal(a.dataset.openTicket);
        });
      });
    } catch (err) {
      el.innerHTML = `<div class="alert alert-error">${escHtml(err.message)}</div>`;
    }
  }

  function renderBar(label, value, max, color) {
    const pct = Math.round((value / Math.max(1, max)) * 100);
    return `
      <div class="bar-row">
        <span style="font-weight:600;color:var(--navy);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escHtml(label)}</span>
        <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${color};"></div></div>
        <span class="mono" style="text-align:right;font-weight:700;">${value}</span>
      </div>`;
  }

  /* ===================== INSPECTOR SCANNER ===================== */
  async function renderScanner() {
    const el = document.getElementById("view-scanner");
    const canRedeem = state.user.role === "ADMIN" || state.user.role === "INSPECTOR";
    const cachedKeys = await window.RailGuardOffline.getCachedPublicKeys();
    const cachedSnap = await window.RailGuardOffline.getCachedSnapshot();
    const queue = await window.RailGuardOffline.getQueuedScans();

    el.innerHTML = `
      <div class="alert alert-warn" role="note">
        <strong>Offline Verification Limitation:</strong> When offline, RAILGUARD verifies only the ticket's Ed25519 signature, schema, expiry, and the last cached signed revocation snapshot. <strong>A copied valid QR code redeemed elsewhere while offline CANNOT be detected offline.</strong> Live server status is honestly displayed as <code>NOT CHECKED / UNKNOWN</code>.
      </div>

      <div class="grid-scanner">
        <div class="card">
          <div class="card-header">
            <h3>Scan or Paste QR Token</h3>
            <div style="display:flex;gap:8px;flex-wrap:wrap;">
              <button class="btn btn-secondary btn-sm" id="btn-refresh-cache" type="button">Refresh Offline Cache</button>
            </div>
          </div>

          <div class="scanner-box" id="scanner-box">
            <video id="scanner-video" playsinline muted class="hidden"></video>
            <div class="scanner-reticle hidden" id="scanner-reticle"></div>
            <div id="scanner-placeholder" style="text-align:center;padding:20px;">
              <div style="font-size:1.1rem;font-weight:700;color:#fff;margin-bottom:6px;">Camera QR Scanner Ready</div>
              <div style="font-size:0.82rem;">Click <strong>Start Camera</strong> below, upload a QR image, or paste a signed <code>RG1...</code> token.</div>
            </div>
          </div>
          <canvas id="scanner-canvas" class="hidden"></canvas>

          <div style="display:flex;gap:8px;flex-wrap:wrap;margin:12px 0;">
            <button id="btn-start-cam" type="button" class="btn btn-primary btn-sm">Start Camera</button>
            <button id="btn-stop-cam" type="button" class="btn btn-secondary btn-sm hidden">Stop Camera</button>
            <label class="btn btn-secondary btn-sm" style="cursor:pointer;">
              Upload QR Image
              <input id="qr-file-input" type="file" accept="image/*" class="hidden" />
            </label>
          </div>

          <div class="form-grid">
            <div class="form-group">
              <label for="scan-station">Station Code</label>
              <select id="scan-station" class="form-control">
                ${state.stationPresets.map((s) => `<option value="${s.code}">${s.code} — ${escHtml(s.name)}</option>`).join("")}
              </select>
            </div>
            <div class="form-group">
              <label for="scan-device">Device ID</label>
              <input id="scan-device" type="text" class="form-control" value="web-inspector-01" maxlength="64" />
            </div>
          </div>

          <div style="display:grid;gap:8px;margin-bottom:12px;">
            ${canRedeem ? `
            <label class="toggle-row">
              <input id="toggle-redeem" type="checkbox" checked />
              <span>Atomically <strong>Redeem (Single-Use)</strong> on valid online scan</span>
            </label>` : `<div class="alert alert-info" style="margin:0;">Your role (<strong>${escHtml(state.user.role)}</strong>) runs <strong>Verify-Only</strong> checks (cannot redeem tickets).</div>`}
            <label class="toggle-row">
              <input id="toggle-sim-offline" type="checkbox" ${state.simulateOffline ? "checked" : ""} />
              <span>Simulate Offline Mode (test real client-side Ed25519 + IndexedDB queue)</span>
            </label>
          </div>

          <div class="form-group">
            <label for="manual-qr-input">QR Token (Signed RG1 Payload)</label>
            <textarea id="manual-qr-input" rows="3" class="form-control" placeholder="RG1.<base64url-canonical-payload>.<base64url-ed25519-signature>"></textarea>
          </div>

          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <button id="btn-verify-token" type="button" class="btn btn-navy" style="flex:1;">Verify Ticket</button>
            <button id="btn-load-sample-active" type="button" class="btn btn-secondary btn-sm">Load Sample Active</button>
            <button id="btn-tamper-demo" type="button" class="btn btn-secondary btn-sm">Tamper Token Test</button>
          </div>
        </div>

        <div style="display:flex;flex-direction:column;gap:16px;">
          <div id="verify-result-area" aria-live="polite">
            <div class="card" style="text-align:center;color:var(--text-muted);padding:34px 20px;">
              <div style="font-size:1.05rem;font-weight:700;color:var(--navy);margin-bottom:6px;">Awaiting Scan</div>
              <div style="font-size:0.85rem;">Verification outcomes show clear status banners: <strong>VALID</strong>, <strong>INVALID SIGNATURE</strong>, <strong>CANCELLED</strong>, <strong>EXPIRED</strong>, <strong>ALREADY USED</strong>, or <strong>OFFLINE AUTHENTICITY ONLY</strong>.</div>
            </div>
          </div>

          <div class="card">
            <div class="card-header">
              <h3>Offline Cache Status</h3>
            </div>
            <div style="font-size:0.83rem;display:grid;gap:6px;">
              <div><strong>Cached Public Keys:</strong> ${cachedKeys ? `${cachedKeys.keys.length} key(s) (${escHtml(cachedKeys.keys.map((k) => k.key_id).join(", "))})` : "Not cached yet"}</div>
              <div><strong>Cached Revocation Snapshot:</strong> ${cachedSnap ? `v${cachedSnap.version} • ${cachedSnap.cancelled_count} cancelled, ${cachedSnap.used_count} used (exp ${fmtDate(cachedSnap.expires_at)})` : "None cached yet"}</div>
              <div style="font-size:0.74rem;color:var(--text-soft);">Private signing key is NEVER cached or sent to the browser.</div>
            </div>
          </div>

          <div class="card">
            <div class="card-header">
              <h3>Offline Scan Queue (${queue.length})</h3>
              <button id="btn-sync-queue" type="button" class="btn btn-primary btn-sm" ${queue.length === 0 ? "disabled" : ""}>Sync Now</button>
            </div>
            <div id="queue-list-area">
              ${queue.length === 0
                ? `<div style="font-size:0.83rem;color:var(--text-muted);">No queued offline scan events. Enable Offline Mode and verify a ticket to queue it for sync.</div>`
                : `<div class="table-wrap"><table class="data-table">
                    <thead><tr><th>Ticket ID</th><th>Offline Result</th><th>Station</th><th>Scanned</th></tr></thead>
                    <tbody>
                      ${queue.map((q) => `<tr><td class="mono">${escHtml(q.ticket_id_preview || "UNPARSED")}</td><td><span class="${badgeClass(q.offline_result)}">${escHtml((q.offline_result || "").replaceAll("_", " "))}</span></td><td>${escHtml(q.station_code)}</td><td style="font-size:0.75rem;">${fmtDate(q.scanned_at)}</td></tr>`).join("")}
                    </tbody>
                  </table></div>`}
            </div>
            <div id="sync-results-area" style="margin-top:12px;"></div>
          </div>
        </div>
      </div>
    `;

    document.getElementById("btn-refresh-cache").addEventListener("click", async () => {
      await refreshOfflineCache(false);
      await renderScanner();
    });

    document.getElementById("toggle-sim-offline").addEventListener("change", (ev) => {
      state.simulateOffline = ev.target.checked;
      updateNetworkUI();
      toast(state.simulateOffline ? "Simulated Offline Mode ENABLED." : "Back to Online Mode.", "info");
    });

    document.getElementById("btn-start-cam").addEventListener("click", startCamera);
    document.getElementById("btn-stop-cam").addEventListener("click", () => {
      stopCamera();
      document.getElementById("scanner-video")?.classList.add("hidden");
      document.getElementById("scanner-reticle")?.classList.add("hidden");
      document.getElementById("scanner-placeholder")?.classList.remove("hidden");
      document.getElementById("btn-start-cam")?.classList.remove("hidden");
      document.getElementById("btn-stop-cam")?.classList.add("hidden");
    });

    document.getElementById("qr-file-input").addEventListener("change", handleQrFileUpload);

    document.getElementById("btn-verify-token").addEventListener("click", () => {
      const tok = document.getElementById("manual-qr-input").value.trim();
      if (!tok) return toast("Please paste or scan a QR token first.", "error");
      executeVerification(tok);
    });

    document.getElementById("btn-load-sample-active").addEventListener("click", async () => {
      if (isEffectivelyOffline()) return toast("Sample loader needs online connection.", "error");
      try {
        const list = await apiFetch("/api/tickets?status=ACTIVE&limit=1");
        if (!list.length) return toast("No active tickets found. Issue one first!", "error");
        const detail = await apiFetch(`/api/tickets/${encodeURIComponent(list[0].ticket_id)}`);
        document.getElementById("manual-qr-input").value = detail.qr_token;
        toast(`Loaded active ticket ${detail.ticket_id}.`, "ok");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("btn-tamper-demo").addEventListener("click", () => {
      const input = document.getElementById("manual-qr-input");
      let val = input.value.trim();
      if (!val || val.split(".").length !== 3) {
        toast("Load or paste a valid RG1 token first, then click Tamper Token Test.", "error");
        return;
      }
      // Flip a character inside the base64url signature or payload
      const parts = val.split(".");
      const p = parts[1];
      const flipIdx = Math.floor(p.length / 2);
      const flippedChar = p[flipIdx] === "A" ? "B" : "A";
      parts[1] = p.slice(0, flipIdx) + flippedChar + p.slice(flipIdx + 1);
      input.value = parts.join(".");
      toast("Mutated 1 character inside signed payload — click Verify Ticket to see INVALID SIGNATURE!", "info");
    });

    document.getElementById("btn-sync-queue")?.addEventListener("click", syncOfflineQueueNow);
  }

  async function startCamera() {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      toast("Camera API unavailable in this browser/context (use HTTPS or localhost, or upload QR image).", "error");
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: "environment" } },
        audio: false,
      });
      state.cameraStream = stream;
      state.scannerActive = true;
      const video = document.getElementById("scanner-video");
      video.srcObject = stream;
      await video.play();
      video.classList.remove("hidden");
      document.getElementById("scanner-reticle")?.classList.remove("hidden");
      document.getElementById("scanner-placeholder")?.classList.add("hidden");
      document.getElementById("btn-start-cam")?.classList.add("hidden");
      document.getElementById("btn-stop-cam")?.classList.remove("hidden");
      scanFrameLoop();
    } catch (err) {
      toast(`Camera permission denied or unavailable: ${err.message}`, "error");
    }
  }

  async function scanFrameLoop() {
    if (!state.scannerActive) return;
    const video = document.getElementById("scanner-video");
    const canvas = document.getElementById("scanner-canvas");
    if (video && video.readyState === video.HAVE_ENOUGH_DATA && canvas) {
      canvas.width = video.videoWidth;
      canvas.height = video.videoHeight;
      const ctx = canvas.getContext("2d", { willReadFrequently: true });
      ctx.drawImage(video, 0, 0, canvas.width, canvas.height);

      let found = null;
      if ("BarcodeDetector" in window) {
        try {
          const detector = new BarcodeDetector({ formats: ["qr_code"] });
          const codes = await detector.detect(canvas);
          if (codes.length && codes[0].rawValue) found = codes[0].rawValue;
        } catch (_e) {}
      }
      if (!found && window.jsQR) {
        const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const code = window.jsQR(imgData.data, imgData.width, imgData.height, { inversionAttempts: "dontInvert" });
        if (code && code.data) found = code.data;
      }

      if (found) {
        document.getElementById("manual-qr-input").value = found;
        stopCamera();
        document.getElementById("btn-stop-cam")?.click();
        toast("QR code detected! Verifying...", "ok");
        executeVerification(found);
        return;
      }
    }
    state.scanRafId = requestAnimationFrame(scanFrameLoop);
  }

  function handleQrFileUpload(ev) {
    const file = ev.target.files?.[0];
    if (!file) return;
    const img = new Image();
    const url = URL.createObjectURL(file);
    img.onload = () => {
      const canvas = document.createElement("canvas");
      canvas.width = img.width;
      canvas.height = img.height;
      const ctx = canvas.getContext("2d");
      ctx.drawImage(img, 0, 0);
      URL.revokeObjectURL(url);
      if (!window.jsQR) {
        toast("jsQR decoder unavailable.", "error");
        return;
      }
      const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = window.jsQR(imgData.data, imgData.width, imgData.height);
      if (code && code.data) {
        document.getElementById("manual-qr-input").value = code.data;
        toast("Decoded QR image successfully! Verifying...", "ok");
        executeVerification(code.data);
      } else {
        toast("No readable QR code found in the selected image.", "error");
      }
    };
    img.src = url;
    ev.target.value = "";
  }

  async function executeVerification(qrToken) {
    const stationCode = document.getElementById("scan-station")?.value || "NDLS";
    const deviceId = document.getElementById("scan-device")?.value.trim() || "web-inspector-01";
    const redeemCheckbox = document.getElementById("toggle-redeem");
    const redeem = redeemCheckbox ? redeemCheckbox.checked : false;

    if (isEffectivelyOffline()) {
      const res = await window.RailGuardOffline.verifyTicketOffline(qrToken);
      const eventId = `off-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
      await window.RailGuardOffline.enqueueScan({
        client_event_id: eventId,
        qr_token: qrToken,
        scanned_at: new Date().toISOString(),
        station_code: stationCode,
        device_id: deviceId,
        intended_action: redeem ? "REDEEM" : "VERIFY",
        offline_result: res.outcome,
        ticket_id_preview: res.ticket_id || "UNPARSED",
      });
      renderVerifyResult(res, true);
      await updateNetworkUI();
      await refreshQueueMiniPanel();
      return;
    }

    try {
      const res = await apiFetch("/api/verify", {
        method: "POST",
        body: JSON.stringify({
          qr_token: qrToken,
          station_code: stationCode,
          device_id: deviceId,
          redeem,
        }),
      });
      renderVerifyResult(res, false);
    } catch (err) {
      // Network failure fallback -> transparently run offline signature verification
      if (err instanceof TypeError || /Failed to fetch|NetworkError/i.test(err.message)) {
        const res = await window.RailGuardOffline.verifyTicketOffline(qrToken);
        const eventId = `off-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
        await window.RailGuardOffline.enqueueScan({
          client_event_id: eventId,
          qr_token: qrToken,
          scanned_at: new Date().toISOString(),
          station_code: stationCode,
          device_id: deviceId,
          intended_action: redeem ? "REDEEM" : "VERIFY",
          offline_result: res.outcome,
          ticket_id_preview: res.ticket_id || "UNPARSED",
        });
        renderVerifyResult(res, true);
        await updateNetworkUI();
        await refreshQueueMiniPanel();
        return;
      }
      toast(err.message, "error");
    }
  }

  function renderVerifyResult(res, isOffline) {
    const area = document.getElementById("verify-result-area");
    if (!area) return;
    const info = outcomeDisplay(res.outcome);
    const p = res.payload || null;

    area.innerHTML = `
      <div class="result-banner ${info.cls}">
        <div class="result-state-title"><span>${info.icon}</span><span>${escHtml(info.title)}</span></div>
        <div style="font-size:0.9rem;margin-bottom:8px;">${escHtml(res.message)}</div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <span class="badge b-mode">${isOffline ? "OFFLINE MODE" : "ONLINE SERVER CHECK"}</span>
          <span class="badge b-mode">Signature: ${res.signature_valid ? "VALID" : "INVALID"}</span>
          ${res.redeemed_now ? `<span class="badge b-valid">REDEEMED NOW (SINGLE-USE)</span>` : ""}
        </div>
        ${isOffline ? `
          <div class="server-unknown-box">
            SERVER STATUS: ${escHtml(res.server_status || "NOT CHECKED / UNKNOWN")}
            ${res.snapshot_note ? `<div style="font-weight:500;margin-top:4px;">${escHtml(res.snapshot_note)}</div>` : ""}
            <div style="font-weight:500;margin-top:4px;">Queued locally for server sync &amp; conflict detection when back online.</div>
          </div>` : ""}
        ${res.previous_redemption ? `
          <div style="margin-top:10px;font-size:0.8rem;background:rgba(255,255,255,0.65);padding:8px 10px;border-radius:6px;">
            <strong>Redemption Record:</strong> ${fmtDate(res.previous_redemption.redeemed_at)} at <strong>${escHtml(res.previous_redemption.station_code)}</strong> (${escHtml(res.previous_redemption.device_id)})
          </div>` : ""}
        ${res.cancellation ? `
          <div style="margin-top:10px;font-size:0.8rem;background:rgba(255,255,255,0.65);padding:8px 10px;border-radius:6px;">
            <strong>Cancelled:</strong> ${fmtDate(res.cancellation.cancelled_at)} — ${escHtml(res.cancellation.reason)}
          </div>` : ""}
      </div>

      ${p ? `
      <div class="card">
        <div class="card-header">
          <h3>Decoded Canonical Ticket Payload</h3>
          <span class="mono" style="font-size:0.75rem;color:var(--text-muted);">${escHtml(p.kid)}</span>
        </div>
        <div class="form-grid" style="font-size:0.85rem;">
          <div><strong>Ticket ID:</strong><br><span class="mono">${escHtml(p.tid)}</span></div>
          <div><strong>Serial Number:</strong><br><span class="mono">${escHtml(p.ser)}</span></div>
          <div><strong>Passenger (Synthetic):</strong><br>${escHtml(p.pnm)} (${escHtml(p.pid)})</div>
          <div><strong>Route:</strong><br>${escHtml(p.org)} → ${escHtml(p.dst)} • Train ${escHtml(p.trn)}</div>
          <div><strong>Class / Coach / Berth:</strong><br>${escHtml(p.cls)} • ${escHtml(p.cch)} • ${escHtml(p.brt)}</div>
          <div><strong>Expires:</strong><br>${fmtDate(p.exp)}</div>
        </div>
      </div>` : ""}
    `;
  }

  async function refreshQueueMiniPanel() {
    const q = await window.RailGuardOffline.getQueuedScans();
    const listArea = document.getElementById("queue-list-area");
    const syncBtn = document.getElementById("btn-sync-queue");
    if (syncBtn) syncBtn.disabled = q.length === 0;
    if (!listArea) return;
    listArea.innerHTML = q.length === 0
      ? `<div style="font-size:0.83rem;color:var(--text-muted);">Queue is clear.</div>`
      : `<div class="table-wrap"><table class="data-table">
          <thead><tr><th>Ticket ID</th><th>Offline Result</th><th>Station</th><th>Scanned</th></tr></thead>
          <tbody>
            ${q.map((x) => `<tr><td class="mono">${escHtml(x.ticket_id_preview || "UNPARSED")}</td><td><span class="${badgeClass(x.offline_result)}">${escHtml((x.offline_result || "").replaceAll("_", " "))}</span></td><td>${escHtml(x.station_code)}</td><td style="font-size:0.75rem;">${fmtDate(x.scanned_at)}</td></tr>`).join("")}
          </tbody>
        </table></div>`;
  }

  async function syncOfflineQueueNow() {
    if (isEffectivelyOffline()) {
      toast("Turn off Offline Mode / reconnect before syncing.", "error");
      return;
    }
    const queue = await window.RailGuardOffline.getQueuedScans();
    if (!queue.length) return;
    try {
      const payload = {
        events: queue.map((q) => ({
          client_event_id: q.client_event_id,
          qr_token: q.qr_token,
          scanned_at: q.scanned_at,
          station_code: q.station_code,
          device_id: q.device_id,
          intended_action: q.intended_action,
          offline_result: q.offline_result,
        })),
      };
      const resp = await apiFetch("/api/sync/offline-events", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      await window.RailGuardOffline.removeQueuedScans(queue.map((q) => q.client_event_id));
      await refreshOfflineCache(true);
      await updateNetworkUI();
      await refreshQueueMiniPanel();

      const resArea = document.getElementById("sync-results-area");
      if (resArea) {
        resArea.innerHTML = `
          <div class="alert ${resp.conflict_count > 0 ? "alert-warn" : "alert-ok"}">
            <strong>Sync Complete:</strong> ${resp.synced_count} redeemed/verified • <strong>${resp.conflict_count} conflict(s)</strong> • ${resp.rejected_count} rejected • ${resp.duplicate_count} duplicate(s)
          </div>
          <div class="table-wrap"><table class="data-table">
            <thead><tr><th>Ticket ID</th><th>Resolution</th><th>Details</th></tr></thead>
            <tbody>
              ${resp.results.map((r) => `
                <tr>
                  <td class="mono">${escHtml(r.ticket_id || "—")}</td>
                  <td><span class="badge ${r.conflict ? "b-offline_conflict" : "b-valid"}">${escHtml(r.resolution)}</span></td>
                  <td style="font-size:0.78rem;">${escHtml(r.message)}</td>
                </tr>`).join("")}
            </tbody>
          </table></div>`;
      }
      toast(`Synced ${queue.length} offline scan(s) (${resp.conflict_count} conflict(s)).`, resp.conflict_count > 0 ? "info" : "ok");
    } catch (err) {
      toast(`Sync failed: ${err.message}`, "error");
    }
  }

  /* ===================== TICKETS REGISTRY ===================== */
  async function renderTickets() {
    const el = document.getElementById("view-tickets");
    if (isEffectivelyOffline()) {
      el.innerHTML = `<div class="alert alert-warn">Ticket Registry requires server connectivity.</div>`;
      return;
    }
    el.innerHTML = `
      <div class="card">
        <div class="toolbar">
          <input id="ticket-search" class="form-control" style="max-width:300px;" placeholder="Search Ticket ID, Serial, Train, Station..." value="${escHtml(state.lastTicketQuery)}" />
          <div class="pill-tabs" id="ticket-status-tabs">
            ${["ALL", "ACTIVE", "USED", "CANCELLED", "EXPIRED"]
              .map((s) => `<button type="button" class="pill-tab ${state.lastTicketFilter === s ? "active" : ""}" data-status="${s}">${s}</button>`)
              .join("")}
          </div>
          ${(state.user.role === "ADMIN" || state.user.role === "OPERATOR")
            ? `<button id="tickets-new-btn" class="btn btn-primary btn-sm" style="margin-left:auto;">+ Issue New Ticket</button>`
            : ""}
        </div>
        <div id="tickets-table-container">Loading tickets...</div>
      </div>
    `;

    document.getElementById("tickets-new-btn")?.addEventListener("click", () => navigateTo("issue"));
    const searchEl = document.getElementById("ticket-search");
    let debounce = null;
    searchEl.addEventListener("input", () => {
      state.lastTicketQuery = searchEl.value;
      clearTimeout(debounce);
      debounce = setTimeout(loadTicketsTable, 220);
    });
    el.querySelectorAll("[data-status]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.lastTicketFilter = btn.dataset.status;
        el.querySelectorAll("[data-status]").forEach((b) => b.classList.toggle("active", b.dataset.status === state.lastTicketFilter));
        loadTicketsTable();
      });
    });
    await loadTicketsTable();
  }

  async function loadTicketsTable() {
    const box = document.getElementById("tickets-table-container");
    if (!box) return;
    try {
      const qs = new URLSearchParams();
      if (state.lastTicketQuery.trim()) qs.set("q", state.lastTicketQuery.trim());
      if (state.lastTicketFilter !== "ALL") qs.set("status", state.lastTicketFilter);
      const rows = await apiFetch(`/api/tickets?${qs.toString()}`);
      if (!rows.length) {
        box.innerHTML = `<div style="padding:28px;text-align:center;color:var(--text-muted);">No matching tickets found.</div>`;
        return;
      }
      box.innerHTML = `
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr><th>Ticket ID</th><th>Serial</th><th>Passenger</th><th>Route / Train</th><th>Class</th><th>Departure</th><th>Status</th><th>Action</th></tr>
            </thead>
            <tbody>
              ${rows.map((t) => `
                <tr>
                  <td class="mono" style="font-weight:600;color:var(--navy);">${escHtml(t.ticket_id)}</td>
                  <td class="mono" style="font-size:0.76rem;">${escHtml(t.serial_number)}</td>
                  <td>${escHtml(t.passenger_name_display)}</td>
                  <td><strong>${escHtml(t.origin_code)} → ${escHtml(t.destination_code)}</strong><br><span style="font-size:0.75rem;color:var(--text-muted);">${escHtml(t.train_number)} ${escHtml(t.train_name)}</span></td>
                  <td>${escHtml(t.travel_class)} / ${escHtml(t.coach)}-${escHtml(t.berth)}</td>
                  <td style="font-size:0.78rem;">${fmtDate(t.departure_at)}</td>
                  <td><span class="${badgeClass(t.effective_status)}">${escHtml(t.effective_status)}</span></td>
                  <td><button class="btn btn-secondary btn-sm" data-detail-id="${escHtml(t.ticket_id)}">Inspect</button></td>
                </tr>`).join("")}
            </tbody>
          </table>
        </div>`;
      box.querySelectorAll("[data-detail-id]").forEach((btn) => {
        btn.addEventListener("click", () => openTicketDetailModal(btn.dataset.detailId));
      });
    } catch (err) {
      box.innerHTML = `<div class="alert alert-error">${escHtml(err.message)}</div>`;
    }
  }

  async function openTicketDetailModal(ticketId) {
    try {
      const t = await apiFetch(`/api/tickets/${encodeURIComponent(ticketId)}`);
      const canManage = state.user.role === "ADMIN" || state.user.role === "OPERATOR";
      openModal(
        `Ticket ${t.serial_number}`,
        `
        <div class="alert alert-warn" style="margin-bottom:14px;"><strong>DEMO – NOT VALID FOR TRAVEL.</strong> Synthetic prototype ticket signed with Ed25519.</div>
        <div style="display:flex;gap:20px;flex-wrap:wrap;align-items:flex-start;margin-bottom:16px;">
          <div style="text-align:center;">
            <img class="qr-preview-img" src="/api/tickets/${encodeURIComponent(t.ticket_id)}/qr.png" alt="Signed ticket QR code" />
            <div style="font-size:0.72rem;color:var(--text-muted);margin-top:6px;">Signed RG1 QR Payload</div>
          </div>
          <div style="flex:1;min-width:240px;display:grid;gap:7px;font-size:0.86rem;">
            <div><span class="${badgeClass(t.effective_status)}">${escHtml(t.effective_status)}</span></div>
            <div><strong>Ticket ID:</strong> <span class="mono">${escHtml(t.ticket_id)}</span></div>
            <div><strong>Passenger:</strong> ${escHtml(t.passenger_name)} (${escHtml(t.passenger_id_masked)})</div>
            <div><strong>Route:</strong> ${escHtml(t.origin_code)} (${escHtml(t.origin_name)}) → ${escHtml(t.destination_code)} (${escHtml(t.destination_name)})</div>
            <div><strong>Train:</strong> ${escHtml(t.train_number)} — ${escHtml(t.train_name)}</div>
            <div><strong>Accommodation:</strong> Class ${escHtml(t.travel_class)} • Coach ${escHtml(t.coach)} • Berth ${escHtml(t.berth)}</div>
            <div><strong>Departure:</strong> ${fmtDate(t.departure_at)}</div>
            <div><strong>Expires:</strong> ${fmtDate(t.expires_at)}</div>
            <div><strong>Key ID / Issuer:</strong> <span class="mono">${escHtml(t.key_id)}</span> • ${escHtml(t.issuer)}</div>
            ${t.redeemed_at ? `<div style="color:var(--used);"><strong>Redeemed:</strong> ${fmtDate(t.redeemed_at)} at ${escHtml(t.redeemed_station)} by ${escHtml(t.redeemed_by || "inspector")}</div>` : ""}
            ${t.cancelled_at ? `<div style="color:var(--cancelled);"><strong>Cancelled:</strong> ${fmtDate(t.cancelled_at)} — ${escHtml(t.cancellation_reason)}</div>` : ""}
          </div>
        </div>
        <div class="form-group">
          <label>Signed QR Token (RG1)</label>
          <textarea class="form-control" rows="3" readonly id="modal-qr-token">${escHtml(t.qr_token)}</textarea>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:12px;">
          <button class="btn btn-secondary btn-sm" id="modal-copy-token">Copy Token</button>
          <button class="btn btn-primary btn-sm" id="modal-send-scanner">Open in Scanner</button>
          ${canManage ? `<a class="btn btn-navy btn-sm" href="/api/tickets/${encodeURIComponent(t.ticket_id)}/pdf" target="_blank" rel="noopener">Download Security PDF</a>` : ""}
          ${canManage && t.status === "ACTIVE" ? `<button class="btn btn-danger btn-sm" id="modal-cancel-ticket" style="margin-left:auto;">Cancel Ticket</button>` : ""}
        </div>
        <div id="modal-cancel-box" class="hidden" style="margin-top:14px;padding-top:14px;border-top:1px solid var(--border);">
          <div class="form-group">
            <label for="cancel-reason-input">Cancellation Reason</label>
            <input id="cancel-reason-input" class="form-control" placeholder="e.g. Passenger requested refund (demo)" />
          </div>
          <button class="btn btn-danger btn-sm" id="modal-confirm-cancel">Confirm Cancellation</button>
        </div>
        `
      );
      document.getElementById("modal-copy-token")?.addEventListener("click", () => {
        navigator.clipboard?.writeText(t.qr_token);
        toast("Signed QR token copied to clipboard.", "ok");
      });
      document.getElementById("modal-send-scanner")?.addEventListener("click", async () => {
        closeModal();
        await navigateTo("scanner");
        const input = document.getElementById("manual-qr-input");
        if (input) input.value = t.qr_token;
      });
      document.getElementById("modal-cancel-ticket")?.addEventListener("click", () => {
        document.getElementById("modal-cancel-box")?.classList.remove("hidden");
      });
      document.getElementById("modal-confirm-cancel")?.addEventListener("click", async () => {
        const reason = document.getElementById("cancel-reason-input").value.trim();
        if (reason.length < 4) return toast("Please enter a cancellation reason (min 4 chars).", "error");
        try {
          await apiFetch(`/api/tickets/${encodeURIComponent(t.ticket_id)}/cancel`, {
            method: "POST",
            body: JSON.stringify({ reason }),
          });
          toast(`Ticket ${t.ticket_id} cancelled.`, "ok");
          closeModal();
          await refreshOfflineCache(true);
          if (state.currentView === "tickets") await renderTickets();
          else if (state.currentView === "dashboard") await renderDashboard();
        } catch (err) {
          toast(err.message, "error");
        }
      });
    } catch (err) {
      toast(err.message, "error");
    }
  }

  /* ===================== ISSUE TICKET ===================== */
  function renderIssueForm() {
    const el = document.getElementById("view-issue");
    const defaultDep = new Date(Date.now() + 24 * 3600 * 1000);
    const localIso = new Date(defaultDep.getTime() - defaultDep.getTimezoneOffset() * 60000).toISOString().slice(0, 16);

    el.innerHTML = `
      <div class="grid-2" style="align-items:start;">
        <div class="card">
          <div class="card-header">
            <h3>Create Synthetic Demo Ticket</h3>
            <button id="btn-gen-synth" type="button" class="btn btn-secondary btn-sm">Auto-Fill Synthetic Data</button>
          </div>
          <div class="alert alert-info" style="font-size:0.8rem;">
            Never enter real passenger details. Tickets are signed server-side using Ed25519 and tagged <strong>dmo: true</strong>.
          </div>
          <form id="issue-ticket-form">
            <div class="form-grid">
              <div class="form-group">
                <label for="f-name">Synthetic Passenger Name</label>
                <input id="f-name" class="form-control" required maxlength="80" value="Riya Deshpande" />
              </div>
              <div class="form-group">
                <label for="f-id4">Synthetic ID (Last 4 chars)</label>
                <input id="f-id4" class="form-control" required pattern="[A-Za-z0-9]{4}" maxlength="4" value="4821" />
              </div>
              <div class="form-group">
                <label for="f-org">Origin Station</label>
                <select id="f-org" class="form-control">
                  ${state.stationPresets.map((s) => `<option value="${s.code}" data-name="${escHtml(s.name)}">${s.code} — ${escHtml(s.name)}</option>`).join("")}
                </select>
              </div>
              <div class="form-group">
                <label for="f-dst">Destination Station</label>
                <select id="f-dst" class="form-control">
                  ${state.stationPresets.map((s, idx) => `<option value="${s.code}" data-name="${escHtml(s.name)}" ${idx === 1 ? "selected" : ""}>${s.code} — ${escHtml(s.name)}</option>`).join("")}
                </select>
              </div>
              <div class="form-group">
                <label for="f-trn">Train Number (Demo)</label>
                <input id="f-trn" class="form-control" required maxlength="6" value="12952" />
              </div>
              <div class="form-group">
                <label for="f-tname">Train Name (Demo)</label>
                <input id="f-tname" class="form-control" required maxlength="80" value="Tejas Rajdhani (Demo)" />
              </div>
              <div class="form-group">
                <label for="f-cls">Travel Class</label>
                <select id="f-cls" class="form-control">
                  <option value="2A">2A — AC 2-Tier</option>
                  <option value="3A">3A — AC 3-Tier</option>
                  <option value="1A">1A — AC First</option>
                  <option value="CC">CC — Chair Car</option>
                  <option value="EC">EC — Exec Chair</option>
                  <option value="SL">SL — Sleeper</option>
                  <option value="2S">2S — Second Sitting</option>
                </select>
              </div>
              <div class="form-group">
                <label for="f-fare">Demo Fare (INR)</label>
                <input id="f-fare" type="number" class="form-control" min="0" max="100000" value="2450" required />
              </div>
              <div class="form-group">
                <label for="f-coach">Coach</label>
                <input id="f-coach" class="form-control" required maxlength="6" value="A1" />
              </div>
              <div class="form-group">
                <label for="f-berth">Berth / Seat</label>
                <input id="f-berth" class="form-control" required maxlength="8" value="18-LB" />
              </div>
              <div class="form-group">
                <label for="f-dep">Departure (Local Time)</label>
                <input id="f-dep" type="datetime-local" class="form-control" required value="${localIso}" />
              </div>
              <div class="form-group">
                <label for="f-validh">Validity Window (Hours)</label>
                <input id="f-validh" type="number" class="form-control" min="1" max="720" value="36" required />
              </div>
            </div>
            <button type="submit" class="btn btn-navy btn-block" id="btn-issue-submit">Sign &amp; Issue Demo Ticket</button>
          </form>
        </div>

        <div id="issued-preview-area">
          <div class="card" style="text-align:center;color:var(--text-muted);padding:40px 20px;">
            <div style="font-size:1.05rem;font-weight:700;color:var(--navy);margin-bottom:6px;">Issued Ticket Preview</div>
            <div style="font-size:0.85rem;">Submit the form to generate a unique cryptographically random Ticket ID, Ed25519 signature, QR code, and downloadable security PDF.</div>
          </div>
        </div>
      </div>
    `;

    document.getElementById("btn-gen-synth").addEventListener("click", () => {
      const name = state.syntheticNames[Math.floor(Math.random() * state.syntheticNames.length)];
      const rand4 = Math.random().toString(36).slice(2, 6).toUpperCase().replace(/[^A-Z0-9]/g, "7");
      const oIdx = Math.floor(Math.random() * state.stationPresets.length);
      let dIdx = Math.floor(Math.random() * state.stationPresets.length);
      if (dIdx === oIdx) dIdx = (dIdx + 1) % state.stationPresets.length;
      document.getElementById("f-name").value = name;
      document.getElementById("f-id4").value = rand4.padEnd(4, "9");
      document.getElementById("f-org").selectedIndex = oIdx;
      document.getElementById("f-dst").selectedIndex = dIdx;
      document.getElementById("f-berth").value = `${Math.floor(Math.random() * 64) + 1}-WS`;
      document.getElementById("f-fare").value = String(500 + Math.floor(Math.random() * 35) * 100);
    });

    document.getElementById("issue-ticket-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      if (isEffectivelyOffline()) return toast("Cannot sign tickets offline — private key stays on backend.", "error");
      const orgSel = document.getElementById("f-org");
      const dstSel = document.getElementById("f-dst");
      const body = {
        passenger_name: document.getElementById("f-name").value.trim(),
        passenger_id_last4: document.getElementById("f-id4").value.trim().toUpperCase(),
        origin_code: orgSel.value,
        origin_name: orgSel.options[orgSel.selectedIndex].dataset.name,
        destination_code: dstSel.value,
        destination_name: dstSel.options[dstSel.selectedIndex].dataset.name,
        train_number: document.getElementById("f-trn").value.trim().toUpperCase(),
        train_name: document.getElementById("f-tname").value.trim(),
        travel_class: document.getElementById("f-cls").value,
        coach: document.getElementById("f-coach").value.trim().toUpperCase(),
        berth: document.getElementById("f-berth").value.trim().toUpperCase(),
        departure_at: new Date(document.getElementById("f-dep").value).toISOString(),
        valid_hours: parseInt(document.getElementById("f-validh").value, 10),
        fare_inr: parseInt(document.getElementById("f-fare").value, 10),
      };
      const btn = document.getElementById("btn-issue-submit");
      btn.disabled = true;
      try {
        const t = await apiFetch("/api/tickets", { method: "POST", body: JSON.stringify(body) });
        toast(`Signed ticket ${t.ticket_id} issued!`, "ok");
        document.getElementById("issued-preview-area").innerHTML = `
          <div class="card">
            <div class="card-header">
              <h3>Signed Ticket Ready</h3>
              <span class="badge b-valid">ED25519 SIGNED</span>
            </div>
            <div style="text-align:center;margin-bottom:14px;">
              <img class="qr-preview-img" src="/api/tickets/${encodeURIComponent(t.ticket_id)}/qr.png" alt="Issued ticket QR" />
              <div class="mono" style="margin-top:8px;font-weight:700;color:var(--navy);">${escHtml(t.ticket_id)}</div>
              <div class="mono" style="font-size:0.78rem;color:var(--text-muted);">Serial: ${escHtml(t.serial_number)}</div>
            </div>
            <div style="font-size:0.84rem;display:grid;gap:4px;margin-bottom:14px;">
              <div><strong>Passenger:</strong> ${escHtml(t.passenger_name)} (${escHtml(t.passenger_id_masked)})</div>
              <div><strong>Journey:</strong> ${escHtml(t.origin_code)} → ${escHtml(t.destination_code)} • Train ${escHtml(t.train_number)}</div>
              <div><strong>Expires:</strong> ${fmtDate(t.expires_at)}</div>
              <div><strong>Key ID:</strong> <span class="mono">${escHtml(t.key_id)}</span></div>
            </div>
            <div style="display:flex;gap:8px;flex-wrap:wrap;">
              <a class="btn btn-navy btn-sm" href="/api/tickets/${encodeURIComponent(t.ticket_id)}/pdf" target="_blank" rel="noopener">Download Security PDF</a>
              <button type="button" class="btn btn-primary btn-sm" id="issued-test-scan">Test in Scanner</button>
              <button type="button" class="btn btn-secondary btn-sm" id="issued-copy-qr">Copy QR Token</button>
            </div>
          </div>`;
        document.getElementById("issued-copy-qr").addEventListener("click", () => {
          navigator.clipboard?.writeText(t.qr_token);
          toast("QR token copied.", "ok");
        });
        document.getElementById("issued-test-scan").addEventListener("click", async () => {
          await navigateTo("scanner");
          document.getElementById("manual-qr-input").value = t.qr_token;
        });
      } catch (err) {
        toast(err.message, "error");
      } finally {
        btn.disabled = false;
      }
    });
  }

  /* ===================== VERIFICATION HISTORY ===================== */
  async function renderHistory() {
    const el = document.getElementById("view-history");
    if (isEffectivelyOffline()) {
      el.innerHTML = `<div class="alert alert-warn">Server verification history requires connectivity.</div>`;
      return;
    }
    el.innerHTML = `
      <div class="card">
        <div class="toolbar">
          <input id="hist-q" class="form-control" style="max-width:260px;" placeholder="Filter ticket ID, station, device..." value="${escHtml(state.lastHistoryQuery)}" />
          <select id="hist-outcome" class="form-control" style="max-width:200px;">
            ${["ALL", "VALID", "INVALID_SIGNATURE", "INVALID_SCHEMA", "CANCELLED", "EXPIRED", "ALREADY_USED", "OFFLINE_CONFLICT"]
              .map((o) => `<option value="${o}" ${state.lastHistoryOutcome === o ? "selected" : ""}>${o}</option>`)
              .join("")}
          </select>
          <select id="hist-mode" class="form-control" style="max-width:170px;">
            ${["ALL", "ONLINE", "OFFLINE_SYNC"]
              .map((m) => `<option value="${m}" ${state.lastHistoryMode === m ? "selected" : ""}>${m}</option>`)
              .join("")}
          </select>
        </div>
        <div id="hist-table-box">Loading history...</div>
      </div>`;

    const reload = async () => {
      const qs = new URLSearchParams();
      if (state.lastHistoryQuery.trim()) qs.set("q", state.lastHistoryQuery.trim());
      if (state.lastHistoryOutcome !== "ALL") qs.set("outcome", state.lastHistoryOutcome);
      if (state.lastHistoryMode !== "ALL") qs.set("mode", state.lastHistoryMode);
      const rows = await apiFetch(`/api/verifications?${qs.toString()}`);
      const box = document.getElementById("hist-table-box");
      if (!rows.length) {
        box.innerHTML = `<div style="padding:26px;text-align:center;color:var(--text-muted);">No matching verification events.</div>`;
        return;
      }
      box.innerHTML = `
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>Time</th><th>Ticket ID</th><th>Outcome</th><th>Mode</th><th>Action</th><th>Station</th><th>Device</th><th>Inspector</th></tr></thead>
            <tbody>
              ${rows.map((e) => `
                <tr>
                  <td style="font-size:0.78rem;white-space:nowrap;">${fmtDate(e.verified_at)}</td>
                  <td class="mono">${escHtml(e.ticket_id_raw)}</td>
                  <td><span class="${badgeClass(e.outcome)}">${escHtml(e.outcome.replaceAll("_", " "))}</span></td>
                  <td><span class="badge b-mode">${escHtml(e.mode)}</span></td>
                  <td>${escHtml(e.action)}</td>
                  <td>${escHtml(e.station_code)}</td>
                  <td class="mono" style="font-size:0.75rem;">${escHtml(e.device_id)}</td>
                  <td>${escHtml(e.checked_by)}</td>
                </tr>`).join("")}
            </tbody>
          </table>
        </div>`;
    };
    document.getElementById("hist-q").addEventListener("input", (ev) => { state.lastHistoryQuery = ev.target.value; reload(); });
    document.getElementById("hist-outcome").addEventListener("change", (ev) => { state.lastHistoryOutcome = ev.target.value; reload(); });
    document.getElementById("hist-mode").addEventListener("change", (ev) => { state.lastHistoryMode = ev.target.value; reload(); });
    await reload();
  }

  /* ===================== SECURITY & KEYS (ADMIN) ===================== */
  async function renderSecurity() {
    const el = document.getElementById("view-security");
    if (state.user.role !== "ADMIN") {
      el.innerHTML = `<div class="alert alert-error">Admin role required.</div>`;
      return;
    }
    el.innerHTML = `<div class="card">Loading security metadata...</div>`;
    try {
      const [keys, snap, audit, users] = await Promise.all([
        apiFetch("/api/public/keys"),
        apiFetch("/api/snapshots/latest"),
        apiFetch("/api/admin/audit-logs?limit=40"),
        apiFetch("/api/admin/users"),
      ]);

      el.innerHTML = `
        <div class="card" style="margin-bottom:18px;">
          <div class="card-header">
            <h3>Public Signing Key Metadata (Ed25519)</h3>
            <span class="badge b-valid">Private Key Isolated on Backend</span>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>Key ID</th><th>Algorithm</th><th>SHA-256 Fingerprint</th><th>Status</th><th>Created</th></tr></thead>
              <tbody>
                ${keys.map((k) => `
                  <tr>
                    <td class="mono" style="font-weight:700;">${escHtml(k.key_id)}</td>
                    <td>${escHtml(k.algorithm)}</td>
                    <td class="mono" style="font-size:0.76rem;">${escHtml(k.fingerprint)}</td>
                    <td><span class="${badgeClass(k.status)}">${escHtml(k.status)}</span></td>
                    <td style="font-size:0.78rem;">${fmtDate(k.created_at)}</td>
                  </tr>`).join("")}
              </tbody>
            </table>
          </div>
        </div>

        <div class="grid-2" style="margin-bottom:18px;">
          <div class="card">
            <div class="card-header">
              <h3>Signed Revocation Snapshot</h3>
              <button id="btn-gen-snapshot" class="btn btn-primary btn-sm">Generate New Snapshot</button>
            </div>
            <div style="font-size:0.86rem;display:grid;gap:6px;">
              <div><strong>Snapshot ID:</strong> <span class="mono">${escHtml(snap.snapshot_id)}</span></div>
              <div><strong>Version:</strong> v${snap.version} • <strong>Key:</strong> <span class="mono">${escHtml(snap.key_id)}</span></div>
              <div><strong>Entries:</strong> ${snap.cancelled_count} cancelled, ${snap.used_count} used</div>
              <div><strong>Expires:</strong> ${fmtDate(snap.expires_at)}</div>
            </div>
          </div>

          <div class="card">
            <div class="card-header"><h3>Registered Users &amp; Roles</h3></div>
            <div class="table-wrap">
              <table class="data-table">
                <thead><tr><th>Username</th><th>Role</th><th>Type</th><th>Last Login</th></tr></thead>
                <tbody>
                  ${users.map((u) => `
                    <tr>
                      <td class="mono">${escHtml(u.username)}</td>
                      <td><span class="badge b-mode">${escHtml(u.role)}</span></td>
                      <td>${u.is_demo ? "DEMO (Dev)" : "Prod"}</td>
                      <td style="font-size:0.76rem;">${fmtDate(u.last_login_at)}</td>
                    </tr>`).join("")}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        <div class="card" style="margin-bottom:18px;">
          <div class="card-header"><h3>RAILGUARD Security Architecture</h3></div>
          <svg viewBox="0 0 880 190" style="width:100%;height:auto;border:1px solid var(--border);border-radius:10px;background:#F8FAFC;" role="img" aria-label="RAILGUARD architecture diagram">
            <defs>
              <marker id="arr" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                <path d="M0,0 L8,4 L0,8 Z" fill="#155E95" />
              </marker>
            </defs>
            <rect x="20" y="38" width="170" height="110" rx="10" fill="#0B1F3A"/>
            <text x="105" y="68" fill="#7DD3FC" text-anchor="middle" font-size="11" font-weight="700">ISSUER / OPERATOR</text>
            <text x="105" y="92" fill="#FFFFFF" text-anchor="middle" font-size="12">Synthetic Ticket Form</text>
            <text x="105" y="114" fill="#CBD5E1" text-anchor="middle" font-size="10">RBAC + CSRF Cookie</text>
            <text x="105" y="132" fill="#CBD5E1" text-anchor="middle" font-size="10">Download PDF / QR</text>

            <line x1="192" y1="92" x2="255" y2="92" stroke="#155E95" stroke-width="2.5" marker-end="url(#arr)"/>

            <rect x="260" y="22" width="225" height="145" rx="10" fill="#155E95"/>
            <text x="372" y="49" fill="#E0F2FE" text-anchor="middle" font-size="11" font-weight="700">FASTAPI BACKEND</text>
            <text x="372" y="74" fill="#FFFFFF" text-anchor="middle" font-size="12" font-weight="700">Ed25519 Private Key (Env)</text>
            <text x="372" y="96" fill="#E2E8F0" text-anchor="middle" font-size="10">Canonical JSON + Strict Schema</text>
            <text x="372" y="115" fill="#E2E8F0" text-anchor="middle" font-size="10">ReportLab Security PDF</text>
            <text x="372" y="134" fill="#E2E8F0" text-anchor="middle" font-size="10">Rate Limit + Audit Log (No PII)</text>
            <text x="372" y="153" fill="#FDE68A" text-anchor="middle" font-size="10">Atomic SQL Redemption</text>

            <line x1="487" y1="68" x2="555" y2="68" stroke="#155E95" stroke-width="2.5" marker-end="url(#arr)"/>
            <line x1="487" y1="125" x2="555" y2="125" stroke="#155E95" stroke-width="2.5" marker-end="url(#arr)"/>

            <rect x="560" y="22" width="295" height="66" rx="10" fill="#FFFFFF" stroke="#0B1F3A" stroke-width="1.5"/>
            <text x="708" y="48" fill="#0B1F3A" text-anchor="middle" font-size="11" font-weight="700">DATABASE (PostgreSQL / SQLite)</text>
            <text x="708" y="69" fill="#475569" text-anchor="middle" font-size="10">tickets • redemptions (UNIQUE) • cancellations • snapshots</text>

            <rect x="560" y="102" width="295" height="72" rx="10" fill="#EEF2FF" stroke="#3730A3" stroke-width="1.5"/>
            <text x="708" y="126" fill="#3730A3" text-anchor="middle" font-size="11" font-weight="700">INSPECTOR PWA (ONLINE / OFFLINE)</text>
            <text x="708" y="145" fill="#1E1B4B" text-anchor="middle" font-size="10">Camera QR + Public Key + Signed Snapshot</text>
            <text x="708" y="162" fill="#4338CA" text-anchor="middle" font-size="10">IndexedDB Queue → Sync Conflict Detection</text>
          </svg>
        </div>

        <div class="card">
          <div class="card-header"><h3>Security Audit Log (Latest 40, PII Redacted)</h3></div>
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>Time</th><th>Actor</th><th>Event</th><th>Target</th><th>Outcome</th><th>IP</th></tr></thead>
              <tbody>
                ${audit.map((a) => `
                  <tr>
                    <td style="font-size:0.76rem;white-space:nowrap;">${fmtDate(a.created_at)}</td>
                    <td class="mono">${escHtml(a.actor_username)} (${escHtml(a.actor_role)})</td>
                    <td class="mono" style="font-size:0.78rem;">${escHtml(a.event_type)}</td>
                    <td class="mono" style="font-size:0.76rem;">${escHtml(a.target_ref || "—")}</td>
                    <td><span class="badge ${a.outcome === "SUCCESS" ? "b-valid" : a.outcome === "CONFLICT" ? "b-offline_conflict" : "b-invalid"}">${escHtml(a.outcome)}</span></td>
                    <td class="mono" style="font-size:0.74rem;">${escHtml(a.ip_address || "—")}</td>
                  </tr>`).join("")}
              </tbody>
            </table>
          </div>
        </div>
      `;

      document.getElementById("btn-gen-snapshot").addEventListener("click", async () => {
        try {
          const s = await apiFetch("/api/snapshots/generate", { method: "POST" });
          await window.RailGuardOffline.cacheSnapshot(s);
          toast(`Generated & cached signed revocation snapshot v${s.version}.`, "ok");
          await renderSecurity();
        } catch (err) {
          toast(err.message, "error");
        }
      });
    } catch (err) {
      el.innerHTML = `<div class="alert alert-error">${escHtml(err.message)}</div>`;
    }
  }

  /* ===================== BOOTSTRAP ===================== */
  async function init() {
    if ("serviceWorker" in navigator) {
      navigator.serviceWorker.register("/sw.js").catch(() => {});
    }

    window.addEventListener("online", () => {
      updateNetworkUI();
      toast("Network restored. Sync queued scans if present.", "ok");
    });
    window.addEventListener("offline", () => {
      updateNetworkUI();
      toast("Connection lost — offline signature verification active.", "info");
    });

    document.getElementById("modal-close").addEventListener("click", closeModal);
    document.getElementById("modal-backdrop").addEventListener("click", (ev) => {
      if (ev.target.id === "modal-backdrop") closeModal();
    });

    document.querySelectorAll(".nav-btn, .mobile-nav button[data-view]").forEach((btn) => {
      btn.addEventListener("click", () => navigateTo(btn.dataset.view));
    });

    document.getElementById("queue-indicator").addEventListener("click", () => navigateTo("scanner"));

    const doLogout = async () => {
      try {
        await apiFetch("/api/auth/logout", { method: "POST" });
      } catch (_e) {}
      showLoginScreen();
      toast("Signed out cleanly.", "info");
    };
    document.getElementById("logout-btn").addEventListener("click", doLogout);
    document.getElementById("mobile-logout-btn").addEventListener("click", doLogout);

    // Demo quick-fill buttons
    document.querySelectorAll("[data-demo-user]").forEach((chip) => {
      chip.addEventListener("click", () => {
        document.getElementById("login-username").value = chip.dataset.demoUser;
        document.getElementById("login-password").value = chip.dataset.demoPass;
      });
    });

    document.getElementById("login-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const errBox = document.getElementById("login-error");
      errBox.classList.add("hidden");
      const username = document.getElementById("login-username").value.trim();
      const password = document.getElementById("login-password").value;
      try {
        const user = await apiFetch("/api/auth/login", {
          method: "POST",
          body: JSON.stringify({ username, password }),
        });
        toast(`Welcome, ${user.full_name}`, "ok");
        showAppShell(user);
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove("hidden");
      }
    });

    try {
      const cfg = await apiFetch("/api/public/config");
      state.config = cfg;
      if (cfg.demo_accounts_enabled) {
        document.getElementById("demo-accounts-box").classList.remove("hidden");
      }
    } catch (_e) {}

    try {
      const me = await apiFetch("/api/auth/me");
      showAppShell(me);
    } catch (_e) {
      showLoginScreen();
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
