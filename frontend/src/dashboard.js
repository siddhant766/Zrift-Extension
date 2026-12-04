// ==============================================================================
// Zrift Zero-Trust Dashboard Controller (Real-Time SSE + Extension Live Sync)
// ==============================================================================

function resolveRuntimeUrl(paramName, storageKey, configKey, defaultUrl) {
  try {
    const paramVal = new URLSearchParams(window.location.search).get(paramName);
    if (paramVal && /^https?:\/\//i.test(paramVal)) {
      const cleaned = paramVal.replace(/\/+$/, "");
      localStorage.setItem(storageKey, cleaned);
      return cleaned;
    }
    const saved = localStorage.getItem(storageKey);
    if (saved && /^https?:\/\//i.test(saved)) {
      return saved.replace(/\/+$/, "");
    }
  } catch (_) {}
  const cfgVal = window.ZRIFT_CONFIG && window.ZRIFT_CONFIG[configKey];
  if (cfgVal && /^https?:\/\//i.test(cfgVal)) {
    return cfgVal.replace(/\/+$/, "");
  }
  return defaultUrl;
}

const DEFAULT_BACKEND_URL =
  window.location.protocol.startsWith("http") &&
  ["127.0.0.1", "localhost"].includes(window.location.hostname)
    ? window.location.origin
    : "https://zrift-ml-backend.onrender.com";

let BACKEND_URL = resolveRuntimeUrl("backend", "zrift_backend_url", "BACKEND_URL", DEFAULT_BACKEND_URL);
let OTP_SERVICE_URL = resolveRuntimeUrl(
  "otp",
  "zrift_otp_url",
  "OTP_SERVICE_URL",
  "https://zrift-extension.onrender.com"
);
const hasChromeStorage = typeof chrome !== "undefined" && chrome.storage && chrome.storage.local;
const hasChromeRuntime = typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage;

const state = {
  theme: "light",
  activeView: "overview",
  dotLimit: 10,
  donutMode: "live",
  searchQuery: "",
  backendConnected: false,
  sseConnected: false,
  lastSample: null,
  metrics: {
    trustScore: 100.0,
    threshold: 65,
    isLocked: false,
    driftMagnitude: 0.0,
    retrainingEvents: 0,
    quarantinedCount: 0,
    verifiedSamplesCount: 0,
    totalBatchesProcessed: 0,
    clientId: "ext-node-01",
    lastStatus: "Awaiting live telemetry",
    latestMetrics: { avgDwellZ: 0, avgFlightZ: 0, avgVelZ: 0, avgJerkZ: 0 },
    cryptoStatus: { lastSignature: null, signatureValid: null, totalSignedBatches: 0, lastBatchAt: null },
    otpAnalytics: {
      isLocked: false,
      totalAttempts: 0,
      successfulVerifications: 0,
      failedAttempts: 0,
      currentStreakFailures: 0,
      maxAttempts: 5,
      remainingAttempts: 5,
      windowCloseThreshold: 3,
      windowClosesTriggered: 0,
      lockoutExhausted: false,
      trustPenaltyPerFailure: 10,
      recentAttempts: []
    },
    baseline: {
      meanDwellMs: { mean: 115.0, std: 22.0 },
      meanFlightMs: { mean: 160.0, std: 35.0 },
      meanMouseVelocity: { mean: 420.0, std: 110.0 },
      meanMouseJerk: { mean: 18500.0, std: 5200.0 }
    },
    timeline: [],
    auditLog: []
  }
};

let sseSource = null;

function setText(id, val) {
  const el = document.getElementById(id);
  if (el) el.textContent = val;
}

// ---------------- Theme Management ----------------
function applyTheme(theme) {
  state.theme = theme === "dark" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", state.theme);
  const icon = document.getElementById("themeIcon");
  const label = document.getElementById("themeLabel");
  if (icon && label) {
    icon.textContent = state.theme === "dark" ? "☀️" : "🌙";
    label.textContent = state.theme === "dark" ? "Light" : "Dark";
  }
  try {
    localStorage.setItem("zrift_theme", state.theme);
  } catch (_) {}
  if (hasChromeStorage) {
    chrome.storage.local.set({ theme: state.theme });
  }
}

function initTheme() {
  let initial = "light";
  try {
    const saved = localStorage.getItem("zrift_theme");
    if (saved === "dark" || saved === "light") initial = saved;
  } catch (_) {}
  applyTheme(initial);

  if (hasChromeStorage) {
    chrome.storage.local.get(["theme"], (res) => {
      if (res && (res.theme === "dark" || res.theme === "light")) {
        applyTheme(res.theme);
      }
    });
  }
}

// ---------------- Navigation & Responsive Drawer ----------------
function switchView(viewName) {
  state.activeView = viewName;
  document.querySelectorAll(".nav-item[data-view]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === viewName);
  });
  document.querySelectorAll(".view-section").forEach((sec) => {
    sec.classList.toggle("active", sec.id === `view-${viewName}`);
  });
  const labels = {
    overview: "Overview",
    biometrics: "Biometrics",
    threats: "Drift & Threats",
    crypto: "Crypto / HMAC",
    otp: "Phone OTP",
    logs: "Audit Logs",
    demo: "Interactive Demo"
  };
  const bc = document.getElementById("breadcrumbView");
  if (bc) bc.textContent = labels[viewName] || "Overview";
  closeSidebar();
}

function openSidebar() {
  document.getElementById("sidebar")?.classList.add("open");
  document.getElementById("sidebarOverlay")?.classList.add("open");
}

function closeSidebar() {
  document.getElementById("sidebar")?.classList.remove("open");
  document.getElementById("sidebarOverlay")?.classList.remove("open");
}

// ---------------- Live Data Sync (SSE + Polling + Chrome Storage) ----------------
function applyBackendSnapshot(data) {
  if (!data || typeof data !== "object") return;
  state.metrics = { ...state.metrics, ...data };
  if (data.lastSample) {
    state.lastSample = data.lastSample;
  }
  state.backendConnected = true;
  renderAll();
}

function connectLiveStream() {
  if (sseSource) {
    try { sseSource.close(); } catch (_) {}
    sseSource = null;
  }

  try {
    sseSource = new EventSource(`${BACKEND_URL}/api/v1/stream`);
    sseSource.onopen = () => {
      state.sseConnected = true;
      state.backendConnected = true;
      renderConnectionBadge();
    };
    sseSource.onmessage = (evt) => {
      if (!evt.data) return;
      try {
        const snapshot = JSON.parse(evt.data);
        applyBackendSnapshot(snapshot);
      } catch (_) {}
    };
    sseSource.onerror = () => {
      state.sseConnected = false;
      if (sseSource) {
        sseSource.close();
        sseSource = null;
      }
      setTimeout(connectLiveStream, 4000);
    };
  } catch (_) {
    state.sseConnected = false;
  }
}

function loadFromChromeStorage() {
  if (!hasChromeStorage) return;
  chrome.storage.local.get(
    [
      "trustScore",
      "status",
      "lastSample",
      "backendConnected",
      "driftMagnitude",
      "quarantinedCount",
      "retrainingEvents",
      "modelMetrics",
      "localTimeline",
      "localLogs",
      "cryptoStatus",
      "isLocked",
      "otpFailedAttempts",
      "otpLockoutExhausted",
      "otpAnalytics"
    ],
    (local) => {
      if (local.lastSample) state.lastSample = local.lastSample;
      if (local.otpAnalytics && !state.backendConnected) {
        state.metrics.otpAnalytics = { ...state.metrics.otpAnalytics, ...local.otpAnalytics };
      }
      if (!state.backendConnected) {
        if (local.trustScore !== undefined) state.metrics.trustScore = Number(local.trustScore);
        if (local.isLocked !== undefined) state.metrics.isLocked = Boolean(local.isLocked);
        if (local.status) state.metrics.lastStatus = local.status;
        if (local.driftMagnitude !== undefined) state.metrics.driftMagnitude = Number(local.driftMagnitude);
        if (local.quarantinedCount !== undefined) state.metrics.quarantinedCount = Number(local.quarantinedCount);
        if (local.retrainingEvents !== undefined) state.metrics.retrainingEvents = Number(local.retrainingEvents);
        if (local.modelMetrics) state.metrics.latestMetrics = local.modelMetrics;
        if (local.cryptoStatus) state.metrics.cryptoStatus = local.cryptoStatus;
        if (Array.isArray(local.localTimeline)) state.metrics.timeline = local.localTimeline;
        if (Array.isArray(local.localLogs)) state.metrics.auditLog = local.localLogs;
        renderAll();
      }
    }
  );
}

async function fetchDashboardData() {
  try {
    const res = await fetch(`${BACKEND_URL}/api/v1/dashboard/metrics`);
    if (res.ok) {
      const data = await res.json();
      applyBackendSnapshot(data);
      return;
    }
  } catch (_) {
    state.backendConnected = false;
    state.sseConnected = false;
  }
  loadFromChromeStorage();
  renderAll();
}

// ---------------- Visualizations ----------------
function renderDotMatrixChart() {
  const container = document.getElementById("dotColumns");
  const tooltip = document.getElementById("dotTooltip");
  const wrap = document.getElementById("dotChartWrap");
  if (!container) return;

  const allPoints = Array.isArray(state.metrics.timeline) ? state.metrics.timeline : [];
  const points = allPoints.slice(-state.dotLimit);

  if (points.length === 0) {
    container.style.gridTemplateColumns = "1fr";
    container.innerHTML = `
      <div style="display:flex; flex-direction:column; align-items:center; justify-content:center; height:190px; color:var(--text-muted); font-size:12.5px; text-align:center; gap:6px;">
        <span style="font-size:20px;">∿</span>
        <span>Awaiting live telemetry batches...</span>
        <span style="font-size:11px;">Type or move mouse on any tab (every 3s) or click Simulate Drift.</span>
      </div>`;
    return;
  }

  container.style.gridTemplateColumns = `repeat(${points.length}, minmax(0, 1fr))`;
  container.innerHTML = "";

  const totalRows = 10;
  const colsPerBucket = 3;

  points.forEach((pt) => {
    const score = Math.max(0, Math.min(100, Number(pt.trustScore ?? 0)));
    const filledRows = Math.max(1, Math.round((score / 100) * totalRows));
    const isWarn = score < 75 && score >= 65;
    const isDanger = score < 65;

    const col = document.createElement("div");
    col.className = "dot-col";

    const stack = document.createElement("div");
    stack.className = "dot-stack";

    for (let r = totalRows; r >= 1; r--) {
      for (let c = 0; c < colsPerBucket; c++) {
        const cell = document.createElement("div");
        cell.className = "dot-cell";
        if (r <= filledRows) {
          if (isDanger) {
            cell.classList.add("filled-danger");
          } else if (isWarn) {
            cell.classList.add("filled-warn");
          } else if (r >= filledRows - 1) {
            cell.classList.add("filled-top");
          } else if (r >= Math.ceil(filledRows / 2)) {
            cell.classList.add("filled-mid");
          } else {
            cell.classList.add("filled-low");
          }
        }
        stack.appendChild(cell);
      }
    }

    const label = document.createElement("div");
    label.className = "dot-x-label";
    label.textContent = (pt.timestamp || "").slice(-5) || "live";

    col.appendChild(stack);
    col.appendChild(label);

    col.addEventListener("mouseenter", () => {
      if (!tooltip || !wrap) return;
      const wrapRect = wrap.getBoundingClientRect();
      const colRect = col.getBoundingClientRect();
      const left = colRect.left - wrapRect.left + colRect.width / 2;
      const top = Math.max(8, colRect.top - wrapRect.top + 12);
      tooltip.innerHTML = `<strong>Trust Score: ${score.toFixed(1)}%</strong><br/>${pt.timestamp || "Live"} • ${pt.status || "Verified"}`;
      tooltip.style.left = `${left}px`;
      tooltip.style.top = `${top}px`;
      tooltip.classList.add("visible");
    });

    col.addEventListener("mouseleave", () => {
      tooltip?.classList.remove("visible");
    });

    container.appendChild(col);
  });
}

function renderDonutChart() {
  const svg = document.getElementById("donutSvg");
  const legend = document.getElementById("donutLegend");
  const centerVal = document.getElementById("donutCenterVal");
  const centerSub = document.getElementById("donutCenterSub");
  if (!svg || !legend) return;

  const zm = state.metrics.latestMetrics || {};
  const dwellZ = Number(zm.avgDwellZ || 0);
  const flightZ = Number(zm.avgFlightZ || 0);
  const velZ = Number(zm.avgVelZ || 0);
  const jerkZ = Number(zm.avgJerkZ || 0);
  const sumZ = dwellZ + flightZ + velZ + jerkZ;

  let items;
  if (state.donutMode === "live") {
    if (sumZ > 0) {
      const p1 = Math.round((dwellZ / sumZ) * 100);
      const p2 = Math.round((flightZ / sumZ) * 100);
      const p3 = Math.round((velZ / sumZ) * 100);
      const p4 = Math.max(0, 100 - p1 - p2 - p3);
      items = [
        { label: "Key Dwell", pct: p1, color: "#38bdf8", detail: `${dwellZ.toFixed(2)} Z` },
        { label: "Key Flight", pct: p2, color: "#2563eb", detail: `${flightZ.toFixed(2)} Z` },
        { label: "Mouse Speed", pct: p3, color: "#818cf8", detail: `${velZ.toFixed(2)} Z` },
        { label: "Mouse Jerk", pct: p4, color: "#0f766e", detail: `${jerkZ.toFixed(2)} Z` }
      ];
    } else {
      items = [
        { label: "Key Dwell", pct: 25, color: "#38bdf8", detail: "0.00 Z" },
        { label: "Key Flight", pct: 25, color: "#2563eb", detail: "0.00 Z" },
        { label: "Mouse Speed", pct: 25, color: "#818cf8", detail: "0.00 Z" },
        { label: "Mouse Jerk", pct: 25, color: "#0f766e", detail: "0.00 Z" }
      ];
    }
  } else {
    items = [
      { label: "Key Dwell", pct: 35, color: "#38bdf8", detail: "35%" },
      { label: "Key Flight", pct: 25, color: "#2563eb", detail: "25%" },
      { label: "Mouse Speed", pct: 20, color: "#818cf8", detail: "20%" },
      { label: "Mouse Jerk", pct: 20, color: "#0f766e", detail: "20%" }
    ];
  }

  const cx = 88;
  const cy = 88;
  const r = 64;
  const circumference = 2 * Math.PI * r;
  const gap = 8;

  svg.innerHTML = "";
  let offset = 0;

  items.forEach((item) => {
    const share = Math.max(0, item.pct) / 100;
    const segLen = Math.max(2, share * circumference - gap);
    const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
    circle.setAttribute("cx", String(cx));
    circle.setAttribute("cy", String(cy));
    circle.setAttribute("r", String(r));
    circle.setAttribute("fill", "none");
    circle.setAttribute("stroke", item.color);
    circle.setAttribute("stroke-width", "24");
    circle.setAttribute("stroke-dasharray", `${segLen} ${circumference - segLen}`);
    circle.setAttribute("stroke-dashoffset", String(-offset));
    circle.setAttribute("transform", `rotate(-90 ${cx} ${cy})`);
    circle.style.transition = "stroke-dasharray 0.35s ease";
    svg.appendChild(circle);
    offset += share * circumference;
  });

  if (centerVal && centerSub) {
    if (state.donutMode === "live") {
      centerVal.textContent = `${Number(state.metrics.driftMagnitude || 0).toFixed(2)}`;
      centerSub.textContent = "Composite Z";
    } else {
      centerVal.textContent = `${Number(state.metrics.trustScore || 0).toFixed(1)}%`;
      centerSub.textContent = "Trust Index";
    }
  }

  legend.innerHTML = items
    .map(
      (item) => `
      <div class="legend-row">
        <div class="legend-left">
          <span class="legend-dot" style="background:${item.color}"></span>
          <span>${item.label}</span>
        </div>
        <span class="legend-pct">${item.detail}</span>
      </div>`
    )
    .join("");
}

function renderTickBar(containerId, ratio, colorFn) {
  const el = document.getElementById(containerId);
  if (!el) return;
  const total = 14;
  const filled = Math.round(Math.max(0, Math.min(1, ratio)) * total);
  el.innerHTML = "";
  for (let i = 0; i < total; i++) {
    const tick = document.createElement("div");
    tick.className = "tick";
    if (i < filled) {
      tick.style.background = colorFn(i, total);
    }
    el.appendChild(tick);
  }
}

function renderConnectionBadge() {
  const connDot = document.getElementById("connDot");
  const connText = document.getElementById("connText");
  const statePill = document.getElementById("assistantStatePill");
  if (connDot && connText) {
    connDot.classList.toggle("offline", !state.backendConnected);
    if (state.sseConnected) {
      connText.textContent = "SSE Live • :8000";
    } else if (state.backendConnected) {
      connText.textContent = "API Synced • :8000";
    } else {
      connText.textContent = "Extension Local";
    }
  }
  if (statePill) {
    statePill.textContent = state.sseConnected ? "Real-Time SSE" : state.backendConnected ? "Live Polling" : "Local Sensor";
  }
}

function renderAll() {
  const m = state.metrics;
  const trust = Math.max(0, Math.min(100, Number(m.trustScore ?? 100)));
  const drift = Number(m.driftMagnitude ?? 0);
  const quarantined = Number(m.quarantinedCount ?? 0);
  const verifiedCount = Number(m.verifiedSamplesCount ?? 0);
  const retrain = Number(m.retrainingEvents ?? 0);

  renderConnectionBadge();

  const nodeEl = document.getElementById("sidebarNodeName");
  if (nodeEl) nodeEl.textContent = m.clientId || "ext-node-01";

  // KPIs
  const trustEl = document.getElementById("kpiTrust");
  const trustTrend = document.getElementById("kpiTrustTrend");
  if (trustEl && trustTrend) {
    trustEl.textContent = `${trust.toFixed(1)}%`;
    if (trust >= 75) {
      trustTrend.className = "kpi-trend trend-good";
      trustTrend.textContent = `↗ ${m.lastStatus || "Verified baseline alignment"}`;
    } else if (trust >= 65) {
      trustTrend.className = "kpi-trend trend-warn";
      trustTrend.textContent = `• ${m.lastStatus || "Moderate behavioral drift"}`;
    } else {
      trustTrend.className = "kpi-trend trend-bad";
      trustTrend.textContent = `↘ ${m.lastStatus || "Lockout threshold breached"}`;
    }
  }

  const thresholdEl = document.getElementById("kpiThreshold");
  if (thresholdEl) thresholdEl.textContent = String(m.threshold ?? 65);

  const driftEl = document.getElementById("kpiDrift");
  const driftTrend = document.getElementById("kpiDriftTrend");
  if (driftEl && driftTrend) {
    driftEl.textContent = drift.toFixed(2);
    if (m.totalBatchesProcessed === 0 && drift === 0) {
      driftTrend.className = "kpi-trend trend-info";
      driftTrend.textContent = "• Awaiting live telemetry batch";
    } else if (drift < 1.8) {
      driftTrend.className = "kpi-trend trend-good";
      driftTrend.textContent = "↘ Within normal tolerance";
    } else if (drift < 3.2) {
      driftTrend.className = "kpi-trend trend-warn";
      driftTrend.textContent = "↗ Quarantine candidate";
    } else {
      driftTrend.className = "kpi-trend trend-bad";
      driftTrend.textContent = "⚡ Severe distribution shift";
    }
  }

  document.getElementById("kpiQuarantine").textContent = String(quarantined);
  document.getElementById("kpiQuarantineTrend").textContent =
    quarantined > 0 ? `• ${quarantined} awaiting MFA confirmation` : "• Buffer clean";
  document.getElementById("kpiRetrain").textContent = String(retrain);

  const bellDot = document.getElementById("bellDot");
  if (bellDot) {
    bellDot.classList.toggle("visible", trust < 75 || quarantined > 0);
  }

  const demoTrustBadge = document.getElementById("demoTrustBadge");
  if (demoTrustBadge) {
    demoTrustBadge.textContent = `Trust: ${trust.toFixed(1)}%`;
    demoTrustBadge.className =
      trust >= 75 ? "status-pill pill-success" : trust >= 65 ? "status-pill pill-warning" : "status-pill pill-critical";
  }

  // Segmented Tick Meters
  document.getElementById("meterTrustVal").textContent = `${trust.toFixed(1)}%`;
  const verifiedEl = document.getElementById("meterVerifiedVal");
  if (verifiedEl) verifiedEl.textContent = String(verifiedCount);

  renderTickBar("trustTickBar", trust / 100, (i, total) => {
    if (trust < 65) return "#dc2626";
    const pct = i / total;
    if (pct > 0.7) return "#f59e0b";
    if (pct > 0.35) return "#2563eb";
    return "#38bdf8";
  });
  renderTickBar("verifiedTickBar", Math.min(1, verifiedCount / 200), () => "#16a34a");

  // Biometric Orbs (Baseline + Live latest vector)
  const base = m.baseline || {};
  const s = state.lastSample || {};
  const dwell = base.meanDwellMs || { mean: 115, std: 22 };
  const flight = base.meanFlightMs || { mean: 160, std: 35 };
  const vel = base.meanMouseVelocity || { mean: 420, std: 110 };
  const jerk = base.meanMouseJerk || { mean: 18500, std: 5200 };

  document.getElementById("orbDwell").textContent = `${Math.round(dwell.mean)} ms`;
  document.getElementById("orbDwellStd").textContent = `±${Math.round(dwell.std)} ms`;
  document.getElementById("orbDwellLive").textContent = s.meanDwellMs ? `Live: ${Math.round(s.meanDwellMs)} ms` : "Live: —";

  document.getElementById("orbFlight").textContent = `${Math.round(flight.mean)} ms`;
  document.getElementById("orbFlightStd").textContent = `±${Math.round(flight.std)} ms`;
  document.getElementById("orbFlightLive").textContent = s.meanFlightMs ? `Live: ${Math.round(s.meanFlightMs)} ms` : "Live: —";

  document.getElementById("orbVel").textContent = `${Math.round(vel.mean)} px/s`;
  document.getElementById("orbVelStd").textContent = `±${Math.round(vel.std)} px/s`;
  document.getElementById("orbVelLive").textContent = s.meanMouseVelocity ? `Live: ${Math.round(s.meanMouseVelocity)} px/s` : "Live: —";

  document.getElementById("orbJerk").textContent = `${(jerk.mean / 1000).toFixed(1)}K`;
  document.getElementById("orbJerkStd").textContent = `±${(jerk.std / 1000).toFixed(1)}K px/s³`;
  document.getElementById("orbJerkLive").textContent = s.meanMouseJerk ? `Live: ${(s.meanMouseJerk / 1000).toFixed(1)}K` : "Live: —";

  // Biometrics Table
  const bioBody = document.getElementById("biometricsTableBody");
  if (bioBody) {
    const rows = [
      ["Key Dwell Time", `${dwell.mean} ms`, `±${dwell.std} ms`, s.meanDwellMs ? `${s.meanDwellMs} ms` : "—", "35%"],
      ["Key Flight Time", `${flight.mean} ms`, `±${flight.std} ms`, s.meanFlightMs ? `${s.meanFlightMs} ms` : "—", "25%"],
      ["Mouse Velocity", `${vel.mean} px/s`, `±${vel.std} px/s`, s.meanMouseVelocity ? `${s.meanMouseVelocity} px/s` : "—", "20%"],
      ["Mouse Jerk", `${jerk.mean} px/s³`, `±${jerk.std} px/s³`, s.meanMouseJerk ? `${s.meanMouseJerk} px/s³` : "—", "20%"]
    ];
    bioBody.innerHTML = rows
      .filter((r) => !state.searchQuery || r.join(" ").toLowerCase().includes(state.searchQuery))
      .map((r) => `<tr><td><strong>${r[0]}</strong></td><td>${r[1]}</td><td>${r[2]}</td><td>${r[3]}</td><td>${r[4]}</td></tr>`)
      .join("");
  }

  // Crypto / HMAC Live View
  const cs = m.cryptoStatus || {};
  const cryptoBadge = document.getElementById("cryptoBadge");
  if (cryptoBadge) {
    if (cs.signatureValid === true) {
      cryptoBadge.className = "status-pill pill-success";
      cryptoBadge.textContent = "HMAC-SHA256 Verified";
    } else if (cs.signatureValid === false) {
      cryptoBadge.className = "status-pill pill-critical";
      cryptoBadge.textContent = "Signature Mismatch";
    } else {
      cryptoBadge.className = "status-pill pill-info";
      cryptoBadge.textContent = "Awaiting Signed Batch";
    }
  }
  setText("cryptoNodeId", m.clientId || "ext-node-01");
  setText("cryptoLastSig", cs.lastSignature || "—");
  setText("cryptoSignedCount", String(cs.totalSignedBatches ?? 0));
  setText("cryptoLastAt", cs.lastBatchAt || "—");

  // Audit Logs
  const logList = document.getElementById("auditLogList");
  const logCountPill = document.getElementById("logCountPill");
  const logs = (m.auditLog || []).filter(
    (item) =>
      !state.searchQuery ||
      `${item.type} ${item.details} ${item.severity}`.toLowerCase().includes(state.searchQuery)
  );
  if (logCountPill) logCountPill.textContent = `${logs.length} events`;
  if (logList) {
    if (logs.length === 0) {
      logList.innerHTML = `<div style="text-align:center; padding:28px; color:var(--text-muted); font-size:13px;">No audit events recorded yet. Interact on any webpage or trigger a drift test.</div>`;
    } else {
      logList.innerHTML = logs
        .map((log) => {
          const sev = (log.severity || "INFO").toLowerCase();
          const pillCls =
            sev === "critical" ? "pill-critical" : sev === "warning" ? "pill-warning" : sev === "success" ? "pill-success" : "pill-info";
          return `
            <div class="log-row">
              <div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap;">
                <span class="status-pill ${pillCls}">${log.type}</span>
                <span>${log.details}</span>
              </div>
              <div style="color:var(--text-muted); font-size:11.5px;">${log.timestamp} • Trust: ${log.trustScore}%</div>
            </div>`;
        })
        .join("");
    }
  }

function formatCountdown(seconds) {
  const s = Math.max(0, Math.floor(Number(seconds || 0)));
  const m = String(Math.floor(s / 60)).padStart(2, "0");
  const rem = String(s % 60).padStart(2, "0");
  return `${m}:${rem}`;
}

function renderOtpSection() {
  const otp = state.metrics.otpService || {};
  const intervalMin = Number(otp.intervalMinutes || 30);
  setText("sidebarOtpIntervalBadge", `${intervalMin}m`);
  setText("ovOtpPhone", otp.phoneNumber || "Not configured");
  setText("ovOtpProvider", (otp.provider?.mode || "simulator").toUpperCase());

  let secondsLeft = Number(otp.secondsUntilNextOtp || 0);
  if (otp.nextTriggerAt) {
    secondsLeft = Math.max(0, Math.round((Number(otp.nextTriggerAt) - Date.now()) / 1000));
  }
  setText("ovOtpCountdown", otp.connected ? formatCountdown(secondsLeft) : "Offline");

  const ovSelect = document.getElementById("ovOtpIntervalSelect");
  if (ovSelect && document.activeElement !== ovSelect) {
    ovSelect.value = String(intervalMin);
  }
  const adminSelect = document.getElementById("adminIntervalSelect");
  if (adminSelect && document.activeElement !== adminSelect) {
    adminSelect.value = String(intervalMin);
  }
  const adminPhone = document.getElementById("adminPhoneInput");
  if (adminPhone && document.activeElement !== adminPhone && otp.phoneNumber) {
    adminPhone.value = otp.phoneNumber;
  }

  const badge = document.getElementById("ovOtpStatusBadge");
  const viewPill = document.getElementById("otpViewStatusPill");
  const updatePill = (el) => {
    if (!el) return;
    if (!otp.connected) {
      el.className = "status-pill pill-critical";
      el.textContent = "OTP Service Offline";
    } else if (otp.pendingChallenge?.active) {
      el.className = "status-pill pill-warning";
      el.textContent = "Awaiting Phone OTP";
    } else if (!otp.phoneNumber) {
      el.className = "status-pill pill-warning";
      el.textContent = "Set Mobile Number";
    } else {
      el.className = "status-pill pill-success";
      el.textContent = `Scheduled (${intervalMin}m)`;
    }
  };
  updatePill(badge);
  updatePill(viewPill);

  const mfaDesc = document.getElementById("mfaModalDesc");
  if (mfaDesc) {
    const target = otp.phoneNumber ? `<strong>${otp.phoneNumber}</strong>` : "your registered mobile phone";
    mfaDesc.innerHTML = `Enter the 6-digit <strong>otplib</strong> OTP sent to ${target} to confirm identity and retrain the baseline.`;
  }

  const histList = document.getElementById("otpHistoryList");
  const histPill = document.getElementById("otpHistoryCountPill");
  const items = Array.isArray(otp.history) ? otp.history : [];
  if (histPill) histPill.textContent = `${items.length} dispatches`;
  if (histList) {
    if (items.length === 0) {
      histList.innerHTML = `<div style="text-align:center; padding:24px; color:var(--text-muted); font-size:13px;">No mobile OTP dispatches yet. Save a phone number and click Send OTP.</div>`;
    } else {
      histList.innerHTML = items
        .map((it) => {
          const st = String(it.status || "INFO");
          const cls = st.includes("FAILED")
            ? "pill-critical"
            : st === "VERIFIED"
            ? "pill-success"
            : "pill-info";
          const codeTag = it.simulatedOtp ? ` • OTP: <strong>${it.simulatedOtp}</strong>` : "";
          return `
            <div class="log-row">
              <div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap;">
                <span class="status-pill ${cls}">${st}</span>
                <span><strong>${it.phoneNumber || "—"}</strong> via ${(it.provider || "simulator").toUpperCase()} (${it.source || "manual"})${codeTag}</span>
              </div>
              <div style="color:var(--text-muted); font-size:11.5px;">${it.timestamp || ""}</div>
            </div>`;
        })
        .join("");
    }
  }
}

function renderOtpAnalyticsSection() {
  const oa = state.metrics.otpAnalytics || {};
  const failed = Number(oa.currentStreakFailures || 0);
  const maxAtt = Number(oa.maxAttempts || 5);
  const winClose = Number(oa.windowCloseThreshold || 3);
  const remaining = Math.max(0, maxAtt - failed);
  const totalOk = Number(oa.successfulVerifications || 0);
  const totalFail = Number(oa.failedAttempts || 0);
  const winCloses = Number(oa.windowClosesTriggered || 0);
  const locked = Boolean(oa.isLocked || state.metrics.isLocked || state.metrics.trustScore < 65);
  const exhausted = Boolean(oa.lockoutExhausted || failed >= maxAtt);

  setText("oaRemainingVal", `${remaining} / ${maxAtt}`);
  setText("oaSuccessFailVal", `${totalOk} ✓ / ${totalFail} ✕`);
  setText("oaWindowCloseVal", String(winCloses));
  setText("oaTrustPenaltyVal", `-${Number(oa.trustPenaltyPerFailure || 10)}% / fail`);

  const lockPill = document.getElementById("otpAnalyticsLockPill");
  if (lockPill) {
    if (exhausted) {
      lockPill.className = "status-pill pill-critical";
      lockPill.textContent = `Lockout Exhausted (${failed}/${maxAtt})`;
    } else if (locked) {
      lockPill.className = "status-pill pill-warning";
      lockPill.textContent = `Locked • ${failed}/${maxAtt} Failed`;
    } else {
      lockPill.className = "status-pill pill-success";
      lockPill.textContent = "Session Unlocked";
    }
  }

  const track = document.getElementById("oaAttemptTrack");
  if (track) {
    let html = "";
    for (let i = 1; i <= maxAtt; i++) {
      const used = i <= failed;
      const isCloseStep = i === winClose;
      const isMaxStep = i === maxAtt;
      const bg = used
        ? "rgba(220, 38, 38, 0.16)"
        : isCloseStep
        ? "rgba(245, 158, 11, 0.12)"
        : "var(--surface-muted)";
      const border = used ? "#dc2626" : isCloseStep ? "#f59e0b" : "var(--border-color)";
      const color = used ? "#dc2626" : isCloseStep ? "#d97706" : "var(--text-secondary)";
      const label = isCloseStep ? "Win Close" : isMaxStep ? "Lockout" : `Try ${i}`;
      html += `
        <div style="padding:7px 6px; border-radius:8px; text-align:center; background:${bg}; border:1px solid ${border}; color:${color}; font-size:11px; font-weight:700;">
          #${i} • ${label}${used ? " ✕" : ""}
        </div>`;
    }
    track.innerHTML = html;
  }

  const listEl = document.getElementById("oaAttemptList");
  const attempts = Array.isArray(oa.recentAttempts) ? oa.recentAttempts : [];
  if (listEl) {
    if (attempts.length === 0) {
      listEl.innerHTML = `<div style="text-align:center; padding:18px; color:var(--text-muted); font-size:12.5px;">No OTP verification attempts recorded yet. Wrong OTPs deduct 10% Trust Score live.</div>`;
    } else {
      listEl.innerHTML = attempts
        .map((a) => {
          const st = String(a.status || "INFO");
          const cls = st === "VERIFIED" ? "pill-success" : "pill-critical";
          const deltaStr = Number(a.trustDelta) < 0 ? `${a.trustDelta}% Trust` : "Trust → 100%";
          return `
            <div class="log-row">
              <div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap;">
                <span class="status-pill ${cls}">${st}</span>
                <span>Attempt <strong>${a.attemptNumber ?? 0}/${a.maxAttempts ?? 5}</strong> via ${a.source || "extension"} • <strong>${deltaStr}</strong> (Score: ${a.trustScore}%)</span>
              </div>
              <div style="color:var(--text-muted); font-size:11.5px;">${a.timestamp || ""}</div>
            </div>`;
        })
        .join("");
    }
  }
}

  renderOtpAnalyticsSection();
  renderOtpSection();
  renderDotMatrixChart();
  renderDonutChart();
}

// ---------------- Actions ----------------
async function simulateDriftAttack() {
  try {
    await fetch(`${BACKEND_URL}/api/v1/simulate-attack`, { method: "POST" });
  } catch (_) {}

  if (hasChromeRuntime) {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      chrome.runtime.sendMessage({ type: "SIMULATE_DRIFT", tabId: tabs?.[0]?.id || null });
    });
  }
  appendAssistantMessage("bot", "Adversarial drift vector injected. Trust score dropped below 65% threshold and Step-Up MFA enforcement triggered.");
  setTimeout(fetchDashboardData, 150);
}

async function resetBaselineSession() {
  try {
    await fetch(`${BACKEND_URL}/api/v1/reset-baseline`, { method: "POST" });
  } catch (_) {}

  if (hasChromeRuntime) {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      chrome.runtime.sendMessage({ type: "RESET_BASELINE", tabId: tabs?.[0]?.id || null });
    });
  }
  appendAssistantMessage("bot", "Session baseline reset and active lock overlays released.");
  setTimeout(fetchDashboardData, 150);
}

async function triggerPhoneOtpNow(feedbackId = null) {
  const setFb = (text, ok) => {
    const el = feedbackId ? document.getElementById(feedbackId) : null;
    if (el) {
      el.style.color = ok ? "var(--accent-green)" : "var(--accent-red)";
      el.textContent = text;
    }
  };

  try {
    let res = await fetch(`${BACKEND_URL}/api/v1/otp/trigger`, { method: "POST" });
    if (!res.ok && res.status === 404) {
      res = await fetch(`${OTP_SERVICE_URL}/api/otp/send`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ source: "admin" })
      });
    }
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      const msg = `OTP sent to ${data.phoneNumber} via ${data.provider}. Check your phone / OTP portal.`;
      setFb(msg, true);
      appendAssistantMessage("bot", msg);
      fetchDashboardData();
      return data;
    }
    setFb(data.detail || data.error || "Failed to send OTP", false);
  } catch (_) {
    setFb("OTP SMS service unreachable (:4000)", false);
  }
  return null;
}

async function updateOtpInterval(minutes) {
  const fb = document.getElementById("adminOtpFeedback");
  try {
    const res = await fetch(`${BACKEND_URL}/api/v1/otp/interval`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ intervalMinutes: Number(minutes) })
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      if (fb) {
        fb.style.color = "var(--accent-green)";
        fb.textContent = `Auto-OTP interval updated to every ${minutes} minutes.`;
      }
      appendAssistantMessage("bot", `Automated phone OTP schedule updated to every ${minutes} minutes.`);
      fetchDashboardData();
    } else if (fb) {
      fb.style.color = "var(--accent-red)";
      fb.textContent = data.detail || data.error || "Invalid interval";
    }
  } catch (_) {
    if (fb) {
      fb.style.color = "var(--accent-red)";
      fb.textContent = "Could not reach backend to update interval.";
    }
  }
}

async function updateOtpPhone(phoneNumber) {
  const fb = document.getElementById("adminOtpFeedback");
  try {
    const res = await fetch(`${BACKEND_URL}/api/v1/otp/phone`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phoneNumber })
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      if (fb) {
        fb.style.color = "var(--accent-green)";
        fb.textContent = `Saved dynamic mobile number: ${data.phoneNumber}`;
      }
      appendAssistantMessage("bot", `Mobile OTP destination updated to ${data.phoneNumber}.`);
      fetchDashboardData();
    } else if (fb) {
      fb.style.color = "var(--accent-red)";
      fb.textContent = data.detail || data.error || "Invalid phone number";
    }
  } catch (_) {
    if (fb) {
      fb.style.color = "var(--accent-red)";
      fb.textContent = "Could not reach backend to update phone.";
    }
  }
}

async function submitStepUpMfa(code) {
  const feedback = document.getElementById("mfaModalFeedback");
  let verified = false;
  let message = "Verification failed.";

  try {
    const res = await fetch(`${BACKEND_URL}/api/v1/verify-step-up`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        clientId: state.metrics.clientId || "ext-node-01",
        totpCode: code,
        source: "admin-modal"
      })
    });
    const data = await res.json().catch(() => ({}));
    if (typeof data.trustScore === "number") {
      state.metrics.trustScore = data.trustScore;
    }
    if (data.otpAnalytics) {
      state.metrics.otpAnalytics = data.otpAnalytics;
    }
    if (res.ok && data.verified) {
      verified = true;
      message = data.message || "Phone OTP confirmed. Baseline retrained.";
    } else {
      message = data.detail || "Invalid or expired phone OTP.";
    }
    renderAll();
  } catch (_) {
    try {
      const otpRes = await fetch(`${OTP_SERVICE_URL}/api/otp/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ otp: code })
      });
      const otpData = await otpRes.json().catch(() => ({}));
      if (otpRes.ok && otpData.verified) {
        verified = true;
        message = "Phone OTP verified via otplib service.";
      } else {
        message = otpData.error || message;
      }
    } catch (__) {}
  }

  if (hasChromeRuntime && verified) {
    chrome.runtime.sendMessage({ type: "RESET_BASELINE" });
  }

  if (feedback) {
    feedback.style.display = "block";
    feedback.style.color = verified ? "var(--accent-green)" : "var(--accent-red)";
    feedback.textContent = message;
  }

  if (verified) {
    appendAssistantMessage("bot", `Phone OTP verified. Quarantined samples merged into adaptive EMA baseline.`);
    setTimeout(() => {
      closeMfaModal();
      fetchDashboardData();
    }, 550);
  }
}

function openMfaModal() {
  const modal = document.getElementById("mfaModal");
  const feedback = document.getElementById("mfaModalFeedback");
  const input = document.getElementById("mfaCodeInput");
  if (feedback) feedback.style.display = "none";
  if (input) input.value = "";
  modal?.classList.add("open");
  input?.focus();
}

function closeMfaModal() {
  document.getElementById("mfaModal")?.classList.remove("open");
}

// ---------------- Security AI Assistant ----------------
function appendAssistantMessage(role, text) {
  const box = document.getElementById("assistantMessages");
  if (!box) return;
  const div = document.createElement("div");
  div.className = `msg-bubble ${role === "user" ? "msg-user" : "msg-bot"}`;
  div.textContent = text;
  box.appendChild(div);
  box.scrollTop = box.scrollHeight;
}

function handleAssistantPrompt(promptText) {
  const clean = promptText.trim();
  if (!clean) return;
  appendAssistantMessage("user", clean);

  const q = clean.toLowerCase();
  const m = state.metrics;
  if (q.includes("simulate") || q.includes("attack") || q.includes("test")) {
    simulateDriftAttack();
    return;
  }
  if (q.includes("mfa") || q.includes("123456") || q.includes("verify")) {
    openMfaModal();
    appendAssistantMessage("bot", "Opened the Step-Up MFA Oracle modal. Enter demo code 123456 to retrain the baseline.");
    return;
  }
  if (q.includes("z-score") || q.includes("threshold") || q.includes("explain")) {
    appendAssistantMessage(
      "bot",
      "Z < 1.8 aligns with baseline (trust recovers). 1.8 ≤ Z < 3.2 quarantines samples for Step-Up MFA. Z ≥ 3.2 or Trust < 65% freezes the page."
    );
    return;
  }
  const s = state.lastSample || {};
  const liveVec = s.meanDwellMs || s.meanMouseVelocity
    ? ` Latest vector: Dwell ${s.meanDwellMs ?? "—"} ms, Velocity ${s.meanMouseVelocity ?? "—"} px/s.`
    : "";
  appendAssistantMessage(
    "bot",
    `Trust is ${Number(m.trustScore).toFixed(1)}% (threshold ${m.threshold}%), Drift Z is ${Number(m.driftMagnitude).toFixed(2)}, ${m.quarantinedCount} quarantined, ${m.verifiedSamplesCount} verified samples.${liveVec}`
  );
}

// ---------------- Event Bindings ----------------
document.addEventListener("DOMContentLoaded", () => {
  initTheme();

  const docsLink = document.getElementById("fastApiDocsLink");
  if (docsLink) docsLink.href = `${BACKEND_URL}/docs`;
  const smsLink = document.getElementById("smsGatewayLink");
  if (smsLink) smsLink.href = OTP_SERVICE_URL;

  const cfgBackendInput = document.getElementById("cfgBackendUrlInput");
  const cfgOtpInput = document.getElementById("cfgOtpUrlInput");
  const cfgKeyInput = document.getElementById("cfgOtpAdminKeyInput");
  if (cfgBackendInput) cfgBackendInput.value = BACKEND_URL;
  if (cfgOtpInput) cfgOtpInput.value = OTP_SERVICE_URL;

  if (hasChromeStorage) {
    chrome.storage.local.get(["backendUrl", "otpServiceUrl", "otpAdminKey"], (res) => {
      if (res.backendUrl) {
        BACKEND_URL = res.backendUrl.replace(/\/+$/, "");
        if (cfgBackendInput) cfgBackendInput.value = BACKEND_URL;
        if (docsLink) docsLink.href = `${BACKEND_URL}/docs`;
      }
      if (res.otpServiceUrl) {
        OTP_SERVICE_URL = res.otpServiceUrl.replace(/\/+$/, "");
        if (cfgOtpInput) cfgOtpInput.value = OTP_SERVICE_URL;
        if (smsLink) smsLink.href = OTP_SERVICE_URL;
      }
      if (res.otpAdminKey && cfgKeyInput) {
        cfgKeyInput.value = res.otpAdminKey;
      }
    });
  }

  document.getElementById("saveEndpointsBtn")?.addEventListener("click", () => {
    const nextBackend = (cfgBackendInput?.value.trim() || DEFAULT_BACKEND_URL).replace(/\/+$/, "");
    const nextOtp = (cfgOtpInput?.value.trim() || OTP_SERVICE_URL).replace(/\/+$/, "");
    const nextKey = cfgKeyInput?.value.trim() || "";
    BACKEND_URL = nextBackend;
    OTP_SERVICE_URL = nextOtp;
    try {
      localStorage.setItem("zrift_backend_url", nextBackend);
      localStorage.setItem("zrift_otp_url", nextOtp);
    } catch (_) {}
    if (docsLink) docsLink.href = `${BACKEND_URL}/docs`;
    if (smsLink) smsLink.href = OTP_SERVICE_URL;
    if (hasChromeRuntime) {
      chrome.runtime.sendMessage({
        type: "UPDATE_ENDPOINTS",
        backendUrl: nextBackend,
        otpServiceUrl: nextOtp,
        otpAdminKey: nextKey
      });
    }
    const fb = document.getElementById("endpointsFeedback");
    if (fb) {
      fb.style.color = "var(--accent-green)";
      fb.textContent = "Saved endpoints and synced with extension background worker.";
    }
    connectLiveStream();
    fetchDashboardData();
  });

  document.getElementById("themeToggleBtn")?.addEventListener("click", () => {
    applyTheme(state.theme === "dark" ? "light" : "dark");
  });

  document.querySelectorAll(".nav-item[data-view]").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  document.getElementById("mobileMenuBtn")?.addEventListener("click", openSidebar);
  document.getElementById("sidebarCloseBtn")?.addEventListener("click", closeSidebar);
  document.getElementById("sidebarOverlay")?.addEventListener("click", closeSidebar);
  document.getElementById("alertBellBtn")?.addEventListener("click", () => switchView("logs"));

  document.getElementById("sidebarAttackBtn")?.addEventListener("click", simulateDriftAttack);
  document.getElementById("threatSimBtn")?.addEventListener("click", simulateDriftAttack);
  document.getElementById("resetBaselineBtn")?.addEventListener("click", resetBaselineSession);
  document.getElementById("bioResetBtn")?.addEventListener("click", resetBaselineSession);
  document.getElementById("threatResetBtn")?.addEventListener("click", resetBaselineSession);
  document.getElementById("threatMfaBtn")?.addEventListener("click", openMfaModal);

  document.getElementById("openMfaModalBtn")?.addEventListener("click", openMfaModal);
  document.getElementById("closeMfaModalBtn")?.addEventListener("click", closeMfaModal);
  document.getElementById("cancelMfaBtn")?.addEventListener("click", closeMfaModal);
  document.getElementById("submitMfaBtn")?.addEventListener("click", () => {
    const code = document.getElementById("mfaCodeInput")?.value.trim() || "";
    submitStepUpMfa(code);
  });
  document.getElementById("modalSendOtpBtn")?.addEventListener("click", async () => {
    const res = await triggerPhoneOtpNow();
    const fb = document.getElementById("mfaModalFeedback");
    if (fb && res) {
      fb.style.display = "block";
      fb.style.color = "var(--accent-green)";
      fb.textContent = `Fresh OTP sent to ${res.phoneNumber}. Check your phone / OTP portal.`;
    }
  });

  document.getElementById("ovApplyIntervalBtn")?.addEventListener("click", () => {
    const mins = document.getElementById("ovOtpIntervalSelect")?.value;
    if (mins) updateOtpInterval(mins);
  });
  document.getElementById("adminSaveIntervalBtn")?.addEventListener("click", () => {
    const mins = document.getElementById("adminIntervalSelect")?.value;
    if (mins) updateOtpInterval(mins);
  });
  document.getElementById("adminSavePhoneBtn")?.addEventListener("click", () => {
    const phone = document.getElementById("adminPhoneInput")?.value.trim() || "";
    updateOtpPhone(phone);
  });
  document.getElementById("ovTriggerOtpBtn")?.addEventListener("click", () => {
    triggerPhoneOtpNow();
  });
  document.getElementById("adminTriggerOtpBtn")?.addEventListener("click", () => {
    triggerPhoneOtpNow("adminOtpFeedback");
  });

  // Live 1-second countdown ticker for automated phone OTP schedule
  setInterval(() => {
    const otp = state.metrics.otpService;
    if (otp && otp.connected && otp.nextTriggerAt) {
      const rem = Math.max(0, Math.round((Number(otp.nextTriggerAt) - Date.now()) / 1000));
      setText("ovOtpCountdown", formatCountdown(rem));
    }
  }, 1000);

  document.querySelectorAll("#dotRangePills .range-pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      document.querySelectorAll("#dotRangePills .range-pill").forEach((p) => p.classList.remove("active"));
      pill.classList.add("active");
      state.dotLimit = Number(pill.dataset.range) || 10;
      renderDotMatrixChart();
    });
  });

  document.querySelectorAll(".range-pill[data-donut]").forEach((pill) => {
    pill.addEventListener("click", () => {
      document.querySelectorAll(".range-pill[data-donut]").forEach((p) => p.classList.remove("active"));
      pill.classList.add("active");
      state.donutMode = pill.dataset.donut || "live";
      renderDonutChart();
    });
  });

  const searchInput = document.getElementById("globalSearch");
  searchInput?.addEventListener("input", (e) => {
    state.searchQuery = e.target.value.trim().toLowerCase();
    renderAll();
  });
  document.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      searchInput?.focus();
    }
  });

  const assistantInput = document.getElementById("assistantInput");
  document.getElementById("assistantSendBtn")?.addEventListener("click", () => {
    if (!assistantInput) return;
    handleAssistantPrompt(assistantInput.value);
    assistantInput.value = "";
  });
  assistantInput?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      handleAssistantPrompt(assistantInput.value);
      assistantInput.value = "";
    }
  });
  document.querySelectorAll(".prompt-chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      handleAssistantPrompt(chip.dataset.prompt || chip.textContent);
    });
  });

  if (hasChromeStorage && chrome.storage.onChanged) {
    chrome.storage.onChanged.addListener(() => {
      if (!state.sseConnected) {
        loadFromChromeStorage();
      }
    });
  }

  // Interactive Demo View (in-page, same tab, live local feedback)
  document.getElementById("demoBackToOverviewBtn")?.addEventListener("click", () => {
    switchView("overview");
  });

  const demoTextarea = document.getElementById("demoTextarea");
  if (demoTextarea) {
    let keyCount = 0;
    let lastUp = null;
    const keyStarts = new Map();
    demoTextarea.addEventListener("keydown", (e) => {
      if (e.repeat) return;
      const now = performance.now();
      keyStarts.set(e.code || "k", now);
      if (lastUp !== null) {
        const flight = Math.round(now - lastUp);
        if (flight > 5 && flight < 2500) {
          setText("demoLastFlight", `${flight} ms`);
        }
      }
    });
    demoTextarea.addEventListener("keyup", (e) => {
      const now = performance.now();
      const key = e.code || "k";
      if (keyStarts.has(key)) {
        const dwell = Math.round(now - keyStarts.get(key));
        keyStarts.delete(key);
        if (dwell > 5 && dwell < 2000) {
          keyCount++;
          setText("demoKeyCount", String(keyCount));
          setText("demoLastDwell", `${dwell} ms`);
          const pill = document.getElementById("demoKeyStatus");
          if (pill) pill.textContent = "Streaming keystroke timings";
        }
      }
      lastUp = now;
    });
  }

  const demoMouseZone = document.getElementById("demoMouseZone");
  if (demoMouseZone) {
    let moveCount = 0;
    let lastPt = null;
    demoMouseZone.addEventListener("mousemove", (e) => {
      moveCount++;
      const now = performance.now();
      let speedText = "";
      if (lastPt) {
        const dt = (now - lastPt.t) / 1000;
        if (dt >= 0.03) {
          const speed = Math.round(Math.hypot(e.clientX - lastPt.x, e.clientY - lastPt.y) / dt);
          setText("demoMouseSpeedPill", `${Math.min(2500, speed)} px/s`);
          speedText = ` | Speed: <strong>${Math.min(2500, speed)} px/s</strong>`;
          lastPt = { x: e.clientX, y: e.clientY, t: now };
        }
      } else {
        lastPt = { x: e.clientX, y: e.clientY, t: now };
      }
      const info = document.getElementById("demoMouseInfo");
      if (info) {
        info.innerHTML = `Coordinates: X: <strong>${e.clientX}</strong>, Y: <strong>${e.clientY}</strong> | Live Samples Streamed: <strong>${moveCount}</strong>${speedText}`;
      }
    });
  }

  const requestedView = new URLSearchParams(window.location.search).get("view");
  if (requestedView && document.getElementById(`view-${requestedView}`)) {
    switchView(requestedView);
  }

  fetchDashboardData();
  connectLiveStream();
  // Safety fallback refresh only if SSE is disconnected
  setInterval(() => {
    if (!state.sseConnected) {
      fetchDashboardData();
    }
  }, 3000);
});
