// ==============================================================================
// Zrift Zero-Trust Extension Popup Controller (Live Reactive Sync)
// ==============================================================================

let currentTheme = "light";

function applyPopupTheme(theme) {
  currentTheme = theme === "dark" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", currentTheme);
  const btn = document.getElementById("popupThemeBtn");
  if (btn) btn.textContent = currentTheme === "dark" ? "☀️" : "🌙";
  chrome.storage.local.set({ theme: currentTheme });
}

function renderTickBar(score) {
  const el = document.getElementById("trustTickBar");
  if (!el) return;
  const total = 10;
  const filled = Math.round((Math.max(0, Math.min(100, score)) / 100) * total);
  el.innerHTML = "";
  for (let i = 0; i < total; i++) {
    const tick = document.createElement("div");
    tick.className = "tick";
    if (i < filled) {
      if (score < 65) tick.style.background = "#ef4444";
      else if (i >= 7) tick.style.background = "#f59e0b";
      else if (i >= 4) tick.style.background = "#2563eb";
      else tick.style.background = "#38bdf8";
    }
    el.appendChild(tick);
  }
}

function renderMiniDots(timeline) {
  const wrap = document.getElementById("miniDots");
  if (!wrap) return;
  const points = Array.isArray(timeline) ? timeline.slice(-8).map((p) => Number(p.trustScore ?? 0)) : [];

  wrap.innerHTML = "";
  const rows = 5;
  const totalCols = 8;

  for (let idx = 0; idx < totalCols; idx++) {
    const col = document.createElement("div");
    col.className = "mini-col";
    const val = idx < points.length ? points[idx] : null;
    const filled = val !== null ? Math.max(1, Math.round((Math.max(0, Math.min(100, val)) / 100) * rows)) : 0;

    for (let r = rows; r >= 1; r--) {
      const cell = document.createElement("div");
      cell.className = "mini-cell";
      if (val !== null && r <= filled) {
        if (val < 65) cell.classList.add("danger");
        else if (val < 75) cell.classList.add("warn");
        else if (r === filled) cell.classList.add("top");
        else if (r >= 3) cell.classList.add("mid");
        else cell.classList.add("low");
      }
      col.appendChild(cell);
    }
    wrap.appendChild(col);
  }
}

function renderDashboard() {
  chrome.storage.local.get(
    [
      "trustScore",
      "status",
      "lastSample",
      "backendConnected",
      "localTimeline",
      "theme",
      "isLocked",
      "otpFailedAttempts",
      "otpMaxAttempts",
      "otpLockoutExhausted"
    ],
    (data) => {
      if (data.theme && data.theme !== currentTheme) {
        currentTheme = data.theme;
        document.documentElement.setAttribute("data-theme", currentTheme);
        const btn = document.getElementById("popupThemeBtn");
        if (btn) btn.textContent = currentTheme === "dark" ? "☀️" : "🌙";
      }

      const scoreEl = document.getElementById("trustScore");
      const statusEl = document.getElementById("statusText");
      const badgeEl = document.getElementById("backendBadge");

      const score = data.trustScore !== undefined ? Number(data.trustScore) : 100;
      scoreEl.textContent = `${score.toFixed(1)}%`;

      if (score >= 75) {
        scoreEl.style.color = "var(--accent-green)";
      } else if (score >= 65) {
        scoreEl.style.color = "var(--accent-amber)";
      } else {
        scoreEl.style.color = "var(--accent-red)";
      }

      const failed = Number(data.otpFailedAttempts || 0);
      const maxAtt = Number(data.otpMaxAttempts || 5);
      if (data.otpLockoutExhausted) {
        statusEl.textContent = `Locked Out (${failed}/${maxAtt} wrong OTPs — Reset Required)`;
      } else if (data.isLocked) {
        statusEl.textContent = `${data.status || "OTP Lock Active"} • Attempts: ${failed}/${maxAtt}`;
      } else {
        statusEl.textContent = data.status || "Awaiting live telemetry";
      }

      if (data.backendConnected) {
        badgeEl.textContent = "API Live";
        badgeEl.className = "conn-pill online";
      } else {
        badgeEl.textContent = "Local Sensor";
        badgeEl.className = "conn-pill offline";
      }

      if (data.lastSample) {
        const s = data.lastSample;
        document.getElementById("dwell").textContent = s.meanDwellMs ? `${s.meanDwellMs} ms` : "-- ms";
        document.getElementById("flight").textContent = s.meanFlightMs ? `${s.meanFlightMs} ms` : "-- ms";
        document.getElementById("velocity").textContent = s.meanMouseVelocity ? `${s.meanMouseVelocity} px/s` : "-- px/s";
        document.getElementById("jerk").textContent = s.meanMouseJerk ? `${s.meanMouseJerk}` : "--";
      }

      renderTickBar(score);
      renderMiniDots(data.localTimeline);
    }
  );
}

document.getElementById("popupThemeBtn").addEventListener("click", () => {
  applyPopupTheme(currentTheme === "dark" ? "light" : "dark");
});

document.getElementById("openDashboardBtn").addEventListener("click", () => {
  chrome.tabs.create({ url: chrome.runtime.getURL("dashboard.html") });
});

document.getElementById("simulateDriftBtn").addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  chrome.runtime.sendMessage(
    { type: "SIMULATE_DRIFT", tabId: tab ? tab.id : null },
    () => {
      renderDashboard();
      setTimeout(() => window.close(), 250);
    }
  );
});

document.getElementById("resetBaselineBtn").addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  chrome.runtime.sendMessage(
    { type: "RESET_BASELINE", tabId: tab ? tab.id : null },
    () => {
      renderDashboard();
    }
  );
});

if (chrome.storage && chrome.storage.onChanged) {
  chrome.storage.onChanged.addListener(() => renderDashboard());
}

// Force immediate sync from backend on popup open
chrome.runtime.sendMessage({ type: "SYNC_NOW" }, () => {
  renderDashboard();
});

renderDashboard();
setInterval(() => {
  chrome.runtime.sendMessage({ type: "SYNC_NOW" }, () => {
    renderDashboard();
  });
}, 2000);
