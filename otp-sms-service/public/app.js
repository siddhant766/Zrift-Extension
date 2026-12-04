const state = {
  theme: localStorage.getItem("otp_service_theme") || "light",
  adminKey: sessionStorage.getItem("otp_admin_key") || ""
};

async function apiFetch(url, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (state.adminKey) {
    headers["X-Admin-Key"] = state.adminKey;
  }
  const res = await fetch(url, { ...options, headers });
  if (res.status === 401 && url !== "/api/otp/verify") {
    const entered = window.prompt("Enter Admin API Key for this OTP SMS service:");
    if (entered !== null && entered.trim()) {
      state.adminKey = entered.trim();
      sessionStorage.setItem("otp_admin_key", state.adminKey);
      headers["X-Admin-Key"] = state.adminKey;
      return fetch(url, { ...options, headers });
    }
  }
  return res;
}

function applyTheme(theme) {
  state.theme = theme === "dark" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", state.theme);
  localStorage.setItem("otp_service_theme", state.theme);
  document.getElementById("themeBtn").textContent = state.theme === "dark" ? "☀️ Light" : "🌙 Dark";
}

function toggleProviderFields() {
  const mode = document.getElementById("providerMode").value;
  document.getElementById("twilioFields").classList.toggle("hidden", mode !== "twilio");
  document.getElementById("webhookFields").classList.toggle("hidden", mode !== "webhook");
}

function showMsg(id, text, isOk) {
  const el = document.getElementById(id);
  el.textContent = text;
  el.className = `msg ${isOk ? "ok" : "err"}`;
}

function formatMmSs(totalSec) {
  const s = Math.max(0, Math.floor(totalSec || 0));
  const m = String(Math.floor(s / 60)).padStart(2, "0");
  const rem = String(s % 60).padStart(2, "0");
  return `${m}:${rem}`;
}

async function loadConfig() {
  const res = await apiFetch("/api/config");
  if (!res.ok) return;
  const data = await res.json();

  const nextCountdown = formatMmSs(data.secondsUntilNextOtp);
  document.getElementById("ttlPill").textContent = data.pendingChallenge?.active
    ? `OTP Active: ${formatMmSs(data.timeRemaining)} | Next: ${nextCountdown}`
    : `Next Auto-OTP: ${nextCountdown} (${data.intervalMinutes}m)`;

  const phoneInput = document.getElementById("phoneInput");
  if (document.activeElement !== phoneInput && data.phoneNumber) {
    phoneInput.value = data.phoneNumber;
  }

  const intervalSelect = document.getElementById("intervalSelect");
  if (document.activeElement !== intervalSelect && data.intervalMinutes) {
    intervalSelect.value = String(data.intervalMinutes);
  }

  document.getElementById("providerMode").value = data.provider.mode;
  document.getElementById("twilioSid").value = data.provider.twilioAccountSid || "";
  document.getElementById("twilioFrom").value = data.provider.twilioFromNumber || "";
  document.getElementById("webhookUrl").value = data.provider.webhookUrl || "";
  toggleProviderFields();

  const inbox = document.getElementById("inboxList");
  if (!data.history || data.history.length === 0) {
    inbox.innerHTML = `<div style="color:var(--muted); font-size:13px;">No OTP messages sent yet.</div>`;
  } else {
    inbox.innerHTML = data.history
      .map((item) => {
        const codeTag = item.simulatedOtp
          ? `<strong style="font-family:monospace; font-size:14px;">OTP: ${item.simulatedOtp}</strong>`
          : "";
        return `
          <div class="inbox-item">
            <div>
              <strong>${item.phoneNumber}</strong> • ${item.provider.toUpperCase()} • ${item.status}
              ${codeTag ? `• ${codeTag}` : ""}
            </div>
            <div style="color:var(--muted);">${item.timestamp}</div>
          </div>`;
      })
      .join("");
  }
}

async function savePhone(rotateSecret = false) {
  const phoneNumber = document.getElementById("phoneInput").value.trim();
  const res = await apiFetch("/api/config/phone", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ phoneNumber, rotateSecret })
  });
  const data = await res.json();
  if (res.ok) {
    showMsg("phoneMsg", `Saved ${data.phoneNumber}${rotateSecret ? " (new secret generated)" : ""}`, true);
    loadConfig();
  } else {
    showMsg("phoneMsg", data.error || "Could not update phone number", false);
  }
}

document.getElementById("themeBtn").addEventListener("click", () => {
  applyTheme(state.theme === "dark" ? "light" : "dark");
});

document.getElementById("providerMode").addEventListener("change", toggleProviderFields);
document.getElementById("savePhoneBtn").addEventListener("click", () => savePhone(false));
document.getElementById("rotatePhoneBtn").addEventListener("click", () => savePhone(true));

document.getElementById("saveIntervalBtn").addEventListener("click", async () => {
  const intervalMinutes = Number(document.getElementById("intervalSelect").value);
  const res = await apiFetch("/api/config/interval", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ intervalMinutes })
  });
  const data = await res.json();
  if (res.ok) {
    showMsg("phoneMsg", `Auto-OTP interval set to every ${data.intervalMinutes} minutes`, true);
    loadConfig();
  } else {
    showMsg("phoneMsg", data.error || "Could not update interval", false);
  }
});

document.getElementById("saveProviderBtn").addEventListener("click", async () => {
  const payload = {
    mode: document.getElementById("providerMode").value,
    twilioAccountSid: document.getElementById("twilioSid").value,
    twilioAuthToken: document.getElementById("twilioToken").value,
    twilioFromNumber: document.getElementById("twilioFrom").value,
    webhookUrl: document.getElementById("webhookUrl").value,
    webhookApiKey: document.getElementById("webhookKey").value
  };
  const res = await apiFetch("/api/config/provider", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });
  const data = await res.json();
  if (res.ok) {
    showMsg("providerMsg", `Provider saved (${data.mode})`, true);
    loadConfig();
  } else {
    showMsg("providerMsg", data.error || "Failed to save provider", false);
  }
});

document.getElementById("sendOtpBtn").addEventListener("click", async () => {
  const phoneNumber = document.getElementById("phoneInput").value.trim();
  const res = await apiFetch("/api/otp/send", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(phoneNumber ? { phoneNumber } : {})
  });
  const data = await res.json();
  if (res.ok) {
    const simNote = data.simulatedOtp ? ` | Simulated SMS OTP: ${data.simulatedOtp}` : "";
    showMsg("sendMsg", `OTP sent to ${data.phoneNumber} via ${data.provider}${simNote}`, true);
    loadConfig();
  } else {
    showMsg("sendMsg", data.error || "Failed to send OTP", false);
  }
});

document.getElementById("verifyOtpBtn").addEventListener("click", async () => {
  const otp = document.getElementById("otpInput").value.trim();
  const res = await apiFetch("/api/otp/verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ otp })
  });
  const data = await res.json();
  if (res.ok && data.verified) {
    showMsg("verifyMsg", `Verified for ${data.phoneNumber}!`, true);
  } else {
    showMsg("verifyMsg", data.error || "Verification failed", false);
  }
});

applyTheme(state.theme);
loadConfig();
setInterval(loadConfig, 2000);
