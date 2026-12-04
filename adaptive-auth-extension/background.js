// ==============================================================================
// Concept-Drift Adaptive Access Control: Background Service Worker (Live + Phone OTP)
// ==============================================================================

const BACKEND_URL = "http://127.0.0.1:8000";
const OTP_SERVICE_URL = "http://127.0.0.1:4000";
const CLIENT_SECRET = "enterprise-client-secret-key";
const CLIENT_ID = "ext-node-01";
const TRUST_THRESHOLD = 65;
const PERIODIC_OTP_ALARM = "zt-periodic-phone-otp";

let telemetryBuffer = [];
let tabSwitchCount = 0;
let currentTrustScore = 96;
let isLocked = false;
let backendAvailable = false;
let lastScheduledTriggerAt = 0;
let activePhoneNumber = "";

chrome.tabs.onActivated.addListener(() => {
  tabSwitchCount++;
});

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.local.get(["theme"], (existing) => {
    chrome.storage.local.set({
      trustScore: currentTrustScore,
      status: "Awaiting live telemetry",
      backendConnected: false,
      lastSample: null,
      driftMagnitude: 0,
      quarantinedCount: 0,
      retrainingEvents: 0,
      localTimeline: [],
      localLogs: [],
      otpService: null,
      theme: existing?.theme || "light"
    });
  });
  syncFromBackend();
});

async function appendLocalTelemetry(score, statusText, eventType, severity) {
  const { localTimeline = [], localLogs = [] } = await chrome.storage.local.get([
    "localTimeline",
    "localLogs"
  ]);
  const now = new Date();
  const timeStr = now.toTimeString().slice(0, 8);
  const nextTimeline = [
    ...localTimeline,
    { timestamp: timeStr, trustScore: score, status: statusText }
  ].slice(-25);

  const nextLogs = eventType
    ? [
        {
          timestamp: now.toLocaleTimeString(),
          type: eventType,
          details: statusText,
          severity: severity || "INFO",
          trustScore: score
        },
        ...localLogs
      ].slice(0, 25)
    : localLogs;

  await chrome.storage.local.set({
    localTimeline: nextTimeline,
    localLogs: nextLogs
  });
}

async function signPayload(jsonString) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(CLIENT_SECRET),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signature = await crypto.subtle.sign("HMAC", key, enc.encode(jsonString));
  return Array.from(new Uint8Array(signature))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function ensurePhoneOtpDispatched(source = "extension-lock") {
  try {
    const cfgRes = await fetch(`${OTP_SERVICE_URL}/api/config`);
    if (cfgRes.ok) {
      const cfg = await cfgRes.json();
      activePhoneNumber = cfg.phoneNumber || activePhoneNumber;
      if (cfg.pendingChallenge?.active) {
        return { ok: true, phoneNumber: cfg.phoneNumber, simulatedOtp: cfg.pendingChallenge.simulatedOtp || null };
      }
    }
    const res = await fetch(`${OTP_SERVICE_URL}/api/otp/send`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      return { ok: false, error: data.error || "Configure mobile number at http://127.0.0.1:4000" };
    }
    activePhoneNumber = data.phoneNumber || activePhoneNumber;
    return { ok: true, phoneNumber: data.phoneNumber, simulatedOtp: data.simulatedOtp || null };
  } catch (_) {
    return { ok: false, error: "OTP SMS service offline (http://127.0.0.1:4000)" };
  }
}

async function syncPeriodicAlarm(otpService) {
  if (!otpService || !otpService.connected && !otpService.nextTriggerAt) return;
  const nextAt = Number(otpService.nextTriggerAt || 0);
  if (nextAt > Date.now() && nextAt !== lastScheduledTriggerAt) {
    lastScheduledTriggerAt = nextAt;
    await chrome.alarms.clear(PERIODIC_OTP_ALARM);
    chrome.alarms.create(PERIODIC_OTP_ALARM, { when: nextAt });
  }
}

// Pull authoritative live state from FastAPI backend + otplib SMS service
async function syncFromBackend(activeTabId = null) {
  try {
    const res = await fetch(`${BACKEND_URL}/api/v1/dashboard/metrics`);
    if (!res.ok) {
      backendAvailable = false;
      await chrome.storage.local.set({ backendConnected: false });
      return null;
    }
    const data = await res.json();
    backendAvailable = true;
    currentTrustScore = Number(data.trustScore ?? currentTrustScore);

    const otpSvc = data.otpService || null;
    if (otpSvc?.phoneNumber) {
      activePhoneNumber = otpSvc.phoneNumber;
    }
    await syncPeriodicAlarm(otpSvc);

    const statusText = data.lastStatus || (currentTrustScore < TRUST_THRESHOLD ? "Lock Enforced" : "Calibrated");
    await chrome.storage.local.set({
      trustScore: currentTrustScore,
      status: statusText,
      backendConnected: true,
      driftMagnitude: data.driftMagnitude ?? 0,
      quarantinedCount: data.quarantinedCount ?? 0,
      retrainingEvents: data.retrainingEvents ?? 0,
      lastSample: data.lastSample || undefined,
      modelMetrics: data.latestMetrics || null,
      localTimeline: Array.isArray(data.timeline) ? data.timeline : [],
      localLogs: Array.isArray(data.auditLog) ? data.auditLog : [],
      cryptoStatus: data.cryptoStatus || null,
      otpService: otpSvc
    });

    const autoSchedulePending = Boolean(
      otpSvc?.pendingChallenge?.active &&
        (otpSvc.pendingChallenge.source === "auto-schedule" || otpSvc.pendingChallenge.source === "admin")
    );

    if ((currentTrustScore < TRUST_THRESHOLD || autoSchedulePending) && !isLocked) {
      isLocked = true;
      const reason = autoSchedulePending
        ? `Scheduled ${otpSvc.intervalMinutes || 30}-minute continuous phone OTP verification.`
        : statusText;
      await ensurePhoneOtpDispatched(autoSchedulePending ? "auto-schedule" : "drift-lock");
      triggerLockOverlay(activeTabId, currentTrustScore, reason, activePhoneNumber);
    } else if (currentTrustScore >= TRUST_THRESHOLD && !autoSchedulePending && isLocked) {
      isLocked = false;
      releaseActiveTabLock(activeTabId);
    }
    return data;
  } catch (_) {
    backendAvailable = false;
    await chrome.storage.local.set({ backendConnected: false });
    return null;
  }
}

// Chrome Alarm handler for adjustable 10–60 minute periodic OTP verification
chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name !== PERIODIC_OTP_ALARM) return;
  const dispatch = await ensurePhoneOtpDispatched("auto-schedule");
  isLocked = true;
  triggerLockOverlay(
    null,
    currentTrustScore,
    "Scheduled continuous verification: enter the fresh OTP sent to your mobile.",
    dispatch.phoneNumber || activePhoneNumber
  );
  await syncFromBackend();
});

async function flushTelemetryBatch(activeTabId) {
  if (telemetryBuffer.length === 0) return;

  const batch = [...telemetryBuffer];
  telemetryBuffer = [];

  const bodyData = {
    clientId: CLIENT_ID,
    timestamp: Date.now(),
    tabSwitches: tabSwitchCount,
    samples: batch
  };
  tabSwitchCount = 0;

  const bodyString = JSON.stringify(bodyData);
  let signature = "";
  try {
    signature = await signPayload(bodyString);
  } catch (err) {
    console.error("[Crypto Error]", err);
  }

  let serverResponse = null;

  try {
    const res = await fetch(`${BACKEND_URL}/api/v1/telemetry`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Client-Signature": signature
      },
      body: bodyString
    });

    if (res.ok) {
      serverResponse = await res.json();
      backendAvailable = true;
      currentTrustScore = serverResponse.trustScore;
    } else {
      backendAvailable = false;
    }
  } catch (_) {
    backendAvailable = false;
  }

  if (!serverResponse) {
    const last = batch[batch.length - 1];
    if (last && (last.meanDwellMs > 450 || last.meanMouseVelocity > 2400 || last.meanMouseJerk > 140000)) {
      currentTrustScore = Math.max(30, currentTrustScore - 15);
    } else {
      currentTrustScore = Math.min(98, currentTrustScore + 1);
    }

    const statusText =
      currentTrustScore < TRUST_THRESHOLD
        ? "Anomaly Flagged - Phone OTP Required"
        : "Calibrated (Local Fallback)";

    await chrome.storage.local.set({
      trustScore: currentTrustScore,
      status: statusText,
      backendConnected: false,
      lastBatchTime: new Date().toLocaleTimeString(),
      lastSample: last,
      cryptoStatus: {
        lastSignature: signature ? `${signature.slice(0, 16)}...` : null,
        signatureValid: Boolean(signature),
        lastBatchAt: new Date().toLocaleTimeString()
      }
    });

    await appendLocalTelemetry(
      currentTrustScore,
      statusText,
      currentTrustScore < TRUST_THRESHOLD ? "ANOMALY_FLAGGED" : "LOCAL_SAMPLE",
      currentTrustScore < TRUST_THRESHOLD ? "CRITICAL" : "INFO"
    );

    if (currentTrustScore < TRUST_THRESHOLD && !isLocked) {
      isLocked = true;
      const dispatch = await ensurePhoneOtpDispatched("drift-lock");
      triggerLockOverlay(
        activeTabId,
        currentTrustScore,
        "Behavioral anomaly deviation exceeded threshold",
        dispatch.phoneNumber || activePhoneNumber
      );
    }
    return;
  }

  await syncFromBackend(activeTabId);
}

function isControlPlaneUrl(url = "") {
  return (
    /^https?:\/\/(127\.0\.0\.1|localhost):(3000|4000|8000)(\/|$)/i.test(url) ||
    /^https:\/\/(drift-extention\.vercel\.app|zrift-[^/]+\.onrender\.com)(\/|$)/i.test(url)
  );
}

async function triggerLockOverlay(tabId, score, reason, phoneNumber = "") {
  let targetTabId = tabId;
  if (targetTabId) {
    try {
      const tabInfo = await chrome.tabs.get(targetTabId);
      if (isControlPlaneUrl(tabInfo?.url) || !/^https?:\/\//i.test(tabInfo?.url || "")) {
        targetTabId = null;
      }
    } catch (_) {
      targetTabId = null;
    }
  }

  if (!targetTabId) {
    const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (activeTab && /^https?:\/\//i.test(activeTab.url || "") && !isControlPlaneUrl(activeTab.url)) {
      targetTabId = activeTab.id;
    } else {
      const allTabs = await chrome.tabs.query({ currentWindow: true });
      const protectedTab = allTabs.find((t) => t.id && /^https?:\/\//i.test(t.url || "") && !isControlPlaneUrl(t.url));
      targetTabId = protectedTab?.id || null;
    }
  }

  if (!targetTabId) return false;

  const lockPayload = {
    type: "TRIGGER_LOCK",
    trustScore: score,
    reason: reason,
    phoneNumber: phoneNumber || activePhoneNumber
  };

  try {
    await chrome.tabs.sendMessage(targetTabId, lockPayload);
    return true;
  } catch (_) {
    // Fallback for already-open tabs or post-reload orphaned scripts
    try {
      await chrome.scripting.executeScript({
        target: { tabId: targetTabId },
        files: ["content.js"]
      });
      await chrome.tabs.sendMessage(targetTabId, lockPayload);
      return true;
    } catch (e) {
      console.warn("Could not inject lock into tab:", e);
      return false;
    }
  }
}

async function releaseActiveTabLock(tabId) {
  let targetTabId = tabId;
  if (!targetTabId) {
    const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
    targetTabId = activeTab?.id;
  }
  if (targetTabId) {
    try {
      chrome.tabs.sendMessage(targetTabId, { type: "RELEASE_LOCK" });
    } catch (_) {}
  }
  try {
    const tabs = await chrome.tabs.query({});
    tabs.forEach((t) => {
      if (t.id && t.id !== targetTabId) {
        chrome.tabs.sendMessage(t.id, { type: "RELEASE_LOCK" }).catch(() => undefined);
      }
    });
  } catch (_) {}
}

// Keep extension state synced with backend & OTP scheduler while service worker is active
setInterval(() => {
  syncFromBackend();
}, 4000);

// Central Message Dispatcher
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "BIOMETRIC_SAMPLE") {
    const sample = {
      ...message.data,
      tabSwitchCount
    };
    telemetryBuffer.push(sample);

    chrome.storage.local.get(["lastSample"], (prev) => {
      const merged = { ...(prev.lastSample || {}) };
      for (const k of ["meanDwellMs", "meanFlightMs", "meanMouseVelocity", "meanMouseJerk", "urlHost", "keystrokeCount", "mouseSampleCount"]) {
        if (sample[k] !== undefined && sample[k] !== 0) {
          merged[k] = sample[k];
        }
      }
      merged.timestamp = sample.timestamp;
      chrome.storage.local.set({ lastSample: merged });
    });

    flushTelemetryBatch(sender.tab?.id);
    sendResponse({ received: true });
    return true;
  }

  if (message.type === "SYNC_NOW") {
    syncFromBackend().then((data) => sendResponse({ ok: Boolean(data), data }));
    return true;
  }

  if (message.type === "RESEND_PHONE_OTP") {
    (async () => {
      try {
        const res = await fetch(`${OTP_SERVICE_URL}/api/otp/send`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ source: "extension-resend" })
        });
        const data = await res.json().catch(() => ({}));
        if (res.ok) {
          activePhoneNumber = data.phoneNumber || activePhoneNumber;
          await syncFromBackend(sender.tab?.id);
          sendResponse({
            ok: true,
            phoneNumber: data.phoneNumber,
            simulatedOtp: data.simulatedOtp || null
          });
        } else {
          sendResponse({ ok: false, error: data.error || "Failed to send OTP" });
        }
      } catch (_) {
        sendResponse({ ok: false, error: "OTP SMS service offline (http://127.0.0.1:4000)" });
      }
    })();
    return true;
  }

  if (message.type === "VERIFY_STEP_UP") {
    (async () => {
      let verified = false;
      let errMessage = "Invalid or expired phone OTP.";
      try {
        const res = await fetch(`${BACKEND_URL}/api/v1/verify-step-up`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            clientId: CLIENT_ID,
            totpCode: message.code
          })
        });
        const data = await res.json().catch(() => ({}));
        if (res.ok && data.verified) {
          verified = true;
        } else {
          errMessage = data.detail || errMessage;
        }
      } catch (_) {
        // Direct fallback to otplib SMS service if FastAPI backend is offline
        try {
          const otpRes = await fetch(`${OTP_SERVICE_URL}/api/otp/verify`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ otp: message.code })
          });
          const otpData = await otpRes.json().catch(() => ({}));
          if (otpRes.ok && otpData.verified) {
            verified = true;
          } else {
            errMessage = otpData.error || errMessage;
          }
        } catch (__) {
          errMessage = "OTP verification services unreachable.";
        }
      }

      if (verified) {
        isLocked = false;
        telemetryBuffer = [];
        currentTrustScore = 96;
        await chrome.storage.local.set({
          trustScore: currentTrustScore,
          status: "Calibrated (Phone OTP Verified - Baseline Updated)"
        });
        await syncFromBackend(sender.tab?.id);
        await releaseActiveTabLock(sender.tab?.id);
        sendResponse({ verified: true });
      } else {
        await appendLocalTelemetry(currentTrustScore, errMessage, "MFA_FAILED", "CRITICAL");
        sendResponse({ verified: false, error: errMessage });
      }
    })();
    return true;
  }

  if (message.type === "SIMULATE_DRIFT") {
    (async () => {
      let reason = "Simulated Adversarial Drift: High-entropy mouse path & key dwell shift";
      isLocked = true;
      currentTrustScore = 20;

      // Show the Phone OTP lock popup immediately before popup closes
      await triggerLockOverlay(message.tabId, currentTrustScore, reason, activePhoneNumber);

      try {
        const res = await fetch(`${BACKEND_URL}/api/v1/simulate-attack`, { method: "POST" });
        if (res.ok) {
          const data = await res.json();
          currentTrustScore = data.trustScore ?? 20;
          reason = data.status || reason;
          await syncFromBackend(message.tabId);
        }
      } catch (_) {
        await ensurePhoneOtpDispatched("simulate-drift");
        await chrome.storage.local.set({
          trustScore: currentTrustScore,
          status: "Adversarial Drift Simulated (Phone OTP Required)"
        });
        await appendLocalTelemetry(currentTrustScore, reason, "ADVERSARIAL_DRIFT", "CRITICAL");
      }

      sendResponse({ ok: true });
    })();
    return true;
  }

  if (message.type === "RESET_BASELINE") {
    (async () => {
      isLocked = false;
      telemetryBuffer = [];
      currentTrustScore = 96;
      try {
        await fetch(`${BACKEND_URL}/api/v1/reset-baseline`, { method: "POST" });
        await syncFromBackend(message.tabId);
      } catch (_) {
        await chrome.storage.local.set({
          trustScore: currentTrustScore,
          status: "Calibrated (Baseline Reset)"
        });
        await appendLocalTelemetry(currentTrustScore, "Session baseline reset & lock released", "BASELINE_RESET", "INFO");
      }
      releaseActiveTabLock(message.tabId);
      sendResponse({ ok: true });
    })();
    return true;
  }
});
