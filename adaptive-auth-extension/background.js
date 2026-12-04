// ==============================================================================
// Concept-Drift Adaptive Access Control: Background Service Worker (Live + Phone OTP)
// ==============================================================================

const DEFAULT_BACKEND_URL = "https://zrift-ml-backend.onrender.com";
const DEFAULT_OTP_SERVICE_URL = "https://zrift-extension.onrender.com";
const CLIENT_SECRET = "enterprise-client-secret-key";
const CLIENT_ID = "ext-node-01";
const TRUST_THRESHOLD = 65;
const PERIODIC_OTP_ALARM = "zt-periodic-phone-otp";
const OTP_MAX_ATTEMPTS = 5;
const WINDOW_CLOSE_WRONG_ATTEMPTS = 3;

let BACKEND_URL = DEFAULT_BACKEND_URL;
let OTP_SERVICE_URL = DEFAULT_OTP_SERVICE_URL;
let OTP_ADMIN_KEY = "";

let telemetryBuffer = [];
let tabSwitchCount = 0;
let currentTrustScore = 100;
let isLocked = false;
let lockReason = "Continuous behavioral verification required.";
let lockSetAt = 0;
let otpFailedAttempts = 0;
let otpLockoutExhausted = false;
let localOtpAnalytics = {
  totalAttempts: 0,
  successfulVerifications: 0,
  failedAttempts: 0,
  currentStreakFailures: 0,
  maxAttempts: OTP_MAX_ATTEMPTS,
  remainingAttempts: OTP_MAX_ATTEMPTS,
  windowCloseThreshold: WINDOW_CLOSE_WRONG_ATTEMPTS,
  windowClosesTriggered: 0,
  lockoutExhausted: false,
  trustPenaltyPerFailure: 10,
  lastAttemptAt: null,
  lastAttemptSource: null,
  recentAttempts: []
};
let backendAvailable = false;
let lastScheduledTriggerAt = 0;
let activePhoneNumber = "";

function clampTrust(val) {
  const num = Number(val);
  if (Number.isNaN(num)) return 100;
  return Math.max(0, Math.min(100, Math.round(num * 10) / 10));
}

async function hydrateExtensionState() {
  const s = await chrome.storage.local.get([
    "isLocked",
    "lockReason",
    "lockPhoneNumber",
    "lockSetAt",
    "trustScore",
    "otpFailedAttempts",
    "otpLockoutExhausted",
    "otpAnalytics"
  ]);
  if (typeof s.isLocked === "boolean") isLocked = s.isLocked;
  if (s.lockReason) lockReason = s.lockReason;
  if (s.lockPhoneNumber) activePhoneNumber = s.lockPhoneNumber;
  if (typeof s.lockSetAt === "number") lockSetAt = s.lockSetAt;
  if (typeof s.trustScore === "number") currentTrustScore = clampTrust(s.trustScore);
  if (typeof s.otpFailedAttempts === "number") otpFailedAttempts = s.otpFailedAttempts;
  if (typeof s.otpLockoutExhausted === "boolean") otpLockoutExhausted = s.otpLockoutExhausted;
  if (s.otpAnalytics && typeof s.otpAnalytics === "object") {
    localOtpAnalytics = { ...localOtpAnalytics, ...s.otpAnalytics };
  }
}

async function persistLockState() {
  currentTrustScore = clampTrust(currentTrustScore);
  const remaining = Math.max(0, OTP_MAX_ATTEMPTS - otpFailedAttempts);
  localOtpAnalytics = {
    ...localOtpAnalytics,
    isLocked,
    currentStreakFailures: otpFailedAttempts,
    maxAttempts: OTP_MAX_ATTEMPTS,
    remainingAttempts: remaining,
    windowCloseThreshold: WINDOW_CLOSE_WRONG_ATTEMPTS,
    lockoutExhausted: otpLockoutExhausted
  };
  await chrome.storage.local.set({
    isLocked,
    lockReason,
    lockPhoneNumber: activePhoneNumber,
    lockSetAt,
    trustScore: currentTrustScore,
    otpFailedAttempts,
    otpMaxAttempts: OTP_MAX_ATTEMPTS,
    windowCloseThreshold: WINDOW_CLOSE_WRONG_ATTEMPTS,
    otpLockoutExhausted,
    otpAnalytics: localOtpAnalytics
  });
}

async function closeChromeWindow(preferredWindowId = null) {
  let winId = preferredWindowId;
  if (!winId) {
    try {
      const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
      winId = activeTab?.windowId || null;
    } catch (_) {}
  }
  try {
    if (winId && chrome.windows && typeof chrome.windows.remove === "function") {
      await chrome.windows.remove(winId);
      return;
    }
  } catch (_) {}
  try {
    const tabs = await chrome.tabs.query(winId ? { windowId: winId } : { currentWindow: true });
    const ids = (tabs || []).map((t) => t.id).filter(Boolean);
    if (ids.length > 0) {
      await chrome.tabs.remove(ids);
    }
  } catch (err) {
    console.warn("Could not close Chrome window:", err);
  }
}

async function broadcastLockStateToTabs() {
  try {
    const tabs = await chrome.tabs.query({});
    const payload = {
      type: isLocked ? "UPDATE_LOCK_STATE" : "RELEASE_LOCK",
      isLocked,
      trustScore: currentTrustScore,
      reason: lockReason,
      phoneNumber: activePhoneNumber,
      failedAttempts: otpFailedAttempts,
      maxAttempts: OTP_MAX_ATTEMPTS,
      remainingAttempts: Math.max(0, OTP_MAX_ATTEMPTS - otpFailedAttempts),
      windowCloseThreshold: WINDOW_CLOSE_WRONG_ATTEMPTS,
      lockoutExhausted: otpLockoutExhausted
    };
    for (const t of tabs) {
      if (!t.id || !/^https?:\/\//i.test(t.url || "")) continue;
      if (isLocked && isControlPlaneUrl(t.url)) continue;
      chrome.tabs.sendMessage(t.id, payload).catch(() => undefined);
    }
  } catch (_) {}
}

async function loadServiceEndpoints() {
  const stored = await chrome.storage.local.get(["backendUrl", "otpServiceUrl", "otpAdminKey", "customEndpointsSet"]);
  if (stored.customEndpointsSet) {
    BACKEND_URL = (stored.backendUrl || DEFAULT_BACKEND_URL).replace(/\/+$/, "");
    OTP_SERVICE_URL = (stored.otpServiceUrl || DEFAULT_OTP_SERVICE_URL).replace(/\/+$/, "");
  } else {
    BACKEND_URL = DEFAULT_BACKEND_URL;
    OTP_SERVICE_URL = DEFAULT_OTP_SERVICE_URL;
  }
  OTP_ADMIN_KEY = stored.otpAdminKey || "";
}

function otpHeaders(extra = {}) {
  const h = { ...extra };
  if (OTP_ADMIN_KEY) {
    h["X-Admin-Key"] = OTP_ADMIN_KEY;
  }
  return h;
}

loadServiceEndpoints();
hydrateExtensionState();

chrome.storage.onChanged.addListener((changes) => {
  if (changes.backendUrl || changes.otpServiceUrl || changes.otpAdminKey) {
    loadServiceEndpoints().then(() => syncFromBackend());
  }
});

chrome.tabs.onActivated.addListener(async (activeInfo) => {
  tabSwitchCount++;
  await hydrateExtensionState();
  await loadServiceEndpoints();
  if (isLocked && activeInfo?.tabId) {
    await triggerLockOverlay(activeInfo.tabId, currentTrustScore, lockReason, activePhoneNumber);
  }
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== "loading" && changeInfo.status !== "complete" && !changeInfo.url) return;
  await hydrateExtensionState();
  await loadServiceEndpoints();
  if (isLocked && tab?.url && /^https?:\/\//i.test(tab.url) && !isControlPlaneUrl(tab.url)) {
    await triggerLockOverlay(tabId, currentTrustScore, lockReason, activePhoneNumber);
  }
});

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.local.get(["theme", "backendUrl", "otpServiceUrl", "otpAdminKey", "customEndpointsSet"], (existing) => {
    const keepCustom = Boolean(existing?.customEndpointsSet);
    chrome.storage.local.set({
      trustScore: 100,
      isLocked: false,
      otpFailedAttempts: 0,
      otpMaxAttempts: OTP_MAX_ATTEMPTS,
      windowCloseThreshold: WINDOW_CLOSE_WRONG_ATTEMPTS,
      otpLockoutExhausted: false,
      otpAnalytics: localOtpAnalytics,
      status: "Awaiting live telemetry",
      backendConnected: false,
      lastSample: null,
      driftMagnitude: 0,
      quarantinedCount: 0,
      retrainingEvents: 0,
      localTimeline: [],
      localLogs: [],
      otpService: null,
      backendUrl: keepCustom ? (existing?.backendUrl || DEFAULT_BACKEND_URL) : DEFAULT_BACKEND_URL,
      otpServiceUrl: keepCustom ? (existing?.otpServiceUrl || DEFAULT_OTP_SERVICE_URL) : DEFAULT_OTP_SERVICE_URL,
      otpAdminKey: existing?.otpAdminKey || "",
      theme: existing?.theme || "light"
    });
    loadServiceEndpoints().then(() => syncFromBackend());
  });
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

async function fetchDirectOtpConfig() {
  try {
    const res = await fetch(`${OTP_SERVICE_URL}/api/config`, { headers: otpHeaders() });
    if (!res.ok) return null;
    const data = await res.json();
    return { ...data, connected: true };
  } catch (_) {
    return null;
  }
}

async function ensurePhoneOtpDispatched(source = "extension-lock", forceNew = false) {
  await loadServiceEndpoints();
  try {
    if (!forceNew) {
      const cfg = await fetchDirectOtpConfig();
      if (cfg) {
        activePhoneNumber = cfg.phoneNumber || activePhoneNumber;
        if (cfg.pendingChallenge?.active) {
          return { ok: true, phoneNumber: cfg.phoneNumber };
        }
      }
    }
    const res = await fetch(`${OTP_SERVICE_URL}/api/otp/send`, {
      method: "POST",
      headers: otpHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ source })
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      activePhoneNumber = data.phoneNumber || activePhoneNumber;
      return { ok: true, phoneNumber: data.phoneNumber };
    }
    if (res.status !== 401) {
      return { ok: false, error: data.error || `Configure mobile number at ${OTP_SERVICE_URL}` };
    }
  } catch (_) {}

  // Fallback via ML Backend (holds OTP_ADMIN_KEY securely on Render)
  try {
    if (!forceNew) {
      const dashRes = await fetch(`${BACKEND_URL}/api/v1/dashboard/metrics`);
      if (dashRes.ok) {
        const dash = await dashRes.json();
        const otp = dash.otpService || {};
        activePhoneNumber = otp.phoneNumber || activePhoneNumber;
        if (otp.pendingChallenge?.active) {
          return { ok: true, phoneNumber: otp.phoneNumber };
        }
      }
    }
    const trigRes = await fetch(`${BACKEND_URL}/api/v1/otp/trigger?source=${encodeURIComponent(source)}`, {
      method: "POST"
    });
    const trigData = await trigRes.json().catch(() => ({}));
    if (trigRes.ok) {
      activePhoneNumber = trigData.phoneNumber || activePhoneNumber;
      return { ok: true, phoneNumber: trigData.phoneNumber };
    }
    return { ok: false, error: trigData.detail || trigData.error || "Enter Admin API Key in Extension Dashboard → Phone OTP." };
  } catch (_) {
    return { ok: false, error: `OTP SMS service unreachable (${OTP_SERVICE_URL})` };
  }
}

async function syncPeriodicAlarm(otpService) {
  if (!otpService || (!otpService.connected && !otpService.nextTriggerAt)) return;
  const nextAt = Number(otpService.nextTriggerAt || 0);
  if (nextAt > Date.now() && nextAt !== lastScheduledTriggerAt) {
    lastScheduledTriggerAt = nextAt;
    await chrome.alarms.clear(PERIODIC_OTP_ALARM);
    chrome.alarms.create(PERIODIC_OTP_ALARM, { when: nextAt });
  }
}

// Pull authoritative live state from FastAPI backend + direct otplib SMS service
async function syncFromBackend(activeTabId = null) {
  await loadServiceEndpoints();
  await hydrateExtensionState();
  let data = null;
  try {
    const res = await fetch(`${BACKEND_URL}/api/v1/dashboard/metrics`);
    if (res.ok) {
      data = await res.json();
      backendAvailable = true;
      currentTrustScore = clampTrust(data.trustScore ?? currentTrustScore);
    } else {
      backendAvailable = false;
    }
  } catch (_) {
    backendAvailable = false;
  }

  // Always prefer direct live OTP service state so extension & OTP portal stay 100% identical
  const directOtp = await fetchDirectOtpConfig();
  const otpSvc = directOtp || data?.otpService || null;

  if (otpSvc?.phoneNumber) {
    activePhoneNumber = otpSvc.phoneNumber;
  }
  await syncPeriodicAlarm(otpSvc);

  if (data) {
    if (data.otpAnalytics && typeof data.otpAnalytics === "object") {
      localOtpAnalytics = { ...localOtpAnalytics, ...data.otpAnalytics };
      otpFailedAttempts = Number(data.otpAnalytics.currentStreakFailures ?? otpFailedAttempts);
      otpLockoutExhausted = Boolean(data.otpAnalytics.lockoutExhausted);
    }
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
      otpService: otpSvc,
      otpAnalytics: localOtpAnalytics,
      otpFailedAttempts,
      otpLockoutExhausted
    });
  } else {
    await chrome.storage.local.set({
      backendConnected: false,
      otpService: otpSvc
    });
  }

  const autoSchedulePending = Boolean(
    otpSvc?.pendingChallenge?.active &&
      (otpSvc.pendingChallenge.source === "auto-schedule" || otpSvc.pendingChallenge.source === "admin")
  );
  const backendWantsLock = Boolean(data?.isLocked) || otpLockoutExhausted;
  const freshLocalLock = isLocked && Date.now() - lockSetAt < 8000;

  if ((currentTrustScore < TRUST_THRESHOLD || autoSchedulePending || backendWantsLock) && !isLocked) {
    isLocked = true;
    lockSetAt = Date.now();
    lockReason = autoSchedulePending
      ? `Scheduled ${otpSvc.intervalMinutes || 30}-minute continuous phone OTP verification.`
      : (data?.lastStatus || "Continuous behavioral verification required.");
    await persistLockState();
    await ensurePhoneOtpDispatched(autoSchedulePending ? "auto-schedule" : "drift-lock");
    await triggerLockOverlay(activeTabId, currentTrustScore, lockReason, activePhoneNumber);
  } else if (
    data &&
    !backendWantsLock &&
    !autoSchedulePending &&
    currentTrustScore >= TRUST_THRESHOLD &&
    isLocked &&
    !freshLocalLock &&
    /Baseline reset|Identity Confirmed/i.test(data.lastStatus || "")
  ) {
    isLocked = false;
    otpFailedAttempts = 0;
    otpLockoutExhausted = false;
    await persistLockState();
    await releaseActiveTabLock(activeTabId);
  } else if (isLocked) {
    await persistLockState();
    await triggerLockOverlay(activeTabId, currentTrustScore, lockReason, activePhoneNumber);
  }

  return data;
}

// Chrome Alarm handler for adjustable 10–60 minute periodic OTP verification
chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name !== PERIODIC_OTP_ALARM) return;
  await hydrateExtensionState();
  const dispatch = await ensurePhoneOtpDispatched("auto-schedule");
  isLocked = true;
  lockSetAt = Date.now();
  lockReason = "Scheduled continuous verification: enter the OTP sent to your mobile.";
  if (dispatch.phoneNumber) activePhoneNumber = dispatch.phoneNumber;
  await persistLockState();
  await triggerLockOverlay(
    null,
    currentTrustScore,
    lockReason,
    dispatch.phoneNumber || activePhoneNumber
  );
  await syncFromBackend();
});

async function flushTelemetryBatch(activeTabId) {
  if (telemetryBuffer.length === 0) return;

  await loadServiceEndpoints();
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
    await hydrateExtensionState();
    const last = batch[batch.length - 1];
    if (!isLocked) {
      if (last && (last.meanDwellMs > 450 || last.meanMouseVelocity > 2400 || last.meanMouseJerk > 140000)) {
        currentTrustScore = clampTrust(currentTrustScore - 15);
      } else {
        currentTrustScore = clampTrust(currentTrustScore + 1);
      }
    }

    const statusText =
      currentTrustScore < TRUST_THRESHOLD || isLocked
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
      lockSetAt = Date.now();
      lockReason = "Behavioral anomaly deviation exceeded threshold";
      const dispatch = await ensurePhoneOtpDispatched("drift-lock");
      if (dispatch.phoneNumber) activePhoneNumber = dispatch.phoneNumber;
      await persistLockState();
      await triggerLockOverlay(
        activeTabId,
        currentTrustScore,
        lockReason,
        dispatch.phoneNumber || activePhoneNumber
      );
    }
    return;
  }

  await syncFromBackend(activeTabId);
}

function isControlPlaneUrl(url = "") {
  if (/^https?:\/\/(127\.0\.0\.1|localhost):(3000|4000|8000)(\/|$)/i.test(url)) {
    return true;
  }
  if (/^https:\/\/(drift-extention\.vercel\.app|zrift-extension\.onrender\.com|zrift-[^/]+\.onrender\.com)(\/|$)/i.test(url)) {
    return true;
  }
  if (OTP_SERVICE_URL && url.startsWith(OTP_SERVICE_URL)) {
    return true;
  }
  if (BACKEND_URL && url.startsWith(BACKEND_URL)) {
    return true;
  }
  return false;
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
    trustScore: clampTrust(score),
    reason: reason || lockReason,
    phoneNumber: phoneNumber || activePhoneNumber,
    failedAttempts: otpFailedAttempts,
    maxAttempts: OTP_MAX_ATTEMPTS,
    remainingAttempts: Math.max(0, OTP_MAX_ATTEMPTS - otpFailedAttempts),
    windowCloseThreshold: WINDOW_CLOSE_WRONG_ATTEMPTS,
    lockoutExhausted: otpLockoutExhausted
  };

  try {
    await chrome.tabs.sendMessage(targetTabId, lockPayload);
    return true;
  } catch (_) {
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
      await chrome.tabs.sendMessage(targetTabId, { type: "RELEASE_LOCK" });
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

  if (message.type === "UPDATE_ENDPOINTS") {
    (async () => {
      await chrome.storage.local.set({
        backendUrl: (message.backendUrl || DEFAULT_BACKEND_URL).replace(/\/+$/, ""),
        otpServiceUrl: (message.otpServiceUrl || DEFAULT_OTP_SERVICE_URL).replace(/\/+$/, ""),
        otpAdminKey: message.otpAdminKey || "",
        customEndpointsSet: true
      });
      await loadServiceEndpoints();
      await syncFromBackend();
      sendResponse({ ok: true, backendUrl: BACKEND_URL, otpServiceUrl: OTP_SERVICE_URL });
    })();
    return true;
  }

  if (message.type === "CHECK_LOCK_STATE") {
    (async () => {
      await loadServiceEndpoints();
      await hydrateExtensionState();
      const tabUrl = sender?.tab?.url || "";
      const exempt = isControlPlaneUrl(tabUrl);
      sendResponse({
        isLocked: Boolean(isLocked && !exempt),
        trustScore: clampTrust(currentTrustScore),
        reason: lockReason,
        phoneNumber: activePhoneNumber,
        failedAttempts: otpFailedAttempts,
        maxAttempts: OTP_MAX_ATTEMPTS,
        remainingAttempts: Math.max(0, OTP_MAX_ATTEMPTS - otpFailedAttempts),
        windowCloseThreshold: WINDOW_CLOSE_WRONG_ATTEMPTS,
        lockoutExhausted: otpLockoutExhausted
      });
    })();
    return true;
  }

  if (message.type === "RESEND_PHONE_OTP") {
    (async () => {
      await loadServiceEndpoints();
      await hydrateExtensionState();
      if (otpLockoutExhausted || otpFailedAttempts >= OTP_MAX_ATTEMPTS) {
        sendResponse({
          ok: false,
          error: "Maximum 5 OTP attempts exceeded. Reset Baseline from Admin Dashboard."
        });
        return;
      }
      const res = await ensurePhoneOtpDispatched("extension-resend", true);
      if (res.ok) {
        await persistLockState();
        await syncFromBackend(sender.tab?.id);
        sendResponse({ ok: true, phoneNumber: res.phoneNumber });
      } else {
        sendResponse({ ok: false, error: res.error });
      }
    })();
    return true;
  }

  if (message.type === "VERIFY_STEP_UP") {
    (async () => {
      await loadServiceEndpoints();
      await hydrateExtensionState();

      if (otpLockoutExhausted || otpFailedAttempts >= OTP_MAX_ATTEMPTS) {
        isLocked = true;
        otpLockoutExhausted = true;
        await persistLockState();
        sendResponse({
          verified: false,
          error: "Maximum 5 wrong OTP attempts exceeded. Session locked — Reset Baseline from Admin Dashboard.",
          trustScore: clampTrust(currentTrustScore),
          failedAttempts: otpFailedAttempts,
          maxAttempts: OTP_MAX_ATTEMPTS,
          remainingAttempts: 0,
          windowCloseThreshold: WINDOW_CLOSE_WRONG_ATTEMPTS,
          shouldCloseWindow: false,
          lockoutExhausted: true
        });
        return;
      }

      let verified = false;
      let errMessage = "Invalid or expired phone OTP.";
      let backendHandled = false;
      let configErrorNoAttempt = false;
      let shouldCloseWindow = false;
      let attemptMeta = null;

      // 1. Try ML Backend first when no direct OTP_ADMIN_KEY is stored locally
      if (!OTP_ADMIN_KEY) {
        try {
          const res = await fetch(`${BACKEND_URL}/api/v1/verify-step-up`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              clientId: CLIENT_ID,
              totpCode: message.code,
              source: "extension-overlay"
            })
          });
          const data = await res.json().catch(() => ({}));
          if (res.ok && data.verified) {
            verified = true;
            backendHandled = true;
            currentTrustScore = clampTrust(data.trustScore ?? 100);
            if (data.otpAnalytics) localOtpAnalytics = { ...localOtpAnalytics, ...data.otpAnalytics };
          } else if ((res.status === 403 || res.status === 400) && !/unreachable|Admin API key/i.test(data.detail || "")) {
            errMessage = data.detail || errMessage;
            backendHandled = true;
            attemptMeta = data;
          }
        } catch (_) {}
      }

      // 2. Direct OTP Service verification (when OTP_ADMIN_KEY is configured or backend unreachable)
      if (!backendHandled) {
        try {
          const otpRes = await fetch(`${OTP_SERVICE_URL}/api/otp/verify`, {
            method: "POST",
            headers: otpHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({ otp: message.code })
          });
          const otpData = await otpRes.json().catch(() => ({}));
          if (otpRes.ok && otpData.verified) {
            verified = true;
            try {
              const syncRes = await fetch(`${BACKEND_URL}/api/v1/otp/record-attempt`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ clientId: CLIENT_ID, success: true, source: "extension-direct" })
              });
              if (syncRes.ok) {
                attemptMeta = await syncRes.json().catch(() => null);
              }
            } catch (_) {}
          } else if (otpRes.status === 401 && /Admin API key/i.test(otpData.error || "")) {
            configErrorNoAttempt = true;
            errMessage = "Admin API Key required: open Extension Dashboard → Phone OTP → Connected Service Endpoints and paste your Render ADMIN_API_KEY.";
          } else {
            errMessage = otpData.error || errMessage;
            try {
              const syncRes = await fetch(`${BACKEND_URL}/api/v1/otp/record-attempt`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ clientId: CLIENT_ID, success: false, source: "extension-direct" })
              });
              if (syncRes.ok) {
                attemptMeta = await syncRes.json().catch(() => null);
              }
            } catch (_) {}
          }
        } catch (_) {
          configErrorNoAttempt = true;
          errMessage = "OTP verification services unreachable.";
        }
      }

      if (verified) {
        isLocked = false;
        otpFailedAttempts = 0;
        otpLockoutExhausted = false;
        telemetryBuffer = [];
        currentTrustScore = 100;
        if (attemptMeta?.otpAnalytics) {
          localOtpAnalytics = { ...localOtpAnalytics, ...attemptMeta.otpAnalytics };
        }
        await persistLockState();
        await chrome.storage.local.set({
          trustScore: currentTrustScore,
          status: "Calibrated (Phone OTP Verified - Trust 100%)"
        });
        await syncFromBackend(sender.tab?.id);
        await releaseActiveTabLock(sender.tab?.id);
        await broadcastLockStateToTabs();
        sendResponse({
          verified: true,
          trustScore: currentTrustScore,
          failedAttempts: 0,
          maxAttempts: OTP_MAX_ATTEMPTS,
          remainingAttempts: OTP_MAX_ATTEMPTS,
          windowCloseThreshold: WINDOW_CLOSE_WRONG_ATTEMPTS,
          shouldCloseWindow: false,
          lockoutExhausted: false
        });
      } else if (configErrorNoAttempt) {
        sendResponse({
          verified: false,
          error: errMessage,
          trustScore: clampTrust(currentTrustScore),
          failedAttempts: otpFailedAttempts,
          maxAttempts: OTP_MAX_ATTEMPTS,
          remainingAttempts: Math.max(0, OTP_MAX_ATTEMPTS - otpFailedAttempts),
          windowCloseThreshold: WINDOW_CLOSE_WRONG_ATTEMPTS,
          shouldCloseWindow: false,
          lockoutExhausted: otpLockoutExhausted
        });
      } else {
        isLocked = true;
        lockSetAt = Date.now();
        if (attemptMeta && typeof attemptMeta.failedAttempts === "number") {
          otpFailedAttempts = attemptMeta.failedAttempts;
          currentTrustScore = clampTrust(attemptMeta.trustScore ?? currentTrustScore - 10);
          shouldCloseWindow = Boolean(attemptMeta.shouldCloseWindow);
          otpLockoutExhausted = Boolean(attemptMeta.lockoutExhausted);
          if (attemptMeta.otpAnalytics) {
            localOtpAnalytics = { ...localOtpAnalytics, ...attemptMeta.otpAnalytics };
          }
        } else {
          otpFailedAttempts = Math.min(OTP_MAX_ATTEMPTS, otpFailedAttempts + 1);
          currentTrustScore = clampTrust(currentTrustScore - 10);
          shouldCloseWindow = otpFailedAttempts === WINDOW_CLOSE_WRONG_ATTEMPTS;
          otpLockoutExhausted = otpFailedAttempts >= OTP_MAX_ATTEMPTS;
          localOtpAnalytics = {
            ...localOtpAnalytics,
            totalAttempts: Number(localOtpAnalytics.totalAttempts || 0) + 1,
            failedAttempts: Number(localOtpAnalytics.failedAttempts || 0) + 1,
            currentStreakFailures: otpFailedAttempts,
            remainingAttempts: Math.max(0, OTP_MAX_ATTEMPTS - otpFailedAttempts),
            windowClosesTriggered:
              Number(localOtpAnalytics.windowClosesTriggered || 0) + (shouldCloseWindow ? 1 : 0),
            lockoutExhausted: otpLockoutExhausted,
            lastAttemptAt: new Date().toLocaleTimeString(),
            lastAttemptSource: "extension-local",
            recentAttempts: [
              {
                timestamp: new Date().toLocaleTimeString(),
                status: otpLockoutExhausted
                  ? "LOCKOUT_EXHAUSTED"
                  : shouldCloseWindow
                  ? "WINDOW_CLOSED"
                  : "FAILED",
                attemptNumber: otpFailedAttempts,
                maxAttempts: OTP_MAX_ATTEMPTS,
                remainingAttempts: Math.max(0, OTP_MAX_ATTEMPTS - otpFailedAttempts),
                trustScore: currentTrustScore,
                trustDelta: -10,
                source: "extension-local"
              },
              ...(localOtpAnalytics.recentAttempts || [])
            ].slice(0, 20)
          };
        }

        const remaining = Math.max(0, OTP_MAX_ATTEMPTS - otpFailedAttempts);
        if (shouldCloseWindow) {
          errMessage = `3rd wrong OTP attempt (${otpFailedAttempts}/${OTP_MAX_ATTEMPTS}). Trust -10 -> ${currentTrustScore}%. Closing Chrome window!`;
        } else if (otpLockoutExhausted) {
          errMessage = `5/5 wrong OTP attempts exhausted. Trust: ${currentTrustScore}%. Reset Baseline from Admin Dashboard required.`;
        } else if (!/attempts|Trust -10/i.test(errMessage)) {
          errMessage = `${errMessage} (${otpFailedAttempts}/${OTP_MAX_ATTEMPTS} failed • ${remaining} left • Trust -10 → ${currentTrustScore}%)`;
        }

        await persistLockState();
        await chrome.storage.local.set({
          trustScore: currentTrustScore,
          status: shouldCloseWindow
            ? "3 Wrong OTPs — Chrome Window Closing"
            : otpLockoutExhausted
            ? "5/5 OTP Attempts Exhausted — Locked"
            : `Wrong OTP (${otpFailedAttempts}/${OTP_MAX_ATTEMPTS}) • Trust: ${currentTrustScore}%`
        });
        await appendLocalTelemetry(
          currentTrustScore,
          errMessage,
          shouldCloseWindow ? "OTP_WINDOW_CLOSED" : otpLockoutExhausted ? "OTP_LOCKOUT_EXHAUSTED" : "MFA_FAILED",
          "CRITICAL"
        );
        await syncFromBackend(sender.tab?.id);
        await broadcastLockStateToTabs();

        sendResponse({
          verified: false,
          error: errMessage,
          trustScore: currentTrustScore,
          failedAttempts: otpFailedAttempts,
          maxAttempts: OTP_MAX_ATTEMPTS,
          remainingAttempts: remaining,
          windowCloseThreshold: WINDOW_CLOSE_WRONG_ATTEMPTS,
          shouldCloseWindow,
          lockoutExhausted: otpLockoutExhausted
        });

        if (shouldCloseWindow) {
          const targetWinId = sender?.tab?.windowId || null;
          setTimeout(() => {
            closeChromeWindow(targetWinId);
          }, 400);
        }
      }
    })();
    return true;
  }

  if (message.type === "SIMULATE_DRIFT") {
    (async () => {
      await loadServiceEndpoints();
      await hydrateExtensionState();
      const dispatch = await ensurePhoneOtpDispatched("simulate-drift", false);
      const reason = "Simulated Adversarial Drift: High-entropy mouse path & key dwell shift";
      if (!isLocked && !otpLockoutExhausted) {
        otpFailedAttempts = 0;
      }
      isLocked = true;
      lockSetAt = Date.now();
      lockReason = reason;
      if (dispatch.phoneNumber) activePhoneNumber = dispatch.phoneNumber;
      currentTrustScore = 50;
      await persistLockState();

      await triggerLockOverlay(
        message.tabId,
        currentTrustScore,
        reason,
        dispatch.phoneNumber || activePhoneNumber
      );

      try {
        const res = await fetch(`${BACKEND_URL}/api/v1/simulate-attack`, { method: "POST" });
        if (res.ok) {
          const data = await res.json();
          currentTrustScore = clampTrust(data.trustScore ?? 50);
          if (data.otpAnalytics) {
            localOtpAnalytics = { ...localOtpAnalytics, ...data.otpAnalytics };
          }
          await persistLockState();
          await syncFromBackend(message.tabId);
        }
      } catch (_) {
        await chrome.storage.local.set({
          trustScore: currentTrustScore,
          status: "Adversarial Drift Simulated (Phone OTP Required)"
        });
        await appendLocalTelemetry(currentTrustScore, reason, "ADVERSARIAL_DRIFT", "CRITICAL");
      }

      await broadcastLockStateToTabs();
      sendResponse({ ok: true });
    })();
    return true;
  }

  if (message.type === "RESET_BASELINE") {
    (async () => {
      await loadServiceEndpoints();
      isLocked = false;
      otpFailedAttempts = 0;
      otpLockoutExhausted = false;
      lockSetAt = 0;
      telemetryBuffer = [];
      currentTrustScore = 100;
      await persistLockState();
      try {
        await fetch(`${BACKEND_URL}/api/v1/reset-baseline`, { method: "POST" });
        await syncFromBackend(message.tabId);
      } catch (_) {
        await chrome.storage.local.set({
          trustScore: currentTrustScore,
          status: "Calibrated (Baseline Reset • Trust 100%)"
        });
        await appendLocalTelemetry(currentTrustScore, "Session baseline reset & lock released", "BASELINE_RESET", "INFO");
      }
      await releaseActiveTabLock(message.tabId);
      await broadcastLockStateToTabs();
      sendResponse({ ok: true });
    })();
    return true;
  }
});
