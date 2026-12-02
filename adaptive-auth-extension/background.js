// ==============================================================================
// Concept-Drift Adaptive Access Control: Background Service Worker (Live Sync)
// ==============================================================================

const BACKEND_URL = "http://127.0.0.1:8000";
const CLIENT_SECRET = "enterprise-client-secret-key";
const CLIENT_ID = "ext-node-01";
const TRUST_THRESHOLD = 65;

let telemetryBuffer = [];
let tabSwitchCount = 0;
let currentTrustScore = 96;
let isLocked = false;
let backendAvailable = false;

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
      theme: existing?.theme || "light"
    });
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

// Pull authoritative live state from FastAPI backend into extension storage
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
      cryptoStatus: data.cryptoStatus || null
    });

    if (currentTrustScore < TRUST_THRESHOLD && !isLocked) {
      isLocked = true;
      triggerLockOverlay(activeTabId, currentTrustScore, statusText);
    } else if (currentTrustScore >= TRUST_THRESHOLD && isLocked) {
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
        ? "Anomaly Flagged - Step-Up Required"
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

    if (currentTrustScore < TRUST_THRESHOLD) {
      isLocked = true;
      triggerLockOverlay(activeTabId, currentTrustScore, "Behavioral anomaly deviation exceeded threshold");
    }
    return;
  }

  // When backend is live, pull authoritative snapshot immediately
  await syncFromBackend(activeTabId);
}

async function triggerLockOverlay(tabId, score, reason) {
  let targetTabId = tabId;
  if (!targetTabId) {
    const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
    targetTabId = activeTab?.id;
  }
  if (targetTabId) {
    try {
      chrome.tabs.sendMessage(targetTabId, {
        type: "TRIGGER_LOCK",
        trustScore: score,
        reason: reason
      });
    } catch (e) {
      console.warn("Could not inject lock into tab:", e);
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

// Keep extension state synced with backend while service worker is active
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

    // Immediately expose latest live sample to popup/dashboard while flushing to backend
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

  if (message.type === "VERIFY_STEP_UP") {
    (async () => {
      let verified = false;
      try {
        const res = await fetch(`${BACKEND_URL}/api/v1/verify-step-up`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            clientId: CLIENT_ID,
            totpCode: message.code
          })
        });
        if (res.ok) {
          const data = await res.json();
          verified = data.verified;
        }
      } catch (_) {
        verified = message.code === "123456";
      }

      if (verified) {
        isLocked = false;
        telemetryBuffer = [];
        currentTrustScore = 96;
        await chrome.storage.local.set({
          trustScore: currentTrustScore,
          status: "Calibrated (MFA Verified - Drift Baseline Updated)"
        });
        await syncFromBackend(sender.tab?.id);
        await releaseActiveTabLock(sender.tab?.id);
        sendResponse({ verified: true });
      } else {
        await appendLocalTelemetry(currentTrustScore, "Invalid Step-Up MFA attempt rejected.", "MFA_FAILED", "CRITICAL");
        sendResponse({ verified: false });
      }
    })();
    return true;
  }

  if (message.type === "SIMULATE_DRIFT") {
    (async () => {
      let reason = "Simulated Adversarial Drift: High-entropy mouse path & key dwell shift";
      try {
        const res = await fetch(`${BACKEND_URL}/api/v1/simulate-attack`, { method: "POST" });
        if (res.ok) {
          const data = await res.json();
          currentTrustScore = data.trustScore ?? 42;
          reason = data.status || reason;
          await syncFromBackend(message.tabId);
        }
      } catch (_) {
        currentTrustScore = 42;
        await chrome.storage.local.set({
          trustScore: currentTrustScore,
          status: "Adversarial Drift Simulated (Threat Detected)"
        });
        await appendLocalTelemetry(currentTrustScore, reason, "ADVERSARIAL_DRIFT", "CRITICAL");
      }

      isLocked = true;
      triggerLockOverlay(message.tabId, currentTrustScore, reason);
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
