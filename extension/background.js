const SERVER_URL = "http://127.0.0.1:3000";
const HEARTBEAT_ALARM = "zt-otp-heartbeat";
const SESSION_KEYS = ["sessionId", "currentOtp", "protectedTabId", "lastVerifiedAt"];

async function revokeSessionOnServer(sessionId) {
  if (!sessionId) return;
  try {
    await fetch(`${SERVER_URL}/api/session/revoke`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sessionId })
    });
  } catch (err) {
    console.warn("[ZeroTrust] Server revoke unreachable:", err.message);
  }
}

async function clearSessionState() {
  await chrome.alarms.clear(HEARTBEAT_ALARM);
  await chrome.storage.session.remove(SESSION_KEYS);
}

async function notifyAllTabs(message) {
  try {
    const tabs = await chrome.tabs.query({});
    await Promise.all(
      tabs
        .filter((t) => t.id !== undefined)
        .map((t) =>
          chrome.tabs.sendMessage(t.id, message).catch(() => undefined)
        )
    );
  } catch (err) {
    console.warn("[ZeroTrust] Could not broadcast tab message:", err.message);
  }
}

async function terminateAndLock(tabId, reason) {
  const { sessionId } = await chrome.storage.session.get(["sessionId"]);
  await clearSessionState();
  await revokeSessionOnServer(sessionId);

  const lockMsg = {
    type: "LOCK_SCREEN",
    reason: reason || "Continuous OTP verification failed. Enter Security PIN."
  };
  if (tabId) {
    chrome.tabs.sendMessage(tabId, lockMsg).catch(() => undefined);
  }
  await notifyAllTabs(lockMsg);
}

async function verifyAndRotateOtp(fallbackTabId = null) {
  const { sessionId, currentOtp, protectedTabId } = await chrome.storage.session.get([
    "sessionId",
    "currentOtp",
    "protectedTabId"
  ]);

  if (!sessionId || !currentOtp) {
    await clearSessionState();
    return false;
  }

  try {
    const res = await fetch(`${SERVER_URL}/api/session/verify-otp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sessionId, otp: currentOtp })
    });

    if (!res.ok) {
      await terminateAndLock(fallbackTabId || protectedTabId, "Automated OTP verification rejected (401).");
      return false;
    }

    const data = await res.json();
    if (data.status === "verified" && data.nextOtp) {
      await chrome.storage.session.set({
        currentOtp: data.nextOtp,
        lastVerifiedAt: Date.now()
      });
      console.log("[ZeroTrust] Background OTP rotated silently.");
      return true;
    }

    await terminateAndLock(fallbackTabId || protectedTabId, "Invalid OTP rotation response from server.");
    return false;
  } catch (_) {
    await terminateAndLock(fallbackTabId || protectedTabId, "Verification server unreachable during OTP heartbeat.");
    return false;
  }
}

// Automated silent OTP verification and rotation
chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name !== HEARTBEAT_ALARM) return;
  await verifyAndRotateOtp();
});

// Message listener from content.js and popup.js
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "SUBMIT_PIN") {
    (async () => {
      try {
        const res = await fetch(`${SERVER_URL}/api/session/init`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ pin: message.pin })
        });

        const data = await res.json().catch(() => ({}));
        if (!res.ok || !data.sessionId || !data.otp) {
          sendResponse({
            ok: false,
            error: data.error || "Invalid Security PIN"
          });
          return;
        }

        await chrome.storage.session.set({
          sessionId: data.sessionId,
          currentOtp: data.otp,
          protectedTabId: sender.tab?.id ?? null,
          lastVerifiedAt: Date.now()
        });

        await chrome.alarms.clear(HEARTBEAT_ALARM);
        // 45s interval gives a 45s safety margin inside the server's 90s TTL
        chrome.alarms.create(HEARTBEAT_ALARM, { delayInMinutes: 0.75, periodInMinutes: 0.75 });

        await notifyAllTabs({ type: "UNLOCK_SCREEN" });

        sendResponse({
          ok: true,
          expiresIn: data.expiresIn
        });
      } catch (_) {
        sendResponse({
          ok: false,
          error: "Verification server offline (http://127.0.0.1:3000)"
        });
      }
    })();
    return true;
  }

  if (message.type === "CHECK_SESSION") {
    (async () => {
      const { sessionId, currentOtp, lastVerifiedAt } = await chrome.storage.session.get([
        "sessionId",
        "currentOtp",
        "lastVerifiedAt"
      ]);

      if (!sessionId || !currentOtp) {
        sendResponse({ authenticated: false });
        return;
      }

      // If more than 45s elapsed since last rotation, verify & rotate proactively
      if (!lastVerifiedAt || Date.now() - lastVerifiedAt > 45 * 1000) {
        const valid = await verifyAndRotateOtp(sender.tab?.id);
        sendResponse({ authenticated: valid });
        return;
      }

      sendResponse({ authenticated: true });
    })();
    return true;
  }

  if (message.type === "PAGE_RELOADED") {
    (async () => {
      await terminateAndLock(sender.tab?.id, "Page reloaded: previous session was revoked. Re-enter your Security PIN.");
      sendResponse({ ok: true });
    })();
    return true;
  }

  if (message.type === "MANUAL_LOCK") {
    (async () => {
      await terminateAndLock(message.tabId, "Session manually locked.");
      sendResponse({ ok: true });
    })();
    return true;
  }

  if (message.type === "GET_SESSION_STATUS") {
    (async () => {
      const data = await chrome.storage.session.get(SESSION_KEYS);
      sendResponse({
        authenticated: Boolean(data.sessionId && data.currentOtp),
        sessionId: data.sessionId || null,
        lastVerifiedAt: data.lastVerifiedAt || null
      });
    })();
    return true;
  }
});
