function refreshPopup() {
  chrome.runtime.sendMessage({ type: "GET_SESSION_STATUS" }, (res) => {
    const badge = document.getElementById("statusBadge");
    const sessionEl = document.getElementById("sessionIdVal");
    const lastEl = document.getElementById("lastVerifiedVal");

    if (res && res.authenticated) {
      badge.textContent = "Authenticated";
      badge.className = "badge ok";
      sessionEl.textContent = res.sessionId ? `${res.sessionId.slice(0, 8)}...` : "Active";
      lastEl.textContent = res.lastVerifiedAt
        ? new Date(res.lastVerifiedAt).toLocaleTimeString()
        : "Just now";
    } else {
      badge.textContent = "Locked";
      badge.className = "badge locked";
      sessionEl.textContent = "—";
      lastEl.textContent = "—";
    }
  });
}

document.getElementById("lockNowBtn").addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  chrome.runtime.sendMessage({ type: "MANUAL_LOCK", tabId: tab?.id || null }, () => {
    refreshPopup();
  });
});

refreshPopup();
setInterval(refreshPopup, 1500);
