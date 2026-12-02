(() => {
  if (window.top !== window.self) return;

  const HOST_ID = "zt-pin-gate-host";
  let overlayHost = null;
  let previousOverflow = "";

  function lockDocumentScroll() {
    const target = document.documentElement;
    if (!target) return;
    previousOverflow = target.style.overflow;
    target.style.setProperty("overflow", "hidden", "important");
  }

  function restoreDocumentScroll() {
    const target = document.documentElement;
    if (!target) return;
    if (previousOverflow) {
      target.style.overflow = previousOverflow;
    } else {
      target.style.removeProperty("overflow");
    }
  }

  function removeLockOverlay() {
    if (overlayHost) {
      overlayHost.remove();
      overlayHost = null;
    }
    const existing = document.getElementById(HOST_ID);
    if (existing) existing.remove();
    restoreDocumentScroll();
  }

  function showLockOverlay(reasonText) {
    if (overlayHost || document.getElementById(HOST_ID)) {
      return;
    }

    const mount = () => {
      if (overlayHost || document.getElementById(HOST_ID)) return;

      overlayHost = document.createElement("div");
      overlayHost.id = HOST_ID;
      const shadow = overlayHost.attachShadow({ mode: "closed" });

      shadow.innerHTML = `
        <style>
          :host {
            all: initial;
          }
          .backdrop {
            position: fixed;
            inset: 0;
            z-index: 2147483647;
            background: rgba(9, 13, 22, 0.94);
            backdrop-filter: blur(12px);
            -webkit-backdrop-filter: blur(12px);
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 16px;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            color: #f8fafc;
          }
          .card {
            width: 100%;
            max-width: 390px;
            background: #0f172a;
            border: 1px solid #1e293b;
            border-radius: 18px;
            padding: 28px 24px;
            text-align: center;
            box-shadow: 0 25px 60px rgba(0, 0, 0, 0.75);
          }
          .icon-ring {
            width: 52px;
            height: 52px;
            margin: 0 auto 14px;
            border-radius: 50%;
            background: rgba(56, 189, 248, 0.14);
            border: 1px solid rgba(56, 189, 248, 0.35);
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 22px;
          }
          h2 {
            margin: 0 0 8px;
            font-size: 20px;
            font-weight: 700;
            color: #f8fafc;
            letter-spacing: -0.02em;
          }
          p {
            margin: 0 0 18px;
            font-size: 13px;
            line-height: 1.5;
            color: #94a3b8;
          }
          .pin-input {
            width: 100%;
            box-sizing: border-box;
            padding: 12px 14px;
            border-radius: 10px;
            border: 1px solid #334155;
            background: #1e293b;
            color: #f8fafc;
            font-size: 20px;
            font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
            letter-spacing: 6px;
            text-align: center;
            outline: none;
            margin-bottom: 12px;
          }
          .pin-input:focus {
            border-color: #38bdf8;
            box-shadow: 0 0 0 3px rgba(56, 189, 248, 0.2);
          }
          .unlock-btn {
            width: 100%;
            padding: 12px 16px;
            border: none;
            border-radius: 10px;
            background: #2563eb;
            color: #ffffff;
            font-size: 14px;
            font-weight: 600;
            cursor: pointer;
          }
          .unlock-btn:hover {
            background: #1d4ed8;
          }
          .unlock-btn:disabled {
            opacity: 0.65;
            cursor: wait;
          }
          .error {
            margin-top: 10px;
            font-size: 12.5px;
            color: #f87171;
            min-height: 18px;
          }
          .hint {
            margin-top: 8px;
            font-size: 11px;
            color: #64748b;
          }
        </style>
        <div class="backdrop" role="dialog" aria-modal="true" aria-label="Zero Trust Security PIN Gate">
          <div class="card">
            <div class="icon-ring">🔒</div>
            <h2>Zero-Trust Session Locked</h2>
            <p id="ztReason"></p>
            <input
              id="ztPinInput"
              class="pin-input"
              type="password"
              inputmode="numeric"
              maxlength="12"
              placeholder="••••••"
              autocomplete="off"
              autofocus
            />
            <button id="ztSubmitBtn" class="unlock-btn" type="button">Unlock Session</button>
            <div id="ztError" class="error"></div>
            <div class="hint">Automated background OTP rotation activates after unlock (every 60s).</div>
          </div>
        </div>
      `;

      const reasonEl = shadow.getElementById("ztReason");
      const pinInput = shadow.getElementById("ztPinInput");
      const submitBtn = shadow.getElementById("ztSubmitBtn");
      const errorEl = shadow.getElementById("ztError");

      reasonEl.textContent =
        reasonText || "Enter your Security PIN to initialize a continuous Zero-Trust OTP session.";

      const submitPin = () => {
        const pin = pinInput.value.trim();
        if (!pin) {
          errorEl.textContent = "Please enter your Security PIN.";
          pinInput.focus();
          return;
        }

        submitBtn.disabled = true;
        submitBtn.textContent = "Verifying PIN...";
        errorEl.textContent = "";

        chrome.runtime.sendMessage({ type: "SUBMIT_PIN", pin }, (res) => {
          submitBtn.disabled = false;
          submitBtn.textContent = "Unlock Session";

          if (chrome.runtime.lastError) {
            errorEl.textContent = "Extension background service unavailable.";
            return;
          }

          if (res && res.ok) {
            removeLockOverlay();
          } else {
            errorEl.textContent = (res && res.error) || "Invalid Security PIN.";
            pinInput.value = "";
            pinInput.focus();
          }
        });
      };

      submitBtn.addEventListener("click", submitPin);
      pinInput.addEventListener("keydown", (e) => {
        e.stopPropagation();
        if (e.key === "Enter") {
          submitPin();
        }
      });

      lockDocumentScroll();
      document.documentElement.appendChild(overlayHost);
      setTimeout(() => pinInput.focus(), 50);
    };

    if (document.documentElement) {
      mount();
    } else {
      document.addEventListener("DOMContentLoaded", mount, { once: true });
    }
  }

  // Detect navigation/reload on script startup:
  // - On actual browser reload ("reload"): immediately revoke session and lock screen.
  // - On normal navigation ("navigate" / "back_forward"): preserve active session if already authenticated.
  const navEntries = performance.getEntriesByType("navigation");
  const navigationType = navEntries.length > 0 ? navEntries[0].type : "navigate";

  if (navigationType === "reload") {
    showLockOverlay("Page reloaded: previous session was revoked. Re-enter your Security PIN.");
    chrome.runtime.sendMessage({ type: "PAGE_RELOADED", navigationType }, () => {
      void chrome.runtime.lastError;
    });
  } else {
    chrome.runtime.sendMessage({ type: "CHECK_SESSION", navigationType }, (res) => {
      if (chrome.runtime.lastError || !res || !res.authenticated) {
        showLockOverlay("Enter your Security PIN to unlock this session.");
      } else {
        removeLockOverlay();
      }
    });
  }

  // Listen for background LOCK_SCREEN / UNLOCK_SCREEN triggers
  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message.type === "LOCK_SCREEN") {
      showLockOverlay(message.reason);
      sendResponse({ locked: true });
    } else if (message.type === "UNLOCK_SCREEN") {
      removeLockOverlay();
      sendResponse({ unlocked: true });
    }
  });
})();
