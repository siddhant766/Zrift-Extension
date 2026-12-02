# Zero Trust Continuous OTP Gate (`/server` + `/extension`)

## Directory Structure

```text
├── server/
│   ├── package.json       # Express + CORS dependencies and scripts
│   ├── index.js           # In-memory Map session store & OTP rotation API
│   └── test.js            # Automated endpoint verification tests
└── extension/
    ├── manifest.json      # Manifest V3 config (alarms, storage, activeTab, scripting)
    ├── background.js      # Service worker managing chrome.storage.session & 1-min alarm
    ├── content.js         # Reload detector & full-screen Shadow DOM PIN lock overlay
    ├── popup.html         # Extension session status popup
    └── popup.js           # Popup status poller & manual revoke button
```

---

## Setup & Run Instructions

### 1. Start the External Verification Server (`/server`)
```powershell
cd server
npm install
npm start
```
- Server runs on `http://127.0.0.1:3000`.
- Default Security PIN: `123456` (override via `ZT_SECURITY_PIN` environment variable).
- Run automated endpoint tests with:
  ```powershell
  npm test
  ```

### 2. Load the Chrome Extension (`/extension`)
1. Open Chrome/Edge/Brave and navigate to `chrome://extensions/`.
2. Enable **Developer mode** (top-right).
3. Click **Load unpacked** and select the `extension/` folder.

### 3. Verify Behavior
1. **Initial PIN Gate**: Open any HTTP/HTTPS webpage (e.g. `https://example.com`). The page is immediately blocked by the full-screen Security PIN modal.
2. **Unlock & Automated OTP Rotation**: Enter `123456` and click **Unlock Session**. The server returns `{ sessionId, otp, expiresIn: 90 }`, the modal disappears, and `background.js` runs `zt-otp-heartbeat` every 1 minute to verify & rotate the OTP silently.
3. **Strict Refresh Reset**: Press **F5 / Reload**. `content.js` sends `PAGE_RELOADED` to `background.js`, which revokes the `sessionId` on `/api/session/revoke`, clears `chrome.storage.session` and the alarm, and forces the PIN lock overlay to reappear immediately.
4. **Failure Lockout**: Stop the Node server or let an OTP expire (>90s). When the 1-minute alarm runs `/api/session/verify-otp` and receives `401` (or fails to connect), `background.js` revokes state and sends `LOCK_SCREEN` to re-lock the active tab.
