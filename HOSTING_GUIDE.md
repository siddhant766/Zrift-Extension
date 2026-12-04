# Hosting Guide: Frontend on Vercel + Backends on Render

## Architecture Overview

| Component | Folder | Host | Purpose |
| --- | --- | --- | --- |
| **Admin Portal & Demo UI** | `frontend/` | **Vercel** | Responsive Light/Dark Zero-Trust HUD + Interactive Demo |
| **ML & Drift Core API** | `backend/` | **Render (Python)** | Continuous authentication engine, HMAC verification, SSE stream |
| **Mobile OTP SMS Service** | `otp-sms-service/` | **Render (Node.js)** | `otplib` OTP generator, adjustable 10–60m scheduler, Twilio/Webhook SMS |
| **Chrome Extension (MV3)** | `adaptive-auth-extension/` | **Chrome Browser** | Client-side keystroke/mouse sensor & Phone OTP lock overlay |

---

## Step 1: Push Your Code to GitHub
1. Verify `.gitignore` is present at the project root so `node_modules/` and `otp-sms-service/data/` are excluded.
2. Push this repository to GitHub:
   ```powershell
   git add .
   git commit -m "Prepare Vercel frontend and Render backend deployment"
   git push origin main
   ```

---

## Step 2: Deploy Both Backends on Render
You can deploy automatically via **Render Blueprint** (`render.yaml`) or manually as two Web Services:

### Option A: One-Click Blueprint (`render.yaml`)
1. Log in to **Render** (`https://dashboard.render.com`).
2. Click **New + → Blueprint** and select your GitHub repository.
3. Render detects `render.yaml` and creates:
   - `zrift-otp-sms` (Node.js service from `otp-sms-service/`)
   - `zrift-ml-backend` (Python FastAPI service from `backend/`)
4. Enter your Twilio credentials (`TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_FROM_NUMBER`) if sending real SMS (leave blank for Simulator mode).
5. After `zrift-otp-sms` finishes deploying, copy its live URL (e.g. `https://zrift-otp-sms.onrender.com`) and its generated `ADMIN_API_KEY` from **Environment**:
   - Paste them into `zrift-ml-backend` → **Environment**:
     - `OTP_SERVICE_URL` = `https://zrift-otp-sms.onrender.com`
     - `OTP_ADMIN_KEY` = `<exact ADMIN_API_KEY from zrift-otp-sms>`
6. Trigger a **Manual Deploy** on `zrift-ml-backend` and verify:
   - `https://zrift-otp-sms.onrender.com/health` returns `{"status":"ok", ...}`
   - `https://zrift-ml-backend.onrender.com/health` returns `{"status":"ok", "otpConnected":true, ...}`

*(Tip: Render free tier services spin down after 15 minutes of inactivity and use ephemeral local disks; add a Render Disk mounted at `/var/data` with `DATA_FILE=/var/data/user-config.json` on `zrift-otp-sms` to persist your phone number across redeploys.)*

---

## Step 3: Deploy the Frontend on Vercel
1. Log in to **Vercel** (`https://vercel.com`) and click **Add New… → Project**.
2. Import the **same GitHub repository**.
3. Set **Root Directory** to `frontend`.
4. Confirm build settings (auto-detected from `frontend/vercel.json`):
   - **Build Command**: `npm run build`
   - **Output Directory**: `dist`
5. Add **Environment Variables**:
   - `BACKEND_URL` = `https://zrift-ml-backend.onrender.com`
   - `OTP_SERVICE_URL` = `https://zrift-otp-sms.onrender.com`
6. Click **Deploy**.
7. *(Optional CORS lock-down)* Once deployed, copy your Vercel domain (e.g. `https://your-app.vercel.app`) and set `ALLOWED_ORIGINS` on both Render services to `https://your-app.vercel.app` (or keep `*` while testing with the Chrome extension).

---

## Step 4: Connect the Chrome Extension (Optional)
- For **local testing**: keep [adaptive-auth-extension/config.js](adaptive-auth-extension/config.js) pointing to `http://127.0.0.1:8000` and `http://127.0.0.1:4000`.
- For **cloud testing against Render**: update `BACKEND_URL` and `OTP_SERVICE_URL` inside `adaptive-auth-extension/background.js` and `adaptive-auth-extension/config.js` to your Render URLs, then click **Reload** in `chrome://extensions/`.
