# Free Hosting Guide (No Credit Card Required)

Render **Blueprints** (`render.yaml`) ask for payment verification. Use **Option A** (100% free, zero credit card) or **Option B** (manual free services on Render without Blueprint).

---

## Option A (Recommended): Vercel (Frontend) + Hugging Face Spaces (Backends) — 100% Free, No Card

**Hugging Face Spaces (Docker SDK)** runs a persistent container with **no credit card required**, hosting **both** `backend/` and `otp-sms-service/` together on one public HTTPS URL (`https://<your-username>-zrift-backend.hf.space`).

### 1. Push Repo to GitHub
```powershell
git add .
git commit -m "Add card-free Docker backend and Vercel frontend"
git push origin main
```

### 2. Host Backends on Hugging Face Spaces (Free, No Card)
1. Sign up / log in at `https://huggingface.co` (no credit card needed).
2. Click **+ New Space**:
   - **Space name**: `zrift-backend`
   - **Select the Space SDK**: **Docker** → **Blank**
   - **Hardware**: **CPU basic • 2 vCPU • 16 GB • Free**
   - **Visibility**: Public (or Private)
3. Connect or push this repo to your Space git remote (or upload the repo files; `Dockerfile` + `start.sh` at the repo root handle both `otp-sms-service` on internal `:4000` and `backend` on `:7860` automatically!):
   ```powershell
   git remote add hf https://huggingface.co/spaces/<YOUR_HF_USERNAME>/zrift-backend
   git push hf main
   ```
4. *(Optional real SMS)* In your Space → **Settings → Variables and secrets**, add:
   - `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_FROM_NUMBER` (leave unset for Simulator mode)
5. Once the Space says **Running**, copy your direct Space URL:
   - `https://<YOUR_HF_USERNAME>-zrift-backend.hf.space`
   - Verify `https://<YOUR_HF_USERNAME>-zrift-backend.hf.space/health` returns `{"status":"ok", ...}`.

### 3. Host Frontend on Vercel (Free, No Card)
1. Log in at `https://vercel.com` with GitHub → **Add New… → Project**.
2. Import your GitHub repository and set **Root Directory** to `frontend`.
3. Add **Environment Variable**:
   - `BACKEND_URL` = `https://<YOUR_HF_USERNAME>-zrift-backend.hf.space`
4. Click **Deploy**. Your responsive Admin Portal & Interactive Demo are now live at `https://<your-project>.vercel.app`.

---

## Option B: Render Manual Web Services (Without Blueprint)
If you still prefer Render, **skip Blueprint (`render.yaml`)** and create two individual **Free** Web Services manually:
1. Render Dashboard → **New + → Web Service** (NOT Blueprint):
   - Service 1: **Root Directory** = `otp-sms-service`, **Runtime** = Node, **Build** = `npm install`, **Start** = `npm start`, **Instance Type** = **Free ($0/month)**.
   - Service 2: **Root Directory** = `backend`, **Runtime** = Python 3, **Build** = `pip install -r requirements.txt`, **Start** = `uvicorn main:app --host 0.0.0.0 --port $PORT`, **Instance Type** = **Free ($0/month)**.
2. Set `OTP_SERVICE_URL` on Service 2 to Service 1's `https://...onrender.com` URL.
3. Deploy `frontend/` on **Vercel** with `BACKEND_URL` and `OTP_SERVICE_URL`.

---

## Option C: Instant Free HTTPS From Your Own PC (Cloudflare Tunnel)
If you want your local servers (`:8000` and `:4000`) reachable publicly for free without any cloud account card:
```powershell
winget install --id Cloudflare.cloudflared
cloudflared tunnel --url http://127.0.0.1:8000
```
Pass the generated `https://....trycloudflare.com` URL as `BACKEND_URL` in Vercel or open it directly!
