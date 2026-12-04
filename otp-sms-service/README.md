# Standalone Node.js `otplib` Mobile OTP Service

A self-contained Node.js + Express + `otplib` service running on fixed port **4000** (`http://127.0.0.1:4000`) with a dynamic, user-editable phone number and pluggable SMS delivery.

## Is Real Mobile SMS Delivery Possible? How It Works
- **OTP Generation & Verification (`otplib`)**: Runs 100% locally in Node.js using `authenticator` (6-digit RFC 6238 TOTP, 60-second step).
- **Dynamic Phone Number**: Persisted in `data/user-config.json` and editable anytime via the Web UI or `PUT /api/config/phone` (E.164 format, e.g. `+919876543210`).
- **Sending to a Real Mobile Phone**: Node.js cannot access cellular carrier networks on its own—it requires an SMS gateway API:
  1. **Twilio Mode** (`mode: "twilio"`): Set `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, and `TWILIO_FROM_NUMBER` (via environment variables or the Web UI) to send real SMS messages directly to the saved mobile number.
  2. **Webhook Mode** (`mode: "webhook"`): Point to Fast2SMS, Vonage, or a local Android SMS Gateway app over HTTP POST.
  3. **Local Simulator Mode** (`mode: "simulator"`): Default zero-config mode for instant local testing with an on-screen Virtual Mobile Inbox.

## Keeping the Port Always Running
Run directly:
```powershell
cd otp-sms-service
npm start
```
Or run permanently with **PM2** (auto-restarts on crash and supports Windows startup):
```powershell
npm install -g pm2
pm2 start ecosystem.config.js
pm2 save
```
