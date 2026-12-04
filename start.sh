#!/bin/sh
set -e

# Start internal otplib Mobile SMS service on port 4000
(cd /app/otp-sms-service && PORT=4000 node server.js) &

# Wait briefly for internal OTP service
sleep 2

# Start FastAPI ML & Zero-Trust backend on exposed port (7860 on HF Spaces, or $PORT)
cd /app/backend
exec python3 -m uvicorn main:app --host 0.0.0.0 --port "${PORT:-7860}"
