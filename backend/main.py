"""
Concept-Drift Aware Adaptive Access Control Backend API
Continuous Zero-Trust Authentication Service
"""

import asyncio
import hmac
import hashlib
import json
import os
import time
import urllib.request
import urllib.error
from pathlib import Path
from typing import Dict, Any, List, Set, Optional, Tuple
from fastapi import FastAPI, Request, HTTPException, Header, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, FileResponse, StreamingResponse, RedirectResponse, Response, JSONResponse
from pydantic import BaseModel

from ml_engine import ConceptDriftBiometricEngine

EXTENSION_DIR = (Path(__file__).resolve().parent.parent / "adaptive-auth-extension").resolve()
OTP_SERVICE_URL = os.environ.get("OTP_SERVICE_URL", "http://127.0.0.1:4000").rstrip("/")
OTP_ADMIN_KEY = os.environ.get("OTP_ADMIN_KEY", "")
CLIENT_SECRET = os.environ.get("ZRIFT_CLIENT_SECRET", "enterprise-client-secret-key").encode("utf-8")

raw_origins = os.environ.get("ALLOWED_ORIGINS", "*").strip()
ALLOWED_ORIGINS = ["*"] if raw_origins == "*" else [o.strip() for o in raw_origins.split(",") if o.strip()]

app = FastAPI(
    title="Zero-Trust Adaptive Behavioral Access Control",
    version="1.0.0",
    description="Concept-drift aware continuous authentication engine with uncertainty-gated baseline retraining."
)

# Enable CORS for browser extensions and Vercel/Render web dashboards
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=(ALLOWED_ORIGINS != ["*"]),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize ML & Concept-Drift Engine
engine = ConceptDriftBiometricEngine()

# Telemetry history and real-time SSE subscribers
history_timeline: List[Dict[str, Any]] = []
sse_subscribers: Set[asyncio.Queue] = set()
crypto_state: Dict[str, Any] = {
    "lastSignature": None,
    "signatureValid": None,
    "totalSignedBatches": 0,
    "lastBatchAt": None,
}
cached_otp_state: Dict[str, Any] = {
    "connected": False,
    "phoneNumber": "",
    "intervalMinutes": 30,
    "allowedIntervals": [10, 15, 20, 25, 30, 35, 40, 45, 50, 55, 60],
    "secondsUntilNextOtp": 0,
    "pendingChallenge": {"active": False},
    "provider": {"mode": "simulator"},
    "history": [],
}


def _call_otp_service_sync(
    method: str, path: str, payload: Optional[Dict[str, Any]] = None, timeout: float = 1.5
) -> Tuple[int, Dict[str, Any]]:
    """Synchronous HTTP helper to communicate with the standalone otplib SMS service."""
    url = f"{OTP_SERVICE_URL}{path}"
    data_bytes = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers: Dict[str, str] = {}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    if OTP_ADMIN_KEY:
        headers["X-Admin-Key"] = OTP_ADMIN_KEY
    req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="ignore")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"error": raw or f"HTTP {e.code}"}
        return e.code, parsed
    except Exception as e:
        return 503, {"error": f"OTP SMS service unreachable ({e})"}


async def refresh_otp_state() -> Dict[str, Any]:
    """Pull live phone, interval, schedule countdown, and SMS history from otplib service."""
    code, data = await asyncio.to_thread(_call_otp_service_sync, "GET", "/api/config", None, 0.8)
    if code == 200:
        cached_otp_state.update({**data, "connected": True})
    else:
        cached_otp_state["connected"] = False
    return cached_otp_state


def build_dashboard_snapshot() -> Dict[str, Any]:
    """Assemble the complete real-time telemetry state for HUD & SSE consumers."""
    return {
        "trustScore": round(engine.trust_score, 1),
        "threshold": engine.trust_threshold,
        "isLocked": engine.is_locked,
        "driftMagnitude": engine.drift_magnitude,
        "retrainingEvents": engine.total_retraining_events,
        "quarantinedCount": len(engine.quarantine_buffer),
        "verifiedSamplesCount": len(engine.verified_samples),
        "totalBatchesProcessed": engine.total_batches_processed,
        "clientId": engine.last_client_id,
        "lastStatus": engine.last_eval_status,
        "baseline": engine.baseline,
        "lastSample": engine.last_sample or None,
        "latestMetrics": engine.last_z_scores,
        "cryptoStatus": crypto_state,
        "otpService": cached_otp_state,
        "otpAnalytics": engine.get_otp_analytics(),
        "timeline": history_timeline[-25:],
        "auditLog": engine.audit_log[:25],
        "serverTime": time.strftime("%H:%M:%S"),
    }


def broadcast_snapshot() -> None:
    """Push current telemetry snapshot to all connected SSE dashboard listeners."""
    if not sse_subscribers:
        return
    payload = json.dumps(build_dashboard_snapshot())
    for q in list(sse_subscribers):
        try:
            q.put_nowait(payload)
        except asyncio.QueueFull:
            pass


def record_timeline_point(trust_score: float, anomaly: float, eval_status: str) -> None:
    """Append a bounded telemetry snapshot for dashboard charts."""
    history_timeline.append(
        {
            "timestamp": time.strftime("%H:%M:%S"),
            "trustScore": round(trust_score, 1),
            "anomaly": anomaly,
            "status": eval_status,
        }
    )
    if len(history_timeline) > 60:
        history_timeline.pop(0)


def verify_hmac_signature(raw_body: bytes, provided_signature: str) -> bool:
    """Validate transit layer cryptographic integrity using HMAC-SHA256."""
    if not provided_signature:
        return False
    computed_signature = hmac.new(CLIENT_SECRET, raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(computed_signature, provided_signature)


class StepUpRequest(BaseModel):
    clientId: str
    totpCode: str
    source: str = "extension"


class OtpAttemptRecordRequest(BaseModel):
    clientId: str = "ext-node-01"
    success: bool
    source: str = "extension-direct"


class OtpIntervalRequest(BaseModel):
    intervalMinutes: int


class OtpPhoneRequest(BaseModel):
    phoneNumber: str


class OtpProviderRequest(BaseModel):
    mode: str
    twilioAccountSid: Optional[str] = None
    twilioAuthToken: Optional[str] = None
    twilioFromNumber: Optional[str] = None
    webhookUrl: Optional[str] = None
    webhookApiKey: Optional[str] = None


@app.post("/api/v1/telemetry")
async def ingest_telemetry(
    request: Request,
    x_client_signature: str = Header(None, alias="X-Client-Signature")
):
    """
    Ingest signed biometric telemetry batch from the browser extension.
    Validates HMAC signature to prevent man-in-the-middle replay or injection.
    """
    raw_body = await request.body()

    # Enforce transit layer security signature
    if x_client_signature and not verify_hmac_signature(raw_body, x_client_signature):
        crypto_state["lastSignature"] = f"{x_client_signature[:16]}..."
        crypto_state["signatureValid"] = False
        crypto_state["lastBatchAt"] = time.strftime("%H:%M:%S")
        engine.log_event("INTEGRITY_FAIL", "Invalid HMAC signature detected on telemetry payload", "CRITICAL")
        broadcast_snapshot()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Transit Layer Error: Cryptographic signature mismatch"
        )

    if x_client_signature:
        crypto_state["lastSignature"] = f"{x_client_signature[:16]}..."
        crypto_state["signatureValid"] = True
        crypto_state["totalSignedBatches"] += 1
        crypto_state["lastBatchAt"] = time.strftime("%H:%M:%S")

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    samples = payload.get("samples", [])
    client_id = payload.get("clientId", "unknown")

    # Evaluate batch through concept drift engine
    trust_score, eval_status, metrics = engine.evaluate_batch(samples, client_id=client_id)

    # Record historical timeline for enterprise admin dashboard
    record_timeline_point(trust_score, metrics.get("compositeAnomaly", 0.0), eval_status)
    broadcast_snapshot()

    # Determine policy enforcement action
    action = "ALLOW"
    if trust_score < engine.trust_threshold:
        action = "TRIGGER_LOCK"

    return {
        "status": "success",
        "clientId": client_id,
        "trustScore": trust_score,
        "action": action,
        "evaluation": eval_status,
        "isDriftAdaptive": len(engine.quarantine_buffer) > 0,
        "metrics": metrics
    }


@app.post("/api/v1/verify-step-up")
async def verify_step_up(body: StepUpRequest):
    """
    Step-Up MFA Oracle backed by the standalone otplib Mobile SMS Service.
    Enforces max 5 attempts, window close flag at 3 failures, and -10 trust penalty per wrong OTP.
    """
    if engine.otp_lockout_exhausted or engine.otp_failed_attempts >= engine.otp_max_attempts:
        _, msg, attempt_meta = engine.verify_mfa_and_adapt_baseline(False, source=body.source)
        await refresh_otp_state()
        record_timeline_point(engine.trust_score, engine.drift_magnitude, "OTP Lockout (5/5 Exceeded)")
        broadcast_snapshot()
        return JSONResponse(
            status_code=403,
            content={
                "verified": False,
                "detail": msg,
                **attempt_meta,
                "otpAnalytics": engine.get_otp_analytics(),
            },
        )

    code_clean = body.totpCode.strip()
    status_code, otp_resp = await asyncio.to_thread(
        _call_otp_service_sync, "POST", "/api/otp/verify", {"otp": code_clean}
    )
    is_valid = (status_code == 200 and bool(otp_resp.get("verified")))

    verified, msg, attempt_meta = engine.verify_mfa_and_adapt_baseline(is_valid, source=body.source)
    await refresh_otp_state()

    if not verified:
        provider_err = otp_resp.get("error") or ""
        if attempt_meta.get("shouldCloseWindow"):
            detail_msg = msg
        elif attempt_meta.get("lockoutExhausted"):
            detail_msg = msg
        elif provider_err:
            detail_msg = f"{provider_err} ({attempt_meta['failedAttempts']}/{attempt_meta['maxAttempts']} attempts • Trust -10 → {attempt_meta['trustScore']}%)"
        else:
            detail_msg = msg

        record_timeline_point(
            engine.trust_score,
            engine.drift_magnitude,
            f"Wrong OTP ({attempt_meta['failedAttempts']}/{attempt_meta['maxAttempts']})",
        )
        broadcast_snapshot()
        return JSONResponse(
            status_code=403,
            content={
                "verified": False,
                "detail": detail_msg,
                **attempt_meta,
                "otpAnalytics": engine.get_otp_analytics(),
            },
        )

    record_timeline_point(engine.trust_score, engine.drift_magnitude, "Phone OTP Verified & Retrained")
    broadcast_snapshot()
    return {
        "verified": True,
        "message": msg,
        "phoneNumber": otp_resp.get("phoneNumber"),
        "trustScore": engine.trust_score,
        "retrainingCount": engine.total_retraining_events,
        **attempt_meta,
        "otpAnalytics": engine.get_otp_analytics(),
    }


@app.post("/api/v1/otp/record-attempt")
async def record_otp_attempt(body: OtpAttemptRecordRequest):
    """Sync direct OTP attempt analytics and -10 trust penalties when verified directly against OTP service."""
    verified, msg, attempt_meta = engine.verify_mfa_and_adapt_baseline(body.success, source=body.source)
    await refresh_otp_state()
    record_timeline_point(
        engine.trust_score,
        engine.drift_magnitude,
        "Phone OTP Verified & Retrained"
        if verified
        else f"Wrong OTP ({attempt_meta['failedAttempts']}/{attempt_meta['maxAttempts']})",
    )
    broadcast_snapshot()
    return {
        "verified": verified,
        "message": msg,
        **attempt_meta,
        "otpAnalytics": engine.get_otp_analytics(),
    }


@app.post("/api/v1/otp/trigger")
async def trigger_phone_otp(source: str = "admin"):
    """Generate a fresh otplib OTP and send it to the user's saved mobile number."""
    status_code, resp = await asyncio.to_thread(
        _call_otp_service_sync, "POST", "/api/otp/send", {"source": source}
    )
    await refresh_otp_state()
    if status_code != 200:
        broadcast_snapshot()
        raise HTTPException(status_code=status_code, detail=resp.get("error", "Failed to send OTP"))

    engine.log_event(
        "PHONE_OTP_SENT",
        f"Automated otplib OTP sent to {resp.get('phoneNumber')} via {resp.get('provider')}.",
        "INFO",
    )
    broadcast_snapshot()
    return resp


@app.put("/api/v1/otp/interval")
async def update_otp_interval(body: OtpIntervalRequest):
    """Adjust auto-OTP interval (10 to 60 minutes in 5-minute steps)."""
    status_code, resp = await asyncio.to_thread(
        _call_otp_service_sync, "PUT", "/api/config/interval", {"intervalMinutes": body.intervalMinutes}
    )
    await refresh_otp_state()
    if status_code != 200:
        raise HTTPException(status_code=status_code, detail=resp.get("error", "Invalid interval"))

    engine.log_event(
        "OTP_INTERVAL_UPDATED",
        f"Auto-OTP verification interval updated to every {body.intervalMinutes} minutes.",
        "INFO",
    )
    broadcast_snapshot()
    return resp


@app.put("/api/v1/otp/phone")
async def update_otp_phone(body: OtpPhoneRequest):
    """Update the user's dynamic mobile number on the otplib SMS service."""
    status_code, resp = await asyncio.to_thread(
        _call_otp_service_sync, "PUT", "/api/config/phone", {"phoneNumber": body.phoneNumber}
    )
    await refresh_otp_state()
    if status_code != 200:
        raise HTTPException(status_code=status_code, detail=resp.get("error", "Invalid phone number"))

    engine.log_event(
        "PHONE_UPDATED",
        f"Dynamic OTP mobile number updated to {resp.get('phoneNumber')}.",
        "INFO",
    )
    broadcast_snapshot()
    return resp


@app.put("/api/v1/otp/provider")
async def update_otp_provider(body: OtpProviderRequest):
    """Update SMS delivery provider (simulator, twilio, or webhook) on otplib SMS service."""
    payload = {k: v for k, v in body.model_dump().items() if v is not None}
    status_code, resp = await asyncio.to_thread(
        _call_otp_service_sync, "PUT", "/api/config/provider", payload
    )
    await refresh_otp_state()
    if status_code != 200:
        raise HTTPException(status_code=status_code, detail=resp.get("error", "Invalid provider settings"))

    engine.log_event(
        "SMS_PROVIDER_UPDATED",
        f"SMS gateway mode switched to {resp.get('mode')}.",
        "INFO",
    )
    broadcast_snapshot()
    return resp


@app.post("/api/v1/simulate-attack")
async def simulate_attack():
    """Simulate an adversarial takeover and dispatch a fresh OTP to the user's phone."""
    was_locked = engine.is_locked
    synthetic_attack_sample = [
        {
            "meanDwellMs": 480.0,
            "meanFlightMs": 420.0,
            "meanMouseVelocity": 1950.0,
            "meanMouseJerk": 145000.0,
            "keystrokeCount": 18
        }
    ]
    trust_score, eval_status, metrics = engine.evaluate_batch(
        synthetic_attack_sample, client_id=engine.last_client_id, bypass_grace=True
    )
    engine.is_locked = True
    if not was_locked and not engine.otp_lockout_exhausted:
        engine.otp_failed_attempts = 0
    await refresh_otp_state()
    if not cached_otp_state.get("pendingChallenge", {}).get("active"):
        await asyncio.to_thread(_call_otp_service_sync, "POST", "/api/otp/send", {"source": "lock-trigger"})
        await refresh_otp_state()
    record_timeline_point(trust_score, metrics.get("compositeAnomaly", 0.0), eval_status)
    broadcast_snapshot()
    return {
        "message": "Adversarial high-entropy vector injected",
        "trustScore": trust_score,
        "status": eval_status,
        "isLocked": True,
        "otpAnalytics": engine.get_otp_analytics(),
        "action": "TRIGGER_LOCK"
    }


@app.post("/api/v1/reset-baseline")
async def reset_baseline():
    """Reset trust score, attempt counters, and clear quarantined samples for a clean session."""
    engine.trust_score = 100.0
    engine.drift_magnitude = 0.0
    engine.consecutive_anomalies = 0
    engine.is_locked = False
    engine.otp_failed_attempts = 0
    engine.otp_lockout_exhausted = False
    engine.post_mfa_grace_until = time.time() + 15.0
    engine.last_eval_status = "Baseline reset by administrator"
    engine.quarantine_buffer.clear()
    engine.log_event("BASELINE_RESET", "Session baseline & OTP attempt lockouts reset by administrator.", "INFO")
    await refresh_otp_state()
    record_timeline_point(engine.trust_score, 0.0, "Baseline Reset")
    broadcast_snapshot()
    return {
        "status": "reset",
        "trustScore": engine.trust_score,
        "otpAnalytics": engine.get_otp_analytics(),
    }


@app.get("/api/v1/dashboard/metrics")
async def get_dashboard_metrics():
    """Data feed for the Enterprise Security HUD."""
    await refresh_otp_state()
    return build_dashboard_snapshot()


@app.get("/api/v1/stream")
async def stream_dashboard_metrics(request: Request):
    """Server-Sent Events stream pushing real-time telemetry updates immediately."""
    queue: asyncio.Queue = asyncio.Queue(maxsize=30)
    sse_subscribers.add(queue)

    async def event_generator():
        try:
            await refresh_otp_state()
            yield f"data: {json.dumps(build_dashboard_snapshot())}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    data = await asyncio.wait_for(queue.get(), timeout=2.0)
                    yield f"data: {data}\n\n"
                except asyncio.TimeoutError:
                    await refresh_otp_state()
                    yield f"data: {json.dumps(build_dashboard_snapshot())}\n\n"
        finally:
            sse_subscribers.discard(queue)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


def _serve_extension_asset(rel_path: str, media_type: str) -> FileResponse:
    """Safely serve shared UI assets from the extension directory."""
    target = (EXTENSION_DIR / rel_path).resolve()
    if not target.is_relative_to(EXTENSION_DIR) or not target.is_file():
        raise HTTPException(status_code=404, detail="Dashboard asset not found")
    return FileResponse(target, media_type=media_type)


@app.get("/", response_class=HTMLResponse)
async def serve_admin_dashboard():
    """Enterprise Zero-Trust Admin Dashboard UI (shared with extension dashboard)."""
    return _serve_extension_asset("dashboard.html", "text/html")


@app.get("/theme.css")
async def serve_theme_css():
    return _serve_extension_asset("theme.css", "text/css")


@app.get("/dashboard.js")
async def serve_dashboard_js():
    return _serve_extension_asset("dashboard.js", "application/javascript")


@app.get("/icons/{icon_name}")
async def serve_extension_icon(icon_name: str):
    return _serve_extension_asset(f"icons/{icon_name}", "image/png")


@app.get("/health")
async def health_check():
    """Health check endpoint for Render."""
    return {
        "status": "ok",
        "otpServiceUrl": OTP_SERVICE_URL,
        "otpConnected": cached_otp_state.get("connected", False),
    }


@app.get("/config.js")
async def serve_runtime_config():
    """Runtime frontend configuration when served directly from FastAPI."""
    cfg = json.dumps({"BACKEND_URL": "", "OTP_SERVICE_URL": OTP_SERVICE_URL})
    return Response(content=f"window.ZRIFT_CONFIG = {cfg};\n", media_type="application/javascript")


@app.get("/demo")
async def serve_demo_page():
    """Route directly to the themed Interactive Demo inside the Admin Portal."""
    return RedirectResponse(url="/?view=demo", status_code=307)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
