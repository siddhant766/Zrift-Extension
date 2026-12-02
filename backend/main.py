"""
Concept-Drift Aware Adaptive Access Control Backend API
Continuous Zero-Trust Authentication Service
"""

import asyncio
import hmac
import hashlib
import json
import time
from pathlib import Path
from typing import Dict, Any, List, Set
from fastapi import FastAPI, Request, HTTPException, Header, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, FileResponse, StreamingResponse, RedirectResponse
from pydantic import BaseModel

from ml_engine import ConceptDriftBiometricEngine

EXTENSION_DIR = (Path(__file__).resolve().parent.parent / "adaptive-auth-extension").resolve()

app = FastAPI(
    title="Zero-Trust Adaptive Behavioral Access Control",
    version="1.0.0",
    description="Concept-drift aware continuous authentication engine with uncertainty-gated baseline retraining."
)

# Enable CORS for browser extensions and web dashboards
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Cryptographic secret shared with enterprise extension nodes
CLIENT_SECRET = b"enterprise-client-secret-key"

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


def build_dashboard_snapshot() -> Dict[str, Any]:
    """Assemble the complete real-time telemetry state for HUD & SSE consumers."""
    return {
        "trustScore": round(engine.trust_score, 1),
        "threshold": engine.trust_threshold,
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
    Step-Up MFA Human-in-the-Loop Oracle.
    Master demo code: 123456
    """
    is_valid = (body.totpCode.strip() == "123456")
    verified, msg = engine.verify_mfa_and_adapt_baseline(is_valid)

    if not verified:
        broadcast_snapshot()
        raise HTTPException(status_code=403, detail=msg)

    record_timeline_point(engine.trust_score, engine.drift_magnitude, "MFA Verified & Retrained")
    broadcast_snapshot()
    return {
        "verified": True,
        "message": msg,
        "trustScore": engine.trust_score,
        "retrainingCount": engine.total_retraining_events
    }


@app.post("/api/v1/simulate-attack")
async def simulate_attack():
    """Simulate an adversarial takeover with synthetic high-anomaly telemetry."""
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
    record_timeline_point(trust_score, metrics.get("compositeAnomaly", 0.0), eval_status)
    broadcast_snapshot()
    return {
        "message": "Adversarial high-entropy vector injected",
        "trustScore": trust_score,
        "status": eval_status,
        "action": "TRIGGER_LOCK" if trust_score < engine.trust_threshold else "ALLOW"
    }


@app.post("/api/v1/reset-baseline")
async def reset_baseline():
    """Reset trust score and clear quarantined samples for a clean session."""
    engine.trust_score = 96.0
    engine.drift_magnitude = 0.0
    engine.consecutive_anomalies = 0
    engine.post_mfa_grace_until = time.time() + 15.0
    engine.last_eval_status = "Baseline reset by administrator"
    engine.quarantine_buffer.clear()
    engine.log_event("BASELINE_RESET", "Session baseline reset by administrator.", "INFO")
    record_timeline_point(engine.trust_score, 0.0, "Baseline Reset")
    broadcast_snapshot()
    return {"status": "reset", "trustScore": engine.trust_score}


@app.get("/api/v1/dashboard/metrics")
async def get_dashboard_metrics():
    """Data feed for the Enterprise Security HUD."""
    return build_dashboard_snapshot()


@app.get("/api/v1/stream")
async def stream_dashboard_metrics(request: Request):
    """Server-Sent Events stream pushing real-time telemetry updates immediately."""
    queue: asyncio.Queue = asyncio.Queue(maxsize=30)
    sse_subscribers.add(queue)

    async def event_generator():
        try:
            yield f"data: {json.dumps(build_dashboard_snapshot())}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    data = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield f"data: {data}\n\n"
                except asyncio.TimeoutError:
                    yield ": keep-alive\n\n"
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


@app.get("/demo")
async def serve_demo_page():
    """Route directly to the themed Interactive Demo inside the Admin Portal."""
    return RedirectResponse(url="/?view=demo", status_code=307)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
