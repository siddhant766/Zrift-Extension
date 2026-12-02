const express = require("express");
const cors = require("cors");
const crypto = require("crypto");

const PORT = Number(process.env.PORT || 3000);
const CONFIGURED_PIN = String(process.env.ZT_SECURITY_PIN || "123456");
const SESSION_TTL_MS = 90 * 1000; // 90 seconds (30s buffer over 1-minute alarm)

const app = express();
app.use(cors());
app.use(express.json());

/**
 * In-memory active session store:
 * Map<sessionId, { sessionId, currentOtp, expiresAt, isActive }>
 */
const sessions = new Map();

function generateOtp() {
  return String(crypto.randomInt(100000, 1000000));
}

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a ?? ""), "utf8");
  const bufB = Buffer.from(String(b ?? ""), "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

// Background sweep to prune expired sessions
setInterval(() => {
  const now = Date.now();
  for (const [id, session] of sessions.entries()) {
    if (!session.isActive || now > session.expiresAt) {
      sessions.delete(id);
    }
  }
}, 30 * 1000).unref();

/**
 * POST /api/session/init
 * Validates the user's manual Security PIN and issues a new session + initial 6-digit OTP.
 */
app.post("/api/session/init", (req, res) => {
  const { pin } = req.body || {};

  if (!pin || !safeEqual(String(pin).trim(), CONFIGURED_PIN)) {
    return res.status(401).json({
      error: "Invalid security PIN"
    });
  }

  const sessionId = crypto.randomUUID();
  const otp = generateOtp();
  const expiresAt = Date.now() + SESSION_TTL_MS;

  sessions.set(sessionId, {
    sessionId,
    currentOtp: otp,
    expiresAt,
    isActive: true
  });

  console.log(`[INIT] Session ${sessionId.slice(0, 8)}... initialized (TTL: 90s)`);
  return res.status(200).json({
    sessionId,
    otp,
    expiresIn: 90
  });
});

/**
 * POST /api/session/verify-otp
 * Verifies the active session's current OTP, rotates to a fresh 6-digit OTP, and extends TTL.
 */
app.post("/api/session/verify-otp", (req, res) => {
  const { sessionId, otp } = req.body || {};
  const session = sessionId ? sessions.get(sessionId) : null;

  if (!session || !session.isActive || Date.now() > session.expiresAt || !safeEqual(String(otp ?? "").trim(), session.currentOtp)) {
    if (sessionId) {
      sessions.delete(sessionId);
    }
    console.log(`[VERIFY FAILED] Session ${sessionId ? sessionId.slice(0, 8) : "unknown"} invalidated`);
    return res.status(401).json({
      error: "Session invalid, expired, or OTP mismatch"
    });
  }

  const nextOtp = generateOtp();
  session.currentOtp = nextOtp;
  session.expiresAt = Date.now() + SESSION_TTL_MS;

  console.log(`[ROTATE] Session ${sessionId.slice(0, 8)}... OTP verified & rotated`);
  return res.status(200).json({
    status: "verified",
    nextOtp,
    expiresIn: 90
  });
});

/**
 * POST /api/session/revoke
 * Immediately invalidates and removes an active session (e.g., on tab reload).
 */
app.post("/api/session/revoke", (req, res) => {
  const { sessionId } = req.body || {};
  if (sessionId && sessions.has(sessionId)) {
    const session = sessions.get(sessionId);
    session.isActive = false;
    sessions.delete(sessionId);
    console.log(`[REVOKE] Session ${sessionId.slice(0, 8)}... revoked`);
  }
  return res.status(200).json({ status: "revoked" });
});

app.get("/health", (_req, res) => {
  res.status(200).json({
    status: "ok",
    activeSessions: sessions.size
  });
});

if (require.main === module) {
  app.listen(PORT, "127.0.0.1", () => {
    console.log(`Zero-Trust OTP Verification Server listening on http://127.0.0.1:${PORT}`);
  });
}

module.exports = { app, sessions, CONFIGURED_PIN, SESSION_TTL_MS };
