const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const path = require("path");
const { authenticator } = require("otplib");

const { createStore } = require("./store");
const { sendSms } = require("./smsProvider");

const PORT = Number(process.env.PORT || 4000);
const CHALLENGE_TTL_SECONDS = 300; // 5-minute validity window to read SMS & verify
const ALLOWED_INTERVALS = [10, 15, 20, 25, 30, 35, 40, 45, 50, 55, 60];
const E164_REGEX = /^\+[1-9]\d{6,14}$/;

authenticator.options = {
  digits: 6,
  step: CHALLENGE_TTL_SECONDS,
  window: 1
};

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a ?? ""), "utf8");
  const bufB = Buffer.from(String(b ?? ""), "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function createRateLimiter(maxRequests, windowMs) {
  const hits = new Map();
  return (req, res, next) => {
    const key = req.ip || req.socket?.remoteAddress || "unknown";
    const now = Date.now();
    const recent = (hits.get(key) || []).filter((ts) => now - ts < windowMs);
    if (recent.length >= maxRequests) {
      return res.status(429).json({ error: "Too many OTP requests. Please wait a minute and try again." });
    }
    recent.push(now);
    hits.set(key, recent);
    next();
  };
}

function maskSecret(val) {
  if (!val) return "";
  if (val.length <= 6) return "••••••";
  return `${val.slice(0, 3)}••••${val.slice(-3)}`;
}

function isValidInterval(minutes) {
  const num = Number(minutes);
  return Number.isInteger(num) && num >= 10 && num <= 60 && num % 5 === 0;
}

function createApp(dataFilePath, adminKey = process.env.ADMIN_API_KEY || "") {
  const store = createStore(dataFilePath);
  const app = express();
  const allowedOrigins = (process.env.ALLOWED_ORIGINS || "*")
    .split(",")
    .map((o) => o.trim())
    .filter(Boolean);

  app.set("trust proxy", 1);
  app.use(
    cors({
      origin: allowedOrigins.includes("*") ? true : allowedOrigins
    })
  );
  app.use(express.json());
  app.use(express.static(path.join(__dirname, "public")));

  const requireAdminKey = (req, res, next) => {
    if (!adminKey) return next();
    const headerKey = req.header("X-Admin-Key") || "";
    const bearer = (req.header("Authorization") || "").replace(/^Bearer\s+/i, "");
    const provided = headerKey || bearer;
    if (!provided || !safeEqual(provided, adminKey)) {
      return res.status(401).json({ error: "Unauthorized: valid Admin API key required." });
    }
    return next();
  };

  const otpSendLimiter = createRateLimiter(12, 60 * 1000);
  const otpVerifyLimiter = createRateLimiter(24, 60 * 1000);

  async function issueAndDispatchOtp({ phoneOverride = null, source = "manual" } = {}) {
    let state = store.read();

    if (phoneOverride) {
      const cleaned = String(phoneOverride).replace(/[\s()-]/g, "");
      if (!E164_REGEX.test(cleaned)) {
        const err = new Error("Invalid E.164 phone number format (e.g. +919876543210).");
        err.statusCode = 400;
        throw err;
      }
      state = store.update((cur) => ({ ...cur, phoneNumber: cleaned }));
    }

    if (!state.phoneNumber) {
      const err = new Error("No mobile number configured. Save a phone number first.");
      err.statusCode = 400;
      throw err;
    }

    // Rotate secret per challenge so every dispatched otplib OTP is fresh & single-use
    const challengeSecret = authenticator.generateSecret();
    const otp = authenticator.generate(challengeSecret);
    const now = Date.now();
    const expiresAt = now + CHALLENGE_TTL_SECONDS * 1000;

    try {
      const result = await sendSms({
        phoneNumber: state.phoneNumber,
        otp,
        expiresIn: CHALLENGE_TTL_SECONDS,
        providerConfig: state.provider
      });

      const challenge = {
        secret: challengeSecret,
        createdAt: now,
        expiresAt,
        source,
        verified: false
      };

      const record = {
        timestamp: new Date().toLocaleTimeString(),
        phoneNumber: state.phoneNumber,
        provider: result.provider,
        messageId: result.messageId,
        source,
        status: "SENT",
        simulatedOtp: result.simulatedOtp
      };

      const nextTriggerAt = now + state.intervalMinutes * 60 * 1000;
      store.update((cur) => ({
        ...cur,
        secret: challengeSecret,
        activeChallenge: challenge,
        nextTriggerAt,
        history: [record, ...cur.history].slice(0, 30)
      }));

      return {
        status: "sent",
        phoneNumber: state.phoneNumber,
        provider: result.provider,
        messageId: result.messageId,
        expiresIn: CHALLENGE_TTL_SECONDS,
        intervalMinutes: state.intervalMinutes,
        nextTriggerAt,
        source,
        simulatedOtp: result.simulatedOtp
      };
    } catch (err) {
      const failRecord = {
        timestamp: new Date().toLocaleTimeString(),
        phoneNumber: state.phoneNumber,
        provider: state.provider.mode,
        messageId: null,
        source,
        status: `FAILED: ${err.message}`,
        simulatedOtp: null
      };
      store.update((cur) => ({
        ...cur,
        history: [failRecord, ...cur.history].slice(0, 30)
      }));
      err.statusCode = 502;
      throw err;
    }
  }

  function buildPublicConfig() {
    const state = store.read();
    const now = Date.now();
    const active =
      state.activeChallenge &&
      !state.activeChallenge.verified &&
      now <= state.activeChallenge.expiresAt;
    const latestSim =
      active && state.provider.mode === "simulator" && state.history[0]?.status === "SENT"
        ? state.history[0].simulatedOtp
        : null;

    return {
      phoneNumber: state.phoneNumber,
      intervalMinutes: state.intervalMinutes,
      allowedIntervals: ALLOWED_INTERVALS,
      nextTriggerAt: state.nextTriggerAt,
      secondsUntilNextOtp: Math.max(0, Math.round((state.nextTriggerAt - now) / 1000)),
      stepSeconds: CHALLENGE_TTL_SECONDS,
      timeRemaining: active
        ? Math.max(0, Math.round((state.activeChallenge.expiresAt - now) / 1000))
        : 0,
      pendingChallenge: active
        ? {
            active: true,
            source: state.activeChallenge.source,
            createdAt: state.activeChallenge.createdAt,
            expiresAt: state.activeChallenge.expiresAt,
            expiresIn: Math.max(0, Math.round((state.activeChallenge.expiresAt - now) / 1000)),
            simulatedOtp: latestSim
          }
        : { active: false },
      provider: {
        mode: state.provider.mode,
        twilioAccountSid: state.provider.twilioAccountSid,
        twilioAuthTokenSet: Boolean(state.provider.twilioAuthToken),
        twilioAuthTokenMasked: maskSecret(state.provider.twilioAuthToken),
        twilioFromNumber: state.provider.twilioFromNumber,
        webhookUrl: state.provider.webhookUrl,
        webhookApiKeySet: Boolean(state.provider.webhookApiKey)
      },
      history: state.history.slice(0, 25)
    };
  }

  app.get("/health", (_req, res) => {
    const cfg = buildPublicConfig();
    res.status(200).json({
      status: "ok",
      port: PORT,
      providerMode: cfg.provider.mode,
      hasPhoneNumber: Boolean(cfg.phoneNumber),
      intervalMinutes: cfg.intervalMinutes,
      secondsUntilNextOtp: cfg.secondsUntilNextOtp,
      pendingChallenge: cfg.pendingChallenge.active
    });
  });

  app.get("/api/config", requireAdminKey, (_req, res) => {
    res.status(200).json(buildPublicConfig());
  });

  app.put("/api/config/phone", requireAdminKey, (req, res) => {
    const raw = String(req.body?.phoneNumber || "").replace(/[\s()-]/g, "");
    const rotateSecret = Boolean(req.body?.rotateSecret);

    if (!E164_REGEX.test(raw)) {
      return res.status(400).json({
        error: "Enter a valid international E.164 phone number (e.g. +919876543210 or +14155552671)."
      });
    }

    const updated = store.update((cur) => ({
      ...cur,
      phoneNumber: raw,
      secret: rotateSecret || !cur.secret ? authenticator.generateSecret() : cur.secret
    }));

    return res.status(200).json({
      status: "updated",
      phoneNumber: updated.phoneNumber,
      secretRotated: rotateSecret
    });
  });

  app.put("/api/config/interval", requireAdminKey, (req, res) => {
    const minutes = Number(req.body?.intervalMinutes);
    if (!isValidInterval(minutes)) {
      return res.status(400).json({
        error: "Interval must be between 10 and 60 minutes in 5-minute increments."
      });
    }

    const nextTriggerAt = Date.now() + minutes * 60 * 1000;
    store.update((cur) => ({
      ...cur,
      intervalMinutes: minutes,
      nextTriggerAt
    }));

    return res.status(200).json({
      status: "updated",
      intervalMinutes: minutes,
      nextTriggerAt,
      secondsUntilNextOtp: minutes * 60
    });
  });

  app.put("/api/config/provider", requireAdminKey, (req, res) => {
    const {
      mode,
      twilioAccountSid,
      twilioAuthToken,
      twilioFromNumber,
      webhookUrl,
      webhookApiKey
    } = req.body || {};

    if (!["simulator", "twilio", "webhook"].includes(mode)) {
      return res.status(400).json({ error: "Invalid provider mode. Use simulator, twilio, or webhook." });
    }

    const updated = store.update((cur) => ({
      ...cur,
      provider: {
        mode,
        twilioAccountSid: twilioAccountSid !== undefined ? String(twilioAccountSid).trim() : cur.provider.twilioAccountSid,
        twilioAuthToken:
          twilioAuthToken && !String(twilioAuthToken).includes("••••")
            ? String(twilioAuthToken).trim()
            : cur.provider.twilioAuthToken,
        twilioFromNumber: twilioFromNumber !== undefined ? String(twilioFromNumber).trim() : cur.provider.twilioFromNumber,
        webhookUrl: webhookUrl !== undefined ? String(webhookUrl).trim() : cur.provider.webhookUrl,
        webhookApiKey:
          webhookApiKey && !String(webhookApiKey).includes("••••")
            ? String(webhookApiKey).trim()
            : cur.provider.webhookApiKey
      }
    }));

    return res.status(200).json({
      status: "updated",
      mode: updated.provider.mode
    });
  });

  app.post("/api/otp/send", requireAdminKey, otpSendLimiter, async (req, res) => {
    try {
      const result = await issueAndDispatchOtp({
        phoneOverride: req.body?.phoneNumber || null,
        source: req.body?.source || "manual"
      });
      return res.status(200).json(result);
    } catch (err) {
      return res.status(err.statusCode || 500).json({ error: err.message });
    }
  });

  app.post("/api/otp/verify", requireAdminKey, otpVerifyLimiter, (req, res) => {
    const token = String(req.body?.otp || "").trim();
    if (!/^\d{6}$/.test(token)) {
      return res.status(400).json({ verified: false, error: "OTP must be 6 digits." });
    }

    const state = store.read();
    const challenge = state.activeChallenge;

    if (!challenge || challenge.verified || Date.now() > challenge.expiresAt) {
      return res.status(401).json({
        verified: false,
        error: "No active OTP challenge or OTP expired. Request a new OTP."
      });
    }

    const valid = authenticator.check(token, challenge.secret);
    if (!valid) {
      const failLog = {
        timestamp: new Date().toLocaleTimeString(),
        phoneNumber: state.phoneNumber,
        provider: state.provider.mode,
        messageId: null,
        source: "verify",
        status: "VERIFY_FAILED",
        simulatedOtp: null
      };
      store.update((cur) => ({
        ...cur,
        history: [failLog, ...cur.history].slice(0, 30)
      }));
      return res.status(401).json({
        verified: false,
        error: "Invalid OTP code. Check the OTP sent to your mobile."
      });
    }

    const nextTriggerAt = Date.now() + state.intervalMinutes * 60 * 1000;
    const okLog = {
      timestamp: new Date().toLocaleTimeString(),
      phoneNumber: state.phoneNumber,
      provider: state.provider.mode,
      messageId: null,
      source: "verify",
      status: "VERIFIED",
      simulatedOtp: null
    };

    store.update((cur) => ({
      ...cur,
      activeChallenge: { ...cur.activeChallenge, verified: true },
      nextTriggerAt,
      history: [okLog, ...cur.history].slice(0, 30)
    }));

    return res.status(200).json({
      verified: true,
      phoneNumber: state.phoneNumber,
      intervalMinutes: state.intervalMinutes,
      nextTriggerAt,
      message: "OTP verified via otplib."
    });
  });

  app.locals.issueAndDispatchOtp = issueAndDispatchOtp;
  app.locals.store = store;
  return app;
}

if (require.main === module) {
  process.on("uncaughtException", (err) => {
    console.error("[OTP Service] Uncaught exception kept server alive:", err);
  });
  process.on("unhandledRejection", (reason) => {
    console.error("[OTP Service] Unhandled rejection kept server alive:", reason);
  });

  const app = createApp();

  // Automated background OTP scheduler based on user's 10–60 min interval
  setInterval(async () => {
    const state = app.locals.store.read();
    const now = Date.now();
    const hasPending =
      state.activeChallenge &&
      !state.activeChallenge.verified &&
      now <= state.activeChallenge.expiresAt;

    if (state.phoneNumber && !hasPending && now >= state.nextTriggerAt) {
      try {
        await app.locals.issueAndDispatchOtp({ source: "auto-schedule" });
        console.log(`[OTP SCHEDULER] Auto-dispatched OTP to ${state.phoneNumber} (every ${state.intervalMinutes}m)`);
      } catch (err) {
        console.warn("[OTP SCHEDULER] Dispatch skipped/failed:", err.message);
      }
    }
  }, 5000).unref();

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Standalone OTP SMS Service running on http://127.0.0.1:${PORT}`);
  });
}

module.exports = { createApp, ALLOWED_INTERVALS, isValidInterval };
