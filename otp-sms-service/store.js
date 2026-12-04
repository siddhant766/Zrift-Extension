const fs = require("fs");
const path = require("path");
const { authenticator } = require("otplib");

const DEFAULT_DATA_FILE = path.join(__dirname, "data", "user-config.json");
const DEFAULT_INTERVAL_MINUTES = 30;

function createStore(dataFilePath = process.env.DATA_FILE || DEFAULT_DATA_FILE) {
  function ensureDir() {
    fs.mkdirSync(path.dirname(dataFilePath), { recursive: true });
  }

  function defaultState() {
    const hasTwilioEnv = Boolean(
      process.env.TWILIO_ACCOUNT_SID &&
        process.env.TWILIO_AUTH_TOKEN &&
        process.env.TWILIO_FROM_NUMBER
    );
    return {
      phoneNumber: process.env.DEFAULT_PHONE_NUMBER || "",
      secret: authenticator.generateSecret(),
      intervalMinutes: DEFAULT_INTERVAL_MINUTES,
      nextTriggerAt: Date.now() + DEFAULT_INTERVAL_MINUTES * 60 * 1000,
      activeChallenge: null,
      provider: {
        mode: hasTwilioEnv ? "twilio" : "simulator",
        twilioAccountSid: process.env.TWILIO_ACCOUNT_SID || "",
        twilioAuthToken: process.env.TWILIO_AUTH_TOKEN || "",
        twilioFromNumber: process.env.TWILIO_FROM_NUMBER || "",
        webhookUrl: process.env.SMS_WEBHOOK_URL || "",
        webhookApiKey: process.env.SMS_WEBHOOK_KEY || ""
      },
      history: []
    };
  }

  function read() {
    ensureDir();
    if (!fs.existsSync(dataFilePath)) {
      const initial = defaultState();
      fs.writeFileSync(dataFilePath, JSON.stringify(initial, null, 2), "utf8");
      return initial;
    }
    try {
      const parsed = JSON.parse(fs.readFileSync(dataFilePath, "utf8"));
      const defaults = defaultState();
      return {
        ...defaults,
        ...parsed,
        intervalMinutes: Number(parsed.intervalMinutes) || DEFAULT_INTERVAL_MINUTES,
        nextTriggerAt: Number(parsed.nextTriggerAt) || defaults.nextTriggerAt,
        provider: {
          ...defaults.provider,
          ...(parsed.provider || {})
        },
        history: Array.isArray(parsed.history) ? parsed.history : []
      };
    } catch (_) {
      const fallback = defaultState();
      fs.writeFileSync(dataFilePath, JSON.stringify(fallback, null, 2), "utf8");
      return fallback;
    }
  }

  function write(nextState) {
    ensureDir();
    fs.writeFileSync(dataFilePath, JSON.stringify(nextState, null, 2), "utf8");
    return nextState;
  }

  function update(mutator) {
    const current = read();
    const updated = mutator(current);
    return write(updated);
  }

  return { read, write, update, dataFilePath };
}

module.exports = { createStore };
