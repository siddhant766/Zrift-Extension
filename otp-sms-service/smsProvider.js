const crypto = require("crypto");

async function sendSms({ phoneNumber, otp, expiresIn, providerConfig }) {
  const mode = providerConfig?.mode || "simulator";
  const bodyText = `Your Zero-Trust verification OTP is ${otp}. Valid for ${expiresIn}s.`;

  if (mode === "twilio") {
    const sid = providerConfig.twilioAccountSid;
    const token = providerConfig.twilioAuthToken;
    const from = providerConfig.twilioFromNumber;
    if (!sid || !token || !from) {
      throw new Error("Twilio credentials (Account SID, Auth Token, From Number) are incomplete.");
    }

    const auth = Buffer.from(`${sid}:${token}`).toString("base64");
    const form = new URLSearchParams({
      To: phoneNumber,
      From: from,
      Body: bodyText
    });

    const res = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(sid)}/Messages.json`, {
      method: "POST",
      headers: {
        Authorization: `Basic ${auth}`,
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: form.toString()
    });

    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.message || `Twilio API error (${res.status})`);
    }
    return {
      delivered: true,
      provider: "twilio",
      messageId: data.sid || crypto.randomUUID(),
      simulatedOtp: null
    };
  }

  if (mode === "webhook") {
    const url = providerConfig.webhookUrl;
    if (!url) {
      throw new Error("Webhook URL is required for custom SMS gateway mode.");
    }
    const headers = { "Content-Type": "application/json" };
    if (providerConfig.webhookApiKey) {
      headers.Authorization = `Bearer ${providerConfig.webhookApiKey}`;
    }

    const res = await fetch(url, {
      method: "POST",
      headers,
      body: JSON.stringify({
        to: phoneNumber,
        otp,
        message: bodyText,
        expiresIn
      })
    });
    if (!res.ok) {
      const errText = await res.text().catch(() => "");
      throw new Error(`SMS webhook failed (${res.status}): ${errText || "Request error"}`);
    }
    return {
      delivered: true,
      provider: "webhook",
      messageId: `wh-${crypto.randomUUID().slice(0, 8)}`,
      simulatedOtp: null
    };
  }

  // Local Simulator mode (zero-config testing without paid SMS gateway)
  console.log(`[SMS SIMULATOR] To: ${phoneNumber} | Message: "${bodyText}"`);
  return {
    delivered: true,
    provider: "simulator",
    messageId: `sim-${crypto.randomUUID().slice(0, 8)}`,
    simulatedOtp: otp
  };
}

module.exports = { sendSms };
