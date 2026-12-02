const assert = require("assert");
const { app, sessions } = require("./index");

async function runTests() {
  const server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // 1. Reject invalid PIN
    const badPin = await fetch(`${baseUrl}/api/session/init`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pin: "000000" })
    });
    assert.strictEqual(badPin.status, 401, "Invalid PIN must return 401");

    // 2. Accept valid PIN and issue sessionId + 6-digit OTP
    const initRes = await fetch(`${baseUrl}/api/session/init`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pin: "123456" })
    });
    assert.strictEqual(initRes.status, 200);
    const initData = await initRes.json();
    assert.ok(initData.sessionId, "Expected sessionId");
    assert.match(initData.otp, /^\d{6}$/, "Expected 6-digit OTP");
    assert.strictEqual(initData.expiresIn, 90);
    assert.strictEqual(sessions.size, 1);

    // 3. Rotate OTP on valid verify-otp
    const verifyRes = await fetch(`${baseUrl}/api/session/verify-otp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sessionId: initData.sessionId, otp: initData.otp })
    });
    assert.strictEqual(verifyRes.status, 200);
    const verifyData = await verifyRes.json();
    assert.strictEqual(verifyData.status, "verified");
    assert.match(verifyData.nextOtp, /^\d{6}$/, "Expected rotated 6-digit OTP");

    // 4. Reject replay of old OTP (unless by 1-in-900k chance nextOtp === initData.otp)
    const staleOtp = verifyData.nextOtp === initData.otp ? "000000" : initData.otp;
    const replayRes = await fetch(`${baseUrl}/api/session/verify-otp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sessionId: initData.sessionId, otp: staleOtp })
    });
    assert.strictEqual(replayRes.status, 401, "Invalid/replayed OTP must return 401");
    assert.strictEqual(sessions.size, 0, "Failed verification must delete session");

    // 5. Re-init & revoke
    const init2 = await (await fetch(`${baseUrl}/api/session/init`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pin: "123456" })
    })).json();
    assert.strictEqual(sessions.size, 1);

    const revokeRes = await fetch(`${baseUrl}/api/session/revoke`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sessionId: init2.sessionId })
    });
    assert.strictEqual(revokeRes.status, 200);
    assert.strictEqual(sessions.size, 0, "Revoke must delete session immediately");

    console.log("All server tests passed.");
  } finally {
    server.close();
  }
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
