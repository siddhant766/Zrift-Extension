const assert = require("assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { createApp } = require("./server");

async function runTests() {
  const tmpFile = path.join(os.tmpdir(), `otp-service-test-${Date.now()}.json`);
  const app = createApp(tmpFile);
  const server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // 1. Health check (defaults to 30m interval)
    const health = await (await fetch(`${baseUrl}/health`)).json();
    assert.strictEqual(health.status, "ok");
    assert.strictEqual(health.intervalMinutes, 30);

    // 2. Reject invalid interval (<10, >60, or non-5-min step)
    for (const badMin of [5, 12, 65]) {
      const r = await fetch(`${baseUrl}/api/config/interval`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ intervalMinutes: badMin })
      });
      assert.strictEqual(r.status, 400, `Interval ${badMin} should fail`);
    }

    // 3. Accept valid 5-minute intervals (e.g. 15, 45, 60)
    const okInt = await fetch(`${baseUrl}/api/config/interval`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ intervalMinutes: 45 })
    });
    assert.strictEqual(okInt.status, 200);
    assert.strictEqual((await okInt.json()).intervalMinutes, 45);

    // 4. Reject invalid phone number & save valid E.164 phone
    const badPhone = await fetch(`${baseUrl}/api/config/phone`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phoneNumber: "12345" })
    });
    assert.strictEqual(badPhone.status, 400);

    const save1 = await fetch(`${baseUrl}/api/config/phone`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phoneNumber: "+917668999653" })
    });
    assert.strictEqual(save1.status, 200);

    // 5. Generate & send OTP via otplib
    const send1 = await fetch(`${baseUrl}/api/otp/send`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source: "auto-schedule" })
    });
    assert.strictEqual(send1.status, 200);
    const sendData = await send1.json();
    assert.match(sendData.simulatedOtp, /^\d{6}$/);
    assert.strictEqual(sendData.phoneNumber, "+917668999653");

    // 6. Verify valid OTP once and reject replay
    const verifyOk = await fetch(`${baseUrl}/api/otp/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ otp: sendData.simulatedOtp })
    });
    assert.strictEqual(verifyOk.status, 200);
    assert.strictEqual((await verifyOk.json()).verified, true);

    const replay = await fetch(`${baseUrl}/api/otp/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ otp: sendData.simulatedOtp })
    });
    assert.strictEqual(replay.status, 401, "Consumed OTP must not replay");

    console.log("All standalone otplib SMS service tests passed.");
  } finally {
    server.close();
    if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
  }
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
