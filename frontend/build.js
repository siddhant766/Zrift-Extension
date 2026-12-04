const fs = require("fs");
const path = require("path");

const srcDir = path.join(__dirname, "src");
const extDir = path.resolve(__dirname, "..", "adaptive-auth-extension");
const distDir = path.join(__dirname, "dist");

function copyRecursive(from, to) {
  fs.mkdirSync(to, { recursive: true });
  for (const entry of fs.readdirSync(from, { withFileTypes: true })) {
    const srcPath = path.join(from, entry.name);
    const destPath = path.join(to, entry.name);
    if (entry.isDirectory()) {
      copyRecursive(srcPath, destPath);
    } else {
      fs.copyFileSync(srcPath, destPath);
    }
  }
}

// Keep frontend/src synced with adaptive-auth-extension when building inside the monorepo
if (fs.existsSync(path.join(extDir, "dashboard.html"))) {
  fs.mkdirSync(path.join(srcDir, "icons"), { recursive: true });
  fs.copyFileSync(path.join(extDir, "dashboard.html"), path.join(srcDir, "index.html"));
  fs.copyFileSync(path.join(extDir, "theme.css"), path.join(srcDir, "theme.css"));
  fs.copyFileSync(path.join(extDir, "dashboard.js"), path.join(srcDir, "dashboard.js"));
  copyRecursive(path.join(extDir, "icons"), path.join(srcDir, "icons"));
}

fs.rmSync(distDir, { recursive: true, force: true });
copyRecursive(srcDir, distDir);

const backendUrl = (
  process.env.BACKEND_URL ||
  process.env.VITE_BACKEND_URL ||
  process.env.NEXT_PUBLIC_BACKEND_URL ||
  "http://127.0.0.1:8000"
).replace(/\/+$/, "");

const otpServiceUrl = (
  process.env.OTP_SERVICE_URL ||
  process.env.VITE_OTP_SERVICE_URL ||
  process.env.NEXT_PUBLIC_OTP_SERVICE_URL ||
  "http://127.0.0.1:4000"
).replace(/\/+$/, "");

const configJs = `window.ZRIFT_CONFIG = ${JSON.stringify(
  {
    BACKEND_URL: backendUrl,
    OTP_SERVICE_URL: otpServiceUrl
  },
  null,
  2
)};\n`;

fs.writeFileSync(path.join(distDir, "config.js"), configJs, "utf8");
console.log(`Built Vercel frontend -> dist/ (BACKEND_URL=${backendUrl}, OTP_SERVICE_URL=${otpServiceUrl})`);
