#!/usr/bin/env node
// One-time local login server for LINEJS on Muse.
//
// Why: a password must never travel in chat plaintext, and Muse's secure
// entry card can only fill browser logins, not feed this CLI. So the form
// encrypts email+password in the browser with hybrid AES-256-GCM + RSA-OAEP
// (SHA-256), posts only ciphertext to this server, and the server decrypts
// once in memory, wipes the private key, and pipes the password to
// `line auth login --password-stdin`.
//
// Usage:
//   node bin/login-server.mjs [--port 8765] [--dry-run]
// --port 0 picks an available ephemeral port.
// --dry-run decrypts and reports lengths only, without contacting LINE.
import { spawn } from "node:child_process";
import {
  generateKeyPairSync,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import { realpathSync } from "node:fs";
import { createServer } from "node:http";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { decryptHybridEnvelope } from "./space-crypto.mjs";

const args = process.argv.slice(2);
const dryRun = args.includes("--dry-run");
const portIdx = args.indexOf("--port");
const parsedPort = portIdx !== -1 ? Number(args[portIdx + 1]) : 8765;
const port = Number.isInteger(parsedPort) && parsedPort >= 0 && parsedPort <= 65535 ? parsedPort : 8765;
const here = dirname(realpathSync(fileURLToPath(import.meta.url)));

const MAX_BODY_BYTES = 4096;
const SERVER_TIMEOUT_MS = 10 * 60 * 1000;

const { publicKey, privateKey: initialPrivateKey } = generateKeyPairSync("rsa", {
  modulusLength: 2048,
});
let privateKeyPem = initialPrivateKey.export({ type: "pkcs8", format: "pem" });
const pubDer = publicKey.export({ type: "spki", format: "der" }).toString("base64");
const token = randomBytes(24).toString("base64url");
const cspNonce = randomBytes(16).toString("base64");

let status = { state: "waiting" };
let submitted = false;
let activeChild = null;

function tokenEquals(provided) {
  if (typeof provided !== "string") return false;
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(token, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

function baseHeaders(extra = {}) {
  return {
    "cache-control": "no-store",
    "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    ...extra,
  };
}

const page = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>LINEログイン</title>
<body style="font-family:sans-serif;max-width:420px;margin:40px auto;padding:0 16px">
<h2>LINEログイン</h2>
<p>メールアドレスとパスワードはこの端末の中で暗号化（AES-256-GCM + RSA-OAEP）され、暗号文だけが送信されます。</p>
<input id="email" type="email" autocomplete="username" placeholder="メールアドレス" style="width:100%;padding:10px;margin:6px 0;box-sizing:border-box">
<input id="pw" type="password" autocomplete="current-password" placeholder="パスワード" style="width:100%;padding:10px;margin:6px 0;box-sizing:border-box">
<button id="go" type="button" style="width:100%;padding:12px">暗号化してログイン</button>
<pre id="msg" style="white-space:pre-wrap"></pre>
<script nonce="${cspNonce}">
const PUB = "${pubDer}";
const TOKEN = "${token}";
function b64(buf) {
  let s = "";
  const bytes = new Uint8Array(buf);
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}
async function encrypt(text) {
  const der = Uint8Array.from(atob(PUB), (c) => c.charCodeAt(0));
  const rsaKey = await crypto.subtle.importKey("spki", der, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);
  const aesKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
  const rawAes = await crypto.subtle.exportKey("raw", aesKey);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aesKey, new TextEncoder().encode(text));
  const ek = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, rsaKey, rawAes);
  return JSON.stringify({ v: 1, ek: b64(ek), iv: b64(iv), ct: b64(ct) });
}
document.getElementById("go").addEventListener("click", async () => {
  const btn = document.getElementById("go");
  const email = document.getElementById("email").value.trim();
  const pw = document.getElementById("pw").value;
  const msg = document.getElementById("msg");
  if (!email || !pw) { msg.textContent = "両方入力してください"; return; }
  btn.disabled = true;
  try {
    const payload = JSON.stringify({ email, password: pw });
    document.getElementById("pw").value = "";
    const envelope = await encrypt(payload);
    const resp = await fetch("/submit/" + TOKEN, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: envelope,
    });
    if (!resp.ok) {
      msg.textContent = "送信失敗 (" + resp.status + ")";
      btn.disabled = false;
      return;
    }
    msg.textContent = "送信しました。認証番号が出たらここに表示されます…";
    const timer = setInterval(async () => {
      try {
        const s = await (await fetch("/status/" + TOKEN)).json();
        if (s.pin) msg.textContent = "LINEアプリに認証番号 " + s.pin + " を入力してください";
        if (s.state === "done") { msg.textContent = "ログイン完了: " + (s.account || ""); clearInterval(timer); }
        if (s.state === "failed") { msg.textContent = "失敗: " + (s.error || ""); clearInterval(timer); }
        if (s.state === "dry-run") { msg.textContent = "dry-run OK (email " + s.emailLength + " chars, password " + s.passwordLength + " chars)"; clearInterval(timer); }
      } catch {}
    }, 1000);
  } catch (err) {
    msg.textContent = "エラー: " + (err && err.message ? err.message : String(err));
    btn.disabled = false;
  }
});
</script></body>`;

function runLogin(email, password) {
  return new Promise((resolve) => {
    const child = spawn(
      join(here, "line"),
      ["auth", "login", "--email", email, "--password-stdin", "--json"],
      { stdio: ["pipe", "pipe", "pipe"] },
    );
    activeChild = child;
    let out = "";
    let err = "";
    child.stdout.on("data", (d) => {
      out += d;
    });
    child.stderr.on("data", (d) => {
      err += d;
      const m = err.match(/Enter this PIN in the LINE app:\s*\n\s*(\d{6})/);
      if (m) status = { state: "pin", pin: m[1] };
    });
    child.on("close", (code) => {
      activeChild = null;
      if (code === 0) {
        let account = "";
        try {
          account = JSON.parse(out).account?.displayName || "";
        } catch {}
        resolve({ state: "done", account });
      } else {
        let error = "login failed";
        try {
          error = JSON.parse(err).error?.message || error;
        } catch {}
        resolve({ state: "failed", error });
      }
    });
    child.stdin.end(password);
  });
}

function readBodyLimited(req, limitBytes) {
  return new Promise((resolve, reject) => {
    let size = 0;
    let rejected = false;
    const chunks = [];
    req.on("data", (chunk) => {
      if (rejected) return;
      size += chunk.length;
      if (size > limitBytes) {
        rejected = true;
        req.pause();
        const err = new Error("Payload too large");
        err.statusCode = 413;
        reject(err);
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (!rejected) resolve(Buffer.concat(chunks).toString("utf8"));
    });
    req.on("error", (err) => {
      if (!rejected) reject(err);
    });
  });
}

function shutdown(exitCode = 0) {
  privateKeyPem = null;
  if (activeChild && !activeChild.killed) {
    try {
      activeChild.kill("SIGTERM");
    } catch {}
  }
  server.close(() => process.exit(exitCode));
  setTimeout(() => process.exit(exitCode), 1000).unref();
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url, "http://127.0.0.1");
  const segments = url.pathname.split("/").filter(Boolean);
  const route = segments[0];
  const reqToken = segments[1];

  if (segments.length !== 2 || !tokenEquals(reqToken)) {
    res.writeHead(404, baseHeaders());
    return res.end();
  }

  if (route === "login" && req.method === "GET") {
    res.writeHead(
      200,
      baseHeaders({
        "content-type": "text/html; charset=utf-8",
        "content-security-policy": `default-src 'none'; script-src 'nonce-${cspNonce}'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'`,
      }),
    );
    return res.end(page);
  }

  if (route === "status" && req.method === "GET") {
    res.writeHead(200, baseHeaders({ "content-type": "application/json" }));
    return res.end(JSON.stringify(status));
  }

  if (route === "submit" && req.method === "POST") {
    if (submitted || !privateKeyPem) {
      res.writeHead(409, baseHeaders({ "content-type": "application/json" }));
      return res.end(JSON.stringify({ error: "already submitted" }));
    }
    submitted = true;

    let body = "";
    try {
      body = await readBodyLimited(req, MAX_BODY_BYTES);
    } catch (err) {
      if (err.statusCode === 413) {
        submitted = false;
        res.writeHead(413, baseHeaders({ "content-type": "application/json" }));
        return res.end(JSON.stringify({ error: "payload too large" }));
      }
      res.writeHead(400, baseHeaders({ "content-type": "application/json" }));
      return res.end(JSON.stringify({ error: "bad request" }));
    }

    res.writeHead(200, baseHeaders({ "content-type": "application/json" }));
    res.end("{}");

    const keyForOnce = privateKeyPem;
    privateKeyPem = null; // Wipe key reference immediately after single use

    try {
      const { email, password } = decryptHybridEnvelope(body, keyForOnce);
      if (typeof email !== "string" || typeof password !== "string" || !email || !password) {
        throw new Error("invalid credentials payload");
      }
      if (dryRun) {
        status = { state: "dry-run", emailLength: email.length, passwordLength: password.length };
      } else {
        status = { state: "logging-in" };
        status = await runLogin(email, password);
      }
    } catch {
      status = { state: "failed", error: "decrypt failed" };
    }
    setTimeout(() => shutdown(0), 5000).unref();
    return;
  }

  res.writeHead(405, baseHeaders());
  res.end();
});

server.listen(port, "127.0.0.1", () => {
  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;
  console.log(`http://127.0.0.1:${actualPort}/login/${token}`);
});

const timeoutTimer = setTimeout(() => {
  console.error("timeout");
  shutdown(1);
}, SERVER_TIMEOUT_MS);
timeoutTimer.unref();

process.on("SIGINT", () => shutdown(130));
process.on("SIGTERM", () => shutdown(143));
