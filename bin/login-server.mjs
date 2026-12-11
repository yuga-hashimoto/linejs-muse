#!/usr/bin/env node
// One-time local login server for LINEJS on Muse.
//
// Why: a password must never travel in chat plaintext, and Muse's secure
// entry card can only fill browser logins, not feed this CLI. So the form
// encrypts email+password in the phone browser with a one-time RSA public
// key, posts only ciphertext to this server, and the server decrypts in
// memory and pipes the password to `line auth login --password-stdin`.
// Plaintext is never logged, stored, or put in argv. The keypair and the
// one-time URL token die with the process.
//
// Usage:
//   node bin/login-server.mjs [--port 8765] [--dry-run]
// --dry-run decrypts and reports lengths only, without contacting LINE.
import { createServer } from "node:http";
import { generateKeyPairSync, privateDecrypt, constants, randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const args = process.argv.slice(2);
const dryRun = args.includes("--dry-run");
const port = Number(args[args.indexOf("--port") + 1]) || 8765;
const here = dirname(fileURLToPath(import.meta.url));

const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const pubDer = publicKey.export({ type: "spki", format: "der" }).toString("base64");
const token = randomBytes(24).toString("base64url");

let status = { state: "waiting" };

const page = `<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1">
<title>LINEログイン</title>
<body style="font-family:sans-serif;max-width:420px;margin:40px auto;padding:0 16px">
<h2>LINEログイン</h2>
<p>メールアドレスとパスワードはこの端末の中で暗号化され、暗号文だけが送信されます。</p>
<input id="email" type="email" placeholder="メールアドレス" style="width:100%;padding:10px;margin:6px 0;box-sizing:border-box">
<input id="pw" type="password" placeholder="パスワード" style="width:100%;padding:10px;margin:6px 0;box-sizing:border-box">
<button id="go" style="width:100%;padding:12px">暗号化してログイン</button>
<pre id="msg" style="white-space:pre-wrap"></pre>
<script>
const PUB = "${pubDer}";
const TOKEN = "${token}";
async function encrypt(text) {
  const der = Uint8Array.from(atob(PUB), c => c.charCodeAt(0));
  const key = await crypto.subtle.importKey('spki', der, {name:'RSA-OAEP',hash:'SHA-256'}, false, ['encrypt']);
  const ct = await crypto.subtle.encrypt({name:'RSA-OAEP'}, key, new TextEncoder().encode(text));
  return btoa(String.fromCharCode(...new Uint8Array(ct)));
}
document.getElementById('go').addEventListener('click', async () => {
  const email = document.getElementById('email').value.trim();
  const pw = document.getElementById('pw').value;
  const msg = document.getElementById('msg');
  if (!email || !pw) { msg.textContent = '両方入力してください'; return; }
  const payload = JSON.stringify({email, password: pw});
  document.getElementById('pw').value = '';
  const ct = await encrypt(payload);
  await fetch('/submit/' + TOKEN, {method:'POST', headers:{'content-type':'text/plain'}, body: ct});
  msg.textContent = '送信しました。認証番号が出たらここに表示されます…';
  const timer = setInterval(async () => {
    const s = await (await fetch('/status/' + TOKEN)).json();
    if (s.pin) msg.textContent = 'LINEアプリに認証番号 ' + s.pin + ' を入力してください';
    if (s.state === 'done') { msg.textContent = 'ログイン完了: ' + (s.account || ''); clearInterval(timer); }
    if (s.state === 'failed') { msg.textContent = '失敗: ' + (s.error || ''); clearInterval(timer); }
    if (s.state === 'dry-run') { msg.textContent = 'dry-run OK (email ' + s.emailLength + ' chars, password ' + s.passwordLength + ' chars)'; clearInterval(timer); }
  }, 1000);
});
</script></body>`;

function runLogin(email, password) {
  return new Promise((resolve) => {
    const child = spawn(join(here, "line"),
      ["auth", "login", "--email", email, "--password-stdin", "--json"],
      { stdio: ["pipe", "pipe", "pipe"] });
    let out = "", err = "";
    child.stdout.on("data", (d) => { out += d; });
    child.stderr.on("data", (d) => {
      err += d;
      const m = err.match(/Enter this PIN in the LINE app:\s*\n\s*(\d{6})/);
      if (m) status = { state: "pin", pin: m[1] };
    });
    child.on("close", (code) => {
      if (code === 0) {
        let account = "";
        try { account = JSON.parse(out).account?.displayName || ""; } catch {}
        resolve({ state: "done", account });
      } else {
        let error = "login failed";
        try { error = JSON.parse(err).error?.message || error; } catch {}
        resolve({ state: "failed", error });
      }
    });
    child.stdin.end(password);
  });
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url, "http://127.0.0.1");
  if (url.pathname === `/login/${token}`) {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
    return res.end(page);
  }
  if (url.pathname === `/status/${token}`) {
    res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
    return res.end(JSON.stringify(status));
  }
  if (url.pathname === `/submit/${token}` && req.method === "POST") {
    let body = "";
    for await (const chunk of req) body += chunk;
    res.writeHead(200, { "content-type": "application/json" });
    res.end("{}");
    try {
      const plain = privateDecrypt(
        { key: privateKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" },
        Buffer.from(body.trim(), "base64")).toString("utf8");
      const { email, password } = JSON.parse(plain);
      if (dryRun) {
        status = { state: "dry-run", emailLength: email.length, passwordLength: password.length };
      } else {
        status = { state: "logging-in" };
        status = await runLogin(email, password);
      }
    } catch (e) {
      status = { state: "failed", error: "decrypt failed" };
    }
    setTimeout(() => server.close(), 5000);
    return;
  }
  res.writeHead(404); res.end();
});

server.listen(port, "127.0.0.1", () => {
  console.log(`http://127.0.0.1:${port}/login/${token}`);
});
setTimeout(() => { console.error("timeout"); server.close(); process.exit(1); }, 10 * 60 * 1000);
