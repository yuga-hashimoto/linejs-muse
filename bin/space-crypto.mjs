#!/usr/bin/env node
// Hybrid RSA-OAEP (SHA-256) + AES-256-GCM helper for Muse Space smartphone login.
//
// Eliminates ad-hoc crypto scripting by Muse:
//   1. `node bin/space-crypto.mjs init --json`
//      Creates a one-time RSA-2048 keypair (private key stored 0600 under
//      $LINEJS_HOME/tmp, auto-expired after 15 min) and outputs a self-contained
//      HTML form for a Muse Space.
//   2. `node bin/space-crypto.mjs login --session <id> [--dry-run] < ciphertext.txt`
//      Reads ciphertext from stdin, decrypts in memory, wipes & deletes the
//      private key in a finally block, and pipes password via --password-stdin
//      to `bin/line auth login`.
//   3. `node bin/space-crypto.mjs cleanup [--session <id>]`
//      Wipes and removes leftover private key files.
import { spawn } from "node:child_process";
import {
  constants,
  createDecipheriv,
  generateKeyPairSync,
  privateDecrypt,
  randomBytes,
} from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(realpathSync(fileURLToPath(import.meta.url)));
const LINEJS_HOME = process.env.LINEJS_HOME || join(homedir(), ".linejs");
const TMP_DIR = join(LINEJS_HOME, "tmp");
const SESSION_TTL_MS = 15 * 60 * 1000;
const SESSION_ID_RE = /^[a-f0-9]{24}$/;
const MAX_STDIN_BYTES = 16 * 1024;

function ensureTmpDir() {
  mkdirSync(TMP_DIR, { recursive: true, mode: 0o700 });
  try {
    chmodSync(TMP_DIR, 0o700);
  } catch {}
}

function secureDelete(filePath) {
  if (!existsSync(filePath)) return false;
  try {
    const size = statSync(filePath).size;
    if (size > 0) {
      writeFileSync(filePath, Buffer.alloc(size, 0));
    }
  } catch {}
  try {
    unlinkSync(filePath);
    return true;
  } catch {
    return false;
  }
}

function purgeExpiredKeys() {
  if (!existsSync(TMP_DIR)) return;
  const now = Date.now();
  for (const name of readdirSync(TMP_DIR)) {
    if (!name.startsWith("space-login-") || !name.endsWith(".pem")) continue;
    const p = join(TMP_DIR, name);
    try {
      if (now - statSync(p).mtimeMs > SESSION_TTL_MS) {
        secureDelete(p);
      }
    } catch {}
  }
}

function keyPathFor(sessionId) {
  if (!SESSION_ID_RE.test(sessionId || "")) {
    throw new Error("Invalid session ID format");
  }
  return join(TMP_DIR, `space-login-${sessionId}.pem`);
}

export function decryptHybridEnvelope(rawInput, privateKeyPem) {
  const trimmed = rawInput.trim();
  if (!trimmed) throw new Error("Empty ciphertext");

  let parsed = null;
  if (trimmed.startsWith("{")) {
    parsed = JSON.parse(trimmed);
  } else {
    try {
      const decoded = Buffer.from(trimmed, "base64").toString("utf8");
      if (decoded.startsWith("{")) parsed = JSON.parse(decoded);
    } catch {}
  }

  if (parsed && parsed.v === 1 && parsed.ek && parsed.iv && parsed.ct) {
    const aesKey = privateDecrypt(
      {
        key: privateKeyPem,
        padding: constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: "sha256",
      },
      Buffer.from(parsed.ek, "base64"),
    );
    const iv = Buffer.from(parsed.iv, "base64");
    const combined = Buffer.from(parsed.ct, "base64");
    if (iv.length !== 12 || combined.length < 17) {
      throw new Error("Malformed hybrid ciphertext");
    }
    const ciphertext = combined.subarray(0, combined.length - 16);
    const authTag = combined.subarray(combined.length - 16);
    const decipher = createDecipheriv("aes-256-gcm", aesKey, iv);
    decipher.setAuthTag(authTag);
    const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
    aesKey.fill(0);
    return JSON.parse(plain);
  }

  // Legacy raw RSA-OAEP base64 fallback
  const plain = privateDecrypt(
    {
      key: privateKeyPem,
      padding: constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    Buffer.from(trimmed, "base64"),
  ).toString("utf8");
  return JSON.parse(plain);
}

function buildSpaceHtml(pubDerBase64, sessionId) {
  return `<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>LINE ログイン（端末内暗号化）</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, sans-serif; max-width: 440px; margin: 32px auto; padding: 0 16px; color: #111; }
  input, button, textarea { width: 100%; box-sizing: border-box; font-size: 16px; padding: 12px; margin: 8px 0; border-radius: 8px; border: 1px solid #ccc; }
  button { background: #06c755; color: #fff; border: none; font-weight: 600; cursor: pointer; }
  button:disabled { opacity: 0.6; cursor: not-allowed; }
  .note { font-size: 13px; color: #555; line-height: 1.5; }
  #out { font-family: monospace; font-size: 12px; min-height: 90px; display: none; }
</style>
</head>
<body>
<h2>LINE ログイン</h2>
<p class="note">メールアドレスとパスワードはこの端末内で暗号化（AES-256-GCM + RSA-OAEP）され、暗号文だけが生成されます。平文は保存・送信されません。</p>
<input id="email" type="email" autocomplete="username" placeholder="メールアドレス">
<input id="pw" type="password" autocomplete="current-password" placeholder="パスワード">
<button id="go" type="button">暗号化する</button>
<p id="msg" class="note"></p>
<textarea id="out" readonly></textarea>
<script>
const PUB = "${pubDerBase64}";
const SESSION_ID = "${sessionId}";
function b64(buf) {
  let s = "";
  const bytes = new Uint8Array(buf);
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}
async function hybridEncrypt(text) {
  const der = Uint8Array.from(atob(PUB), (c) => c.charCodeAt(0));
  const rsaKey = await crypto.subtle.importKey("spki", der, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);
  const aesKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
  const rawAes = await crypto.subtle.exportKey("raw", aesKey);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aesKey, new TextEncoder().encode(text));
  const ek = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, rsaKey, rawAes);
  return JSON.stringify({ v: 1, sid: SESSION_ID, ek: b64(ek), iv: b64(iv), ct: b64(ct) });
}
document.getElementById("go").addEventListener("click", async () => {
  const btn = document.getElementById("go");
  const email = document.getElementById("email").value.trim();
  const pw = document.getElementById("pw").value;
  const msg = document.getElementById("msg");
  const out = document.getElementById("out");
  if (!email || !pw) { msg.textContent = "メールアドレスとパスワードの両方を入力してください。"; return; }
  btn.disabled = true;
  try {
    const envelope = await hybridEncrypt(JSON.stringify({ email, password: pw }));
    document.getElementById("pw").value = "";
    out.value = envelope;
    out.style.display = "block";
    msg.textContent = "暗号化が完了しました。この暗号文を保存／送信してMuseへ伝えてください。";
  } catch (err) {
    msg.textContent = "暗号化に失敗しました: " + (err && err.message ? err.message : String(err));
    btn.disabled = false;
  }
});
</script>
</body>
</html>`;
}

function cmdInit() {
  ensureTmpDir();
  purgeExpiredKeys();
  const sessionId = randomBytes(12).toString("hex");
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const pubDer = publicKey.export({ type: "spki", format: "der" }).toString("base64");
  const privPem = privateKey.export({ type: "pkcs8", format: "pem" });
  const kPath = keyPathFor(sessionId);
  writeFileSync(kPath, privPem, { mode: 0o600 });
  chmodSync(kPath, 0o600);

  const result = {
    ok: true,
    sessionId,
    keyPath: kPath,
    expiresInSeconds: SESSION_TTL_MS / 1000,
    publicKeySpkiBase64: pubDer,
    html: buildSpaceHtml(pubDer, sessionId),
  };
  process.stdout.write(JSON.stringify(result, null, 2) + "\n");
}

async function readStdinLimited() {
  let buf = Buffer.alloc(0);
  for await (const chunk of process.stdin) {
    buf = Buffer.concat([buf, chunk]);
    if (buf.length > MAX_STDIN_BYTES) {
      throw new Error(`Ciphertext exceeds ${MAX_STDIN_BYTES} bytes limit`);
    }
  }
  return buf.toString("utf8");
}

async function cmdLogin(args) {
  const sIdx = args.indexOf("--session");
  const sessionId = sIdx !== -1 ? args[sIdx + 1] : null;
  const dryRun = args.includes("--dry-run");
  const kPath = keyPathFor(sessionId);

  if (!existsSync(kPath)) {
    process.stderr.write(JSON.stringify({ ok: false, error: "Session key not found or expired" }) + "\n");
    process.exit(1);
  }

  let email = "";
  let password = "";
  try {
    const privPem = readFileSync(kPath, "utf8");
    const rawCiphertext = await readStdinLimited();
    const creds = decryptHybridEnvelope(rawCiphertext, privPem);
    if (typeof creds.email !== "string" || typeof creds.password !== "string" || !creds.email || !creds.password) {
      throw new Error("Decrypted payload missing email or password");
    }
    email = creds.email;
    password = creds.password;
  } finally {
    secureDelete(kPath);
  }

  if (dryRun) {
    process.stdout.write(
      JSON.stringify({
        ok: true,
        dryRun: true,
        sessionId,
        keyDeleted: !existsSync(kPath),
        emailLength: email.length,
        passwordLength: password.length,
      }) + "\n",
    );
    return;
  }

  const child = spawn(
    join(HERE, "line"),
    ["auth", "login", "--email", email, "--password-stdin", "--json"],
    { stdio: ["pipe", "inherit", "inherit"] },
  );
  child.stdin.end(password);
  child.on("close", (code) => process.exit(code ?? 1));
}

function cmdCleanup(args) {
  const sIdx = args.indexOf("--session");
  const sessionId = sIdx !== -1 ? args[sIdx + 1] : null;
  let removed = 0;
  if (sessionId) {
    if (secureDelete(keyPathFor(sessionId))) removed++;
  } else if (existsSync(TMP_DIR)) {
    for (const name of readdirSync(TMP_DIR)) {
      if (name.startsWith("space-login-") && name.endsWith(".pem")) {
        if (secureDelete(join(TMP_DIR, name))) removed++;
      }
    }
  }
  process.stdout.write(JSON.stringify({ ok: true, removed }) + "\n");
}

if (realpathSync(fileURLToPath(import.meta.url)) === realpathSync(process.argv[1])) {
  const [sub, ...rest] = process.argv.slice(2);
  if (sub === "init") {
    cmdInit();
  } else if (sub === "login") {
    cmdLogin(rest).catch((err) => {
      process.stderr.write(JSON.stringify({ ok: false, error: err.message }) + "\n");
      process.exit(1);
    });
  } else if (sub === "cleanup") {
    cmdCleanup(rest);
  } else {
    process.stderr.write("Usage: space-crypto.mjs <init|login --session <id> [--dry-run]|cleanup [--session <id>]>\n");
    process.exit(2);
  }
}
