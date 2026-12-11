import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import {
  constants,
  createCipheriv,
  createPublicKey,
  publicEncrypt,
  randomBytes,
} from "node:crypto";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const REPO_ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const BIN_LINE = join(REPO_ROOT, "bin", "line");
const SPACE_CRYPTO = join(REPO_ROOT, "bin", "space-crypto.mjs");
const LOGIN_SERVER = join(REPO_ROOT, "bin", "login-server.mjs");

function makeTempEnv(policyObj = null) {
  const dir = mkdtempSync(join(tmpdir(), "linejs-muse-test-"));
  const linejsHome = join(dir, "linejs-home");
  const policyPath = join(dir, "policy.json");
  if (policyObj !== null) {
    writeFileSync(policyPath, JSON.stringify(policyObj, null, 2));
  }
  const env = {
    ...process.env,
    LINEJS_HOME: linejsHome,
    LINE_MUSE_POLICY_PATH: policyPath,
  };
  delete env.LINE_MUSE_READONLY;
  delete env.LINE_MUSE_ALLOW_SECRETS;
  return { dir, linejsHome, policyPath, env };
}

function hybridEncryptForTest(spkiBase64, payloadObj) {
  const pubKey = createPublicKey({
    key: Buffer.from(spkiBase64, "base64"),
    format: "der",
    type: "spki",
  });
  const aesKey = randomBytes(32);
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", aesKey, iv);
  const enc = Buffer.concat([
    cipher.update(JSON.stringify(payloadObj), "utf8"),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  const ek = publicEncrypt(
    {
      key: pubKey,
      padding: constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    aesKey,
  );
  return JSON.stringify({
    v: 1,
    ek: ek.toString("base64"),
    iv: iv.toString("base64"),
    ct: Buffer.concat([enc, tag]).toString("base64"),
  });
}

describe("bin/line wrapper & guardrails", () => {
  it("resolves symlinks and runs --version", () => {
    const { dir, env } = makeTempEnv();
    try {
      const linkPath = join(dir, "line-muse-link");
      symlinkSync(BIN_LINE, linkPath);
      const res = spawnSync(linkPath, ["--version"], { encoding: "utf8", env });
      assert.equal(res.status, 0, res.stderr);
      assert.match(res.stdout.trim(), /^\d+\.\d+\.\d+/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("runs doctor --json cleanly", () => {
    const { dir, env } = makeTempEnv();
    try {
      const res = spawnSync(BIN_LINE, ["doctor", "--json"], { encoding: "utf8", env });
      assert.equal(res.status, 0, res.stderr);
      const report = JSON.parse(res.stdout);
      assert.equal(report.ok, true);
      assert.equal(report.cliInstalled, true);
      assert.equal(report.profile.exists, false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("blocks credential-dumping commands and plaintext --password", () => {
    const { dir, env, linejsHome } = makeTempEnv();
    try {
      for (const args of [
        ["auth", "token", "--json"],
        ["storage", "export", "--json"],
        ["storage", "get", "foo", "--json"],
        ["liff", "token", "--json"],
        ["voom", "token", "--json"],
      ]) {
        const res = spawnSync(BIN_LINE, args, { encoding: "utf8", env });
        assert.equal(res.status, 2, `Expected block for ${args.join(" ")}`);
        const err = JSON.parse(res.stderr);
        assert.equal(err.error.code, "SECRET_COMMAND_BLOCKED");
      }

      const pwRes = spawnSync(
        BIN_LINE,
        ["auth", "login", "--email", "a@b.com", "--password", "secret123", "--json"],
        { encoding: "utf8", env },
      );
      assert.equal(pwRes.status, 2);
      assert.equal(JSON.parse(pwRes.stderr).error.code, "PLAINTEXT_PASSWORD_ARGV");

      const auditPath = join(linejsHome, "muse-audit.jsonl");
      assert.equal(existsSync(auditPath), true);
      assert.equal(statSync(auditPath).mode & 0o077, 0);
      assert.equal(readFileSync(auditPath, "utf8").includes("secret123"), false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("requires --confirm-destructive for destructive and raw API commands", () => {
    const { dir, env } = makeTempEnv();
    try {
      for (const args of [
        ["auth", "logout", "--json"],
        ["messages", "unsend", "123", "--json"],
        ["chats", "leave", "c123", "--json"],
        ["contacts", "block", "u123", "--json"],
        ["api", "call", "talk", "getProfile", "--json"],
        ["voom", "call", "/test", "--json"],
      ]) {
        const res = spawnSync(BIN_LINE, args, { encoding: "utf8", env });
        assert.equal(res.status, 2, `Expected destructive block for ${args.join(" ")}`);
        assert.equal(JSON.parse(res.stderr).error.code, "CONFIRM_DESTRUCTIVE_REQUIRED");
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("enforces read-only mode, recipient allowlist/denylist, and rate limit", () => {
    const { dir, env, linejsHome } = makeTempEnv({
      readOnly: false,
      allowedRecipients: ["u_allowed"],
      blockedRecipients: ["u_blocked"],
      maxSendsPerMinute: 1,
      maxSendsPerHour: 10,
      requireConfirmDestructive: true,
      auditLog: true,
    });
    try {
      const roRes = spawnSync(BIN_LINE, ["chats", "send", "u_allowed", "--text", "hi", "--json"], {
        encoding: "utf8",
        env: { ...env, LINE_MUSE_READONLY: "1" },
      });
      assert.equal(roRes.status, 2);
      assert.equal(JSON.parse(roRes.stderr).error.code, "READONLY_MODE");

      const blockedRes = spawnSync(
        BIN_LINE,
        ["chats", "send", "u_blocked", "--text", "hi", "--json"],
        { encoding: "utf8", env },
      );
      assert.equal(blockedRes.status, 2);
      assert.equal(JSON.parse(blockedRes.stderr).error.code, "RECIPIENT_BLOCKED");

      const notAllowedRes = spawnSync(
        BIN_LINE,
        ["chats", "send", "u_stranger", "--text", "hi", "--json"],
        { encoding: "utf8", env },
      );
      assert.equal(notAllowedRes.status, 2);
      assert.equal(JSON.parse(notAllowedRes.stderr).error.code, "RECIPIENT_NOT_ALLOWED");

      // Pre-populate 1 recent send in rate state and verify 2nd is rate-limited
      const ratePath = join(linejsHome, "muse-rate.json");
      writeFileSync(ratePath, JSON.stringify({ sends: [Date.now()] }));
      const rateRes = spawnSync(
        BIN_LINE,
        ["chats", "send", "u_allowed", "--text", "hi", "--json"],
        { encoding: "utf8", env },
      );
      assert.equal(rateRes.status, 2);
      assert.equal(JSON.parse(rateRes.stderr).error.code, "RATE_LIMITED");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("bin/space-crypto.mjs hybrid encryption lifecycle", () => {
  it("handles >190-byte UTF-8 payloads and deletes private key on single use", () => {
    const { dir, env } = makeTempEnv();
    try {
      const initRes = spawnSync(process.execPath, [SPACE_CRYPTO, "init"], {
        encoding: "utf8",
        env,
      });
      assert.equal(initRes.status, 0, initRes.stderr);
      const initData = JSON.parse(initRes.stdout);
      assert.equal(initData.ok, true);
      assert.equal(existsSync(initData.keyPath), true);
      assert.equal(statSync(initData.keyPath).mode & 0o077, 0);

      const longEmail = "very.long.user.email.address.for.testing@example.co.jp";
      const longPassword = "パスワード🔐" + "A".repeat(220);
      const envelope = hybridEncryptForTest(initData.publicKeySpkiBase64, {
        email: longEmail,
        password: longPassword,
      });

      const loginRes = spawnSync(
        process.execPath,
        [SPACE_CRYPTO, "login", "--session", initData.sessionId, "--dry-run"],
        { encoding: "utf8", input: envelope, env },
      );
      assert.equal(loginRes.status, 0, loginRes.stderr);
      const out = JSON.parse(loginRes.stdout);
      assert.equal(out.ok, true);
      assert.equal(out.keyDeleted, true);
      assert.equal(out.emailLength, longEmail.length);
      assert.equal(out.passwordLength, longPassword.length);
      assert.equal(existsSync(initData.keyPath), false);

      // Replaying the same session must fail
      const replayRes = spawnSync(
        process.execPath,
        [SPACE_CRYPTO, "login", "--session", initData.sessionId, "--dry-run"],
        { encoding: "utf8", input: envelope, env },
      );
      assert.notEqual(replayRes.status, 0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("bin/login-server.mjs hardened one-time server", () => {
  it("enforces security headers, body cap, hybrid decrypt, and one-shot 409", async () => {
    const child = spawn(process.execPath, [LOGIN_SERVER, "--port", "0", "--dry-run"], {
      stdio: ["ignore", "pipe", "pipe"],
    });

    try {
      const loginUrl = await new Promise((resolve, reject) => {
        let buf = "";
        const timer = setTimeout(() => reject(new Error("server startup timeout")), 5000);
        child.stdout.on("data", (d) => {
          buf += d.toString("utf8");
          const m = buf.match(/http:\/\/127\.0\.0\.1:\d+\/login\/[A-Za-z0-9_-]+/);
          if (m) {
            clearTimeout(timer);
            resolve(m[0]);
          }
        });
        child.on("exit", (code) => {
          clearTimeout(timer);
          reject(new Error(`server exited early: ${code}`));
        });
      });

      const u = new URL(loginUrl);
      const token = u.pathname.split("/")[2];
      const base = `${u.protocol}//${u.host}`;

      // 1. Wrong token -> 404
      const badRes = await fetch(`${base}/login/invalid-token`);
      assert.equal(badRes.status, 404);

      // 2. GET /login/<token> -> 200 + security headers
      const pageRes = await fetch(loginUrl);
      assert.equal(pageRes.status, 200);
      assert.equal(pageRes.headers.get("referrer-policy"), "no-referrer");
      assert.equal(pageRes.headers.get("x-frame-options"), "DENY");
      assert.equal(pageRes.headers.get("x-content-type-options"), "nosniff");
      assert.match(pageRes.headers.get("content-security-policy") || "", /frame-ancestors 'none'/);

      const html = await pageRes.text();
      const pubMatch = html.match(/const PUB = "([^"]+)"/);
      assert.ok(pubMatch, "PUB key missing from HTML");

      // 3. Oversized body -> 413
      const bigRes = await fetch(`${base}/submit/${token}`, {
        method: "POST",
        body: "x".repeat(5000),
      });
      assert.equal(bigRes.status, 413);

      // 4. First valid hybrid POST -> 200 & dry-run status
      const envelope = hybridEncryptForTest(pubMatch[1], {
        email: "user@example.com",
        password: "long-utf8-password-日本語-" + "Z".repeat(200),
      });
      const okRes = await fetch(`${base}/submit/${token}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: envelope,
      });
      assert.equal(okRes.status, 200);

      // 5. Second POST -> 409 Conflict (one-shot)
      const secondRes = await fetch(`${base}/submit/${token}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: envelope,
      });
      assert.equal(secondRes.status, 409);

      const statusRes = await fetch(`${base}/status/${token}`);
      assert.equal(statusRes.status, 200);
      const statusJson = await statusRes.json();
      assert.equal(statusJson.state, "dry-run");
      assert.equal(statusJson.emailLength, "user@example.com".length);
      assert.equal(statusJson.passwordLength, ("long-utf8-password-日本語-" + "Z".repeat(200)).length);
    } finally {
      child.kill("SIGTERM");
    }
  });
});
