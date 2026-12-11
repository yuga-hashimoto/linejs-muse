#!/usr/bin/env node
// Security & Muse-ergonomics wrapper around @evex-dev/linejs-cli.
//
// Enforces code-level guardrails (defense-in-depth against prompt injection):
//   - Blocks credential/token-dumping commands unless LINE_MUSE_ALLOW_SECRETS=1
//   - Blocks plaintext --password in argv (use --password-stdin)
//   - Requires --confirm-destructive for destructive & raw-API escape-hatch commands
//   - Supports read-only mode (LINE_MUSE_READONLY=1 or policy.json readOnly: true)
//   - Supports recipient allowlist / denylist and outbound send rate limiting
//   - Writes a 0600 JSONL audit log for write/destructive/blocked actions (no secrets/bodies)
//   - Provides `bin/line doctor [--json]` and `bin/line policy show|init`
//   - Injects --no-legy-encrypted by default and preloads strip-dispatcher.mjs
import { spawnSync } from "node:child_process";
import {
  appendFileSync,
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(realpathSync(fileURLToPath(import.meta.url)));
const REPO_ROOT = dirname(HERE);
const CLI_ENTRY = join(
  REPO_ROOT,
  "app",
  "node_modules",
  "@evex-dev",
  "linejs-cli",
  "dist",
  "line.mjs",
);
const STRIP_DISPATCHER = join(HERE, "strip-dispatcher.mjs");

const LINEJS_HOME = process.env.LINEJS_HOME || join(homedir(), ".linejs");
const POLICY_PATH =
  process.env.LINE_MUSE_POLICY_PATH ||
  join(homedir(), ".config", "linejs-muse", "policy.json");
const AUDIT_LOG_PATH = join(LINEJS_HOME, "muse-audit.jsonl");
const RATE_STATE_PATH = join(LINEJS_HOME, "muse-rate.json");

const SECRET_COMMANDS = new Set([
  "auth token",
  "storage export",
  "storage get",
  "liff token",
  "voom token",
]);

const DESTRUCTIVE_COMMANDS = new Set([
  "auth logout",
  "chats kick",
  "chats leave",
  "contacts block",
  "contacts hide",
  "messages unsend",
  "square chat-leave",
  "square leave",
  "square message-destroy",
  "square message-unsend",
  "storage clear",
  "storage delete",
  "storage set",
  "note delete",
  "timeline delete",
  "birthday delete",
  "birthday delete-board",
  "call kick",
  "call url delete",
  // Raw escape hatches that can bypass every other guardrail
  "api call",
  "voom call",
]);

const SEND_COMMANDS = new Set([
  "chats send",
  "chats send-media",
  "chats compact",
  "messages reply",
  "square chat-send",
  "square chat-media",
  "square message-reply",
]);

const WRITE_COMMANDS = new Set([
  ...SEND_COMMANDS,
  "chats create",
  "chats invite",
  "chats rename",
  "chats bgm set",
  "messages react",
  "messages cancel-reaction",
  "messages pin",
  "messages read",
  "media upload",
  "liff share",
  "liff share-text",
  "square chat-invite",
  "square chat-rename",
  "square create",
  "square join",
  "square message-read",
  "square react",
  "square rename",
  "contacts add",
  "contacts unblock",
  "contacts rename",
  "contacts favorite",
  "contacts mute",
  "profile update",
  "profile image",
  "profile background",
  "note post",
  "note comment",
  "note update",
  "note like",
  "note share",
  "timeline post",
  "timeline comment",
  "timeline update",
  "timeline like",
  "timeline share",
  "timeline upload",
  "birthday create",
  "birthday update",
  "birthday celebrate",
  "birthday cancel-celebration",
  "birthday like",
  "birthday unlike",
  "birthday permission",
  "birthday report",
  "call invite",
  "call join",
  "call url create",
  "call url update",
]);

const DEFAULT_POLICY = {
  readOnly: false,
  allowedRecipients: null, // null = unrestricted; array of MIDs = allowlist
  blockedRecipients: [],
  maxSendsPerMinute: 10,
  maxSendsPerHour: 60,
  requireConfirmDestructive: true,
  auditLog: true,
};

function loadPolicy() {
  let filePolicy = {};
  if (existsSync(POLICY_PATH)) {
    try {
      filePolicy = JSON.parse(readFileSync(POLICY_PATH, "utf8"));
    } catch (err) {
      return {
        policy: { ...DEFAULT_POLICY, readOnly: true },
        error: `Invalid policy.json (${POLICY_PATH}): ${err.message}`,
      };
    }
  }
  const policy = { ...DEFAULT_POLICY, ...filePolicy };
  if (process.env.LINE_MUSE_READONLY === "1" || process.env.LINE_MUSE_READONLY === "true") {
    policy.readOnly = true;
  }
  return { policy, error: null };
}

function ensureSecureDir(dirPath) {
  mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  try {
    chmodSync(dirPath, 0o700);
  } catch {}
}

function appendAudit(policy, entry) {
  if (!policy.auditLog) return;
  try {
    ensureSecureDir(dirname(AUDIT_LOG_PATH));
    const line = JSON.stringify({ ts: new Date().toISOString(), ...entry }) + "\n";
    appendFileSync(AUDIT_LOG_PATH, line, { mode: 0o600 });
    chmodSync(AUDIT_LOG_PATH, 0o600);
  } catch {}
}

function extractPositionals(argv) {
  const positionals = [];
  const flagsWithValues = new Set([
    "--profile",
    "--email",
    "--password",
    "--token",
    "--pincode",
    "--qr-format",
    "--text",
    "--args",
    "--args-file",
    "--out",
    "--limit",
    "--file",
    "--type",
    "--to",
    "--chat",
    "--mid",
    "--reply-to",
  ]);
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--") break;
    if (arg.startsWith("-")) {
      if (!arg.includes("=") && flagsWithValues.has(arg)) {
        i++;
      }
      continue;
    }
    positionals.push(arg);
  }
  return positionals;
}

function resolveCommandKey(positionals) {
  if (positionals.length === 0) return "";
  const two = positionals.slice(0, 2).join(" ");
  const three = positionals.slice(0, 3).join(" ");
  if (
    SECRET_COMMANDS.has(three) ||
    DESTRUCTIVE_COMMANDS.has(three) ||
    WRITE_COMMANDS.has(three)
  ) {
    return three;
  }
  if (
    SECRET_COMMANDS.has(two) ||
    DESTRUCTIVE_COMMANDS.has(two) ||
    WRITE_COMMANDS.has(two)
  ) {
    return two;
  }
  return positionals[0];
}

function extractRecipientTarget(commandKey, positionals) {
  if (!SEND_COMMANDS.has(commandKey)) return null;
  const parts = commandKey.split(" ").length;
  return positionals[parts] || null;
}

function failBlocked(code, message, wantJson) {
  if (wantJson) {
    process.stderr.write(
      JSON.stringify({ ok: false, blocked: true, error: { code, message } }) + "\n",
    );
  } else {
    process.stderr.write(`[linejs-muse] BLOCKED (${code}): ${message}\n`);
  }
  process.exit(2);
}

function checkAndRecordRateLimit(policy) {
  const now = Date.now();
  const oneMinAgo = now - 60_000;
  const oneHourAgo = now - 3_600_000;
  let timestamps = [];
  if (existsSync(RATE_STATE_PATH)) {
    try {
      const parsed = JSON.parse(readFileSync(RATE_STATE_PATH, "utf8"));
      if (Array.isArray(parsed.sends)) {
        timestamps = parsed.sends.filter((t) => typeof t === "number" && t > oneHourAgo);
      }
    } catch {}
  }
  const lastMin = timestamps.filter((t) => t > oneMinAgo).length;
  if (policy.maxSendsPerMinute > 0 && lastMin >= policy.maxSendsPerMinute) {
    return `Rate limit exceeded: ${lastMin}/${policy.maxSendsPerMinute} sends in the last minute.`;
  }
  if (policy.maxSendsPerHour > 0 && timestamps.length >= policy.maxSendsPerHour) {
    return `Rate limit exceeded: ${timestamps.length}/${policy.maxSendsPerHour} sends in the last hour.`;
  }
  timestamps.push(now);
  try {
    ensureSecureDir(dirname(RATE_STATE_PATH));
    writeFileSync(RATE_STATE_PATH, JSON.stringify({ sends: timestamps }), { mode: 0o600 });
    chmodSync(RATE_STATE_PATH, 0o600);
  } catch {}
  return null;
}

function runDoctor(wantJson) {
  const { policy, error: policyError } = loadPolicy();
  const profilePath = join(LINEJS_HOME, "default.json");
  let profileInfo = { exists: false, mode: null, secure: false };
  if (existsSync(profilePath)) {
    const st = statSync(profilePath);
    const mode = (st.mode & 0o777).toString(8).padStart(4, "0");
    profileInfo = { exists: true, mode, secure: (st.mode & 0o077) === 0 };
  }

  let cliVersion = null;
  let authStatus = null;
  const cliInstalled = existsSync(CLI_ENTRY);
  if (cliInstalled) {
    const v = spawnSync(
      process.execPath,
      ["--import", STRIP_DISPATCHER, CLI_ENTRY, "--version"],
      { encoding: "utf8", timeout: 10_000 },
    );
    if (v.status === 0) cliVersion = v.stdout.trim();

    const a = spawnSync(
      process.execPath,
      ["--import", STRIP_DISPATCHER, CLI_ENTRY, "--no-legy-encrypted", "auth", "status", "--json"],
      { encoding: "utf8", timeout: 15_000 },
    );
    try {
      authStatus = JSON.parse(a.stdout || a.stderr);
    } catch {
      authStatus = { exitCode: a.status, raw: (a.stdout || a.stderr || "").trim() };
    }
  }

  const report = {
    ok: cliInstalled && !policyError && (!profileInfo.exists || profileInfo.secure),
    nodeVersion: process.version,
    cliInstalled,
    cliVersion,
    proxy: {
      httpsProxySet: Boolean(process.env.HTTPS_PROXY || process.env.https_proxy),
      httpProxySet: Boolean(process.env.HTTP_PROXY || process.env.http_proxy),
      nodeUseEnvProxy: process.env.NODE_USE_ENV_PROXY || null,
    },
    profile: profileInfo,
    authStatus,
    policy: {
      path: POLICY_PATH,
      exists: existsSync(POLICY_PATH),
      error: policyError,
      effective: policy,
    },
  };

  if (wantJson) {
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  } else {
    process.stdout.write(
      `linejs-muse doctor\n` +
        `  node:    ${report.nodeVersion}\n` +
        `  cli:     ${cliInstalled ? `installed (${cliVersion || "unknown"})` : "MISSING (run bash install.sh)"}\n` +
        `  proxy:   HTTPS_PROXY=${report.proxy.httpsProxySet} NODE_USE_ENV_PROXY=${report.proxy.nodeUseEnvProxy ?? "unset"}\n` +
        `  profile: ${profileInfo.exists ? `present (mode ${profileInfo.mode}, secure=${profileInfo.secure})` : "not logged in"}\n` +
        `  policy:  ${existsSync(POLICY_PATH) ? POLICY_PATH : "default (not created)"} (readOnly=${policy.readOnly})\n`,
    );
  }
  process.exit(report.ok ? 0 : 1);
}

function runPolicyCommand(sub, wantJson) {
  if (sub === "init") {
    ensureSecureDir(dirname(POLICY_PATH));
    if (!existsSync(POLICY_PATH)) {
      writeFileSync(POLICY_PATH, JSON.stringify(DEFAULT_POLICY, null, 2) + "\n", {
        mode: 0o600,
      });
      chmodSync(POLICY_PATH, 0o600);
    }
    const out = { ok: true, path: POLICY_PATH, policy: loadPolicy().policy };
    process.stdout.write(
      wantJson ? JSON.stringify(out, null, 2) + "\n" : `Policy ready at ${POLICY_PATH}\n`,
    );
    process.exit(0);
  }
  const loaded = loadPolicy();
  const out = { ok: !loaded.error, path: POLICY_PATH, exists: existsSync(POLICY_PATH), ...loaded };
  process.stdout.write(JSON.stringify(out, null, 2) + "\n");
  process.exit(loaded.error ? 1 : 0);
}

function main() {
  const rawArgs = process.argv.slice(2);
  const wantJson = rawArgs.includes("--json");

  const confirmDestructive = rawArgs.includes("--confirm-destructive");
  const forwardArgs = rawArgs.filter((a) => a !== "--confirm-destructive");
  const positionals = extractPositionals(forwardArgs);

  // Built-in Muse helper commands
  if (positionals[0] === "doctor") {
    return runDoctor(wantJson);
  }
  if (positionals[0] === "policy") {
    return runPolicyCommand(positionals[1] || "show", wantJson);
  }

  const { policy, error: policyError } = loadPolicy();
  if (policyError) {
    failBlocked("POLICY_INVALID", policyError, wantJson);
  }

  const commandKey = resolveCommandKey(positionals);

  // 1. Block plaintext --password in argv
  const hasPlaintextPasswordArg = forwardArgs.some(
    (a) => a === "--password" || a.startsWith("--password="),
  );
  if (hasPlaintextPasswordArg) {
    appendAudit(policy, {
      action: "blocked",
      command: commandKey,
      target: null,
      allowed: false,
      reason: "PLAINTEXT_PASSWORD_ARGV",
    });
    failBlocked(
      "PLAINTEXT_PASSWORD_ARGV",
      "Passing --password in argv is blocked. Use --password-stdin via bin/space-crypto.mjs or bin/login-server.mjs.",
      wantJson,
    );
  }

  // 2. Block credential/token-exfiltrating commands
  if (
    SECRET_COMMANDS.has(commandKey) &&
    process.env.LINE_MUSE_ALLOW_SECRETS !== "1"
  ) {
    appendAudit(policy, {
      action: "blocked",
      command: commandKey,
      target: null,
      allowed: false,
      reason: "SECRET_COMMAND_BLOCKED",
    });
    failBlocked(
      "SECRET_COMMAND_BLOCKED",
      `'${commandKey}' exposes auth tokens or E2EE keys and is blocked by default. Set LINE_MUSE_ALLOW_SECRETS=1 only for explicit manual maintenance.`,
      wantJson,
    );
  }

  const isDestructive = DESTRUCTIVE_COMMANDS.has(commandKey);
  const isSend = SEND_COMMANDS.has(commandKey);
  const isWrite = WRITE_COMMANDS.has(commandKey);

  // 3. Enforce read-only mode
  if (policy.readOnly && (isWrite || isDestructive)) {
    appendAudit(policy, {
      action: "blocked",
      command: commandKey,
      target: extractRecipientTarget(commandKey, positionals),
      allowed: false,
      reason: "READONLY_MODE",
    });
    failBlocked(
      "READONLY_MODE",
      `'${commandKey}' is blocked because read-only mode is enabled.`,
      wantJson,
    );
  }

  // 4. Require explicit --confirm-destructive for destructive & raw-API commands
  if (isDestructive && policy.requireConfirmDestructive && !confirmDestructive) {
    appendAudit(policy, {
      action: "blocked",
      command: commandKey,
      target: positionals[commandKey.split(" ").length] || null,
      allowed: false,
      reason: "CONFIRM_DESTRUCTIVE_REQUIRED",
    });
    failBlocked(
      "CONFIRM_DESTRUCTIVE_REQUIRED",
      `'${commandKey}' is destructive or bypasses guardrails. Confirm with the user and re-run with --confirm-destructive.`,
      wantJson,
    );
  }

  // 5. Recipient allowlist / denylist and rate limit for sends
  const target = extractRecipientTarget(commandKey, positionals);
  if (isSend) {
    if (
      Array.isArray(policy.blockedRecipients) &&
      target &&
      policy.blockedRecipients.includes(target)
    ) {
      appendAudit(policy, {
        action: "blocked",
        command: commandKey,
        target,
        allowed: false,
        reason: "RECIPIENT_BLOCKED",
      });
      failBlocked(
        "RECIPIENT_BLOCKED",
        `Recipient '${target}' is in blockedRecipients policy.`,
        wantJson,
      );
    }
    if (
      Array.isArray(policy.allowedRecipients) &&
      (!target || !policy.allowedRecipients.includes(target))
    ) {
      appendAudit(policy, {
        action: "blocked",
        command: commandKey,
        target,
        allowed: false,
        reason: "RECIPIENT_NOT_ALLOWED",
      });
      failBlocked(
        "RECIPIENT_NOT_ALLOWED",
        `Recipient '${target || "(none)"}' is not in allowedRecipients policy.`,
        wantJson,
      );
    }
    const rateErr = checkAndRecordRateLimit(policy);
    if (rateErr) {
      appendAudit(policy, {
        action: "blocked",
        command: commandKey,
        target,
        allowed: false,
        reason: "RATE_LIMITED",
      });
      failBlocked("RATE_LIMITED", rateErr, wantJson);
    }
  }

  if (!existsSync(CLI_ENTRY)) {
    failBlocked(
      "CLI_NOT_INSTALLED",
      `LINEJS CLI not found at ${CLI_ENTRY}. Run 'bash install.sh' first.`,
      wantJson,
    );
  }

  if (isWrite || isDestructive) {
    appendAudit(policy, {
      action: isDestructive ? "destructive" : "write",
      command: commandKey,
      target,
      allowed: true,
      reason: null,
    });
  }

  const hasLegyFlag = forwardArgs.some(
    (a) => a === "--legy-encrypted" || a === "--no-legy-encrypted",
  );
  const cliArgs = [
    "--import",
    STRIP_DISPATCHER,
    CLI_ENTRY,
    ...(hasLegyFlag ? [] : ["--no-legy-encrypted"]),
    ...forwardArgs,
  ];

  const result = spawnSync(process.execPath, cliArgs, { stdio: "inherit" });
  if (result.error) {
    process.stderr.write(`[linejs-muse] Failed to launch CLI: ${result.error.message}\n`);
    process.exit(1);
  }
  process.exit(result.status ?? (result.signal ? 1 : 0));
}

main();
