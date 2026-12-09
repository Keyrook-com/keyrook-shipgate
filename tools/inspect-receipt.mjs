#!/usr/bin/env node
/**
 * Zero-dependency CLI for inspecting Keyrook ShipGate `sg1.<payload>.<sig>`
 * release gate receipts in CI/CD pipelines (GitHub Actions, Bitbucket Pipelines,
 * GitLab CI) or local release checks.
 *
 * Offline inspection verifies receipt structure, claim types, expected issue
 * key / scope, expiration window, and (optionally) HMAC-SHA256 signature via
 * an environment variable (`--key-env`). Live revocation, remaining uses, and
 * context-drift checks are enforced inside Forge via `consume-release-gate`.
 */
import { createHmac, timingSafeEqual } from 'node:crypto';

const SIGNING_DOMAIN = 'shipgate.gate.v1.';
const RECEIPT_PREFIX = 'sg1';
const ISSUE_KEY_RE = /^[A-Z][A-Z0-9_]{1,19}-[1-9][0-9]{0,8}$/;
const ALLOWED_SCOPES = new Set(['staging-deploy', 'prod-release', 'agent-pr-merge']);

function normalize(value) {
  if (Array.isArray(value)) return value.map(normalize);
  if (value !== null && typeof value === 'object') {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      if (value[key] !== undefined) out[key] = normalize(value[key]);
    }
    return out;
  }
  return value;
}

function canonicalJson(value) {
  return JSON.stringify(normalize(value));
}

function constantTimeEqual(a, b) {
  const left = Buffer.from(a, 'utf8');
  const right = Buffer.from(b, 'utf8');
  if (left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}

function decodeReceipt(receipt) {
  const parts = typeof receipt === 'string' ? receipt.trim().split('.') : [];
  if (parts.length !== 3 || parts[0] !== RECEIPT_PREFIX || !parts[1] || !parts[2]) return null;
  try {
    const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    const valid =
      claims &&
      claims.v === 1 &&
      typeof claims.gateId === 'string' &&
      ISSUE_KEY_RE.test(claims.issueKey) &&
      typeof claims.contextHash === 'string' &&
      typeof claims.approverAccountId === 'string' &&
      (claims.coApproverAccountId === undefined || typeof claims.coApproverAccountId === 'string') &&
      ALLOWED_SCOPES.has(claims.scope) &&
      Number.isFinite(claims.issuedAt) &&
      Number.isFinite(claims.expiresAt) &&
      Number.isInteger(claims.maxUses);
    return valid ? { claims, signature: parts[2] } : null;
  } catch {
    return null;
  }
}

function printHelp() {
  process.stdout.write(`Keyrook ShipGate Receipt Inspector

Usage:
  node tools/inspect-receipt.mjs [options] [receipt]

Options:
  --receipt <sg1...>      Receipt string to inspect (prefer --receipt-env in CI)
  --receipt-env <VAR>     Read receipt from environment variable VAR (default: SHIPGATE_RECEIPT)
  --issue <KEY>           Require claims.issueKey to match KEY (e.g. SHIP-42)
  --scope <SCOPE>         Require claims.scope to match (staging-deploy | prod-release | agent-pr-merge)
  --key-env <VAR>         Verify HMAC-SHA256 signature using key in environment variable VAR
  --now <MS>              Override current epoch timestamp in ms (for deterministic testing)
  --json                  Emit structured JSON output
  -h, --help              Show this help message

Exit codes:
  0  Receipt parsed cleanly and satisfied all requested checks
  1  Receipt is malformed, expired, mismatched, or failed signature verification
  2  Invalid CLI arguments
`);
}

function parseArgs(argv) {
  const opts = {
    receipt: undefined,
    receiptEnv: undefined,
    issue: undefined,
    scope: undefined,
    keyEnv: undefined,
    now: Date.now(),
    json: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--receipt') {
      opts.receipt = argv[++i];
    } else if (arg === '--receipt-env') {
      opts.receiptEnv = argv[++i];
    } else if (arg === '--issue') {
      const raw = argv[++i];
      opts.issue = typeof raw === 'string' ? raw.trim().toUpperCase() : undefined;
    } else if (arg === '--scope') {
      opts.scope = argv[++i];
    } else if (arg === '--key-env') {
      opts.keyEnv = argv[++i];
    } else if (arg === '--now') {
      const parsed = Number(argv[++i]);
      if (!Number.isFinite(parsed)) return { error: '--now must be a finite epoch millisecond number' };
      opts.now = parsed;
    } else if (arg && !arg.startsWith('-') && !opts.receipt) {
      opts.receipt = arg;
    } else {
      return { error: `Unknown argument: ${arg}` };
    }
  }
  return { opts };
}

const parsedArgs = parseArgs(process.argv.slice(2));
if (parsedArgs.error) {
  process.stderr.write(`Error: ${parsedArgs.error}\n`);
  process.exit(2);
}

const { opts } = parsedArgs;
if (opts.help) {
  printHelp();
  process.exit(0);
}

const rawReceipt = opts.receipt ?? process.env[opts.receiptEnv ?? 'SHIPGATE_RECEIPT'] ?? '';
if (!rawReceipt.trim()) {
  process.stderr.write('Error: No receipt provided. Pass a receipt argument, --receipt-env, or set SHIPGATE_RECEIPT.\n');
  process.exit(2);
}

const decoded = decodeReceipt(rawReceipt);
if (!decoded) {
  const out = { ok: false, error: 'INVALID_RECEIPT', message: 'Receipt is malformed or has invalid sg1 claims.' };
  if (opts.json) process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
  else process.stderr.write(`FAIL: ${out.message}\n`);
  process.exit(1);
}

const { claims, signature } = decoded;
const failures = [];

if (opts.issue && claims.issueKey !== opts.issue) {
  failures.push(`ISSUE_MISMATCH: expected ${opts.issue}, receipt is bound to ${claims.issueKey}`);
}
if (opts.scope && claims.scope !== opts.scope) {
  failures.push(`SCOPE_MISMATCH: expected ${opts.scope}, receipt is bound to ${claims.scope}`);
}
const expiresInMs = claims.expiresAt - opts.now;
if (expiresInMs <= 0) {
  failures.push(`EXPIRED: receipt expired at ${new Date(claims.expiresAt).toISOString()}`);
}

let signatureStatus = 'not-checked';
if (opts.keyEnv) {
  const key = process.env[opts.keyEnv] ?? '';
  if (key.length < 32) {
    failures.push(`WEAK_KEY: environment variable ${opts.keyEnv} must contain a signing key of at least 32 characters`);
    signatureStatus = 'failed';
  } else {
    const expected = createHmac('sha256', key)
      .update(SIGNING_DOMAIN + canonicalJson(claims), 'utf8')
      .digest('base64url');
    if (constantTimeEqual(expected, signature)) {
      signatureStatus = 'verified';
    } else {
      failures.push('INVALID_SIGNATURE: HMAC-SHA256 signature does not match claims');
      signatureStatus = 'failed';
    }
  }
}

const report = {
  ok: failures.length === 0,
  gateId: claims.gateId,
  issueKey: claims.issueKey,
  scope: claims.scope,
  approverAccountId: claims.approverAccountId,
  ...(claims.coApproverAccountId ? { coApproverAccountId: claims.coApproverAccountId, quorum: '2/2' } : {}),
  contextHash: claims.contextHash,
  issuedAt: new Date(claims.issuedAt).toISOString(),
  expiresAt: new Date(claims.expiresAt).toISOString(),
  expiresInSeconds: Math.max(0, Math.floor(expiresInMs / 1000)),
  maxUses: claims.maxUses,
  signatureStatus,
  failures,
  note: 'Offline check verifies format, binding, expiry, and optional HMAC. Use ShipGate MCP consume-release-gate for live revocation, use-count, and drift checks.',
};

if (opts.json) {
  process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
} else {
  process.stdout.write(`Keyrook ShipGate Receipt (${report.ok ? 'PASS' : 'FAIL'})\n`);
  process.stdout.write(`  Gate ID      : ${report.gateId}\n`);
  process.stdout.write(`  Work item    : ${report.issueKey}\n`);
  process.stdout.write(`  Scope        : ${report.scope}\n`);
  process.stdout.write(`  Approver     : ${report.approverAccountId}\n`);
  if (report.coApproverAccountId) {
    process.stdout.write(`  Co-approver  : ${report.coApproverAccountId} (2/2 quorum)\n`);
  }
  process.stdout.write(`  Context hash : ${report.contextHash.slice(0, 16)}...\n`);
  process.stdout.write(`  Expires at   : ${report.expiresAt} (${report.expiresInSeconds}s left)\n`);
  process.stdout.write(`  Max uses     : ${report.maxUses}\n`);
  process.stdout.write(`  Signature    : ${report.signatureStatus}\n`);
  if (failures.length > 0) {
    process.stdout.write('  Failures:\n');
    for (const f of failures) process.stdout.write(`    - ${f}\n`);
  }
}

process.exit(report.ok ? 0 : 1);
