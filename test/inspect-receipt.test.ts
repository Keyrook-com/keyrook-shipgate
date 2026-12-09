import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { approveGate, encodeReceipt } from '../src/core/gate-engine';

const CLI = resolve(__dirname, '../tools/inspect-receipt.mjs');
const KEY = 'test-signing-key-with-at-least-32-characters-12345';
const NOW = Date.parse('2026-12-07T12:00:00Z');

function runCli(args: string[], env: Record<string, string> = {}) {
  try {
    const stdout = execFileSync(process.execPath, [CLI, ...args], {
      env: { ...process.env, ...env },
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { status: 0, stdout, stderr: '' };
  } catch (err) {
    const e = err as { status?: number; stdout?: string; stderr?: string };
    return { status: e.status ?? 1, stdout: e.stdout ?? '', stderr: e.stderr ?? '' };
  }
}

describe('tools/inspect-receipt.mjs CLI', () => {
  const record = approveGate(
    {
      request: { issueKey: 'SHIP-42', scope: 'prod-release', ttlMinutes: 60, maxUses: 1 },
      gateId: 'gate_cli_1',
      approverAccountId: 'acc-lead',
      contextHash: 'f'.repeat(64),
      now: NOW,
    },
    KEY,
  );
  const receipt = encodeReceipt(record);

  it('prints help text and exits 0', () => {
    const res = runCli(['--help']);
    expect(res.status).toBe(0);
    expect(res.stdout).toContain('Keyrook ShipGate Receipt Inspector');
  });

  it('passes valid receipt with matching issue, scope, expiry, and HMAC key', () => {
    const res = runCli(
      ['--receipt-env', 'TEST_RCPT', '--issue', 'SHIP-42', '--scope', 'prod-release', '--key-env', 'TEST_KEY', '--now', String(NOW + 60_000), '--json'],
      { TEST_RCPT: receipt, TEST_KEY: KEY },
    );
    expect(res.status).toBe(0);
    const json = JSON.parse(res.stdout);
    expect(json).toMatchObject({ ok: true, gateId: 'gate_cli_1', issueKey: 'SHIP-42', scope: 'prod-release', signatureStatus: 'verified' });
  });

  it('fails closed on issue mismatch, expiry, and tampered signature', () => {
    const wrongIssue = runCli(['--receipt-env', 'TEST_RCPT', '--issue', 'SHIP-99', '--now', String(NOW + 1000), '--json'], { TEST_RCPT: receipt });
    expect(wrongIssue.status).toBe(1);
    expect(JSON.parse(wrongIssue.stdout).failures[0]).toContain('ISSUE_MISMATCH');

    const expired = runCli(['--receipt-env', 'TEST_RCPT', '--now', String(NOW + 120 * 60_000), '--json'], { TEST_RCPT: receipt });
    expect(expired.status).toBe(1);
    expect(JSON.parse(expired.stdout).failures[0]).toContain('EXPIRED');

    const badSig = runCli(
      ['--receipt-env', 'TEST_RCPT', '--key-env', 'TEST_KEY', '--now', String(NOW + 1000), '--json'],
      { TEST_RCPT: `${receipt}x`, TEST_KEY: KEY },
    );
    expect(badSig.status).toBe(1);
    expect(JSON.parse(badSig.stdout).failures[0]).toContain('INVALID_SIGNATURE');
  });

  it('rejects malformed receipt strings', () => {
    const malformed = runCli(['not-a-receipt', '--json']);
    expect(malformed.status).toBe(1);
    expect(JSON.parse(malformed.stdout)).toMatchObject({ ok: false, error: 'INVALID_RECEIPT' });
  });

  it('verifies and displays coApproverAccountId and 2/2 quorum on dual-approved receipts', () => {
    const dualRecord = approveGate(
      {
        request: { issueKey: 'SHIP-42', scope: 'prod-release', ttlMinutes: 60, maxUses: 1 },
        gateId: 'gate_cli_dual',
        approverAccountId: 'acc-lead-2',
        coApproverAccountId: 'acc-lead-1',
        contextHash: 'e'.repeat(64),
        now: NOW,
      },
      KEY,
    );
    const dualReceipt = encodeReceipt(dualRecord);
    const jsonRes = runCli(
      ['--receipt-env', 'TEST_RCPT', '--issue', 'SHIP-42', '--scope', 'prod-release', '--key-env', 'TEST_KEY', '--now', String(NOW + 1000), '--json'],
      { TEST_RCPT: dualReceipt, TEST_KEY: KEY },
    );
    expect(jsonRes.status).toBe(0);
    expect(JSON.parse(jsonRes.stdout)).toMatchObject({
      ok: true,
      approverAccountId: 'acc-lead-2',
      coApproverAccountId: 'acc-lead-1',
      quorum: '2/2',
      signatureStatus: 'verified',
    });

    const textRes = runCli(
      ['--receipt-env', 'TEST_RCPT', '--key-env', 'TEST_KEY', '--now', String(NOW + 1000)],
      { TEST_RCPT: dualReceipt, TEST_KEY: KEY },
    );
    expect(textRes.status).toBe(0);
    expect(textRes.stdout).toContain('Co-approver  : acc-lead-1 (2/2 quorum)');
  });
});
