import { describe, expect, it } from 'vitest';
import { generateKey, sha256Hex } from '../src/core/crypto-utils';
import {
  GateError,
  approveGate,
  consumeGate,
  createPendingGate,
  decodeReceipt,
  encodeReceipt,
  revokeGate,
  validateGateRequest,
  verifyGate,
  verifyReceiptSignature,
  type GateRecord,
} from '../src/core/gate-engine';
import { makeRandom } from './helpers/synthetic';

const KEY = generateKey();
const OTHER_KEY = generateKey();
const NOW = Date.parse('2026-12-04T10:00:00Z');
const MINUTE = 60_000;
const CTX = sha256Hex('context-v1');
const CTX_DRIFTED = sha256Hex('context-v2');
const REQUEST = { issueKey: 'SHIP-42', scope: 'prod-release', ttlMinutes: 30, maxUses: 2 };

function approved(overrides: Partial<Parameters<typeof approveGate>[0]> = {}): GateRecord {
  return approveGate(
    { request: REQUEST, gateId: 'gate-1', approverAccountId: 'acc-lead', contextHash: CTX, now: NOW, ...overrides },
    KEY,
  );
}

const verifyAt = (record: GateRecord, now: number, currentContextHash = CTX) =>
  verifyGate(record, { key: KEY, now, currentContextHash });

describe('validateGateRequest', () => {
  it('accepts a well-formed request', () => {
    expect(validateGateRequest(REQUEST)).toEqual({ ok: true, value: REQUEST });
  });

  it('rejects bad issue keys, scopes, TTLs and use counts with readable errors', () => {
    const result = validateGateRequest({ issueKey: 'ship 42', scope: 'yolo', ttlMinutes: 0, maxUses: 1.5 });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.errors).toHaveLength(4);
    expect(validateGateRequest({ ...REQUEST, ttlMinutes: 24 * 60 + 1 }).ok).toBe(false);
    expect(validateGateRequest({ ...REQUEST, maxUses: 11 }).ok).toBe(false);
    expect(validateGateRequest(null).ok).toBe(false);
  });
});

describe('approve & verify', () => {
  it('signs claims bound to issue, scope, context, approver, expiry and quota', () => {
    const record = approved();
    expect(record.claims).toMatchObject({
      v: 1,
      gateId: 'gate-1',
      issueKey: 'SHIP-42',
      scope: 'prod-release',
      contextHash: CTX,
      approverAccountId: 'acc-lead',
      issuedAt: NOW,
      expiresAt: NOW + 30 * MINUTE,
      maxUses: 2,
    });
    expect(record.signature).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(verifyAt(record, NOW + MINUTE)).toMatchObject({ verdict: 'VALID', valid: true, remainingUses: 2 });
  });

  it('detects tampering with any claim', () => {
    const record = approved();
    const tampered = { ...record, claims: { ...record.claims, maxUses: 10 } };
    expect(verifyAt(tampered, NOW).verdict).toBe('INVALID_SIGNATURE');
    const retargeted = { ...record, claims: { ...record.claims, issueKey: 'SHIP-43' } };
    expect(verifyAt(retargeted, NOW).verdict).toBe('INVALID_SIGNATURE');
  });

  it('rejects a gate signed with another installation key', () => {
    const foreign = approveGate(
      { request: REQUEST, gateId: 'gate-1', approverAccountId: 'acc-lead', contextHash: CTX, now: NOW },
      OTHER_KEY,
    );
    expect(verifyAt(foreign, NOW).verdict).toBe('INVALID_SIGNATURE');
  });

  it('expires exactly at expiresAt', () => {
    const record = approved();
    expect(verifyAt(record, NOW + 30 * MINUTE - 1).verdict).toBe('VALID');
    expect(verifyAt(record, NOW + 30 * MINUTE).verdict).toBe('EXPIRED');
  });

  it('invalidates the gate when the risk context drifts', () => {
    const check = verifyAt(approved(), NOW, CTX_DRIFTED);
    expect(check.verdict).toBe('DRIFT_DETECTED');
    expect(check.valid).toBe(false);
  });

  it('enforces the expected issue and scope', () => {
    const record = approved();
    expect(verifyGate(record, { key: KEY, now: NOW, currentContextHash: CTX, expectedIssueKey: 'SHIP-1' }).verdict).toBe(
      'ISSUE_MISMATCH',
    );
    expect(
      verifyGate(record, { key: KEY, now: NOW, currentContextHash: CTX, expectedScope: 'staging-deploy' }).verdict,
    ).toBe('SCOPE_MISMATCH');
  });

  it('refuses weak keys and self-approval when separation of duties is on', () => {
    expect(() => approveGate({ request: REQUEST, gateId: 'g', approverAccountId: 'a', contextHash: CTX, now: NOW }, 'short')).toThrow(
      GateError,
    );
    expect(() =>
      approved({ requestedBy: 'acc-lead', requireSeparateApprover: true }),
    ).toThrowError(/different person/);
    expect(approved({ requestedBy: 'acc-lead' }).requestedBy).toBe('acc-lead');
    expect(() => approved({ contextHash: 'not-a-hash' })).toThrow(GateError);
  });
});

describe('usage quota', () => {
  it('consumes uses until the gate is exhausted', () => {
    const options = { key: KEY, now: NOW + MINUTE, currentContextHash: CTX };
    const first = consumeGate(approved(), options);
    expect(first.check).toMatchObject({ verdict: 'VALID', remainingUses: 1 });
    const second = consumeGate(first.record, options);
    expect(second.check.remainingUses).toBe(0);
    const third = consumeGate(second.record, options);
    expect(third.check.verdict).toBe('EXHAUSTED');
    expect(third.record.usesConsumed).toBe(2);
  });

  it('does not consume a use when verification fails', () => {
    const record = approved();
    const result = consumeGate(record, { key: KEY, now: NOW, currentContextHash: CTX_DRIFTED });
    expect(result.check.verdict).toBe('DRIFT_DETECTED');
    expect(result.record).toBe(record);
  });
});

describe('kill-switch', () => {
  it('revokes immediately and takes precedence over other states', () => {
    const revoked = revokeGate(approved(), { by: 'acc-lead', reason: 'Incident INC-7', now: NOW + MINUTE });
    expect(verifyAt(revoked, NOW + 2 * MINUTE).verdict).toBe('REVOKED');
    expect(verifyAt(revoked, NOW + 999 * MINUTE).verdict).toBe('REVOKED');
    expect(revoked.revocation).toEqual({ at: NOW + MINUTE, by: 'acc-lead', reason: 'Incident INC-7' });
  });

  it('cannot revoke twice and redacts secrets pasted into the reason', () => {
    const token = `ghp_${makeRandom(3)(36)}`;
    const revoked = revokeGate(approved(), { by: 'acc-lead', reason: `leaked ${token}`, now: NOW });
    expect(revoked.revocation?.reason).toBe(`leaked ghp_****${token.slice(-4)}`);
    expect(() => revokeGate(revoked, { by: 'acc-lead', reason: 'again', now: NOW })).toThrowError(/already revoked/);
  });
});

describe('portable receipts', () => {
  it('round-trips and verifies the signature', () => {
    const record = approved();
    const receipt = encodeReceipt(record);
    expect(receipt.startsWith('sg1.')).toBe(true);
    expect(decodeReceipt(receipt)).toEqual({ claims: record.claims, signature: record.signature });
    expect(verifyReceiptSignature(receipt, KEY)).toBe(true);
    expect(verifyReceiptSignature(receipt, OTHER_KEY)).toBe(false);
  });

  it('rejects malformed or forged receipts', () => {
    const [prefix, , signature] = encodeReceipt(approved()).split('.');
    const forgedClaims = Buffer.from(JSON.stringify({ ...approved().claims, maxUses: 10 })).toString('base64url');
    expect(verifyReceiptSignature(`${prefix}.${forgedClaims}.${signature}`, KEY)).toBe(false);
    expect(decodeReceipt('garbage')).toBeNull();
    expect(decodeReceipt('sg1.%%%.sig')).toBeNull();
    expect(decodeReceipt(`sg1.${Buffer.from('{"v":2}').toString('base64url')}.sig`)).toBeNull();
  });
});

describe('pending requests', () => {
  it('records who asked, when, and against which context', () => {
    const pending = createPendingGate(REQUEST, { gateId: 'gate-9', requestedBy: 'acc-agent', now: NOW, contextHash: CTX });
    expect(pending).toEqual({ ...REQUEST, gateId: 'gate-9', requestedBy: 'acc-agent', requestedAt: NOW, contextHash: CTX });
    expect(() => createPendingGate({ ...REQUEST, scope: 'nope' }, { gateId: 'g', requestedBy: 'a', now: NOW, contextHash: CTX })).toThrow(
      GateError,
    );
  });
});
