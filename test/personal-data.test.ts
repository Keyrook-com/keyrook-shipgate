import { describe, expect, it } from 'vitest';
import { appendAudit, verifyAuditChain, type AuditEvent } from '../src/core/audit';
import { generateKey, sha256Hex } from '../src/core/crypto-utils';
import { approveGate, verifyGate, type GateRecord } from '../src/core/gate-engine';
import { APPROVER_CLOSED_REASON, ERASED_ACCOUNT, accountRefs, eraseAccounts, isAccountId, oldestByAccount } from '../src/core/personal-data';

const KEY = generateKey();
const T0 = Date.parse('2026-12-04T10:00:00Z');
const MINUTE = 60_000;
const CTX = sha256Hex('context');
const CLOSED = new Set(['acc-gone']);

function gate(approverAccountId: string, overrides: Partial<GateRecord> = {}): GateRecord {
  const record = approveGate(
    {
      request: { issueKey: 'SHIP-1', scope: 'prod-release', ttlMinutes: 30, maxUses: 2 },
      gateId: 'g1',
      approverAccountId,
      contextHash: CTX,
      now: T0,
    },
    KEY,
  );
  return { ...record, ...overrides };
}

const verifyAt = (record: GateRecord, now: number) => verifyGate(record, { key: KEY, now, currentContextHash: CTX });

describe('account IDs in stored records', () => {
  it('ignores automated actors and erased placeholders', () => {
    expect(['acc-1', 'app', 'trigger', 'system', ERASED_ACCOUNT, ''].filter(isAccountId)).toEqual(['acc-1']);
  });

  it('finds every account ID with the time it was stored', () => {
    const finding = { rotatedBy: 'acc-rot', rotatedAt: T0 + 5, lastSeenAt: T0 };
    expect(accountRefs('scan', { findings: [finding, { lastSeenAt: T0 }] })).toEqual([{ accountId: 'acc-rot', at: T0 + 5 }]);
    expect(accountRefs('pending', { requestedBy: 'acc-dev', requestedAt: T0 })).toEqual([{ accountId: 'acc-dev', at: T0 }]);
    expect(accountRefs('gateUse', { by: 'acc-dev', at: T0 + 9 })).toEqual([{ accountId: 'acc-dev', at: T0 + 9 }]);
    expect(accountRefs('audit', { actor: 'trigger', at: T0 })).toEqual([]);
    expect(accountRefs('policy', { projectKey: 'SHIP', minShipScore: 80, updatedBy: 'acc-admin', updatedAt: T0 + 3 })).toEqual([
      { accountId: 'acc-admin', at: T0 + 3 },
    ]);
    const revoked = gate('acc-lead', { requestedBy: 'acc-dev', revocation: { at: T0 + 7, by: 'acc-admin', reason: 'x' } });
    expect(accountRefs('gate', revoked)).toEqual([
      { accountId: 'acc-lead', at: T0 },
      { accountId: 'acc-dev', at: T0 },
      { accountId: 'acc-admin', at: T0 + 7 },
    ]);
    expect(accountRefs('gate', null)).toEqual([]);
  });

  it('keeps the oldest time per account', () => {
    const oldest = oldestByAccount([
      { accountId: 'a', at: 30 },
      { accountId: 'a', at: 10 },
      { accountId: 'b', at: 20 },
    ]);
    expect([...oldest]).toEqual([
      ['a', 10],
      ['b', 20],
    ]);
  });
});

describe('erasing closed accounts', () => {
  it('returns null when a record holds no closed account', () => {
    expect(eraseAccounts('audit', { actor: 'acc-here', at: T0 }, CLOSED, T0)).toBeNull();
    expect(eraseAccounts('gate', gate('acc-here'), CLOSED, T0)).toBeNull();
    expect(eraseAccounts('audit', { actor: 'acc-gone', at: T0 }, new Set(), T0)).toBeNull();
  });

  it('replaces the ID in findings, requests and use markers', () => {
    const scan = { findings: [{ rotatedBy: 'acc-gone', id: 'f1' }, { rotatedBy: 'acc-here', id: 'f2' }] };
    expect(eraseAccounts('scan', scan, CLOSED, T0)?.value).toEqual({
      findings: [{ rotatedBy: ERASED_ACCOUNT, id: 'f1' }, { rotatedBy: 'acc-here', id: 'f2' }],
    });
    expect(eraseAccounts('pending', { requestedBy: 'acc-gone', gateId: 'p' }, CLOSED, T0)?.value).toEqual({ requestedBy: ERASED_ACCOUNT, gateId: 'p' });
    expect(eraseAccounts('gateUse', { by: 'acc-gone', at: T0 }, CLOSED, T0)?.value).toEqual({ by: ERASED_ACCOUNT, at: T0 });
    expect(eraseAccounts('policy', { projectKey: 'SHIP', minShipScore: 80, updatedBy: 'acc-gone', updatedAt: T0 }, CLOSED, T0)?.value).toEqual({
      projectKey: 'SHIP',
      minShipScore: 80,
      updatedBy: ERASED_ACCOUNT,
      updatedAt: T0,
    });
    expect(eraseAccounts('policy', { updatedBy: 'acc-here', updatedAt: T0 }, CLOSED, T0)).toBeNull();
  });

  it('revokes a live gate whose approver is erased, and the gate never verifies again', () => {
    const live = gate('acc-gone', { requestedBy: 'acc-gone' });
    expect(verifyAt(live, T0 + MINUTE).verdict).toBe('VALID');

    const erasure = eraseAccounts('gate', live, CLOSED, T0 + 2 * MINUTE);
    const erased = erasure?.value as GateRecord;
    expect(erasure?.revokedGate).toBe(true);
    expect(erased.claims.approverAccountId).toBe(ERASED_ACCOUNT);
    expect(erased.requestedBy).toBe(ERASED_ACCOUNT);
    expect(erased.revocation).toEqual({ at: T0 + 2 * MINUTE, by: 'app', reason: APPROVER_CLOSED_REASON });
    expect(JSON.stringify(erased)).not.toContain('acc-gone');
    expect(verifyAt(erased, T0 + 3 * MINUTE).verdict).toBe('REVOKED');

    // Even if the revocation were stripped, an erased gate must not pass.
    const { revocation: _ignored, ...stripped } = erased;
    expect(verifyAt(stripped, T0 + 3 * MINUTE)).toMatchObject({ valid: false, verdict: 'REVOKED' });
  });

  it('leaves an expired gate expired instead of calling it revoked', () => {
    const erasure = eraseAccounts('gate', gate('acc-gone'), CLOSED, T0 + 60 * MINUTE);
    const erased = erasure?.value as GateRecord;
    expect(erasure?.revokedGate).toBe(false);
    expect(erased.revocation).toBeUndefined();
    expect(verifyAt(erased, T0 + 61 * MINUTE).verdict).toBe('EXPIRED');
  });

  it('erases only the revoker when the approver is still active', () => {
    const revoked = gate('acc-here', { revocation: { at: T0 + 1, by: 'acc-gone', reason: 'incident' } });
    const erased = eraseAccounts('gate', revoked, CLOSED, T0 + 2)?.value as GateRecord;
    expect(erased.revocation?.by).toBe(ERASED_ACCOUNT);
    expect(erased.erasedAt).toBeUndefined();
    expect(verifyAt(erased, T0 + 3).verdict).toBe('REVOKED');
  });
});

describe('audit chain after erasure', () => {
  function chain(): AuditEvent[] {
    const e1 = appendAudit(null, { at: T0, type: 'SECRET_DETECTED', actor: 'trigger', issueKey: 'SHIP-1' });
    const e2 = appendAudit(e1, { at: T0 + 1, type: 'GATE_APPROVED', actor: 'acc-gone', issueKey: 'SHIP-1', gateId: 'g1' });
    const e3 = appendAudit(e2, { at: T0 + 2, type: 'GATE_CONSUMED', actor: 'acc-here', issueKey: 'SHIP-1', gateId: 'g1' });
    return [e1, e2, e3];
  }

  const erase = (events: AuditEvent[]) => events.map((e) => (eraseAccounts('audit', e, CLOSED, T0 + 9)?.value as AuditEvent | undefined) ?? e);

  it('still verifies, and reports how many events were erased', () => {
    const erased = erase(chain());
    expect(erased[1]).toMatchObject({ actor: ERASED_ACCOUNT, erasedAt: T0 + 9 });
    expect(JSON.stringify(erased)).not.toContain('acc-gone');
    expect(verifyAuditChain(erased)).toEqual({ ok: true, length: 3, erased: 1 });
  });

  it('still detects tampering with other events and with the erased event hash', () => {
    const editedLater = erase(chain());
    editedLater[2] = { ...editedLater[2]!, actor: 'acc-forged' };
    expect(verifyAuditChain(editedLater)).toEqual({ ok: false, brokenAtSeq: 3, reason: 'hash-mismatch' });

    const rehashed = erase(chain());
    rehashed[1] = { ...rehashed[1]!, hash: sha256Hex('forged') };
    expect(verifyAuditChain(rehashed)).toEqual({ ok: false, brokenAtSeq: 3, reason: 'broken-link' });
  });
});
