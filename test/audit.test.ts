import { describe, expect, it } from 'vitest';
import { GENESIS_HASH, appendAudit, verifyAuditChain, type AuditEvent } from '../src/core/audit';
import { makeRandom } from './helpers/synthetic';

const T0 = Date.parse('2026-12-04T10:00:00Z');

function chain(): AuditEvent[] {
  const e1 = appendAudit(null, { at: T0, type: 'SECRET_DETECTED', actor: 'trigger', issueKey: 'SHIP-1', detail: { ruleId: 'npm-token' } });
  const e2 = appendAudit(e1, { at: T0 + 1, type: 'GATE_APPROVED', actor: 'acc-lead', issueKey: 'SHIP-1', gateId: 'g1' });
  const e3 = appendAudit(e2, { at: T0 + 2, type: 'GATE_REVOKED', actor: 'acc-lead', gateId: 'g1', detail: { reason: 'incident' } });
  return [e1, e2, e3];
}

describe('audit chain', () => {
  it('links each event to the previous hash, starting from genesis', () => {
    const [e1, e2, e3] = chain();
    expect(e1).toMatchObject({ seq: 1, prevHash: GENESIS_HASH });
    expect(e2?.prevHash).toBe(e1?.hash);
    expect(e3?.prevHash).toBe(e2?.hash);
    expect(verifyAuditChain(chain())).toEqual({ ok: true, length: 3 });
  });

  it('detects an edited event', () => {
    const events = chain();
    events[1] = { ...events[1]!, actor: 'acc-attacker' };
    expect(verifyAuditChain(events)).toEqual({ ok: false, brokenAtSeq: 2, reason: 'hash-mismatch' });
  });

  it('detects a deleted event', () => {
    const [e1, , e3] = chain();
    expect(verifyAuditChain([e1!, e3!])).toEqual({ ok: false, brokenAtSeq: 3, reason: 'sequence-gap' });
  });

  it('detects a re-hashed forgery that breaks the link', () => {
    const events = chain();
    const forged = appendAudit(null, { at: T0 + 1, type: 'GATE_APPROVED', actor: 'acc-attacker', gateId: 'g1' });
    events[1] = { ...forged, seq: 2 };
    expect(verifyAuditChain(events).ok).toBe(false);
  });

  it('redacts secrets that slip into event details', () => {
    const token = `npm_${makeRandom(5)(36)}`;
    const event = appendAudit(null, { at: T0, type: 'GATE_REJECTED', actor: 'acc-1', detail: { note: `used ${token}` } });
    expect(JSON.stringify(event)).not.toContain(token);
    expect(event.detail.note).toBe(`used npm_****${token.slice(-4)}`);
  });
});
