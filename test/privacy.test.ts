import { beforeEach, describe, expect, it, vi } from 'vitest';
import { adf, fakeKvs, fakeSite } from './helpers/forge-fakes';
import { makeRandom } from './helpers/synthetic';

vi.mock('@forge/api', async () => {
  const fakes = await import('./helpers/forge-fakes');
  return {
    default: { asUser: () => fakes.fakeSite.client('user'), asApp: () => fakes.fakeSite.client('app') },
    route: fakes.route,
    privacy: { reportPersonalData: async () => [] },
  };
});
vi.mock('@forge/kvs', async () => {
  const fakes = await import('./helpers/forge-fakes');
  return { kvs: fakes.fakeKvs, WhereConditions: fakes.WhereConditions };
});

const { approveGate, checkGate, denyGateRequest, evaluate, handleIssueEvent, markFindingRotated, projectOverview, requestGate, saveProjectPolicy } =
  await import('../src/services/shipgate');
const { REPORT_CYCLE_MS, auditScopeOfKey, runPersonalDataReport } = await import('../src/services/privacy');
const { verifyAuditChain } = await import('../src/core/audit');
const { APPROVER_CLOSED_REASON } = await import('../src/core/personal-data');

const CLOUD_ID = '0f2a6d1c-1111-4222-8333-944455556666';
const LEAD = { accountId: 'acc-lead', principal: 'user' as const, via: 'ui' as const, cloudId: CLOUD_ID };
const DEV = { accountId: 'acc-dev', principal: 'user' as const, via: 'rovo' as const, cloudId: CLOUD_ID };
const T0 = Date.parse('2026-12-10T09:00:00Z');
const MINUTE = 60_000;
const r = makeRandom(7);

type Account = { accountId: string; updatedAt: string };
type Update = { accountId: string; status: 'updated' | 'closed' };

const storedText = () => JSON.stringify([...fakeKvs.data.values()]);
const auditEvents = (scope: string) =>
  [...fakeKvs.data.entries()]
    .filter(([key]) => key.startsWith(`audit:${scope}:`))
    .map(([, value]) => value as Parameters<typeof verifyAuditChain>[0][number])
    .sort((a, b) => a.seq - b.seq);

/**
 * A leak rotated by the lead, a gate requested by the dev and approved by the lead, then used once.
 * The lead also denies a second request and changes the project policy, so every place an account ID is stored is covered.
 */
async function seedHistory(): Promise<string> {
  fakeSite.addIssue({ key: 'SHIP-7', description: adf(`stripe sk_live_${r(32)}`) });
  fakeSite.linkPage('SHIP-7', { id: '501', title: 'Runbook', ownerId: 'acc-lead', createdAt: '2026-12-01T00:00:00Z', storage: '<p>Steps</p>' });
  await handleIssueEvent('SHIP-7', T0);
  const { findings } = await evaluate('SHIP-7', LEAD, T0 + 1);
  await markFindingRotated({ issueKey: 'SHIP-7', findingId: findings[0]?.id }, LEAD, T0 + 2);
  const requested = await requestGate({ issueKey: 'SHIP-7', scope: 'prod-release', ttlMinutes: 30, maxUses: 2 }, DEV, T0 + 3);
  const approval = await approveGate({ issueKey: 'SHIP-7', pendingGateId: requested.pending.gateId }, LEAD, T0 + 4);
  if (approval.status !== 'APPROVED') throw new Error('expected APPROVED');
  await checkGate({ issueKey: 'SHIP-7', gateId: approval.gate.gateId }, DEV, { consume: true }, T0 + 5);
  const second = await requestGate({ issueKey: 'SHIP-7', scope: 'agent-pr-merge', ttlMinutes: 15, maxUses: 1 }, DEV, T0 + 6);
  await denyGateRequest({ issueKey: 'SHIP-7', pendingGateId: second.pending.gateId, reason: 'not this sprint' }, LEAD, T0 + 7);
  await saveProjectPolicy('SHIP', { minShipScore: 80, requireRunbook: true, defaultTtlMinutes: 60, defaultMaxUses: 1 }, LEAD, T0 + 8);
  return approval.gate.gateId;
}

beforeEach(() => {
  fakeSite.reset();
  fakeKvs.reset();
});

describe('personal data reporting', () => {
  it('reports each stored account once, with the time it was first stored', async () => {
    await seedHistory();
    const report = vi.fn(async (_accounts: Account[]): Promise<Update[]> => []);

    const result = await runPersonalDataReport(T0 + 10 * MINUTE, report);

    expect(report).toHaveBeenCalledOnce();
    const sent = report.mock.calls[0]![0].slice().sort((a, b) => a.accountId.localeCompare(b.accountId));
    expect(sent).toEqual([
      { accountId: 'acc-dev', updatedAt: new Date(T0 + 3).toISOString() },
      { accountId: 'acc-lead', updatedAt: new Date(T0 + 2).toISOString() },
    ]);
    expect(result).toEqual({ skipped: false, accounts: 2, closed: 0, updated: 0, recordsErased: 0, gatesRevoked: 0 });
  });

  it('erases a closed account everywhere, revokes its live gate and keeps the audit chain verifiable', async () => {
    const gateId = await seedHistory();
    const report = vi.fn(async (): Promise<Update[]> => [
      { accountId: 'acc-lead', status: 'closed' },
      { accountId: 'acc-dev', status: 'updated' },
    ]);

    const result = await runPersonalDataReport(T0 + 10 * MINUTE, report);

    expect(result).toMatchObject({ skipped: false, accounts: 2, closed: 1, updated: 1, gatesRevoked: 1 });
    expect(result.recordsErased).toBeGreaterThan(0);
    expect(storedText()).not.toContain('acc-lead');
    expect(storedText()).toContain('acc-dev');

    const chain = auditEvents('SHIP');
    const check = verifyAuditChain(chain);
    expect(check).toMatchObject({ ok: true, length: chain.length });
    expect(check.ok && check.erased).toBe(chain.filter((e) => e.erasedAt !== undefined).length);
    expect(chain.at(-1)).toMatchObject({ type: 'ACCOUNT_DATA_ERASED', actor: 'app' });

    const after = await checkGate({ issueKey: 'SHIP-7', gateId }, DEV, { consume: true }, T0 + 11 * MINUTE);
    expect(after).toMatchObject({ allowed: false, verdict: 'REVOKED' });
    expect(after.gate).toMatchObject({ lifecycle: 'REVOKED', revokeReason: APPROVER_CLOSED_REASON, approverAccountId: 'erased-account' });

    const overview = await projectOverview('SHIP', DEV, T0 + 12 * MINUTE);
    expect(overview.auditChain.ok).toBe(true);
  });

  it('runs at most once per cycle and retries after a failure', async () => {
    await seedHistory();
    const failing = vi.fn(async (): Promise<Update[]> => Promise.reject({ status: 429 }));
    await expect(runPersonalDataReport(T0, failing)).rejects.toEqual({ status: 429 });

    const report = vi.fn(async (): Promise<Update[]> => []);
    expect((await runPersonalDataReport(T0 + 24 * 60 * MINUTE, report)).skipped).toBe(false);
    expect((await runPersonalDataReport(T0 + 48 * 60 * MINUTE, report)).skipped).toBe(true);
    expect(report).toHaveBeenCalledOnce();
    expect((await runPersonalDataReport(T0 + 24 * 60 * MINUTE + REPORT_CYCLE_MS, report)).skipped).toBe(false);
    expect(report).toHaveBeenCalledTimes(2);
  });

  it('maps stored keys to the audit trail that should note an erasure', () => {
    expect(auditScopeOfKey('audit:SHIP:9999999998')).toBe('SHIP');
    expect(auditScopeOfKey('audit-head:CONFLUENCE')).toBe('CONFLUENCE');
    expect(auditScopeOfKey('gate:SHIP-7:abc')).toBe('SHIP');
    expect(auditScopeOfKey('pending:MY_PROJ-12:abc')).toBe('MY_PROJ');
    expect(auditScopeOfKey('scan:issue:SHIP-7')).toBe('SHIP');
    expect(auditScopeOfKey('scan:page:501')).toBe('CONFLUENCE');
    expect(auditScopeOfKey('gateuse:abc:1')).toBeNull();
    expect(auditScopeOfKey('policy:SHIP')).toBe('SHIP');
  });
});
