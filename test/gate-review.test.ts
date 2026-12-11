import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { adf, fakeKvs, fakeSite } from './helpers/forge-fakes';
import { makeRandom } from './helpers/synthetic';

vi.mock('@forge/api', async () => {
  const fakes = await import('./helpers/forge-fakes');
  return {
    default: { asUser: () => fakes.fakeSite.client('user'), asApp: () => fakes.fakeSite.client('app') },
    route: fakes.route,
  };
});
vi.mock('@forge/kvs', async () => {
  const fakes = await import('./helpers/forge-fakes');
  return { kvs: fakes.fakeKvs, WhereConditions: fakes.WhereConditions };
});

const { approveGate, denyGateRequest, evaluate, inspectGate, projectOverview, requestGate, saveProjectPolicy, withCurrentRemediation } = await import(
  '../src/services/shipgate'
);
const { verifyAuditChain } = await import('../src/core/audit');
const { decodeReceipt } = await import('../src/core/gate-engine');
const { toBase64Url } = await import('../src/core/crypto-utils');
const actions = await import('../src/actions');
const { handler: resolverHandler } = await import('../src/resolvers');

const CLOUD_ID = '0f2a6d1c-1111-4222-8333-944455556666';
const LEAD = { accountId: 'acc-lead', principal: 'user' as const, via: 'ui' as const, cloudId: CLOUD_ID };
const DEV = { accountId: 'acc-dev', principal: 'user' as const, via: 'rovo' as const, cloudId: CLOUD_ID };
const T0 = Date.parse('2026-12-10T09:00:00Z');
const r = makeRandom(2026);

const storedText = () => JSON.stringify([...fakeKvs.data.values()]);
const auditEvents = (scope: string) =>
  [...fakeKvs.data.entries()]
    .filter(([key]) => key.startsWith(`audit:${scope}:`))
    .map(([, value]) => value as Parameters<typeof verifyAuditChain>[0][number])
    .sort((a, b) => a.seq - b.seq);
const pendingKeys = () => [...fakeKvs.data.keys()].filter((key) => key.startsWith('pending:'));

const invokeResolver = (functionKey: string, payload: Record<string, unknown>, extension: Record<string, unknown>, accountId = 'acc-lead') =>
  resolverHandler(
    { call: { functionKey, payload }, context: { cloudId: CLOUD_ID, extension } } as never,
    { principal: { accountId } } as never,
  ) as Promise<{ ok: boolean; data?: Record<string, unknown>; error?: string }>;

/** A clean work item with a linked runbook, ready for a gate. */
function cleanIssue(key: string) {
  fakeSite.addIssue({ key });
  fakeSite.linkPage(key, { id: `9${key.split('-')[1]}`, title: 'Runbook', ownerId: 'acc-lead', createdAt: '2026-12-01T00:00:00Z', storage: '<p>Steps</p>' });
}

beforeEach(() => {
  fakeSite.reset();
  fakeKvs.reset();
  vi.spyOn(Date, 'now').mockReturnValue(T0 + 1_000);
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('denying a gate request', () => {
  it('lets a project admin deny an agent request, with a redacted reason in a verifiable audit chain', async () => {
    cleanIssue('SHIP-1');
    const { pending } = await requestGate({ issueKey: 'SHIP-1', scope: 'prod-release', ttlMinutes: 30, maxUses: 1 }, DEV, T0);
    const token = `ghp_${r(36)}`;

    const result = await denyGateRequest({ issueKey: 'SHIP-1', pendingGateId: pending.gateId, reason: `not now, see ${token}` }, LEAD, T0 + 1);

    expect(result).toMatchObject({ denied: true, gateId: pending.gateId, issueKey: 'SHIP-1' });
    expect(result.reason).toContain(`ghp_****${token.slice(-4)}`);
    expect(pendingKeys()).toEqual([]);
    expect(storedText()).not.toContain(token);

    const chain = auditEvents('SHIP');
    expect(verifyAuditChain(chain)).toEqual({ ok: true, length: chain.length });
    const denied = chain.at(-1)!;
    expect(denied).toMatchObject({ type: 'GATE_DENIED', actor: 'acc-lead', issueKey: 'SHIP-1', gateId: pending.gateId, detail: { scope: 'prod-release', via: 'ui' } });
    // The detail is not swept by the personal data report, so it must never hold an account ID.
    expect(JSON.stringify(denied.detail)).not.toContain('acc-dev');

    // A denied request can no longer be approved.
    await expect(approveGate({ issueKey: 'SHIP-1', pendingGateId: pending.gateId }, LEAD, T0 + 2)).rejects.toMatchObject({ code: 'NOT_FOUND' });
  });

  it('refuses non-admins and keeps the request', async () => {
    cleanIssue('SHIP-2');
    const { pending } = await requestGate({ issueKey: 'SHIP-2', scope: 'staging-deploy', ttlMinutes: 30, maxUses: 1 }, DEV, T0);
    fakeSite.canApprove = false;
    await expect(denyGateRequest({ issueKey: 'SHIP-2', pendingGateId: pending.gateId, reason: 'x' }, DEV, T0 + 1)).rejects.toMatchObject({ code: 'FORBIDDEN' });
    expect(pendingKeys()).toHaveLength(1);
    expect(auditEvents('SHIP').map((e) => e.type)).toEqual(['GATE_REQUESTED']);
  });

  it('rejects unknown requests and missing ids', async () => {
    cleanIssue('SHIP-3');
    await expect(denyGateRequest({ issueKey: 'SHIP-3', pendingGateId: 'nope' }, LEAD, T0)).rejects.toMatchObject({ code: 'NOT_FOUND' });
    await expect(denyGateRequest({ issueKey: 'SHIP-3' }, LEAD, T0)).rejects.toMatchObject({ code: 'INVALID_INPUT' });
    await expect(denyGateRequest({ issueKey: 'SHIP-3', pendingGateId: 'x' }, { ...LEAD, principal: 'app' }, T0)).rejects.toMatchObject({ code: 'FORBIDDEN' });
  });

  it('from the project page, only denies requests in the project in view', async () => {
    cleanIssue('SHIP-4');
    const { pending } = await requestGate({ issueKey: 'SHIP-4', scope: 'agent-pr-merge', ttlMinutes: 15, maxUses: 1 }, DEV, T0);
    const elsewhere = await invokeResolver('denyGate', { issueKey: 'SHIP-4', pendingGateId: pending.gateId, reason: 'x' }, { project: { key: 'OPS' } });
    expect(elsewhere).toMatchObject({ ok: false, error: 'INVALID_INPUT' });
    const here = await invokeResolver('denyGate', { issueKey: 'SHIP-4', pendingGateId: pending.gateId, reason: 'wrong scope' }, { project: { key: 'SHIP' } });
    expect(here).toMatchObject({ ok: true, data: { denied: true } });
  });

  it('shows the project-wide queue that matches the KPI count', async () => {
    cleanIssue('SHIP-5');
    cleanIssue('SHIP-6');
    await requestGate({ issueKey: 'SHIP-5', scope: 'prod-release', ttlMinutes: 30, maxUses: 1 }, DEV, T0);
    await requestGate({ issueKey: 'SHIP-6', scope: 'staging-deploy', ttlMinutes: 30, maxUses: 1 }, DEV, T0 + 1);
    const overview = await projectOverview('SHIP', LEAD, T0 + 2);
    expect(overview.pending.map((p) => p.issueKey)).toEqual(['SHIP-6', 'SHIP-5']);
    expect(overview.summary.gates.pending).toBe(overview.pending.length);
  });
});

describe('checking a gate or receipt in the issue panel', () => {
  async function approved(key: string, at = T0) {
    cleanIssue(key);
    const res = await approveGate({ issueKey: key, scope: 'prod-release', ttlMinutes: 30, maxUses: 2 }, LEAD, at);
    if (res.status !== 'APPROVED') throw new Error('expected APPROVED');
    return res;
  }

  it('verifies a gate by id without using it, and audits the check', async () => {
    const { gate } = await approved('SHIP-10');
    const check = await inspectGate({ issueKey: 'SHIP-10', gateId: gate.gateId }, DEV, T0 + 1);

    expect(check).toMatchObject({ source: 'gate', verdict: 'VALID', valid: true, remainingUses: 2, expiresInMinutes: 29, gate: { usesConsumed: 0 } });
    expect(check.steps.every((s) => s.status === 'passed')).toBe(true);
    expect(check.explanation).toMatch(/HMAC-SHA256/);
    expect(auditEvents('SHIP').at(-1)).toMatchObject({ type: 'GATE_VERIFIED', gateId: gate.gateId, detail: { verdict: 'VALID', source: 'gate' } });
  });

  it('verifies a pasted receipt and catches an edited one', async () => {
    const { receipt } = await approved('SHIP-11');
    expect(await inspectGate({ issueKey: 'SHIP-11', receipt: ` ${receipt} ` }, DEV, T0 + 1)).toMatchObject({ source: 'receipt', verdict: 'VALID' });

    // Give the receipt more uses without re-signing it.
    const decoded = decodeReceipt(receipt)!;
    const forged = `sg1.${toBase64Url(JSON.stringify({ ...decoded.claims, maxUses: 10 }))}.${decoded.signature}`;
    const check = await inspectGate({ issueKey: 'SHIP-11', receipt: forged }, DEV, T0 + 2);
    expect(check).toMatchObject({ verdict: 'INVALID_SIGNATURE', valid: false, gate: null, remainingUses: null });
    expect(check.steps.map((s) => s.status)).toEqual(['failed', 'not-checked', 'not-checked', 'not-checked', 'not-checked', 'not-checked']);
    const rejected = auditEvents('SHIP').at(-1)!;
    expect(rejected).toMatchObject({ type: 'GATE_REJECTED', detail: { verdict: 'INVALID_SIGNATURE', source: 'receipt' } });
    expect(rejected.gateId).toBeUndefined();

    await expect(inspectGate({ issueKey: 'SHIP-11', receipt: 'not-a-receipt' }, DEV, T0 + 3)).rejects.toMatchObject({ code: 'INVALID_INPUT' });
  });

  it('says a genuine receipt for another work item grants nothing here', async () => {
    const other = await approved('SHIP-12');
    cleanIssue('SHIP-13');
    const check = await inspectGate({ issueKey: 'SHIP-13', receipt: other.receipt }, DEV, T0 + 1);
    expect(check).toMatchObject({ verdict: 'ISSUE_MISMATCH', gate: null });
  });

  it('shows drift live when a secret is pasted after approval (the README judge step)', async () => {
    const { gate } = await approved('SHIP-14');
    // The made-up value the README asks judges to paste. (AWS's documented example key would not work:
    // ShipGate ignores documentation placeholders on purpose.)
    fakeSite.addComment('SHIP-14', 'smoke test: SMOKE_TEST_TOKEN=Rk7mQ2vX9pL4tW8z');

    const check = await inspectGate({ issueKey: 'SHIP-14', gateId: gate.gateId }, DEV, T0 + 1);
    expect(check).toMatchObject({ verdict: 'DRIFT_DETECTED', valid: false, gate: { usesConsumed: 0 } });
    expect(check.steps.at(-1)).toMatchObject({ id: 'context', status: 'failed' });
    expect(verifyAuditChain(auditEvents('SHIP'))).toMatchObject({ ok: true });
  });

  it('takes the work item from the panel context, never from the payload', async () => {
    const { gate } = await approved('SHIP-15');
    cleanIssue('SHIP-16');
    const fromOtherIssue = await invokeResolver('verifyReceipt', { issueKey: 'SHIP-15', gateId: gate.gateId }, { issue: { key: 'SHIP-16' } }, 'acc-dev');
    expect(fromOtherIssue).toMatchObject({ ok: false, error: 'NOT_FOUND' });
    const fromItsIssue = await invokeResolver('verifyReceipt', { gateId: gate.gateId }, { issue: { key: 'SHIP-15' } }, 'acc-dev');
    expect(fromItsIssue).toMatchObject({ ok: true, data: { verdict: 'VALID' } });
  });
});

describe('project policy in the service', () => {
  const strict = { minShipScore: 90, requireRunbook: true, defaultTtlMinutes: 120, defaultMaxUses: 3 };

  it('lets only project admins change it, and audits each change', async () => {
    fakeSite.canApprove = false;
    await expect(saveProjectPolicy('SHIP', strict, DEV, T0)).rejects.toMatchObject({ code: 'FORBIDDEN' });
    expect([...fakeKvs.data.keys()].some((k) => k.startsWith('policy:'))).toBe(false);

    fakeSite.canApprove = true;
    await expect(saveProjectPolicy('SHIP', { ...strict, minShipScore: 75 }, LEAD, T0)).rejects.toMatchObject({ code: 'INVALID_INPUT' });
    const saved = await saveProjectPolicy('SHIP', strict, LEAD, T0 + 1);
    expect(saved).toMatchObject({ changed: true, changes: ['minShipScore 70 → 90', 'defaultTtlMinutes 60 → 120', 'defaultMaxUses 1 → 3'] });

    const again = await saveProjectPolicy('SHIP', strict, LEAD, T0 + 2);
    expect(again.changed).toBe(false);

    const chain = auditEvents('SHIP');
    expect(chain.map((e) => e.type)).toEqual(['POLICY_UPDATED']);
    expect(chain[0]).toMatchObject({ actor: 'acc-lead', detail: { changes: 'minShipScore 70 → 90; defaultTtlMinutes 60 → 120; defaultMaxUses 1 → 3' } });
    expect(verifyAuditChain(chain)).toEqual({ ok: true, length: 1 });

    const overview = await projectOverview('SHIP', DEV, T0 + 3);
    expect(overview.policy).toMatchObject({ ...strict, updatedAt: T0 + 1, updatedBy: 'acc-lead' });
    expect(overview.policyOptions.minShipScore).toEqual([60, 70, 80, 90]);
  });

  it('changes the verdict, not the gate', async () => {
    fakeSite.addIssue({ key: 'SHIP-20' }); // no runbook: 85 once a gate is approved
    const res = await approveGate({ issueKey: 'SHIP-20', scope: 'staging-deploy', ttlMinutes: 30, maxUses: 1 }, LEAD, T0);
    if (res.status !== 'APPROVED') throw new Error('expected APPROVED');
    const { gate } = res;
    expect((await evaluate('SHIP-20', DEV, T0 + 1)).assessment).toMatchObject({ score: 85, verdict: 'SHIP_READY' });

    await saveProjectPolicy('SHIP', { ...strict, defaultTtlMinutes: 60, defaultMaxUses: 1 }, LEAD, T0 + 2);
    const strictEval = await evaluate('SHIP-20', DEV, T0 + 3);
    expect(strictEval.assessment).toMatchObject({ score: 85, verdict: 'NEEDS_SIGNOFF' });
    expect(strictEval.policy.minShipScore).toBe(90);
    expect((await inspectGate({ issueKey: 'SHIP-20', gateId: gate.gateId }, DEV, T0 + 4)).verdict).toBe('VALID');

    await saveProjectPolicy('SHIP', { ...strict, minShipScore: 70, requireRunbook: false, defaultTtlMinutes: 60, defaultMaxUses: 1 }, LEAD, T0 + 5);
    expect((await evaluate('SHIP-20', DEV, T0 + 6)).assessment).toMatchObject({ score: 100, verdict: 'SHIP_READY' });
  });

  it('fills an agent request that sets no lifetime or uses from the policy', async () => {
    cleanIssue('SHIP-21');
    const ctx = { principal: { accountId: 'acc-dev' } };
    const context = { cloudId: CLOUD_ID, jira: { issueKey: 'SHIP-21' } };
    const before = (await actions.requestReleaseGate({ scope: 'prod-release', context }, ctx)) as Record<string, unknown>;
    expect(before).toMatchObject({ ok: true, ttlMinutes: 60, maxUses: 1 });

    await saveProjectPolicy('SHIP', strict, LEAD, T0);
    const after = (await actions.requestReleaseGate({ scope: 'prod-release', context }, ctx)) as Record<string, unknown>;
    expect(after).toMatchObject({ ok: true, ttlMinutes: 120, maxUses: 3 });
    const explicit = (await actions.requestReleaseGate({ scope: 'prod-release', ttlMinutes: '15', maxUses: 2, context }, ctx)) as Record<string, unknown>;
    expect(explicit).toMatchObject({ ok: true, ttlMinutes: 15, maxUses: 2 });
  });

  it('saves through the project page resolver for the project in view only', async () => {
    const saved = await invokeResolver('saveProjectPolicy', { policy: strict, projectKey: 'OPS' }, { project: { key: 'SHIP' } });
    expect(saved).toMatchObject({ ok: true, data: { changed: true } });
    expect(fakeKvs.data.has('policy:SHIP')).toBe(true);
    expect(fakeKvs.data.has('policy:OPS')).toBe(false);
  });
});

describe('remediation for people and agents', () => {
  it('tells agents how to fix each leaked credential', async () => {
    fakeSite.addIssue({ key: 'SHIP-30', description: adf(`token ghp_${r(36)}`) });
    const result = (await actions.evaluateReleaseReadiness({ issueKey: 'SHIP-30', context: { cloudId: CLOUD_ID } }, { principal: { accountId: 'acc-dev' } })) as {
      secrets: { items: Array<{ howToFix: string }>; afterRotating: string };
    };
    expect(result.secrets.items[0]?.howToFix).toMatch(/GitHub → Settings → Developer settings/);
    expect(result.secrets.afterRotating).toMatch(/rotated in ShipGate/);
  });

  it('replaces stored advice with the current wording', () => {
    expect(withCurrentRemediation({ ruleId: 'npm-token', remediation: 'old text' }).remediation).toMatch(/npm token revoke/);
    expect(withCurrentRemediation({ ruleId: 'retired-rule', remediation: 'old text' }).remediation).toBe('old text');
  });
});
