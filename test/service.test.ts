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

const { ShipGateError, approveGate, checkGate, evaluate, handleIssueEvent, markFindingRotated, projectOverview, requestGate, revokeGate, scanProject, seedDemoIssue } =
  await import('../src/services/shipgate');
const { verifyAuditChain } = await import('../src/core/audit');
const actions = await import('../src/actions');
const { handler: resolverHandler } = await import('../src/resolvers');

const CLOUD_ID = '0f2a6d1c-1111-4222-8333-944455556666';
const LEAD = { accountId: 'acc-lead', principal: 'user' as const, via: 'ui' as const, cloudId: CLOUD_ID };
const DEV = { accountId: 'acc-dev', principal: 'user' as const, via: 'rovo' as const, cloudId: CLOUD_ID };
const T0 = Date.parse('2026-12-10T09:00:00Z');
const r = makeRandom(99);

function allStoredText(): string {
  return JSON.stringify([...fakeKvs.data.values()]);
}

function auditEvents(scope: string) {
  return [...fakeKvs.data.entries()]
    .filter(([key]) => key.startsWith(`audit:${scope}:`))
    .map(([, value]) => value as Parameters<typeof verifyAuditChain>[0][number])
    .sort((a, b) => a.seq - b.seq);
}

beforeEach(() => {
  fakeSite.reset();
  fakeKvs.reset();
  vi.spyOn(Date, 'now').mockReturnValue(T0 + 1_000);
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('trigger: real-time secret firewall', () => {
  it('detects a pasted token, stores only redacted data, labels the issue and audits it', async () => {
    const token = `ghp_${r(36)}`;
    fakeSite.addIssue({ key: 'SHIP-1', description: adf('Deploy steps', `export GITHUB_TOKEN=${token}`) });

    const result = await handleIssueEvent('SHIP-1', T0);

    expect(result.newFindings).toBe(1);
    expect(fakeSite.issues.get('SHIP-1')?.labels).toContain('shipgate-secret-alert');
    expect(allStoredText()).not.toContain(token);
    expect(allStoredText()).toContain(`ghp_****${token.slice(-4)}`);
    expect(fakeSite.calls.every((c) => c.principal === 'app')).toBe(true);
    expect(auditEvents('SHIP').map((e) => e.type)).toEqual(['SECRET_DETECTED']);
  });

  it('does not re-flag the same secret on the next event', async () => {
    fakeSite.addIssue({ key: 'SHIP-1', description: adf(`npm token npm_${r(36)}`) });
    await handleIssueEvent('SHIP-1', T0);
    const second = await handleIssueEvent('SHIP-1', T0 + 1000);
    expect(second.newFindings).toBe(0);
    expect(auditEvents('SHIP')).toHaveLength(1);
  });

  it('scans comments as well as the description', async () => {
    fakeSite.addIssue({ key: 'SHIP-1' });
    fakeSite.addComment('SHIP-1', `db: postgres://svc:${r(20)}@db.prod.acme.io/app`);
    expect((await handleIssueEvent('SHIP-1', T0)).newFindings).toBe(1);
  });
});

describe('release lifecycle: blocked → rotated → approved → consumed → drift → revoked', () => {
  it('walks the full gate lifecycle with the right verdicts', async () => {
    const token = `sk_live_${r(32)}`;
    fakeSite.addIssue({ key: 'SHIP-7', description: adf(`stripe ${token}`) });
    fakeSite.linkPage('SHIP-7', { id: '501', title: 'Checkout deploy runbook', ownerId: 'acc-lead', createdAt: '2026-12-01T00:00:00Z', storage: '<p>Steps</p>' });

    const blocked = await evaluate('SHIP-7', LEAD, T0);
    expect(blocked.assessment.verdict).toBe('BLOCKED_SECRETS');
    await expect(approveGate({ issueKey: 'SHIP-7', scope: 'prod-release', ttlMinutes: 30, maxUses: 2 }, LEAD, T0)).rejects.toMatchObject({
      code: 'BLOCKED',
    });

    const finding = blocked.findings[0];
    await markFindingRotated({ issueKey: 'SHIP-7', findingId: finding?.id }, LEAD, T0 + 1);
    const cleaned = await evaluate('SHIP-7', LEAD, T0 + 2);
    expect(cleaned.assessment.verdict).toBe('NEEDS_SIGNOFF');

    const approval = await approveGate({ issueKey: 'SHIP-7', scope: 'prod-release', ttlMinutes: 30, maxUses: 2 }, LEAD, T0 + 3);
    if (approval.status !== 'APPROVED') throw new Error('expected APPROVED');
    expect(approval.receipt.startsWith('sg1.')).toBe(true);
    const ready = await evaluate('SHIP-7', LEAD, T0 + 4);
    expect(ready.assessment.verdict).toBe('SHIP_READY');
    expect(ready.assessment.score).toBe(100);

    const gateId = approval.gate.gateId;
    const first = await checkGate({ issueKey: 'SHIP-7', gateId }, DEV, { consume: true }, T0 + 5);
    expect(first).toMatchObject({ allowed: true, remainingUses: 1 });

    // A new leak after approval invalidates the gate.
    fakeSite.addComment('SHIP-7', `oops AKIA${r(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')}`);
    const drifted = await checkGate({ receipt: approval.receipt }, DEV, { consume: true }, T0 + 6);
    expect(drifted).toMatchObject({ allowed: false, verdict: 'DRIFT_DETECTED' });

    const revoked = await revokeGate({ issueKey: 'SHIP-7', gateId, reason: 'incident' }, LEAD, T0 + 7);
    expect(revoked.gate.lifecycle).toBe('REVOKED');
    const after = await checkGate({ issueKey: 'SHIP-7', gateId }, DEV, { consume: false }, T0 + 8);
    expect(after.verdict).toBe('REVOKED');

    const chain = auditEvents('SHIP');
    expect(verifyAuditChain(chain)).toEqual({ ok: true, length: chain.length });
    expect(chain.map((e) => e.type)).toEqual([
      'SECRET_DETECTED',
      'SECRET_ROTATED',
      'GATE_APPROVED',
      'GATE_CONSUMED',
      'SECRET_DETECTED',
      'GATE_REJECTED',
      'GATE_REVOKED',
      'GATE_REJECTED',
    ]);
    expect(allStoredText()).not.toContain(token);
  });

  it('enforces the use quota atomically', async () => {
    fakeSite.addIssue({ key: 'SHIP-8' });
    fakeSite.linkPage('SHIP-8', { id: '600', title: 'Runbook', ownerId: 'acc-lead', createdAt: '2026-12-01T00:00:00Z', storage: '<p>ok</p>' });
    const approved = await approveGate({ issueKey: 'SHIP-8', scope: 'staging-deploy', ttlMinutes: 10, maxUses: 1 }, LEAD, T0);
    if (approved.status !== 'APPROVED') throw new Error('expected APPROVED');
    const { gate } = approved;
    const results = await Promise.all([
      checkGate({ issueKey: 'SHIP-8', gateId: gate.gateId }, DEV, { consume: true }, T0 + 1),
      checkGate({ issueKey: 'SHIP-8', gateId: gate.gateId }, DEV, { consume: true }, T0 + 1),
    ]);
    expect(results.filter((res) => res.allowed)).toHaveLength(1);
  });

  it('only lets admins approve, and pending requests grant nothing', async () => {
    fakeSite.addIssue({ key: 'SHIP-9' });
    const requested = await requestGate({ issueKey: 'SHIP-9', scope: 'agent-pr-merge', ttlMinutes: 15, maxUses: 1 }, DEV, T0);
    expect(requested.pending.requestedBy).toBe('acc-dev');
    const view = await evaluate('SHIP-9', DEV, T0 + 1);
    expect(view.pending).toHaveLength(1);
    expect(view.gates).toHaveLength(0);

    fakeSite.canApprove = false;
    await expect(approveGate({ issueKey: 'SHIP-9', pendingGateId: requested.pending.gateId }, DEV, T0 + 2)).rejects.toBeInstanceOf(ShipGateError);

    fakeSite.canApprove = true;
    const approved = await approveGate({ issueKey: 'SHIP-9', pendingGateId: requested.pending.gateId }, LEAD, T0 + 3);
    if (approved.status !== 'APPROVED') throw new Error('expected APPROVED');
    expect(approved.gate).toMatchObject({ gateId: requested.pending.gateId, scope: 'agent-pr-merge' });
    expect((await evaluate('SHIP-9', DEV, T0 + 4)).pending).toHaveLength(0);
  });
});

describe('organisational context', () => {
  it('enriches linked runbooks with Teamwork Graph owners and linked PRs', async () => {
    fakeSite.addIssue({ key: 'SHIP-3' });
    fakeSite.linkPage('SHIP-3', { id: '700', title: 'ADR-12 Payments retry', createdAt: '2026-12-02T00:00:00Z', storage: '<p>adr</p>' });
    fakeSite.twg.owners['700'] = ['acc-architect'];
    fakeSite.twg.pullRequests = 2;

    const result = await evaluate('SHIP-3', LEAD, T0);
    expect(result.assessment.twgStatus).toBe('ok');
    expect(result.docs[0]).toMatchObject({ pageId: '700', owners: ['acc-architect'], source: 'twg+rest' });
    expect(result.pullRequests).toHaveLength(2);
    expect(fakeSite.calls.filter((c) => c.product === 'twg').every((c) => c.principal === 'user')).toBe(true);
  });

  it('falls back to REST transparently when Teamwork Graph is unavailable', async () => {
    fakeSite.addIssue({ key: 'SHIP-4' });
    fakeSite.linkPage('SHIP-4', { id: '800', title: 'Runbook', ownerId: 'acc-ops', createdAt: '2026-12-02T00:00:00Z', storage: '<p>ok</p>' });
    fakeSite.twg.fail = true;
    const result = await evaluate('SHIP-4', LEAD, T0);
    expect(result.assessment.twgStatus).toBe('error');
    expect(result.docs[0]).toMatchObject({ owners: ['acc-ops'], source: 'rest' });
    expect(result.assessment.reasons.some((reason) => reason.includes('Teamwork Graph'))).toBe(true);
  });

  it('retries once when a demo site transiently denies the Teamwork Graph query', async () => {
    fakeSite.addIssue({ key: 'SHIP-7' });
    fakeSite.twg.pullRequests = 1;
    fakeSite.twg.deniedCalls = 1;
    const recovered = await evaluate('SHIP-7', LEAD, T0);
    expect(recovered.assessment.twgStatus).toBe('ok');
    expect(recovered.pullRequests).toHaveLength(1);

    fakeSite.twg.deniedCalls = 2;
    const fallback = await evaluate('SHIP-7', LEAD, T0 + 1);
    expect(fallback.assessment.twgStatus).toBe('error');
    // 3 calls on recovered pass (1 denied + 1 retry + 1 owner workload) + 2 calls on denied pass (short-circuits owner workload)
    expect(fakeSite.calls.filter((c) => c.product === 'twg')).toHaveLength(5);
  });

  it('counts secrets leaked in linked Confluence pages', async () => {
    fakeSite.addIssue({ key: 'SHIP-5' });
    const password = r(20);
    fakeSite.linkPage('SHIP-5', {
      id: '900',
      title: 'DB runbook',
      ownerId: 'acc-ops',
      createdAt: '2026-12-02T00:00:00Z',
      storage: `<ac:structured-macro ac:name="code"><ac:plain-text-body><![CDATA[psql postgres://admin:${password}@pg.prod.acme.io/app]]></ac:plain-text-body></ac:structured-macro>`,
    });
    const result = await evaluate('SHIP-5', LEAD, T0);
    expect(result.assessment.verdict).toBe('BLOCKED_SECRETS');
    expect(result.docs[0]?.openFindings).toBe(1);
    expect(allStoredText()).not.toContain(password);
  });

  it('blocks on unresolved Jira dependencies', async () => {
    fakeSite.addIssue({
      key: 'SHIP-6',
      links: [{ type: { inward: 'is blocked by', outward: 'blocks' }, inwardIssue: { key: 'SHIP-2', fields: { summary: 'Migrate DB', status: { statusCategory: { key: 'indeterminate' } } } } }],
    });
    expect((await evaluate('SHIP-6', LEAD, T0)).assessment.verdict).toBe('BLOCKED_DEPENDENCY');
  });
});

describe('project command center', () => {
  it('seeds a demo issue, scans the project and summarises it', async () => {
    const seeded = await seedDemoIssue('SHIP', LEAD, T0);
    expect(seeded.findings).toBeGreaterThanOrEqual(3);
    fakeSite.addIssue({ key: 'SHIP-1', description: adf(`hf_${r(34)}`) });

    const scan = await scanProject('SHIP', LEAD, T0 + 1);
    expect(scan.scannedIssues).toBe(2);

    const overview = await projectOverview('SHIP', LEAD, T0 + 2);
    expect(overview.summary.issuesScanned).toBe(2);
    expect(overview.summary.issuesWithOpenFindings).toBe(2);
    expect(overview.summary.openFindings.CRITICAL).toBeGreaterThanOrEqual(1);
    expect(overview.canApprove).toBe(true);
    expect(overview.audit.length).toBeGreaterThan(0);
    expect(overview.auditChain).toEqual({ ok: true, length: overview.audit.length });
  });

  it('reports a tampered audit trail', async () => {
    fakeSite.addIssue({ key: 'SHIP-1', description: adf(`hf_${r(34)}`) });
    await scanProject('SHIP', LEAD, T0);
    await requestGate({ issueKey: 'SHIP-1', scope: 'staging-deploy', ttlMinutes: 30, maxUses: 1 }, DEV, T0 + 1);
    const [key, event] = [...fakeKvs.data.entries()].find(([k, v]) => k.startsWith('audit:SHIP:') && (v as { seq: number }).seq === 1)!;
    fakeKvs.data.set(key, { ...(event as object), actor: 'someone-else' });
    const overview = await projectOverview('SHIP', LEAD, T0 + 2);
    expect(overview.auditChain).toMatchObject({ ok: false, brokenAtSeq: 1, reason: 'hash-mismatch' });
  });
});

describe('UI resolvers', () => {
  const invokeResolver = (functionKey: string, payload: Record<string, unknown>, extension: Record<string, unknown>, accountId = 'acc-dev') =>
    resolverHandler(
      { call: { functionKey, payload }, context: { cloudId: CLOUD_ID, extension } } as never,
      { principal: { accountId } } as never,
    ) as Promise<{ ok: boolean; data?: Record<string, unknown>; error?: string }>;

  it('tells the issue panel who is looking and whether they may approve', async () => {
    fakeSite.addIssue({ key: 'SHIP-12' });
    fakeSite.canApprove = false;
    const state = await invokeResolver('getIssueState', {}, { issue: { key: 'SHIP-12' } });
    expect(state).toMatchObject({ ok: true, data: { canApprove: false, viewerAccountId: 'acc-dev', issue: { key: 'SHIP-12' } } });
  });

  it('takes the work item from the render context, never from the payload', async () => {
    fakeSite.addIssue({ key: 'SHIP-12' });
    fakeSite.addIssue({ key: 'SHIP-13' });
    const requested = await invokeResolver('requestGate', { issueKey: 'SHIP-13', scope: 'prod-release', ttlMinutes: 30, maxUses: 1 }, { issue: { key: 'SHIP-12' } });
    expect(requested).toMatchObject({ ok: true, data: { pending: { issueKey: 'SHIP-12', requestedBy: 'acc-dev' } } });

    fakeSite.canApprove = false;
    const pendingGateId = (requested.data?.pending as { gateId: string }).gateId;
    expect(await invokeResolver('approveGate', { pendingGateId }, { issue: { key: 'SHIP-12' } })).toMatchObject({ ok: false, error: 'FORBIDDEN' });

    fakeSite.canApprove = true;
    const approved = await invokeResolver('approveGate', { pendingGateId, issueKey: 'SHIP-13' }, { issue: { key: 'SHIP-12' } }, 'acc-lead');
    expect(approved).toMatchObject({ ok: true, data: { gate: { issueKey: 'SHIP-12', scope: 'prod-release' } } });
    expect(String(approved.data?.receipt)).toMatch(/^sg1\./);
  });
});

describe('Rovo / MCP actions', () => {
  const ctx = { principal: { accountId: 'acc-dev' } };
  const payloadContext = { cloudId: CLOUD_ID, jira: { issueKey: 'SHIP-11' } };

  it('returns a masked, agent-friendly evaluation with next steps', async () => {
    const token = `ghp_${r(36)}`;
    fakeSite.addIssue({ key: 'SHIP-11', description: adf(`token ${token}`) });
    const result = (await actions.evaluateReleaseReadiness({ issueKey: 'ship-11', context: payloadContext }, ctx)) as Record<string, unknown>;
    expect(result).toMatchObject({ ok: true, issueKey: 'SHIP-11', verdict: 'BLOCKED_SECRETS' });
    expect(JSON.stringify(result)).not.toContain(token);
    expect((result.nextSteps as string[])[0]).toMatch(/Rotate/);
  });

  it('defaults to the issue in context and reports errors without leaking internals', async () => {
    fakeSite.addIssue({ key: 'SHIP-11' });
    const inContext = (await actions.evaluateReleaseReadiness({ context: payloadContext }, ctx)) as Record<string, unknown>;
    expect(inContext.issueKey).toBe('SHIP-11');
    expect(await actions.evaluateReleaseReadiness({ issueKey: 'NOPE-1', context: payloadContext }, ctx)).toMatchObject({ ok: false, error: 'NOT_FOUND' });
    expect(await actions.requestReleaseGate({ issueKey: 'SHIP-11', scope: 'yolo', context: payloadContext }, ctx)).toMatchObject({ ok: false, error: 'INVALID_INPUT' });
  });

  it('summarises project hygiene, active gates and the audit trail for agents', async () => {
    fakeSite.addIssue({ key: 'SHIP-11', description: adf(`key ghp_${r(36)}`) });
    await actions.evaluateReleaseReadiness({ issueKey: 'SHIP-11', context: payloadContext }, ctx);
    const result = (await actions.reviewProjectHygiene({ context: payloadContext }, ctx)) as Record<string, unknown>;
    expect(result).toMatchObject({ ok: true, projectKey: 'SHIP', issuesScanned: 1, issuesWithOpenSecrets: 1, hygieneScore: 0 });
    expect((result.recentAudit as Array<{ type: string }>)[0]?.type).toBe('SECRET_DETECTED');
  });

  it('refuses gate operations without an authenticated user', async () => {
    fakeSite.addIssue({ key: 'SHIP-11' });
    const result = await actions.requestReleaseGate({ issueKey: 'SHIP-11', scope: 'prod-release', ttlMinutes: 30, context: payloadContext }, {});
    expect(result).toMatchObject({ ok: false, error: 'FORBIDDEN' });
  });
});
