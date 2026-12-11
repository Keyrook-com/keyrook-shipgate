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

const shipgate = await import('../src/services/shipgate');
const { handler: resolverHandler } = await import('../src/resolvers');
const { verifyAuditChain } = await import('../src/core/audit');
const { DEFAULT_PROJECT_POLICY } = await import('../src/core/policy');
const { ERASED_ACCOUNT, accountRefs, eraseAccounts } = await import('../src/core/personal-data');

const CLOUD_ID = '0f2a6d1c-1111-4222-8333-944455556666';
const LEAD = { accountId: 'acc-lead', principal: 'user' as const, via: 'ui' as const, cloudId: CLOUD_ID };
const LEAD_2 = { accountId: 'acc-lead-2', principal: 'user' as const, via: 'ui' as const, cloudId: CLOUD_ID };
const DEV = { accountId: 'acc-dev', principal: 'user' as const, via: 'ui' as const, cloudId: CLOUD_ID };
const T0 = Date.parse('2026-12-10T11:00:00Z');
const r = makeRandom(350);

const invokeResolver = (functionKey: string, payload: Record<string, unknown>, extension: Record<string, unknown>, accountId = 'acc-lead') =>
  resolverHandler(
    { call: { functionKey, payload }, context: { cloudId: CLOUD_ID, extension } } as never,
    { principal: { accountId } } as never,
  ) as Promise<{ ok: boolean; data?: Record<string, unknown>; error?: string; message?: string }>;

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

describe('v3.5.0 false-positive dismiss & auto-unlabel', () => {
  it('auto-removes shipgate-secret-alert once all blocking secrets are rotated', async () => {
    const gh = `ghp_${r(36)}`;
    const aws = `AKIA${r(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')}`;
    fakeSite.addIssue({ key: 'SHIP-70', description: adf(`GITHUB_TOKEN=${gh}`, `AWS_ACCESS_KEY_ID=${aws}`) });

    await shipgate.handleIssueEvent('SHIP-70', T0);
    expect(fakeSite.issues.get('SHIP-70')?.labels).toContain('shipgate-secret-alert');

    const eval1 = await shipgate.evaluate('SHIP-70', LEAD, T0 + 1);
    expect(eval1.findings).toHaveLength(2);

    // Rotate only the first secret: label must stay because one blocking secret remains.
    await shipgate.markFindingRotated({ issueKey: 'SHIP-70', findingId: eval1.findings[0]!.id }, LEAD, T0 + 2);
    expect(fakeSite.issues.get('SHIP-70')?.labels).toContain('shipgate-secret-alert');

    // Rotate the second secret: label must be removed automatically.
    await shipgate.markFindingRotated({ issueKey: 'SHIP-70', findingId: eval1.findings[1]!.id }, LEAD, T0 + 3);
    expect(fakeSite.issues.get('SHIP-70')?.labels).not.toContain('shipgate-secret-alert');
  });

  it('requires project admin to dismiss HIGH/CRITICAL, allows any user for MEDIUM, audits & erases dismissedBy', async () => {
    const gh = `ghp_${r(36)}`;
    const med = `DEMO_SECRET_TOKEN=Rk7mQ2vX9pL4tW8z`;
    fakeSite.addIssue({ key: 'SHIP-71', description: adf(`GITHUB_TOKEN=${gh}`, med) });

    const eval1 = await shipgate.evaluate('SHIP-71', LEAD, T0);
    const critFinding = eval1.findings.find((f) => f.severity === 'CRITICAL')!;
    const medFinding = eval1.findings.find((f) => f.severity === 'MEDIUM')!;
    expect(fakeSite.issues.get('SHIP-71')?.labels).toContain('shipgate-secret-alert');

    // Empty reason rejected.
    await expect(shipgate.dismissFinding({ issueKey: 'SHIP-71', findingId: medFinding.id, reason: '   ' }, DEV, T0 + 1)).rejects.toMatchObject({
      code: 'INVALID_INPUT',
    });

    // Non-admin can dismiss MEDIUM, but NOT CRITICAL.
    fakeSite.canApprove = false;
    await expect(
      shipgate.dismissFinding({ issueKey: 'SHIP-71', findingId: critFinding.id, reason: 'Test fixture' }, DEV, T0 + 2),
    ).rejects.toMatchObject({ code: 'FORBIDDEN' });

    const medRes = await shipgate.dismissFinding({ issueKey: 'SHIP-71', findingId: medFinding.id, reason: 'Synthetic smoke test value' }, DEV, T0 + 3);
    expect(medRes).toEqual({ dismissed: true, reason: 'Synthetic smoke test value' });

    // Project admin dismisses CRITICAL -> alert label removed, JQL openSecrets becomes 0, attestation lists dismissed.
    fakeSite.canApprove = true;
    await shipgate.dismissFinding({ issueKey: 'SHIP-71', findingId: critFinding.id, reason: `Unit test fixture ${gh}` }, LEAD, T0 + 4);
    expect(fakeSite.issues.get('SHIP-71')?.labels).not.toContain('shipgate-secret-alert');
    expect(fakeSite.getIssueProperty('SHIP-71')).toMatchObject({ openSecrets: 0, verdict: 'NEEDS_SIGNOFF' });

    const overview = await shipgate.projectOverview('SHIP', LEAD, T0 + 5);
    expect(overview.summary.dismissedFindings).toBe(2);
    expect(overview.auditChain.ok).toBe(true);
    // Secret accidentally pasted inside the dismiss reason must be redacted in storage and audit.
    expect(JSON.stringify([...fakeKvs.data.values()])).not.toContain(gh);

    const att = await shipgate.issueAttestation('SHIP-71', LEAD, T0 + 6);
    expect(JSON.parse(att.json).secrets).toMatchObject({ open: 0, rotated: 0, dismissed: 2 });

    // Personal-data reporting & erasure covers dismissedBy.
    const scanRecord = fakeKvs.data.get('scan:issue:SHIP-71');
    const refs = accountRefs('scan', scanRecord);
    expect(refs.map((x) => x.accountId)).toContain('acc-dev');
    expect(refs.map((x) => x.accountId)).toContain('acc-lead');

    const erased = eraseAccounts('scan', scanRecord, new Set(['acc-dev']), T0 + 10);
    expect(erased).not.toBeNull();
    const erasedFindings = (erased!.value as { findings: Array<{ dismissedBy?: string }> }).findings;
    expect(erasedFindings.some((f) => f.dismissedBy === ERASED_ACCOUNT)).toBe(true);
    expect(erasedFindings.some((f) => f.dismissedBy === 'acc-dev')).toBe(false);
  });

  it('dismisses findings on Confluence pages via dismissPageFinding resolver', async () => {
    const token = `ghp_${r(36)}`;
    fakeSite.pages.set('901', { id: '901', title: 'Test fixture doc', createdAt: '2026-12-01T00:00:00Z', storage: `<p>${token}</p>` });
    const scan = await shipgate.scanPage('901', LEAD, T0);
    const findingId = scan.record.findings[0]!.id;

    const res = await invokeResolver('dismissPageFinding', { findingId, reason: 'Synthetic doc example' }, { content: { id: '901' } });
    expect(res).toMatchObject({ ok: true, data: { dismissed: true, reason: 'Synthetic doc example' } });
    const after = await shipgate.scanPage('901', LEAD, T0 + 1);
    expect(after.record.findings[0]?.status).toBe('DISMISSED');
  });
});

describe('v3.5.0 inline Sanitize & comment', () => {
  it('scrubs secrets in memory, posts clean comment asUser, never stores raw secrets, and audits count', async () => {
    const aws = `AKIA${r(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')}`;
    const gh = `ghp_${r(36)}`;
    fakeSite.addIssue({ key: 'SHIP-72' });
    fakeSite.addIssue({ key: 'SHIP-73' });

    const res = await invokeResolver(
      'postSanitizedComment',
      { issueKey: 'SHIP-73', text: `Deploy failed:\nAWS_ACCESS_KEY_ID=${aws}\nGITHUB_TOKEN=${gh}` },
      { issue: { key: 'SHIP-72' } },
      'acc-dev',
    );
    expect(res).toMatchObject({ ok: true, data: { posted: true, issueKey: 'SHIP-72', findingsScrubbed: 2, totalOccurrences: 2 } });

    // Posted to SHIP-72 (from Forge context, not spoofed SHIP-73) with redacted text only.
    const comments72 = fakeSite.comments.get('SHIP-72') ?? [];
    expect(comments72).toHaveLength(1);
    expect(fakeSite.comments.get('SHIP-73') ?? []).toHaveLength(0);
    const serializedComment = JSON.stringify(comments72);
    expect(serializedComment).toContain('[REDACTED:AWS_ACCESS_KEY_ID]');
    expect(serializedComment).toContain('[REDACTED:GITHUB_PAT_CLASSIC]');
    expect(serializedComment).not.toContain(aws);
    expect(serializedComment).not.toContain(gh);
    expect(JSON.stringify([...fakeKvs.data.values()])).not.toContain(aws);
    expect(JSON.stringify([...fakeKvs.data.values()])).not.toContain(gh);

    const events = auditEvents('SHIP');
    expect(events.map((e) => e.type)).toContain('SANITIZED_COMMENT_POSTED');
    expect(verifyAuditChain(events)).toEqual({ ok: true, length: events.length });
  });
});

describe('v3.5.0 enterprise policy: four-eyes & strict medium mode', () => {
  it('enforces four-eyes separation of duties when requireSeparateApprover is enabled', async () => {
    fakeSite.addIssue({ key: 'SHIP-74', assignee: 'acc-lead' });
    await shipgate.saveProjectPolicy('SHIP', { ...DEFAULT_PROJECT_POLICY, requireSeparateApprover: true }, LEAD, T0);

    // Assignee cannot directly self-approve under four-eyes policy.
    await expect(
      shipgate.approveGate({ issueKey: 'SHIP-74', scope: 'prod-release', ttlMinutes: 60, maxUses: 1 }, LEAD, T0 + 1),
    ).rejects.toMatchObject({ code: 'FORBIDDEN' });

    // Requester cannot approve their own pending request.
    const req = await shipgate.requestGate({ issueKey: 'SHIP-74', scope: 'prod-release', ttlMinutes: 60, maxUses: 1 }, LEAD, T0 + 2);
    await expect(shipgate.approveGate({ issueKey: 'SHIP-74', pendingGateId: req.pending.gateId }, LEAD, T0 + 3)).rejects.toMatchObject({
      code: 'FORBIDDEN',
    });

    // A second project admin CAN approve the pending request.
    const approved = await shipgate.approveGate({ issueKey: 'SHIP-74', pendingGateId: req.pending.gateId }, LEAD_2, T0 + 4);
    if (approved.status !== 'APPROVED') throw new Error('expected APPROVED');
    expect(approved.gate.approverAccountId).toBe('acc-lead-2');
    expect(approved.receipt.startsWith('sg1.')).toBe(true);
  });

  it('blocks MEDIUM secrets across scoring and workflow validators when blockOnMediumSecrets is enabled', async () => {
    fakeSite.addIssue({ key: 'SHIP-75', description: adf('INTERNAL_API_TOKEN=Rk7mQ2vX9pL4tW8z') });

    // Default policy: MEDIUM lowers score but does not produce BLOCKED_SECRETS or block secrets-only validator.
    const defaultEval = await shipgate.evaluate('SHIP-75', LEAD, T0);
    expect(defaultEval.assessment.verdict).toBe('NEEDS_SIGNOFF');
    const defaultWf = await shipgate.validateWorkflowTransition('SHIP-75', 'secrets-only', T0 + 1);
    expect(defaultWf.result).toBe(true);

    // Enable strict Medium blocking.
    await shipgate.saveProjectPolicy('SHIP', { ...DEFAULT_PROJECT_POLICY, blockOnMediumSecrets: true }, LEAD, T0 + 2);
    const strictEval = await shipgate.evaluate('SHIP-75', LEAD, T0 + 3);
    expect(strictEval.assessment.verdict).toBe('BLOCKED_SECRETS');
    const strictWf = await shipgate.validateWorkflowTransition('SHIP-75', 'secrets-only', T0 + 4);
    expect(strictWf.result).toBe(false);
    expect(strictWf.errorMessage).toMatch(/1 open secret/);
  });
});

describe('v3.5.0 always-on jira:issueContext & Rovo-safe Markdown attestation', () => {
  it('returns compact right-sidebar context summary via getIssueContext resolver', async () => {
    const token = `ghp_${r(36)}`;
    fakeSite.addIssue({ key: 'SHIP-76', description: adf(`GITHUB_TOKEN=${token}`) });

    const ctxRes = await invokeResolver('getIssueContext', {}, { issue: { key: 'SHIP-76' } });
    expect(ctxRes).toMatchObject({
      ok: true,
      data: {
        issueKey: 'SHIP-76',
        verdict: 'BLOCKED_SECRETS',
        openSecrets: 1,
        blockingSecrets: 1,
        activeGates: 0,
        pendingGates: 0,
      },
    });
    expect(JSON.stringify(ctxRes)).not.toContain(token);
  });

  it('prevents scheme:// auto-linking in attestation Markdown while keeping JSON exact', async () => {
    const pw = r(20);
    fakeSite.addIssue({ key: 'SHIP-77', description: adf(`postgres://deploy:${pw}@checkout-db.prod.internal:5432/app`) });

    const att = await shipgate.issueAttestation('SHIP-77', LEAD, T0);
    expect(att.markdown).toContain('`postgres:\u200B//deploy:****@checkout-db.prod.internal`');
    expect(JSON.parse(att.json).secrets.items[0].maskedPreview).toBe('postgres://deploy:****@checkout-db.prod.internal');
    expect(att.markdown).not.toContain(pw);
    expect(att.json).not.toContain(pw);
  });
});
