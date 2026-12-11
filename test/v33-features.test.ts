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
const actions = await import('../src/actions');
const { handler: resolverHandler } = await import('../src/resolvers');

const CLOUD_ID = '0f2a6d1c-1111-4222-8333-944455556666';
const LEAD = { accountId: 'acc-lead', principal: 'user' as const, via: 'ui' as const, cloudId: CLOUD_ID };
const DEV = { accountId: 'acc-dev', principal: 'user' as const, via: 'rovo' as const, cloudId: CLOUD_ID };
const T0 = Date.parse('2026-12-10T10:00:00Z');
const r = makeRandom(330);

const invokeResolver = (functionKey: string, payload: Record<string, unknown>, extension: Record<string, unknown> = {}, accountId = 'acc-lead') =>
  resolverHandler(
    { call: { functionKey, payload }, context: { cloudId: CLOUD_ID, extension } } as never,
    { principal: { accountId } } as never,
  ) as Promise<{ ok: boolean; data?: Record<string, unknown>; error?: string }>;

beforeEach(() => {
  fakeSite.reset();
  fakeKvs.reset();
  vi.spyOn(Date, 'now').mockReturnValue(T0 + 1_000);
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('v3.3.0 JQL entity property (shipgate-readiness)', () => {
  it('syncs zero-secret readiness fields across detect, rotate, approve, consume and revoke', async () => {
    const awsKey = `AKIA${r(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')}`;
    fakeSite.addIssue({ key: 'SHIP-40', description: adf(`AWS_ACCESS_KEY_ID=${awsKey}`) });
    fakeSite.linkPage('SHIP-40', { id: '401', title: 'Deploy runbook', ownerId: 'acc-lead', createdAt: '2026-12-01T00:00:00Z', storage: '<p>Steps</p>' });

    await shipgate.handleIssueEvent('SHIP-40', T0);
    const afterDetect = fakeSite.getIssueProperty('SHIP-40');
    expect(afterDetect).toMatchObject({ verdict: 'BLOCKED_SECRETS', openSecrets: 1, activeGates: 0 });
    expect(typeof afterDetect?.score).toBe('number');
    expect(JSON.stringify(afterDetect)).not.toContain(awsKey);
    expect(JSON.stringify(afterDetect)).not.toContain('acc-');

    const eval1 = await shipgate.evaluate('SHIP-40', LEAD, T0 + 1);
    const findingId = eval1.findings[0]?.id;
    await shipgate.markFindingRotated({ issueKey: 'SHIP-40', findingId }, LEAD, T0 + 2);
    expect(fakeSite.getIssueProperty('SHIP-40')).toMatchObject({ verdict: 'NEEDS_SIGNOFF', openSecrets: 0, activeGates: 0 });

    const approved = await shipgate.approveGate({ issueKey: 'SHIP-40', scope: 'prod-release', ttlMinutes: 60, maxUses: 1 }, LEAD, T0 + 3);
    if (approved.status !== 'APPROVED') throw new Error('expected APPROVED');
    expect(fakeSite.getIssueProperty('SHIP-40')).toMatchObject({ verdict: 'SHIP_READY', openSecrets: 0, activeGates: 1 });
    expect(Number(fakeSite.getIssueProperty('SHIP-40')?.score)).toBeGreaterThanOrEqual(70);

    await shipgate.checkGate({ issueKey: 'SHIP-40', gateId: approved.gate.gateId }, DEV, { consume: true }, T0 + 4);
    expect(fakeSite.getIssueProperty('SHIP-40')).toMatchObject({ verdict: 'NEEDS_SIGNOFF', openSecrets: 0, activeGates: 0 });

    const approved2 = await shipgate.approveGate({ issueKey: 'SHIP-40', scope: 'staging-deploy', ttlMinutes: 60, maxUses: 2 }, LEAD, T0 + 5);
    if (approved2.status !== 'APPROVED') throw new Error('expected APPROVED');
    expect(fakeSite.getIssueProperty('SHIP-40')).toMatchObject({ verdict: 'SHIP_READY', activeGates: 1 });

    await shipgate.revokeGate({ issueKey: 'SHIP-40', gateId: approved2.gate.gateId, reason: 'rollback' }, LEAD, T0 + 6);
    expect(fakeSite.getIssueProperty('SHIP-40')).toMatchObject({ verdict: 'NEEDS_SIGNOFF', activeGates: 0 });
  });

  it('populates shipgate-readiness during batch project scans and demo seeding', async () => {
    const seeded = await shipgate.seedDemoIssue('SHIP', LEAD, T0);
    expect(fakeSite.getIssueProperty(seeded.issueKey)).toMatchObject({ verdict: 'BLOCKED_SECRETS', activeGates: 0 });
    expect(Number(fakeSite.getIssueProperty(seeded.issueKey)?.openSecrets)).toBeGreaterThanOrEqual(3);

    fakeSite.addIssue({ key: 'SHIP-41', description: adf('Clean ticket with no credentials') });
    await shipgate.scanProject('SHIP', LEAD, T0 + 1);
    expect(fakeSite.getIssueProperty('SHIP-41')).toMatchObject({ verdict: 'NEEDS_SIGNOFF', openSecrets: 0, activeGates: 0 });
  });
});

describe('v3.3.0 MCP / Rovo actions: sanitize-before-post & export-release-attestation', () => {
  const ctx = { principal: { accountId: 'acc-dev' } };
  const payloadContext = { cloudId: CLOUD_ID, jira: { issueKey: 'SHIP-50' } };

  it('scrubs leaked secrets in memory without storing anything in Forge KVS', async () => {
    const aws = `AKIA${r(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')}`;
    const gh = `ghp_${r(36)}`;
    const pgPass = r(20);
    const raw = `AWS_ACCESS_KEY_ID=${aws}\nGITHUB_TOKEN=${gh}\nDATABASE_URL=postgres://deploy:${pgPass}@db.internal:5432/app`;

    const res = (await actions.sanitizeBeforePost({ text: raw, context: payloadContext }, ctx)) as Record<string, unknown>;
    expect(res).toMatchObject({ ok: true, safeToPost: false, findingsCount: 3, totalOccurrences: 3 });
    expect(String(res.sanitizedText)).toContain('[REDACTED:');
    expect(JSON.stringify(res)).not.toContain(aws);
    expect(JSON.stringify(res)).not.toContain(gh);
    expect(JSON.stringify(res)).not.toContain(pgPass);
    expect(fakeKvs.data.size).toBe(0);
    expect(fakeKvs.secrets.size).toBe(0);
  });

  it('marks clean text as safeToPost and rejects unauthenticated or invalid input', async () => {
    const clean = (await actions.sanitizeBeforePost({ text: 'Build #42 passed all 200 tests.' }, ctx)) as Record<string, unknown>;
    expect(clean).toMatchObject({ ok: true, safeToPost: true, findingsCount: 0, sanitizedText: 'Build #42 passed all 200 tests.' });

    expect(await actions.sanitizeBeforePost({ text: 'hello' }, {})).toMatchObject({ ok: false, error: 'FORBIDDEN' });
    expect(await actions.sanitizeBeforePost({ text: 123 }, ctx)).toMatchObject({ ok: false, error: 'INVALID_INPUT' });
  });

  it('exports issue and project release attestations without raw secrets', async () => {
    const token = `ghp_${r(36)}`;
    fakeSite.addIssue({ key: 'SHIP-50', description: adf(`token ${token}`) });

    const issueAtt = (await actions.exportReleaseAttestation({ context: payloadContext }, ctx)) as Record<string, unknown>;
    expect(issueAtt).toMatchObject({ ok: true, scope: 'issue', issueKey: 'SHIP-50' });
    expect(String(issueAtt.markdown)).toContain('SHIP-50');
    expect(String(issueAtt.markdown)).toContain('BLOCKED_SECRETS');
    expect(() => JSON.parse(String(issueAtt.json))).not.toThrow();
    expect(JSON.stringify(issueAtt)).not.toContain(token);

    const projectAtt = (await actions.exportReleaseAttestation({ projectKey: 'ship' }, ctx)) as Record<string, unknown>;
    expect(projectAtt).toMatchObject({ ok: true, scope: 'project', projectKey: 'SHIP' });
    expect(String(projectAtt.markdown)).toContain('SHIP');
    expect(() => JSON.parse(String(projectAtt.json))).not.toThrow();
    expect(JSON.stringify(projectAtt)).not.toContain(token);
  });
});

describe('v3.3.0 Jira dashboard gadget services and resolvers', () => {
  it('lists accessible projects sorted by name and serves compact gadget summaries', async () => {
    fakeSite.projects = [
      { key: 'ZETA', name: 'Zeta Core' },
      { key: 'ALPHA', name: 'Alpha Platform' },
      { key: 'SHIP', name: 'ShipGate Test' },
    ];
    const projectsRes = await invokeResolver('listProjects', {});
    expect(projectsRes.ok).toBe(true);
    expect(projectsRes.data).toEqual([
      { key: 'ALPHA', name: 'Alpha Platform' },
      { key: 'SHIP', name: 'ShipGate Test' },
      { key: 'ZETA', name: 'Zeta Core' },
    ]);

    for (let i = 1; i <= 4; i += 1) {
      fakeSite.addIssue({ key: `SHIP-${i}`, description: adf(`token ghp_${r(36)}`) });
      await shipgate.handleIssueEvent(`SHIP-${i}`, T0 + i);
    }

    const gadgetRes = await invokeResolver('getGadgetOverview', { projectKey: 'ship' });
    expect(gadgetRes).toMatchObject({
      ok: true,
      data: {
        projectKey: 'SHIP',
        hygieneScore: 0,
        issuesScanned: 4,
        issuesWithOpenFindings: 4,
        auditChainOk: true,
      },
    });
    expect((gadgetRes.data?.riskiestIssues as unknown[]).length).toBe(3);

    expect(await invokeResolver('getGadgetOverview', { projectKey: 'bad key!' })).toMatchObject({ ok: false, error: 'INVALID_INPUT' });
  });
});

describe('v3.3.0 workflow validator message punctuation', () => {
  it('separates the blocking reason and panel guidance cleanly with a period', async () => {
    fakeSite.addIssue({ key: 'SHIP-60', description: adf(`AWS_ACCESS_KEY_ID=AKIA${r(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')}`) });
    const res = await shipgate.validateWorkflowTransition('SHIP-60', 'release-gate', T0);
    expect(res.result).toBe(false);
    expect(res.errorMessage).toMatch(/before shipping\. Open the ShipGate panel to resolve\.$/);
  });
});
