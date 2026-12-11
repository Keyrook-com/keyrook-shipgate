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

const { approveGate, evaluate, handleIssueEvent, markFindingRotated, saveProjectPolicy } = await import('../src/services/shipgate');
const { validateNoLeakedSecretsTransition, validateReleaseGateTransition } = await import('../src/validators');
const { handler: resolverHandler } = await import('../src/resolvers');

const CLOUD_ID = '0f2a6d1c-1111-4222-8333-944455556666';
const LEAD = { accountId: 'acc-lead', principal: 'user' as const, via: 'ui' as const, cloudId: CLOUD_ID };
const T0 = Date.parse('2026-12-10T09:00:00Z');
const r = makeRandom(77);
const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

beforeEach(() => {
  fakeSite.reset();
  fakeKvs.reset();
  vi.spyOn(Date, 'now').mockReturnValue(T0 + 1_000);
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('Jira workflow validators', () => {
  it('blocks transitions with leaked secrets and allows once rotated (secrets-only mode)', async () => {
    const token = `ghp_${r(36)}`;
    fakeSite.addIssue({ key: 'SHIP-10', description: adf(`GITHUB_TOKEN=${token}`) });

    const blocked = await validateNoLeakedSecretsTransition({ issue: { key: 'SHIP-10' } });
    expect(blocked.result).toBe(false);
    expect(blocked.errorMessage).toContain('ShipGate blocked this transition');
    expect(blocked.errorMessage).toContain('SHIP-10');
    expect(blocked.errorMessage).not.toContain(token);

    const evalState = await evaluate('SHIP-10', LEAD, T0);
    await markFindingRotated({ issueKey: 'SHIP-10', findingId: evalState.findings[0]?.id }, LEAD, T0 + 1);

    const allowed = await validateNoLeakedSecretsTransition({ issue: { key: 'SHIP-10' } });
    expect(allowed).toEqual({ result: true });
  });

  it('enforces full Ship Ready + active gate + drift detection on release transitions', async () => {
    const secret = `sk_live_${r(32)}`;
    fakeSite.addIssue({ key: 'SHIP-20', description: adf(`stripe=${secret}`) });
    fakeSite.linkPage('SHIP-20', {
      id: '801',
      title: 'Release runbook',
      ownerId: 'acc-lead',
      createdAt: '2026-12-01T00:00:00Z',
      storage: '<p>Verified rollout steps</p>',
    });

    // 1. Blocked by exposed secret
    const step1 = await validateReleaseGateTransition({ issue: { key: 'SHIP-20' } });
    expect(step1.result).toBe(false);
    expect(step1.errorMessage).toContain('BLOCKED_SECRETS');
    expect(step1.errorMessage).not.toContain(secret);

    // 2. Rotate secret -> still blocked because no release gate approved (NEEDS_SIGNOFF)
    const evalState = await evaluate('SHIP-20', LEAD, T0);
    await markFindingRotated({ issueKey: 'SHIP-20', findingId: evalState.findings[0]?.id }, LEAD, T0 + 1);
    const step2 = await validateReleaseGateTransition({ issue: { key: 'SHIP-20' } });
    expect(step2.result).toBe(false);
    expect(step2.errorMessage).toContain('NEEDS_SIGNOFF');

    // 3. Approve gate -> SHIP_READY -> transition allowed
    await approveGate({ issueKey: 'SHIP-20', scope: 'prod-release', ttlMinutes: 60, maxUses: 1 }, LEAD, T0 + 2);
    const step3 = await validateReleaseGateTransition({ issue: { key: 'SHIP-20' } });
    expect(step3).toEqual({ result: true });

    // 4. New secret pasted after approval -> drift / blocked -> transition fails closed
    const leakedLater = `AKIA${r(16, UPPER)}`;
    fakeSite.addComment('SHIP-20', `hotfix key ${leakedLater}`);
    const step4 = await validateReleaseGateTransition({ issue: { key: 'SHIP-20' } });
    expect(step4.result).toBe(false);
    expect(step4.errorMessage).toContain('BLOCKED_SECRETS');
    expect(step4.errorMessage).not.toContain(leakedLater);
  });

  it('blocks release transitions when an unresolved blocking dependency exists', async () => {
    fakeSite.addIssue({
      key: 'SHIP-21',
      links: [
        {
          type: { inward: 'is blocked by', outward: 'blocks' },
          inwardIssue: { key: 'SHIP-99', fields: { status: { name: 'In Progress', statusCategory: { key: 'indeterminate' } } } },
        },
      ],
    });
    const res = await validateReleaseGateTransition({ issue: { key: 'SHIP-21' } });
    expect(res.result).toBe(false);
    expect(res.errorMessage).toContain('BLOCKED_DEPENDENCY');
  });

  it('fails closed on missing issue key or unknown work item', async () => {
    const missing = await validateReleaseGateTransition({});
    expect(missing.result).toBe(false);
    expect(missing.errorMessage).toContain('could not identify');

    const unknown = await validateReleaseGateTransition({ issue: { key: 'SHIP-404' } });
    expect(unknown.result).toBe(false);
    expect(unknown.errorMessage).toContain('could not verify SHIP-404');
  });
});

describe('policy auto-comment on leak', () => {
  it('does not post a comment by default, and posts one redacted alert when enabled', async () => {
    const token1 = `ghp_${r(36)}`;
    fakeSite.addIssue({ key: 'SHIP-30', description: adf(`token=${token1}`) });

    await handleIssueEvent('SHIP-30', T0);
    expect(fakeSite.comments.get('SHIP-30') ?? []).toHaveLength(0);

    await saveProjectPolicy(
      'SHIP',
      { minShipScore: 70, requireRunbook: true, defaultTtlMinutes: 60, defaultMaxUses: 1, autoCommentOnLeak: true },
      LEAD,
      T0 + 1,
    );

    // Repeat scan of the same already-seen secret must not comment
    await handleIssueEvent('SHIP-30', T0 + 2);
    expect(fakeSite.comments.get('SHIP-30') ?? []).toHaveLength(0);

    // New secret triggers exactly one redacted warning comment
    const token2 = `sk_live_${r(32)}`;
    fakeSite.addComment('SHIP-30', `billing=${token2}`);
    await handleIssueEvent('SHIP-30', T0 + 3);

    const comments = fakeSite.comments.get('SHIP-30') ?? [];
    expect(comments).toHaveLength(2); // original user comment + 1 ShipGate alert comment
    const alertJson = JSON.stringify(comments[1]?.body);
    expect(alertJson).toContain('Keyrook ShipGate detected 1 newly exposed credential on SHIP-30');
    expect(alertJson).toContain(`sk_live_****${token2.slice(-4)}`);
    expect(alertJson).not.toContain(token2);
    expect(alertJson).not.toContain(token1);

    // Subsequent trigger on same issue does not duplicate the comment
    await handleIssueEvent('SHIP-30', T0 + 4);
    expect(fakeSite.comments.get('SHIP-30') ?? []).toHaveLength(2);
  });
});

describe('v3.2.0 UI resolvers: sanitizer and attestations', () => {
  const invoke = (functionKey: string, payload: Record<string, unknown>, extension: Record<string, unknown>) =>
    resolverHandler(
      { call: { functionKey, payload }, context: { cloudId: CLOUD_ID, extension } } as never,
      { principal: { accountId: 'acc-lead' } } as never,
    );

  it('exposes getSanitizeSample, sanitizeDraft, getIssueAttestation and getProjectAttestation', async () => {
    fakeSite.addIssue({ key: 'SHIP-50', description: adf('Clean release') });

    const sampleRes = (await invoke('getSanitizeSample', {}, { project: { key: 'SHIP' } })) as { ok: true; data: { sample: string } };
    expect(sampleRes.ok).toBe(true);
    expect(sampleRes.data.sample).toContain('AKIA');

    const sanitizedRes = (await invoke('sanitizeDraft', { text: sampleRes.data.sample }, { project: { key: 'SHIP' } })) as {
      ok: true;
      data: { findingsCount: number; sanitizedText: string };
    };
    expect(sanitizedRes.ok).toBe(true);
    expect(sanitizedRes.data.findingsCount).toBe(3);
    expect(sanitizedRes.data.sanitizedText).toContain('[REDACTED:AWS_ACCESS_KEY_ID]');
    expect(sanitizedRes.data.sanitizedText).toContain('[REDACTED:GITHUB_PAT_CLASSIC]');
    expect(sanitizedRes.data.sanitizedText).toContain('[REDACTED:DATABASE_CONNECTION_STRING]');

    const issueAtt = (await invoke('getIssueAttestation', {}, { issue: { key: 'SHIP-50' } })) as {
      ok: true;
      data: { markdown: string; json: string };
    };
    expect(issueAtt.ok).toBe(true);
    expect(issueAtt.data.markdown).toContain('SHIP-50');
    expect(JSON.parse(issueAtt.data.json).workItem.key).toBe('SHIP-50');

    const projAtt = (await invoke('getProjectAttestation', {}, { project: { key: 'SHIP' } })) as {
      ok: true;
      data: { markdown: string; json: string };
    };
    expect(projAtt.ok).toBe(true);
    expect(projAtt.data.markdown).toContain('Compliance Snapshot (SHIP)');
    expect(JSON.parse(projAtt.data.json).projectKey).toBe('SHIP');
  });
});
