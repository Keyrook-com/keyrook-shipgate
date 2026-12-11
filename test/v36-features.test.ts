import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { DETECTOR_COUNT, DETECTORS } from '../src/core/detectors';
import { scanText, type ScanLocation } from '../src/core/secret-scanner';
import { adf, fakeKvs, fakeSite } from './helpers/forge-fakes';
import { HEX, URLSAFE, makeRandom } from './helpers/synthetic';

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

const { approveGate, confluenceMacroState, evaluate, markFindingRotated, scanPage } = await import('../src/services/shipgate');
const { validateNoLeakedSecretsTransition } = await import('../src/validators');
const { onConfluenceBylineProperties } = await import('../src/triggers');
const { handler: resolverHandler } = await import('../src/resolvers');
const actions = await import('../src/actions');

const CLOUD_ID = '0f2a6d1c-1111-4222-8333-944455556666';
const LEAD = { accountId: 'acc-lead', principal: 'user' as const, via: 'ui' as const, cloudId: CLOUD_ID };
const T0 = Date.parse('2026-12-10T09:00:00Z');
const r = makeRandom(360);
const LOC: ScanLocation = { kind: 'jira-description', ref: 'SHIP-36' };

const invoke = (functionKey: string, payload: Record<string, unknown>, extension: Record<string, unknown>) =>
  resolverHandler(
    { call: { functionKey, payload }, context: { cloudId: CLOUD_ID, extension } } as never,
    { principal: { accountId: 'acc-lead' } } as never,
  );

beforeEach(() => {
  fakeSite.reset();
  fakeKvs.reset();
  vi.spyOn(Date, 'now').mockReturnValue(T0 + 1_000);
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('v3.6.0 expanded detector catalogue', () => {
  it('ships 54 detectors and keeps frontend DETECTOR_COUNT in sync', async () => {
    expect(DETECTORS).toHaveLength(54);
    expect(DETECTOR_COUNT).toBe(54);
    const fs = await import('node:fs');
    const sharedSrc = fs.readFileSync(new URL('../src/frontend/shared.tsx', import.meta.url), 'utf8');
    expect(sharedSrc).toContain(`export const DETECTOR_COUNT = ${DETECTORS.length};`);
  });

  it('detects all 10 new AI, Cloud, Vault, and DevOps rules without false positives', () => {
    const newSecrets = [
      ['xai-api-key', `xai-${r(80)}`],
      ['groq-api-key', `gsk_${r(52)}`],
      ['perplexity-api-key', `pplx-${r(48)}`],
      ['supabase-access-token', `sbp_${r(40, HEX)}`],
      ['hashicorp-vault-token', `hvs.${r(32, URLSAFE)}`],
      ['grafana-cloud-token', `glsa_${r(40, URLSAFE)}`],
      ['postman-api-key', `PMAK-${r(24, HEX)}-${r(34, HEX)}`],
      ['stripe-webhook-secret', `whsec_${r(36)}`],
      ['datadog-api-key', `DD_API_KEY=${r(32, HEX)}`],
      ['vercel-access-token', `VERCEL_TOKEN=${r(28)}`],
    ] as const;

    for (const [ruleId, sample] of newSecrets) {
      const { findings } = scanText(sample, { location: LOC });
      expect(findings.map((f) => f.ruleId), ruleId).toEqual([ruleId]);
    }

    // Placeholders and low-entropy strings must never fire
    expect(scanText(`xai-${'a'.repeat(80)}`, { location: LOC }).findings).toEqual([]);
    expect(scanText('DD_API_KEY=your_datadog_api_key_placeholder_1234', { location: LOC }).findings).toEqual([]);
    expect(scanText('VERCEL_TOKEN=process.env.VERCEL_TOKEN', { location: LOC }).findings).toEqual([]);
  });
});

describe('v3.6.0 cross-product workflow validator & JQL entity-property consistency', () => {
  it('blocks secrets-only Jira transition when a leaked secret sits on a linked Confluence page', async () => {
    const leaked = `hvs.${r(32, URLSAFE)}`;
    fakeSite.addIssue({ key: 'SHIP-361', description: adf('Clean Jira ticket') });
    fakeSite.linkPage('SHIP-361', {
      id: '901',
      title: 'Production Vault Runbook',
      ownerId: 'acc-lead',
      createdAt: '2026-12-01T00:00:00Z',
      storage: `<p>Emergency token: ${leaked}</p>`,
    });

    const blocked = await validateNoLeakedSecretsTransition({ issue: { key: 'SHIP-361' } });
    expect(blocked.result).toBe(false);
    expect(blocked.errorMessage).toContain('linked Confluence page 901');
    expect(blocked.errorMessage).not.toContain(leaked);

    // Rotate the Confluence finding via the Jira panel flow -> transition unblocks
    const evalState = await evaluate('SHIP-361', LEAD, T0);
    const finding = evalState.findings[0]!;
    await markFindingRotated({ issueKey: 'SHIP-361', findingId: finding.id, locationRef: '901' }, LEAD, T0 + 1);

    const allowed = await validateNoLeakedSecretsTransition({ issue: { key: 'SHIP-361' } });
    expect(allowed).toEqual({ result: true });
  });

  it('keeps JQL shipgateScore accurate with linked Confluence docs after Mark rotated', async () => {
    const token = `gsk_${r(52)}`;
    fakeSite.addIssue({ key: 'SHIP-362', description: adf(`GROQ_API_KEY=${token}`) });
    fakeSite.linkPage('SHIP-362', {
      id: '902',
      title: 'Checkout Runbook',
      ownerId: 'acc-lead',
      createdAt: '2026-12-01T00:00:00Z',
      storage: '<p>Clean runbook</p>',
    });

    const evalBefore = await evaluate('SHIP-362', LEAD, T0);
    expect(evalBefore.assessment.score).toBe(50); // 100 - 40 (CRITICAL) - 10 (no sign-off)

    await markFindingRotated({ issueKey: 'SHIP-362', findingId: evalBefore.findings[0]!.id }, LEAD, T0 + 1);
    const prop = fakeSite.getIssueProperty('SHIP-362');
    // Must stay 90 (not drop to 75 by forgetting the linked Confluence runbook!)
    expect(prop).toMatchObject({
      verdict: 'NEEDS_SIGNOFF',
      score: 90,
      openSecrets: 0,
      activeGates: 0,
    });
  });
});

describe('v3.6.0 Teamwork Graph creator fallback', () => {
  it('falls back to confluencePageCreator when confluencePageOwners returns empty', async () => {
    fakeSite.addIssue({ key: 'SHIP-363', description: adf('Clean work item') });
    fakeSite.linkPage('SHIP-363', {
      id: '903',
      title: 'Runbook with creator only',
      createdAt: '2026-12-01T00:00:00Z',
      storage: '<p>Steps</p>',
    });
    fakeSite.twg.owners['903'] = [];
    fakeSite.twg.creators['903'] = ['acc-creator'];

    const res = await evaluate('SHIP-363', LEAD, T0);
    expect(res.assessment.twgStatus).toBe('ok');
    expect(res.docs[0]).toMatchObject({ pageId: '903', owners: ['acc-creator'], source: 'twg+rest' });
  });
});

describe('v3.6.0 Confluence native macro, dynamic byline, and Automation outputs', () => {
  it('returns live release readiness card data for the Confluence macro', async () => {
    fakeSite.addIssue({ key: 'SHIP-364', summary: 'Checkout v2.4 release', description: adf('Clean release') });
    fakeSite.linkPage('SHIP-364', {
      id: '904',
      title: 'Checkout Runbook',
      ownerId: 'acc-lead',
      createdAt: '2026-12-01T00:00:00Z',
      storage: '<p>Clean runbook</p>',
    });
    fakeSite.twg.owners['904'] = ['acc-lead'];

    await approveGate({ issueKey: 'SHIP-364', scope: 'prod-release', ttlMinutes: 60, maxUses: 2 }, LEAD, T0);
    const macro = await confluenceMacroState('ship-364', LEAD, T0 + 1);
    expect(macro.mode).toBe('issue');
    if (macro.mode !== 'issue') throw new Error('expected issue mode');
    expect(macro).toMatchObject({
      mode: 'issue',
      issueKey: 'SHIP-364',
      verdict: 'SHIP_READY',
      score: 100,
      openSecrets: 0,
      activeGates: 1,
      twgStatus: 'ok',
      auditChainOk: true,
    });
    expect(macro.activeGate).toMatchObject({ scope: 'prod-release', remainingUses: 2, approverAccountId: 'acc-lead' });
    expect(macro.auditHeadHash).toMatch(/^[a-f0-9]{12}$/);

    // Also callable via the Forge UI Kit resolver
    const viaResolver = (await invoke('getMacroState', { issueKey: 'SHIP-364' }, {})) as {
      ok: true;
      data: { issueKey: string; verdict: string };
    };
    expect(viaResolver.ok).toBe(true);
    expect(viaResolver.data.issueKey).toBe('SHIP-364');
    expect(viaResolver.data.verdict).toBe('SHIP_READY');
  });

  it('computes dynamic Confluence byline title & tooltip from stored scan findings', async () => {
    // Unscanned page -> default title
    const initial = await onConfluenceBylineProperties({ extension: { content: { id: '905' } } });
    expect(initial.title).toBe('ShipGate');

    // Exposed secret on page -> shows live count
    const leaked = `sbp_${r(40, HEX)}`;
    fakeSite.pages.set('905', {
      id: '905',
      title: 'Leaky Runbook',
      ownerId: 'acc-lead',
      createdAt: '2026-12-01T00:00:00Z',
      storage: `<p>SUPABASE_ACCESS_TOKEN=${leaked}</p>`,
    });
    const scan = await scanPage('905', LEAD, T0);
    const exposed = await onConfluenceBylineProperties({ content: { id: '905' } });
    expect(exposed.title).toBe('ShipGate: 1 secret');
    expect(exposed.tooltip).toContain('1 exposed credential');

    // Once rotated -> shows Clean
    await markFindingRotated({ pageId: '905', findingId: scan.record.findings[0]!.id }, LEAD, T0 + 1);
    const clean = await onConfluenceBylineProperties(undefined, { extension: { content: { id: '905' } } });
    expect(clean.title).toBe('ShipGate: Clean');
  });

  it('returns top-level scalar Automation Smart Value outputs from evaluateReleaseReadiness', async () => {
    fakeSite.addIssue({ key: 'SHIP-365', description: adf(`STRIPE_WEBHOOK_SECRET=whsec_${r(36)}`) });
    const res = (await actions.evaluateReleaseReadiness(
      { issueKey: 'SHIP-365', context: { cloudId: CLOUD_ID } },
      { principal: { accountId: 'acc-lead' } },
    )) as { ok: true; verdict: string; shipConfidence: number; openSecrets: number; blockers: number; activeGates: number };
    expect(res).toMatchObject({
      ok: true,
      verdict: 'BLOCKED_SECRETS',
      openSecrets: 1,
      blockers: 0,
      activeGates: 0,
    });
    expect(typeof res.shipConfidence).toBe('number');
  });
});
