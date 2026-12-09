import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { summarizeReleaseTrain, type ReleaseTrainItem } from '../src/core/release-train';
import { adf, fakeKvs, fakeSite } from './helpers/forge-fakes';

const handlers = new Map<string, (req: { payload?: Record<string, unknown>; context: Record<string, unknown> }) => Promise<unknown>>();

vi.mock('@forge/resolver', () => ({
  default: class FakeResolver {
    define(name: string, fn: (req: { payload?: Record<string, unknown>; context: Record<string, unknown> }) => Promise<unknown>) {
      handlers.set(name, fn);
    }
    getDefinitions() {
      return {};
    }
  },
}));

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

await import('../src/resolvers/index');

const NOW = 1_750_000_000_000;

function shipReadyItem(issueKey: string, score = 100): ReleaseTrainItem {
  return {
    issueKey,
    summary: `Ready change ${issueKey}`,
    status: 'Done',
    verdict: 'SHIP_READY',
    score,
    openSecrets: 0,
    blockingSecrets: 0,
    unresolvedBlockers: 0,
    activeGates: 1,
    driftedGates: 0,
    pendingGates: 0,
    reasons: [],
  };
}

beforeEach(() => {
  fakeSite.reset();
  fakeKvs.reset();
});

describe('v3.14.0 fail-closed Release Train cap & inline project-page release actions', () => {
  it('fails closed to NEEDS_SIGNOFF (<=90) when truncated is true even if all sampled items are SHIP_READY', () => {
    const items = Array.from({ length: 15 }, (_, i) => shipReadyItem(`PLAT-${i + 1}`, 100));
    const report = summarizeReleaseTrain({
      projectKey: 'PLAT',
      versionName: 'v3.0.0',
      items,
      truncated: true,
      evaluatedAt: NOW,
    });

    expect(report.verdict).toBe('NEEDS_SIGNOFF');
    expect(report.readinessScore).toBeLessThanOrEqual(90);
    expect(report.truncated).toBe(true);
    expect(report.blockingReasons[0]).toContain('single-pass evaluation limit');
    expect(report.nextSteps.filter((s) => s.includes('JQL'))).toHaveLength(1);
  });

  it('keeps NO_GO_SECRETS priority and includes a single JQL warning when truncated and secrets exist', () => {
    const report = summarizeReleaseTrain({
      projectKey: 'PLAT',
      versionName: 'v3.0.0',
      items: [
        shipReadyItem('PLAT-1', 100),
        {
          ...shipReadyItem('PLAT-2', 10),
          verdict: 'BLOCKED_SECRETS',
          openSecrets: 1,
          blockingSecrets: 1,
          activeGates: 0,
        },
      ],
      truncated: true,
      evaluatedAt: NOW,
    });

    expect(report.verdict).toBe('NO_GO_SECRETS');
    expect(report.readinessScore).toBeLessThanOrEqual(40);
    expect(report.nextSteps.some((s) => s.includes('JQL'))).toBe(true);
  });

  it('allows requestGate resolver from the Jira project page for same-project items and blocks cross-project keys', async () => {
    fakeSite.addIssue({
      key: 'PLAT-99',
      summary: 'Release train work item',
      description: adf('Clean release item with zero secrets.'),
      statusCategory: 'indeterminate',
    });

    const requestGateHandler = handlers.get('requestGate');
    expect(requestGateHandler).toBeTypeOf('function');

    const okRes = (await requestGateHandler!({
      payload: { issueKey: 'PLAT-99', scope: 'prod-release', ttlMinutes: 60, maxUses: 1 },
      context: { accountId: 'acc-dev', cloudId: 'cloud-1', extension: { project: { key: 'PLAT' } } },
    })) as { ok: boolean; data?: { pending?: { issueKey: string; scope: string } } };

    expect(okRes.ok).toBe(true);
    expect(okRes.data?.pending?.issueKey).toBe('PLAT-99');
    expect(okRes.data?.pending?.scope).toBe('prod-release');

    const crossProjectRes = (await requestGateHandler!({
      payload: { issueKey: 'OTHER-7', scope: 'prod-release' },
      context: { accountId: 'acc-dev', cloudId: 'cloud-1', extension: { project: { key: 'PLAT' } } },
    })) as { ok: boolean; error?: string };

    expect(crossProjectRes.ok).toBe(false);
    expect(crossProjectRes.error).toBe('INVALID_INPUT');
  });

  it('uses compact non-truncating Confluence provenance label and inline Release Train inspect actions', () => {
    const panelSrc = readFileSync(join(process.cwd(), 'src/frontend/issue-panel.tsx'), 'utf8');
    expect(panelSrc).toContain('Confluence · ${state.docs.length} doc');
    expect(panelSrc).not.toContain('TWG-owned)');

    const projectPageSrc = readFileSync(join(process.cwd(), 'src/frontend/project-page.tsx'), 'utf8');
    expect(projectPageSrc).toContain('function InspectReleaseItemModal');
    expect(projectPageSrc).toContain('Inspect & approve');
    expect(projectPageSrc).toContain('Inspect & request');
    expect(projectPageSrc).toContain('Open Fix Version in Jira (JQL)');
  });
});
