import { readFileSync } from 'node:fs';
import { beforeEach, describe, expect, it, vi } from 'vitest';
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

const { approveGate, confluenceMacroState, evaluate } = await import('../src/services/shipgate');

const CLOUD_ID = '0f2a6d1c-1111-4222-8333-944455556666';
const LEAD = { accountId: 'acc-lead', principal: 'user' as const, via: 'ui' as const, cloudId: CLOUD_ID };
const T0 = Date.parse('2026-12-10T09:00:00Z');
const r = makeRandom(380);

beforeEach(() => {
  fakeSite.reset();
  fakeKvs.reset();
});

describe('v3.8.0 dual-mode Confluence macro (issue or project)', () => {
  it('returns live Project Security & Release Hygiene data when given a project key', async () => {
    fakeSite.addIssue({ key: 'SHIP-380', description: adf('Clean release') });
    fakeSite.addIssue({ key: 'SHIP-381', description: adf(`GROQ_API_KEY=gsk_${r(52)}`) });
    await evaluate('SHIP-380', LEAD, T0);
    await evaluate('SHIP-381', LEAD, T0 + 1);
    await approveGate({ issueKey: 'SHIP-380', scope: 'staging-deploy', ttlMinutes: 60, maxUses: 1 }, LEAD, T0 + 2);

    const projectCard = await confluenceMacroState('ship', LEAD, T0 + 3);
    expect(projectCard.mode).toBe('project');
    if (projectCard.mode !== 'project') throw new Error('expected project mode');
    expect(projectCard).toMatchObject({
      mode: 'project',
      projectKey: 'SHIP',
      hygieneScore: 50,
      issuesScanned: 2,
      issuesWithOpenFindings: 1,
      auditChainOk: true,
    });
    expect(projectCard.openFindings.CRITICAL).toBe(1);
    expect(projectCard.gates.ACTIVE).toBe(1);
    expect(projectCard.riskiestIssues.map((i) => i.issueKey)).toEqual(['SHIP-381']);
    expect(projectCard.auditHeadHash).toMatch(/^[a-f0-9]{12}$/);
  });

  it('rejects strings that are neither a valid Jira work item key nor a project key', async () => {
    await expect(confluenceMacroState('not a key!', LEAD, T0)).rejects.toMatchObject({ code: 'INVALID_INPUT' });
    await expect(confluenceMacroState('', LEAD, T0)).rejects.toMatchObject({ code: 'INVALID_INPUT' });
  });
});

describe('v3.8.0 Automation manifest config & MCP client examples', () => {
  const MCP_URL = 'https://mcp.atlassian.com/forge/117ce2f5-4439-43e0-a658-e4bd1fbd51d0';

  it('prefixes all four Automation actions with ShipGate: and binds the UI Kit 2 config form', () => {
    const manifest = readFileSync(new URL('../manifest.yml', import.meta.url), 'utf8');
    expect(manifest).toContain('name: "ShipGate: Evaluate release readiness"');
    expect(manifest).toContain('name: "ShipGate: Scan for leaked secrets"');
    expect(manifest).toContain('name: "ShipGate: Sanitize text before posting"');
    expect(manifest).toContain('name: "ShipGate: Export release attestation"');
    expect(manifest).toContain('resource: automation-config');
    expect(manifest).toContain('path: src/frontend/automation-config.tsx');
  });

  it('ships valid JSON MCP client configs pointing to the Production Atlassian MCP endpoint', () => {
    for (const file of ['cursor-mcp.json', 'vscode-mcp.json', 'kiro-mcp.json']) {
      const raw = readFileSync(new URL(`../examples/mcp/${file}`, import.meta.url), 'utf8');
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      expect(JSON.stringify(parsed), file).toContain(MCP_URL);
    }
  });
});
