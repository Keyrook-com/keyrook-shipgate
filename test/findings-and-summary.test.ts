import { describe, expect, it } from 'vitest';
import { cloudIdFrom, confluencePageAri, jiraIssueAri, projectKeyOf, userAri } from '../src/core/ari';
import { generateKey, sha256Hex } from '../src/core/crypto-utils';
import { markRotated, mergeFindings, openFindings, type StoredFinding } from '../src/core/findings';
import { approveGate, revokeGate } from '../src/core/gate-engine';
import { gateLifecycle, summarizeProject } from '../src/core/project-summary';
import type { SecretFinding } from '../src/core/secret-scanner';

const T0 = 1_765_000_000_000;

function finding(id: string, severity: SecretFinding['severity'] = 'HIGH', ref = 'SHIP-1'): SecretFinding {
  return {
    id,
    ruleId: 'npm-token',
    ruleName: 'npm access token',
    severity,
    fingerprint: sha256Hex(id),
    fingerprintAlgo: 'sha256',
    maskedPreview: 'npm_****abcd',
    location: { kind: 'jira-description', ref },
    line: 1,
    occurrences: 1,
    entropy: 4.2,
    remediation: 'rotate',
  };
}

describe('mergeFindings', () => {
  it('opens new findings and reports them as new', () => {
    const result = mergeFindings([], [finding('a')], new Set(['jira-description:SHIP-1']), T0);
    expect(result.newIds).toEqual(['a']);
    expect(result.findings[0]).toMatchObject({ id: 'a', status: 'OPEN', firstSeenAt: T0, presentInText: true });
  });

  it('keeps lifecycle state on rescans and keeps removed secrets open (still leaked)', () => {
    const first = mergeFindings([], [finding('a'), finding('b')], new Set(['jira-description:SHIP-1']), T0).findings;
    const rotated = markRotated(first, 'a', 'acc-1', T0 + 1).findings;
    const rescan = mergeFindings(rotated, [finding('a')], new Set(['jira-description:SHIP-1']), T0 + 2);
    expect(rescan.newIds).toEqual([]);
    const byId = Object.fromEntries(rescan.findings.map((f) => [f.id, f]));
    expect(byId.a).toMatchObject({ status: 'ROTATED', rotatedBy: 'acc-1', firstSeenAt: T0, lastSeenAt: T0 + 2 });
    expect(byId.b).toMatchObject({ status: 'OPEN', presentInText: false });
  });

  it('leaves findings at locations outside the scan untouched', () => {
    const stored = mergeFindings([], [finding('c', 'HIGH', 'OTHER-1')], new Set(['jira-description:OTHER-1']), T0).findings;
    const rescan = mergeFindings(stored, [], new Set(['jira-description:SHIP-1']), T0 + 1);
    expect(rescan.findings[0]).toMatchObject({ id: 'c', presentInText: true });
  });

  it('sorts open before rotated, then by severity', () => {
    const merged = mergeFindings([], [finding('m', 'MEDIUM'), finding('c', 'CRITICAL'), finding('h', 'HIGH')], new Set(), T0).findings;
    const withRotated = markRotated(merged, 'c', 'x', T0).findings;
    const resorted = mergeFindings(withRotated, [], new Set(), T0).findings;
    expect(resorted.map((f) => f.id)).toEqual(['h', 'm', 'c']);
    expect(openFindings(resorted).map((f) => f.id)).toEqual(['h', 'm']);
    expect(markRotated(resorted, 'c', 'x', T0).changed).toBe(false);
  });
});

describe('project summary', () => {
  const key = generateKey();
  const ctx = sha256Hex('ctx');
  const gate = (gateId: string, ttlMinutes: number, maxUses = 1) =>
    approveGate({ request: { issueKey: 'SHIP-1', scope: 'prod-release', ttlMinutes, maxUses }, gateId, approverAccountId: 'acc-lead', contextHash: ctx, now: T0 }, key);

  it('derives gate lifecycle without a drift check', () => {
    expect(gateLifecycle(gate('g1', 30), T0 + 1)).toBe('ACTIVE');
    expect(gateLifecycle(gate('g2', 5), T0 + 5 * 60_000)).toBe('EXPIRED');
    expect(gateLifecycle({ ...gate('g3', 30), usesConsumed: 1 }, T0)).toBe('EXHAUSTED');
    expect(gateLifecycle(revokeGate(gate('g4', 30), { by: 'a', reason: 'r', now: T0 }), T0)).toBe('REVOKED');
  });

  it('computes KPIs, riskiest issues and hygiene score', () => {
    const open = (id: string, severity: SecretFinding['severity']): StoredFinding => ({
      ...finding(id, severity),
      status: 'OPEN',
      firstSeenAt: T0,
      lastSeenAt: T0,
      presentInText: true,
    });
    const scans = [
      { issueKey: 'SHIP-1', summary: 'a', findings: [open('1', 'CRITICAL'), open('2', 'MEDIUM')] },
      { issueKey: 'SHIP-2', summary: 'b', findings: [open('3', 'HIGH'), { ...open('4', 'CRITICAL'), status: 'ROTATED' as const }] },
      { issueKey: 'SHIP-3', summary: 'c', findings: [] },
      { issueKey: 'SHIP-4', summary: 'd', findings: [] },
    ];
    const summary = summarizeProject('SHIP', scans, [gate('g1', 30), revokeGate(gate('g2', 30), { by: 'a', reason: 'r', now: T0 })], [], T0 + 1);
    expect(summary).toMatchObject({
      issuesScanned: 4,
      issuesWithOpenFindings: 2,
      openFindings: { CRITICAL: 1, HIGH: 1, MEDIUM: 1 },
      rotatedFindings: 1,
      hygieneScore: 50,
      gates: { ACTIVE: 1, REVOKED: 1, EXPIRED: 0, EXHAUSTED: 0, pending: 0 },
    });
    expect(summary.riskiestIssues.map((i) => i.issueKey)).toEqual(['SHIP-1', 'SHIP-2']);
    expect(summarizeProject('SHIP', [], [], [], T0).hygieneScore).toBe(100);
  });
});

describe('ARI helpers', () => {
  it('builds Teamwork Graph identifiers', () => {
    expect(jiraIssueAri('c1', '10001')).toBe('ari:cloud:jira:c1:issue/10001');
    expect(confluencePageAri('c1', '42')).toBe('ari:cloud:confluence:c1:page/42');
    expect(userAri('acc-1')).toBe('ari:cloud:identity::user/acc-1');
    expect(projectKeyOf('PAY_API-12')).toBe('PAY_API');
  });

  it('finds the cloudId in resolver, function or Rovo contexts', () => {
    const id = '0f2a6d1c-1111-4222-8333-944455556666';
    expect(cloudIdFrom({ cloudId: id })).toBe(id);
    expect(cloudIdFrom({}, { installContext: `ari:cloud:jira::site/${id}` })).toBe(id);
    expect(cloudIdFrom(null, { cloudId: 'not-a-uuid' })).toBeUndefined();
  });
});
