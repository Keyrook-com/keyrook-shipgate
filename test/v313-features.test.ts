import { describe, expect, it } from 'vitest';
import { DEFAULT_PROJECT_POLICY } from '../src/core/policy';
import { summarizeReleaseTrain, type ReleaseTrainItem } from '../src/core/release-train';
import { agentHandoff, evaluationForAgents } from '../src/services/responses';
import type { Evaluation } from '../src/services/shipgate';

const NOW = 1_750_000_000_000;

function makeEval(overrides: Partial<Evaluation> = {}): Evaluation {
  return {
    issue: { key: 'PLAT-42', summary: 'Ship checkout', status: 'In Progress', assigneeAccountId: 'acc-1', projectKey: 'PLAT' },
    assessment: {
      issueKey: 'PLAT-42',
      score: 90,
      verdict: 'NEEDS_SIGNOFF',
      factors: [{ id: 'signoff', label: 'No human sign-off', delta: -10, detail: 'Need approval' }],
      reasons: ['Context is clean; a lead must approve a release gate'],
      contextHash: 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789',
      counts: { findings: { CRITICAL: 0, HIGH: 0, MEDIUM: 0 }, unresolvedBlockers: 0, linkedDocs: 1, pullRequests: 1 },
      twgStatus: 'ok',
    },
    findings: [],
    blastRadius: {},
    unresolvedBlockerKeys: [],
    promptInjectionWarnings: [],
    docs: [{ pageId: '4194305', title: 'Runbook', owners: ['acc-1'], source: 'twg+rest', openFindings: 0, accessible: true }],
    pullRequests: [{ id: 'twg-pr-1', status: 'UNKNOWN', source: 'twg' }],
    ownerWorkload: { accountId: 'acc-1', assignedWorkItems: 6, hasMore: false, source: 'twg' },
    gates: [],
    pending: [],
    policy: DEFAULT_PROJECT_POLICY,
    evaluatedAt: NOW,
    ...overrides,
  };
}

describe('v3.13.0 MCP structured agent handoff & Teamwork Graph owner workload', () => {
  it('guides agents to request-release-gate when clean and awaiting sign-off', () => {
    const out = evaluationForAgents(makeEval());
    expect(out.agentDecision).toBe('REQUEST_HUMAN_APPROVAL');
    expect(out.humanApprovalRequired).toBe(true);
    expect(out.recommendedTool).toEqual({ tool: 'request-release-gate', args: { issueKey: 'PLAT-42', scope: 'staging-deploy' } });
    expect(out.ownerWorkload).toEqual({ assignedWorkItems: 6, hasMore: false, source: 'twg' });
    expect(out.teamworkGraph).toBe('ok');
  });

  it('tells agents to wait when a pending request is already filed (never approves via MCP)', () => {
    const handoff = agentHandoff(
      makeEval({
        pending: [{ gateId: 'p-1', issueKey: 'PLAT-42', scope: 'staging-deploy', ttlMinutes: 60, maxUses: 1, requestedBy: 'acc-1', requestedAt: NOW, contextHash: 'abcdef' }],
      }),
    );
    expect(handoff.agentDecision).toBe('WAIT_FOR_HUMAN_APPROVAL');
    expect(handoff.humanApprovalRequired).toBe(true);
    expect(handoff.recommendedTool).toBeNull();
    expect(handoff.humanAction).toContain('/browse/PLAT-42');
  });

  it('returns CONSUME_GATE_AND_SHIP with exact gateId when SHIP_READY with an active valid gate', () => {
    const base = makeEval();
    const handoff = agentHandoff({
      ...base,
      assessment: { ...base.assessment, score: 100, verdict: 'SHIP_READY' },
      gates: [
        {
          gateId: 'gate-valid-1',
          issueKey: 'PLAT-42',
          scope: 'staging-deploy',
          approverAccountId: 'acc-lead',
          issuedAt: NOW - 1000,
          expiresAt: NOW + 3600_000,
          usesConsumed: 0,
          maxUses: 1,
          lifecycle: 'ACTIVE',
          check: { verdict: 'VALID', valid: true, message: 'ok' },
        },
      ],
    });
    expect(handoff.agentDecision).toBe('CONSUME_GATE_AND_SHIP');
    expect(handoff.humanApprovalRequired).toBe(false);
    expect(handoff.recommendedTool).toEqual({ tool: 'consume-release-gate', args: { issueKey: 'PLAT-42', gateId: 'gate-valid-1' } });
  });

  it('stops agents immediately on BLOCKED_SECRETS with zero recommended shipping tool', () => {
    const base = makeEval();
    const handoff = agentHandoff({
      ...base,
      assessment: { ...base.assessment, score: 5, verdict: 'BLOCKED_SECRETS' },
    });
    expect(handoff.agentDecision).toBe('STOP_ROTATE_SECRETS');
    expect(handoff.humanApprovalRequired).toBe(true);
    expect(handoff.recommendedTool).toBeNull();
  });

  it('formats large Release Train key lists compactly (first 5 + and N more)', () => {
    const items: ReleaseTrainItem[] = Array.from({ length: 8 }, (_, idx) => ({
      issueKey: `PLAT-${idx + 1}`,
      summary: `Task ${idx + 1}`,
      status: 'In Progress',
      verdict: 'NEEDS_SIGNOFF',
      score: 75,
      openSecrets: 0,
      blockingSecrets: 0,
      unresolvedBlockers: 0,
      activeGates: 0,
      driftedGates: 0,
      pendingGates: 0,
      reasons: [],
    }));
    const report = summarizeReleaseTrain({ projectKey: 'PLAT', versionName: 'Alpha', items, evaluatedAt: NOW });
    expect(report.blockingReasons[0]).toContain('PLAT-1, PLAT-2, PLAT-3, PLAT-4, PLAT-5, and 3 more');
  });
});
