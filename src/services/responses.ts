/**
 * Shapes service results for Rovo / MCP consumers: compact, masked, and with
 * explicit next steps so an agent can act without guessing.
 */
import { ROTATE_STEP } from '../core/findings';
import type { Evaluation } from './shipgate';
import { ShipGateError } from './shipgate';
import { AtlassianError } from './atlassian';

const LOCATION_LABEL: Record<string, string> = {
  'jira-summary': 'summary',
  'jira-description': 'description',
  'jira-comment': 'comment',
  'jira-custom-field': 'custom field',
  'confluence-page': 'Confluence page',
  text: 'text',
};

export function nextSteps(evaluation: Evaluation): string[] {
  const { verdict } = evaluation.assessment;
  const steps: string[] = [];
  if (verdict === 'BLOCKED_SECRETS') {
    steps.push('Rotate every listed credential at its issuer, then mark each finding as rotated in the ShipGate panel.');
    steps.push('Do not deploy or merge until ShipGate reports no high-severity secrets.');
  }
  if (verdict === 'BLOCKED_DEPENDENCY') steps.push('Resolve or unlink the blocking work items before shipping.');
  if (verdict === 'NEEDS_SIGNOFF') {
    steps.push(
      evaluation.gates.some((g) => g.check.verdict === 'DRIFT_DETECTED')
        ? 'The context changed after approval; ask a project admin to re-approve the release gate.'
        : 'Ask a project admin to approve a release gate in the ShipGate panel (or request one with request-release-gate).',
    );
  }
  if (verdict === 'SHIP_READY') steps.push('Verify the gate (verify-release-gate) right before deploying, then consume one use.');
  for (const factor of evaluation.assessment.factors) {
    if (factor.id === 'docs-missing') steps.push('Link the Confluence runbook or ADR for this change to the work item.');
    if (factor.id === 'assignee') steps.push('Assign an accountable owner to the work item.');
  }
  return steps;
}

export type AgentDecision =
  | 'STOP_ROTATE_SECRETS'
  | 'STOP_RESOLVE_BLOCKERS'
  | 'REQUEST_HUMAN_APPROVAL'
  | 'WAIT_FOR_HUMAN_APPROVAL'
  | 'CONSUME_GATE_AND_SHIP';

export function agentHandoff(evaluation: Evaluation): {
  agentDecision: AgentDecision;
  humanApprovalRequired: boolean;
  humanAction: string | null;
  recommendedTool: { tool: string; args: Record<string, unknown> } | null;
} {
  const { verdict } = evaluation.assessment;
  const issueKey = evaluation.issue.key;
  const validGate = evaluation.gates.find((g) => g.check.valid);

  if (verdict === 'BLOCKED_SECRETS') {
    return {
      agentDecision: 'STOP_ROTATE_SECRETS',
      humanApprovalRequired: true,
      humanAction: `Rotate all exposed credentials at their issuers, then open /browse/${issueKey} -> ShipGate panel and mark findings rotated.`,
      recommendedTool: null,
    };
  }
  if (verdict === 'BLOCKED_DEPENDENCY') {
    return {
      agentDecision: 'STOP_RESOLVE_BLOCKERS',
      humanApprovalRequired: true,
      humanAction: `Resolve or unlink blocking Jira issues on /browse/${issueKey} before retrying.`,
      recommendedTool: null,
    };
  }
  if (verdict === 'SHIP_READY' && validGate) {
    return {
      agentDecision: 'CONSUME_GATE_AND_SHIP',
      humanApprovalRequired: false,
      humanAction: null,
      recommendedTool: { tool: 'consume-release-gate', args: { issueKey, gateId: validGate.gateId } },
    };
  }
  if (evaluation.pending.length > 0) {
    return {
      agentDecision: 'WAIT_FOR_HUMAN_APPROVAL',
      humanApprovalRequired: true,
      humanAction: `A Jira project admin must open /browse/${issueKey} -> ShipGate panel -> Approve release gate (approval is intentionally excluded from MCP).`,
      recommendedTool: null,
    };
  }
  return {
    agentDecision: 'REQUEST_HUMAN_APPROVAL',
    humanApprovalRequired: true,
    humanAction: `After filing a gate request, a Jira project admin must open /browse/${issueKey} -> ShipGate panel -> Approve release gate.`,
    recommendedTool: { tool: 'request-release-gate', args: { issueKey, scope: 'staging-deploy' } },
  };
}

export function evaluationForAgents(evaluation: Evaluation) {
  const open = evaluation.findings.filter((f) => f.status === 'OPEN');
  const activeGates = evaluation.gates.filter((g) => g.check.valid).length;
  const handoff = agentHandoff(evaluation);
  return {
    ok: true,
    issueKey: evaluation.issue.key,
    summary: evaluation.issue.summary,
    verdict: evaluation.assessment.verdict,
    shipConfidence: evaluation.assessment.score,
    openSecrets: open.length,
    activeGates,
    ...handoff,
    reasons: evaluation.assessment.reasons,
    factors: evaluation.assessment.factors.map((f) => ({ label: f.label, delta: f.delta, detail: f.detail })),
    secrets: {
      open: evaluation.assessment.counts.findings,
      items: open.slice(0, 10).map((f) => {
        const radius = evaluation.blastRadius[f.id];
        return {
          rule: f.ruleName,
          severity: f.severity,
          maskedPreview: f.maskedPreview,
          where: LOCATION_LABEL[f.location.kind] ?? f.location.kind,
          firstSeen: new Date(f.firstSeenAt).toISOString(),
          howToFix: f.remediation,
          ...(radius
            ? {
                blastRadius: {
                  totalLocations: radius.totalLocations,
                  openLocations: radius.openLocations,
                  otherIssues: radius.otherIssues.map((h) => h.issueKey),
                  otherPages: radius.otherPages.map((p) => p.title),
                },
              }
            : {}),
        };
      }),
      afterRotating: ROTATE_STEP,
      note: 'Values are masked; ShipGate never stores or returns raw secrets.',
    },
    trustBoundary: {
      untrustedFields: ['summary', 'linkedDocs.title'],
      humanApprovalExcludedFromMcp: true,
      ...(evaluation.promptInjectionWarnings.length > 0
        ? { promptInjectionWarnings: evaluation.promptInjectionWarnings }
        : {}),
    },
    blockers: evaluation.assessment.counts.unresolvedBlockers,
    linkedDocs: evaluation.docs.map((d) => ({
      title: d.title,
      owners: d.owners.length,
      openSecrets: d.openFindings,
      source: d.source,
    })),
    linkedPullRequests: evaluation.pullRequests.length,
    ownerWorkload: evaluation.ownerWorkload
      ? { assignedWorkItems: evaluation.ownerWorkload.assignedWorkItems, hasMore: evaluation.ownerWorkload.hasMore, source: 'twg' as const }
      : null,
    gates: evaluation.gates.slice(0, 5).map((g) => ({
      gateId: g.gateId,
      scope: g.scope,
      lifecycle: g.lifecycle,
      verdict: g.check.verdict,
      usesLeft: Math.max(0, g.maxUses - g.usesConsumed),
      expiresAt: new Date(g.expiresAt).toISOString(),
    })),
    pendingRequests: evaluation.pending.length,
    teamworkGraph: evaluation.assessment.twgStatus,
    contextHash: evaluation.assessment.contextHash,
    nextSteps: nextSteps(evaluation),
  };
}

export interface ErrorResult {
  ok: false;
  error: string;
  message: string;
}

/** Maps any failure to a safe, non-leaky result (no stack traces, no response bodies). */
export function toErrorResult(error: unknown): ErrorResult {
  if (error instanceof ShipGateError) return { ok: false, error: error.code, message: error.message };
  if (error instanceof AtlassianError) {
    return {
      ok: false,
      error: error.isNotFoundOrForbidden ? 'NOT_FOUND' : 'UPSTREAM_ERROR',
      message: error.isNotFoundOrForbidden
        ? 'The item was not found or you do not have access. If this is the first time you use ShipGate, open the ShipGate panel in Jira once and allow access.'
        : `${error.operation} failed; try again shortly`,
    };
  }
  console.error('ShipGate unexpected error', error instanceof Error ? error.name : typeof error);
  return { ok: false, error: 'INTERNAL', message: 'ShipGate hit an unexpected error; try again shortly' };
}
