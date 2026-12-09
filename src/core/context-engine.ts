/**
 * Ship Confidence engine: turns organisational context around a Jira work item
 * into a deterministic 0–100 score, an explicit factor breakdown, a verdict,
 * and a `contextHash` that release gates are bound to.
 */
import { canonicalJson, sha256Hex } from './crypto-utils';
import type { ContextSignals, StatusCategory, TwgStatus } from './context-parsers';
import type { LocationKind, Severity } from './secret-scanner';

export type Verdict = 'SHIP_READY' | 'NEEDS_SIGNOFF' | 'BLOCKED_SECRETS' | 'BLOCKED_DEPENDENCY';

/** An unresolved (not yet rotated) finding on the issue or one of its linked docs. */
export interface OpenFinding {
  id: string;
  ruleId: string;
  severity: Severity;
  location: { kind: LocationKind; ref: string };
}

export interface ScopeBinding {
  /** Zero-secret SHA-256 digest (first 16 hex chars) of the normalized Jira description. */
  descriptionDigest: string;
  /** Sorted Jira Fix Version names assigned to the work item. */
  fixVersions: readonly string[];
}

export interface ReleaseContext {
  issueKey: string;
  issueStatusCategory: StatusCategory;
  assigneeAccountId: string | null;
  openFindings: readonly OpenFinding[];
  signals: ContextSignals;
  twgStatus: TwgStatus;
  hasActiveApproval: boolean;
  /** Optional scope binding folded into contextHash when Scope-Drift Guard is enabled. */
  scopeBinding?: ScopeBinding;
  /** Epoch milliseconds; injected so scoring is reproducible. */
  now: number;
}

export interface ScoreFactor {
  id: 'secrets' | 'blockers' | 'docs-missing' | 'docs-stale' | 'docs-unowned' | 'assignee' | 'signoff';
  label: string;
  delta: number;
  detail: string;
}

export interface ShipAssessment {
  issueKey: string;
  score: number;
  verdict: Verdict;
  factors: ScoreFactor[];
  reasons: string[];
  contextHash: string;
  counts: {
    findings: Record<Severity, number>;
    unresolvedBlockers: number;
    linkedDocs: number;
    pullRequests: number;
  };
  twgStatus: TwgStatus;
}

export interface ShipPolicy {
  shipThreshold: number;
  blockingSeverities: readonly Severity[];
  secretPenalty: Readonly<Record<Severity, number>>;
  secretPenaltyCap: number;
  blockerPenalty: number;
  blockerPenaltyCap: number;
  missingDocPenalty: number;
  staleDocDays: number;
  staleDocPenalty: number;
  staleDocPenaltyCap: number;
  unownedDocPenalty: number;
  unownedDocPenaltyCap: number;
  missingAssigneePenalty: number;
  missingSignoffPenalty: number;
}

export const DEFAULT_POLICY: ShipPolicy = Object.freeze({
  shipThreshold: 70,
  blockingSeverities: Object.freeze(['CRITICAL', 'HIGH'] as Severity[]),
  secretPenalty: Object.freeze({ CRITICAL: 40, HIGH: 25, MEDIUM: 10 }),
  secretPenaltyCap: 70,
  blockerPenalty: 20,
  blockerPenaltyCap: 40,
  missingDocPenalty: 15,
  staleDocDays: 90,
  staleDocPenalty: 5,
  staleDocPenaltyCap: 10,
  unownedDocPenalty: 5,
  unownedDocPenaltyCap: 10,
  missingAssigneePenalty: 10,
  missingSignoffPenalty: 10,
});

const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * Hash of the risk-relevant context: open finding ids and unresolved blockers.
 * Any new leak or new blocker changes it, which invalidates gates approved
 * against the previous value (DRIFT_DETECTED).
 */
export function computeContextHash(input: {
  issueKey: string;
  openFindings: readonly Pick<OpenFinding, 'id'>[];
  unresolvedBlockerKeys: readonly string[];
  scopeBinding?: ScopeBinding;
}): string {
  return sha256Hex(
    canonicalJson({
      v: 1,
      issueKey: input.issueKey,
      findings: [...new Set(input.openFindings.map((f) => f.id))].sort(),
      blockers: [...new Set(input.unresolvedBlockerKeys)].sort(),
      ...(input.scopeBinding
        ? {
            descriptionDigest: input.scopeBinding.descriptionDigest,
            fixVersions: [...new Set(input.scopeBinding.fixVersions)].sort(),
          }
        : {}),
    }),
  );
}

function plural(count: number, noun: string): string {
  return `${count} ${noun}${count === 1 ? '' : 's'}`;
}

export function assessRelease(context: ReleaseContext, policy: ShipPolicy = DEFAULT_POLICY): ShipAssessment {
  const factors: ScoreFactor[] = [];
  const reasons: string[] = [];

  const findingCounts: Record<Severity, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0 };
  for (const finding of context.openFindings) findingCounts[finding.severity] += 1;
  const blockingFindings = context.openFindings.filter((f) => policy.blockingSeverities.includes(f.severity));

  if (context.openFindings.length > 0) {
    const raw = context.openFindings.reduce((sum, f) => sum + policy.secretPenalty[f.severity], 0);
    factors.push({
      id: 'secrets',
      label: 'Leaked secrets',
      delta: -Math.min(raw, policy.secretPenaltyCap),
      detail: `${findingCounts.CRITICAL} critical, ${findingCounts.HIGH} high, ${findingCounts.MEDIUM} medium unrotated finding(s)`,
    });
  }

  const unresolved = context.signals.blockers.filter((b) => b.statusCategory !== 'done');
  if (unresolved.length > 0) {
    factors.push({
      id: 'blockers',
      label: 'Unresolved blockers',
      delta: -Math.min(unresolved.length * policy.blockerPenalty, policy.blockerPenaltyCap),
      detail: unresolved.map((b) => `${b.key} (${b.relation})`).join(', '),
    });
  }

  const docs = context.signals.linkedDocs;
  if (docs.length === 0) {
    // A project policy can turn the runbook rule off (penalty 0); then a missing runbook is not a factor at all.
    if (policy.missingDocPenalty > 0) {
      factors.push({
        id: 'docs-missing',
        label: 'No linked runbook or ADR',
        delta: -policy.missingDocPenalty,
        detail: 'Link the Confluence runbook or decision record that covers this change',
      });
    }
  } else {
    const stale = docs.filter((d) => {
      const updated = d.lastUpdated ? Date.parse(d.lastUpdated) : Number.NaN;
      return Number.isFinite(updated) && context.now - updated > policy.staleDocDays * DAY_MS;
    });
    if (stale.length > 0) {
      factors.push({
        id: 'docs-stale',
        label: 'Stale documentation',
        delta: -Math.min(stale.length * policy.staleDocPenalty, policy.staleDocPenaltyCap),
        detail: `${plural(stale.length, 'linked page')} not updated in ${policy.staleDocDays}+ days`,
      });
    }
    const unowned = docs.filter((d) => d.owners.length === 0);
    if (unowned.length > 0) {
      factors.push({
        id: 'docs-unowned',
        label: 'Documentation without owner',
        delta: -Math.min(unowned.length * policy.unownedDocPenalty, policy.unownedDocPenaltyCap),
        detail: `${plural(unowned.length, 'linked page')} with no known owner`,
      });
    }
  }

  if (!context.assigneeAccountId) {
    factors.push({
      id: 'assignee',
      label: 'No accountable assignee',
      delta: -policy.missingAssigneePenalty,
      detail: 'Assign the work item to the engineer who will own the release',
    });
  }

  if (!context.hasActiveApproval) {
    factors.push({
      id: 'signoff',
      label: 'No human sign-off',
      delta: -policy.missingSignoffPenalty,
      detail: 'A lead has not approved an active release gate for this work item',
    });
  }

  const score = Math.max(0, Math.min(100, 100 + factors.reduce((sum, f) => sum + f.delta, 0)));

  let verdict: Verdict;
  if (blockingFindings.length > 0) {
    verdict = 'BLOCKED_SECRETS';
    const label = policy.blockingSeverities.includes('MEDIUM') ? 'blocking secret' : 'high-severity secret';
    reasons.push(`${plural(blockingFindings.length, label)} must be rotated before shipping`);
  } else if (unresolved.length > 0) {
    verdict = 'BLOCKED_DEPENDENCY';
    reasons.push(`Waiting on ${unresolved.map((b) => b.key).join(', ')}`);
  } else if (!context.hasActiveApproval) {
    verdict = 'NEEDS_SIGNOFF';
    reasons.push('Context is clean; a lead must approve a release gate');
  } else if (score < policy.shipThreshold) {
    verdict = 'NEEDS_SIGNOFF';
    reasons.push(`Confidence ${score} is below the ${policy.shipThreshold} threshold; resolve the listed factors`);
  } else {
    verdict = 'SHIP_READY';
    reasons.push('No blocking secrets or dependencies, and a lead has signed off');
  }

  if (context.twgStatus !== 'ok') {
    reasons.push(
      context.twgStatus === 'empty'
        ? 'Teamwork Graph returned no extra context for this site; using Jira and Confluence REST data'
        : 'Teamwork Graph was unavailable; using Jira and Confluence REST data',
    );
  }

  return {
    issueKey: context.issueKey,
    score,
    verdict,
    factors,
    reasons,
    contextHash: computeContextHash({
      issueKey: context.issueKey,
      openFindings: context.openFindings,
      unresolvedBlockerKeys: unresolved.map((b) => b.key),
      ...(context.scopeBinding ? { scopeBinding: context.scopeBinding } : {}),
    }),
    counts: {
      findings: findingCounts,
      unresolvedBlockers: unresolved.length,
      linkedDocs: docs.length,
      pullRequests: context.signals.pullRequests.length,
    },
    twgStatus: context.twgStatus,
  };
}
