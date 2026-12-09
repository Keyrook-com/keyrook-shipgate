/**
 * Release Train (Jira Fix Version) aggregation & compliance packet builder.
 *
 * Software teams ship versions containing multiple work items. This module
 * rolls per-issue ShipGate evaluations into a single fail-closed Go / No-Go
 * release verdict without storing or echoing raw secrets.
 */
import { canonicalJson, constantTimeEqual, hmacSha256Base64Url } from './crypto-utils';
import { buildComplianceControls, type ReleaseAttestation } from './attestation';
import type { ChainCheck } from './audit';
import type { Verdict } from './context-engine';
import { redactText } from './secret-scanner';

export type ReleaseTrainVerdict = 'GO' | 'NO_GO_SECRETS' | 'NO_GO_DEPENDENCY' | 'NEEDS_SIGNOFF' | 'EMPTY';

export interface ReleaseTrainItem {
  issueKey: string;
  summary: string;
  status: string;
  verdict: Verdict;
  score: number;
  openSecrets: number;
  blockingSecrets: number;
  unresolvedBlockers: number;
  activeGates: number;
  driftedGates: number;
  pendingGates: number;
  reasons: string[];
}

export interface ReleaseTrainReport {
  projectKey: string;
  versionName: string;
  versionId?: string;
  released: boolean;
  releaseDate?: string;
  verdict: ReleaseTrainVerdict;
  readinessScore: number;
  totalIssues: number;
  truncated: boolean;
  counts: {
    shipReady: number;
    needsSignoff: number;
    blockedSecrets: number;
    blockedDependency: number;
    openSecrets: number;
    blockingSecrets: number;
    activeGates: number;
    driftedGates: number;
    pendingGates: number;
  };
  items: ReleaseTrainItem[];
  blockingReasons: string[];
  nextSteps: string[];
  evaluatedAt: number;
}

const VERDICT_SEVERITY: Record<Verdict, number> = {
  BLOCKED_SECRETS: 0,
  BLOCKED_DEPENDENCY: 1,
  NEEDS_SIGNOFF: 2,
  SHIP_READY: 3,
};

const ISSUE_KEY_RE = /^[A-Z][A-Z0-9_]{1,19}-[1-9][0-9]{0,8}$/;
const PROJECT_KEY_RE = /^[A-Z][A-Z0-9_]{1,19}$/;

export type MacroTarget =
  | { mode: 'issue'; issueKey: string }
  | { mode: 'release'; projectKey: string; versionName: string }
  | { mode: 'project'; projectKey: string };

/**
 * Parses a Confluence Release Readiness macro target:
 * - `PLAT-33510` -> single work item
 * - `PLAT@v2.4.0` -> Jira Fix Version release train (preserves version name casing)
 * - `PLAT` -> project-wide security & release hygiene
 */
export function parseReleaseMacroTarget(rawInput: unknown): MacroTarget | null {
  if (typeof rawInput !== 'string') return null;
  const trimmed = rawInput.trim();
  if (!trimmed) return null;

  const atIndex = trimmed.indexOf('@');
  if (atIndex > 0) {
    const projectKey = trimmed.slice(0, atIndex).trim().toUpperCase();
    const versionName = trimmed.slice(atIndex + 1).trim();
    if (PROJECT_KEY_RE.test(projectKey) && versionName.length >= 1 && versionName.length <= 120) {
      return { mode: 'release', projectKey, versionName };
    }
    return null;
  }

  const upper = trimmed.toUpperCase();
  if (ISSUE_KEY_RE.test(upper)) return { mode: 'issue', issueKey: upper };
  if (PROJECT_KEY_RE.test(upper)) return { mode: 'project', projectKey: upper };
  return null;
}

function formatKeyList(keys: readonly string[], limit = 5): string {
  if (keys.length <= limit) return keys.join(', ');
  return `${keys.slice(0, limit).join(', ')}, and ${keys.length - limit} more`;
}

export function summarizeReleaseTrain(input: {
  projectKey: string;
  versionName: string;
  versionId?: string;
  released?: boolean;
  releaseDate?: string;
  items: readonly ReleaseTrainItem[];
  truncated?: boolean;
  evaluatedAt: number;
}): ReleaseTrainReport {
  const counts = {
    shipReady: 0,
    needsSignoff: 0,
    blockedSecrets: 0,
    blockedDependency: 0,
    openSecrets: 0,
    blockingSecrets: 0,
    activeGates: 0,
    driftedGates: 0,
    pendingGates: 0,
  };

  let scoreSum = 0;
  for (const item of input.items) {
    scoreSum += item.score;
    counts.openSecrets += item.openSecrets;
    counts.blockingSecrets += item.blockingSecrets;
    counts.activeGates += item.activeGates;
    counts.driftedGates += item.driftedGates;
    counts.pendingGates += item.pendingGates;
    if (item.verdict === 'SHIP_READY') counts.shipReady += 1;
    else if (item.verdict === 'NEEDS_SIGNOFF') counts.needsSignoff += 1;
    else if (item.verdict === 'BLOCKED_SECRETS') counts.blockedSecrets += 1;
    else if (item.verdict === 'BLOCKED_DEPENDENCY') counts.blockedDependency += 1;
  }

  const sortedItems = [...input.items].sort(
    (a, b) => VERDICT_SEVERITY[a.verdict] - VERDICT_SEVERITY[b.verdict] || a.score - b.score || a.issueKey.localeCompare(b.issueKey),
  );

  const totalIssues = sortedItems.length;
  const blockingReasons: string[] = [];
  const nextSteps: string[] = [];
  let verdict: ReleaseTrainVerdict;
  let readinessScore: number;

  if (totalIssues === 0) {
    verdict = 'EMPTY';
    readinessScore = 100;
    blockingReasons.push(`No Jira work items are assigned to Fix Version ${input.versionName} in ${input.projectKey}`);
    nextSteps.push(`Assign work items to Fix Version ${input.versionName} in Jira, then re-evaluate.`);
  } else {
    const average = Math.round(scoreSum / totalIssues);
    if (counts.blockedSecrets > 0) {
      verdict = 'NO_GO_SECRETS';
      readinessScore = Math.min(average, 40);
      const keys = sortedItems.filter((i) => i.verdict === 'BLOCKED_SECRETS').map((i) => i.issueKey);
      blockingReasons.push(
        `${counts.blockedSecrets} work item${counts.blockedSecrets === 1 ? '' : 's'} blocked by ${counts.blockingSecrets} unrotated secret${counts.blockingSecrets === 1 ? '' : 's'} (${formatKeyList(keys)})`,
      );
      nextSteps.push(`Rotate exposed credentials on ${formatKeyList(keys)} and mark them rotated in ShipGate before shipping.`);
    } else if (counts.blockedDependency > 0) {
      verdict = 'NO_GO_DEPENDENCY';
      readinessScore = Math.min(average, 60);
      const keys = sortedItems.filter((i) => i.verdict === 'BLOCKED_DEPENDENCY').map((i) => i.issueKey);
      blockingReasons.push(`${counts.blockedDependency} work item${counts.blockedDependency === 1 ? '' : 's'} waiting on unresolved blockers (${formatKeyList(keys)})`);
      nextSteps.push(`Resolve or unlink blocking dependencies on ${formatKeyList(keys)}.`);
    } else if (counts.needsSignoff > 0) {
      verdict = 'NEEDS_SIGNOFF';
      readinessScore = Math.min(average, 90);
      const keys = sortedItems.filter((i) => i.verdict === 'NEEDS_SIGNOFF').map((i) => i.issueKey);
      blockingReasons.push(`${counts.needsSignoff} of ${totalIssues} work items still need human release gate sign-off (${formatKeyList(keys)})`);
      nextSteps.push(`Have a project admin approve release gates for ${formatKeyList(keys)} in Jira.`);
    } else if (input.truncated) {
      verdict = 'NEEDS_SIGNOFF';
      readinessScore = Math.min(average, 90);
      blockingReasons.push(
        `Release exceeds the single-pass evaluation limit (${totalIssues} work items checked); remaining items were not verified automatically`,
      );
      nextSteps.push('Review the remaining work items in Jira JQL before shipping this Fix Version.');
    } else {
      verdict = 'GO';
      readinessScore = average;
      nextSteps.push(`All ${totalIssues} work items in ${input.versionName} are Ship ready with zero open blocking secrets and active human sign-off.`);
    }

    if (counts.driftedGates > 0) {
      blockingReasons.push(`${counts.driftedGates} previously approved gate${counts.driftedGates === 1 ? '' : 's'} invalidated by context drift`);
    }
    if (input.truncated && (counts.blockedSecrets > 0 || counts.blockedDependency > 0 || counts.needsSignoff > 0)) {
      nextSteps.push('Release contains more work items than the single-pass evaluation limit; review remaining items via Jira JQL.');
    }
  }

  return {
    projectKey: input.projectKey,
    versionName: input.versionName,
    ...(input.versionId ? { versionId: input.versionId } : {}),
    released: Boolean(input.released),
    ...(input.releaseDate ? { releaseDate: input.releaseDate } : {}),
    verdict,
    readinessScore,
    totalIssues,
    truncated: Boolean(input.truncated),
    counts,
    items: sortedItems,
    blockingReasons,
    nextSteps,
    evaluatedAt: input.evaluatedAt,
  };
}

export type ReleaseDecisionOutcome = 'APPROVED_GO' | 'CONDITIONAL_GO';

export interface ReleaseDecisionItemSnapshot {
  issueKey: string;
  verdict: Verdict;
  score: number;
  openSecrets: number;
}

export interface ReleaseDecisionRecord {
  v: 1;
  decisionId: string;
  decisionNumber: number;
  projectKey: string;
  versionName: string;
  outcome: ReleaseDecisionOutcome;
  verdict: ReleaseTrainVerdict;
  readinessScore: number;
  totalIssues: number;
  shipReadyIssues: number;
  openSecrets: number;
  blockingSecrets: number;
  driftedGates: number;
  truncated: boolean;
  itemSnapshots: ReleaseDecisionItemSnapshot[];
  rationale: string;
  acknowledgedRisks: string;
  signedBy: string;
  signedAt: number;
  auditHeadHash: string | null;
  signature: string;
  /** Set when a closed signer's account ID was erased by personal data reporting. */
  erasedAt?: number;
}

const RELEASE_DECISION_DOMAIN = 'shipgate.release-decision.v1.';

function decisionSigningPayload(record: Omit<ReleaseDecisionRecord, 'signature' | 'erasedAt'>): string {
  return RELEASE_DECISION_DOMAIN + canonicalJson(record);
}

/** Cryptographically signs an immutable numbered Release-Train Go / Conditional-Go decision snapshot with HMAC-SHA256. */
export function signReleaseDecision(
  input: Omit<ReleaseDecisionRecord, 'v' | 'signature' | 'erasedAt'>,
  key: string,
): ReleaseDecisionRecord {
  const base: Omit<ReleaseDecisionRecord, 'signature' | 'erasedAt'> = {
    v: 1,
    decisionId: input.decisionId,
    decisionNumber: input.decisionNumber,
    projectKey: input.projectKey,
    versionName: input.versionName,
    outcome: input.outcome,
    verdict: input.verdict,
    readinessScore: input.readinessScore,
    totalIssues: input.totalIssues,
    shipReadyIssues: input.shipReadyIssues,
    openSecrets: input.openSecrets,
    blockingSecrets: input.blockingSecrets,
    driftedGates: input.driftedGates,
    truncated: input.truncated,
    itemSnapshots: [...input.itemSnapshots].sort((a, b) => a.issueKey.localeCompare(b.issueKey)),
    rationale: redactText(input.rationale, { includeCompliancePii: true }).trim().slice(0, 500) || 'Approved via ShipGate Release Train Gate',
    acknowledgedRisks: redactText(input.acknowledgedRisks, { includeCompliancePii: true }).trim().slice(0, 500),
    signedBy: input.signedBy,
    signedAt: input.signedAt,
    auditHeadHash: input.auditHeadHash,
  };
  return {
    ...base,
    signature: hmacSha256Base64Url(key, decisionSigningPayload(base)),
  };
}

/** Constant-time HMAC verification of a stored Release-Train Decision Record. */
export function verifyReleaseDecision(record: ReleaseDecisionRecord, key: string): boolean {
  if (record.erasedAt !== undefined) return false;
  const { signature, erasedAt: _erased, ...base } = record;
  try {
    return constantTimeEqual(hmacSha256Base64Url(key, decisionSigningPayload(base)), signature);
  } catch {
    return false;
  }
}

export function buildReleaseTrainAttestation(input: {
  report: ReleaseTrainReport;
  auditChain: ChainCheck;
  auditHeadHash: string | null;
  latestDecision?: ReleaseDecisionRecord | null;
}): ReleaseAttestation {
  const { report } = input;
  const generatedAt = new Date(report.evaluatedAt).toISOString();
  const complianceControls = buildComplianceControls({
    secretClean: report.counts.blockingSecrets === 0,
    humanApproved: report.verdict === 'GO' || Boolean(input.latestDecision),
    auditVerified: input.auditChain.ok,
    dualApprovalUsed: false,
  });
  const payload = {
    schema: 'keyrook-shipgate/release-train/v1',
    generatedAt,
    projectKey: report.projectKey,
    versionName: report.versionName,
    released: report.released,
    releaseDate: report.releaseDate ?? null,
    verdict: report.verdict,
    readinessScore: report.readinessScore,
    totalIssues: report.totalIssues,
    truncated: report.truncated,
    counts: report.counts,
    blockingReasons: report.blockingReasons,
    complianceControls,
    latestDecision: input.latestDecision
      ? {
          decisionNumber: input.latestDecision.decisionNumber,
          decisionId: input.latestDecision.decisionId,
          outcome: input.latestDecision.outcome,
          signedAt: new Date(input.latestDecision.signedAt).toISOString(),
          rationale: input.latestDecision.rationale,
          acknowledgedRisks: input.latestDecision.acknowledgedRisks || null,
          signaturePrefix: input.latestDecision.signature.slice(0, 16),
        }
      : null,
    items: report.items.map((item) => ({
      issueKey: item.issueKey,
      status: item.status,
      verdict: item.verdict,
      score: item.score,
      openSecrets: item.openSecrets,
      activeGates: item.activeGates,
      driftedGates: item.driftedGates,
    })),
    auditChain: {
      verified: input.auditChain.ok,
      eventsChecked: input.auditChain.ok ? input.auditChain.length : 0,
      headHash: input.auditHeadHash,
    },
  };

  const safeVersion = report.versionName.replace(/[\r\n|`]+/g, ' ').trim();
  const lines: string[] = [
    `### Keyrook ShipGate Release Train Readiness: ${report.projectKey} @ ${safeVersion}`,
    '',
    `- **Release Verdict:** \`${report.verdict}\` (**${report.readinessScore} / 100** average Ship Confidence)`,
    `- **Work Items:** ${report.counts.shipReady}/${report.totalIssues} Ship ready · ${report.counts.needsSignoff} needs sign-off · ${report.counts.blockedSecrets} blocked by secrets · ${report.counts.blockedDependency} blocked by dependencies`,
    `- **Secret Hygiene:** ${report.counts.openSecrets} open (${report.counts.blockingSecrets} blocking) · **Gates:** ${report.counts.activeGates} active, ${report.counts.driftedGates} drifted, ${report.counts.pendingGates} pending`,
    ...(input.latestDecision
      ? [
          `- **Signed Decision Record:** \`#${input.latestDecision.decisionNumber}\` (\`${input.latestDecision.outcome}\`, signed \`${new Date(input.latestDecision.signedAt).toISOString()}\`, HMAC \`${input.latestDecision.signature.slice(0, 16)}\`)`,
        ]
      : []),
    `- **Audit Chain:** ${input.auditChain.ok ? `Verified (${input.auditChain.length} SHA-256 linked events${input.auditHeadHash ? `, head \`${input.auditHeadHash.slice(0, 16)}\`` : ''})` : 'Integrity check failed'}`,
    `- **Compliance Mapping:** ${complianceControls.map((c) => `\`${c.control}\` (${c.status})`).join(' · ')}`,
    `- **Generated:** \`${generatedAt}\``,
  ];

  if (report.items.length > 0) {
    lines.push('', '| Work Item | Verdict | Score | Open Secrets | Active Gates |', '|---|---|---:|---:|---:|');
    for (const item of report.items) {
      lines.push(`| ${item.issueKey} | \`${item.verdict}\` | ${item.score}/100 | ${item.openSecrets} | ${item.activeGates} |`);
    }
  }

  return {
    generatedAt,
    markdown: lines.join('\n'),
    json: JSON.stringify(payload, null, 2),
  };
}
