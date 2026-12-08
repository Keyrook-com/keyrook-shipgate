/** Project-wide KPIs for the command-center page, computed from stored records. */
import { openFindings, type StoredFinding } from './findings';
import type { GateRecord, GateScope, PendingGate } from './gate-engine';
import type { Severity } from './secret-scanner';

export type GateLifecycle = 'ACTIVE' | 'REVOKED' | 'EXPIRED' | 'EXHAUSTED';

/** Lifecycle without the context-drift check (that needs a live evaluation of the issue). */
export function gateLifecycle(record: GateRecord, now: number): GateLifecycle {
  if (record.revocation) return 'REVOKED';
  if (now >= record.claims.expiresAt) return 'EXPIRED';
  if (record.usesConsumed >= record.claims.maxUses) return 'EXHAUSTED';
  return 'ACTIVE';
}

export interface GateView {
  gateId: string;
  issueKey: string;
  scope: GateScope;
  approverAccountId: string;
  issuedAt: number;
  expiresAt: number;
  usesConsumed: number;
  maxUses: number;
  lifecycle: GateLifecycle;
  revokedBy?: string;
  revokeReason?: string;
  /** True when stored scan state shows a new open secret discovered after this gate was approved. */
  likelyDrifted?: boolean;
}

export function toGateView(record: GateRecord, now: number): GateView {
  return {
    gateId: record.claims.gateId,
    issueKey: record.claims.issueKey,
    scope: record.claims.scope,
    approverAccountId: record.claims.approverAccountId,
    issuedAt: record.claims.issuedAt,
    expiresAt: record.claims.expiresAt,
    usesConsumed: record.usesConsumed,
    maxUses: record.claims.maxUses,
    lifecycle: gateLifecycle(record, now),
    ...(record.revocation ? { revokedBy: record.revocation.by, revokeReason: record.revocation.reason } : {}),
  };
}

export interface ScanSnapshot {
  issueKey: string;
  summary: string;
  findings: readonly StoredFinding[];
}

export interface ProjectSummary {
  projectKey: string;
  issuesScanned: number;
  issuesWithOpenFindings: number;
  openFindings: Record<Severity, number>;
  rotatedFindings: number;
  dismissedFindings: number;
  gates: Record<GateLifecycle, number> & { pending: number };
  riskiestIssues: Array<{ issueKey: string; summary: string; open: Record<Severity, number>; riskPoints: number }>;
  recentFindings: Array<{
    issueKey: string;
    ruleName: string;
    severity: Severity;
    maskedPreview: string;
    status: StoredFinding['status'];
    presentInText: boolean;
    dismissReason?: string;
    firstSeenAt: number;
  }>;
  hygieneScore: number;
}

const RISK_POINTS: Record<Severity, number> = { CRITICAL: 10, HIGH: 5, MEDIUM: 1 };

const emptyCounts = (): Record<Severity, number> => ({ CRITICAL: 0, HIGH: 0, MEDIUM: 0 });

export function summarizeProject(
  projectKey: string,
  scans: readonly ScanSnapshot[],
  gates: readonly GateRecord[],
  pending: readonly PendingGate[],
  now: number,
): ProjectSummary {
  const totals = emptyCounts();
  let rotated = 0;
  let dismissed = 0;
  const perIssue: ProjectSummary['riskiestIssues'] = [];
  const recent: ProjectSummary['recentFindings'] = [];

  for (const scan of scans) {
    const open = emptyCounts();
    for (const finding of scan.findings) {
      if (finding.status === 'ROTATED') rotated += 1;
      if (finding.status === 'DISMISSED') dismissed += 1;
      recent.push({
        issueKey: scan.issueKey,
        ruleName: finding.ruleName,
        severity: finding.severity,
        maskedPreview: finding.maskedPreview,
        status: finding.status,
        presentInText: finding.presentInText,
        ...(finding.dismissReason ? { dismissReason: finding.dismissReason } : {}),
        firstSeenAt: finding.firstSeenAt,
      });
    }
    for (const finding of openFindings(scan.findings)) {
      open[finding.severity] += 1;
      totals[finding.severity] += 1;
    }
    const riskPoints = open.CRITICAL * RISK_POINTS.CRITICAL + open.HIGH * RISK_POINTS.HIGH + open.MEDIUM * RISK_POINTS.MEDIUM;
    if (riskPoints > 0) perIssue.push({ issueKey: scan.issueKey, summary: scan.summary, open, riskPoints });
  }

  const gateCounts: ProjectSummary['gates'] = { ACTIVE: 0, REVOKED: 0, EXPIRED: 0, EXHAUSTED: 0, pending: pending.length };
  for (const gate of gates) gateCounts[gateLifecycle(gate, now)] += 1;

  const issuesWithOpen = perIssue.length;
  // Share of scanned issues that are free of open secrets (100 when nothing scanned yet).
  const hygieneScore = scans.length === 0 ? 100 : Math.round(((scans.length - issuesWithOpen) / scans.length) * 100);

  return {
    projectKey,
    issuesScanned: scans.length,
    issuesWithOpenFindings: issuesWithOpen,
    openFindings: totals,
    rotatedFindings: rotated,
    dismissedFindings: dismissed,
    gates: gateCounts,
    riskiestIssues: perIssue.sort((a, b) => b.riskPoints - a.riskPoints || a.issueKey.localeCompare(b.issueKey)).slice(0, 5),
    recentFindings: recent.sort((a, b) => b.firstSeenAt - a.firstSeenAt).slice(0, 10),
    hygieneScore,
  };
}
