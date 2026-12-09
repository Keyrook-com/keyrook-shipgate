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
  coApproverAccountId?: string;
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
    ...(record.claims.coApproverAccountId ? { coApproverAccountId: record.claims.coApproverAccountId } : {}),
    issuedAt: record.claims.issuedAt,
    expiresAt: record.claims.expiresAt,
    usesConsumed: record.usesConsumed,
    maxUses: record.claims.maxUses,
    lifecycle: gateLifecycle(record, now),
    ...(record.revocation ? { revokedBy: record.revocation.by, revokeReason: record.revocation.reason } : {}),
  };
}

export interface ProjectTrendPoint {
  /** UTC calendar date `YYYY-MM-DD`. */
  date: string;
  hygieneScore: number;
  openSecrets: number;
  issuesScanned: number;
  activeGates: number;
}

/** Upserts today's UTC snapshot into a rolling 30-day project hygiene trajectory. */
export function upsertProjectTrend(
  existing: readonly ProjectTrendPoint[] | undefined,
  summary: Pick<ProjectSummary, 'hygieneScore' | 'openFindings' | 'issuesScanned' | 'gates'>,
  now: number,
  maxDays = 30,
): ProjectTrendPoint[] {
  const date = new Date(now).toISOString().slice(0, 10);
  const openSecrets = summary.openFindings.CRITICAL + summary.openFindings.HIGH + summary.openFindings.MEDIUM;
  const point: ProjectTrendPoint = {
    date,
    hygieneScore: summary.hygieneScore,
    openSecrets,
    issuesScanned: summary.issuesScanned,
    activeGates: summary.gates.ACTIVE,
  };
  const byDate = new Map<string, ProjectTrendPoint>();
  for (const p of existing ?? []) {
    if (p && typeof p.date === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(p.date)) byDate.set(p.date, p);
  }
  byDate.set(date, point);
  return [...byDate.values()].sort((a, b) => a.date.localeCompare(b.date)).slice(-maxDays);
}

export interface ScanSnapshot {
  issueKey: string;
  summary: string;
  findings: readonly StoredFinding[];
}

export const SLA_HOURS: Readonly<Record<Severity, number>> = Object.freeze({
  CRITICAL: 1,
  HIGH: 24,
  MEDIUM: 72,
});

const HOUR_MS = 60 * 60 * 1000;

/** True when an open finding has exceeded the rotation SLA for its severity. */
export function isOverdueFinding(
  finding: Pick<StoredFinding, 'status' | 'severity' | 'firstSeenAt'>,
  now: number,
): boolean {
  if (finding.status !== 'OPEN') return false;
  return now - finding.firstSeenAt > SLA_HOURS[finding.severity] * HOUR_MS;
}

/** Human-readable compact duration for MTTR and secret exposure age (e.g. "14m", "2h 15m", "3d 4h"). */
export function formatDurationCompact(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms) || ms < 0) return 'n/a';
  const totalMinutes = Math.round(ms / 60_000);
  if (totalMinutes < 1) return '< 1m';
  if (totalMinutes < 60) return `${totalMinutes}m`;
  const totalHours = Math.floor(totalMinutes / 60);
  const remMin = totalMinutes % 60;
  if (totalHours < 24) return remMin > 0 ? `${totalHours}h ${remMin}m` : `${totalHours}h`;
  const days = Math.floor(totalHours / 24);
  const remHours = totalHours % 24;
  return remHours > 0 ? `${days}d ${remHours}h` : `${days}d`;
}

export interface RemediationSlaSummary {
  /** Mean Time to Rotate (ms) across findings rotated in this project; null when none rotated yet. */
  meanTimeToRotateMs: number | null;
  rotatedSampleCount: number;
  /** Open findings past their severity SLA (>1h Critical, >24h High, >72h Medium). */
  overdueOpen: number;
  overdueBySeverity: Record<Severity, number>;
  /** Age (ms) of the oldest currently open finding; null when none open. */
  oldestOpenMs: number | null;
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
  sla: RemediationSlaSummary;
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
  const overdueBySeverity = emptyCounts();
  let rotated = 0;
  let dismissed = 0;
  let rotationSumMs = 0;
  let rotationSamples = 0;
  let oldestOpenMs: number | null = null;
  const perIssue: ProjectSummary['riskiestIssues'] = [];
  const recent: ProjectSummary['recentFindings'] = [];

  for (const scan of scans) {
    const open = emptyCounts();
    for (const finding of scan.findings) {
      if (finding.status === 'ROTATED') {
        rotated += 1;
        if (typeof finding.rotatedAt === 'number' && finding.rotatedAt >= finding.firstSeenAt) {
          rotationSumMs += finding.rotatedAt - finding.firstSeenAt;
          rotationSamples += 1;
        }
      }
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
      const ageMs = Math.max(0, now - finding.firstSeenAt);
      if (oldestOpenMs === null || ageMs > oldestOpenMs) oldestOpenMs = ageMs;
      if (isOverdueFinding(finding, now)) overdueBySeverity[finding.severity] += 1;
    }
    const riskPoints = open.CRITICAL * RISK_POINTS.CRITICAL + open.HIGH * RISK_POINTS.HIGH + open.MEDIUM * RISK_POINTS.MEDIUM;
    if (riskPoints > 0) perIssue.push({ issueKey: scan.issueKey, summary: scan.summary, open, riskPoints });
  }

  const overdueOpen = overdueBySeverity.CRITICAL + overdueBySeverity.HIGH + overdueBySeverity.MEDIUM;
  const meanTimeToRotateMs = rotationSamples > 0 ? Math.round(rotationSumMs / rotationSamples) : null;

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
    sla: {
      meanTimeToRotateMs,
      rotatedSampleCount: rotationSamples,
      overdueOpen,
      overdueBySeverity,
      oldestOpenMs,
    },
  };
}
