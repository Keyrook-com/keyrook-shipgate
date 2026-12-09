/**
 * Portable, zero-secret Release Attestation builder for PR descriptions,
 * Confluence release notes, and SOC2 / ISO 27001 compliance trails.
 */
import type { AuditEvent, ChainCheck } from './audit';
import type { ShipAssessment } from './context-engine';
import type { StoredFinding } from './findings';
import { formatDurationCompact, type GateView, type ProjectSummary } from './project-summary';
import type { ProjectPolicy } from './policy';

export interface ComplianceControlEvidence {
  framework: 'SOC 2' | 'ISO 27001';
  control: string;
  title: string;
  status: 'SATISFIED' | 'ACTION_REQUIRED';
  evidence: string;
}

/** Maps live ShipGate posture onto SOC 2 (CC6.1, CC6.7, CC8.1) and ISO 27001 (A.8.24, A.8.32) audit controls. */
export function buildComplianceControls(input: {
  secretClean: boolean;
  humanApproved: boolean;
  auditVerified: boolean;
  dualApprovalUsed?: boolean;
}): ComplianceControlEvidence[] {
  return [
    {
      framework: 'SOC 2',
      control: 'SOC 2 CC6.1',
      title: 'Logical access & secret exposure hygiene',
      status: input.secretClean ? 'SATISFIED' : 'ACTION_REQUIRED',
      evidence: input.secretClean
        ? 'Zero unrotated blocking credentials detected; zero raw secrets persisted at rest.'
        : 'Open exposed credential(s) require rotation before release.',
    },
    {
      framework: 'SOC 2',
      control: 'SOC 2 CC6.7',
      title: 'Data residency & transmission protection',
      status: 'SATISFIED',
      evidence: 'Runs on Atlassian Forge with zero external egress and keyed HMAC-SHA256 fingerprints.',
    },
    {
      framework: 'SOC 2',
      control: 'SOC 2 CC8.1',
      title: 'Authorized change management & segregation of duties',
      status: input.humanApproved && input.auditVerified ? 'SATISFIED' : 'ACTION_REQUIRED',
      evidence: input.humanApproved
        ? input.dualApprovalUsed
          ? 'Dual project-admin HMAC-SHA256 release gate active with verified SHA-256 audit chain.'
          : 'Human project-admin HMAC-SHA256 release gate active; AI/MCP approval structurally excluded.'
        : 'Requires active human project-admin sign-off before production change.',
    },
    {
      framework: 'ISO 27001',
      control: 'ISO 27001 A.8.24',
      title: 'Cryptographic integrity & key management',
      status: input.auditVerified ? 'SATISFIED' : 'ACTION_REQUIRED',
      evidence: input.auditVerified
        ? 'Per-installation Forge secret master key derives HMAC-SHA256 signing keys; SHA-256 audit chain verified.'
        : 'Audit chain verification failed and requires investigation.',
    },
    {
      framework: 'ISO 27001',
      control: 'ISO 27001 A.8.32',
      title: 'Change management verification & rollback evidence',
      status: input.secretClean && input.humanApproved ? 'SATISFIED' : 'ACTION_REQUIRED',
      evidence:
        input.secretClean && input.humanApproved
          ? 'Context-bound release readiness verified with drift detection and kill-switch revocation.'
          : 'Release readiness blockers or missing sign-off prevent compliant change closure.',
    },
  ];
}

export interface ReleaseAttestation {
  generatedAt: string;
  markdown: string;
  json: string;
  /** Optional RFC-4180 CSV export of the verified SHA-256 audit chain (project compliance reports). */
  csv?: string;
}

export type AttestationGate = GateView & {
  check?: { valid: boolean; verdict?: string };
};

export interface IssueAttestationInput {
  issueKey: string;
  projectKey: string;
  summary: string;
  assessment: ShipAssessment;
  findings: readonly StoredFinding[];
  gates: readonly AttestationGate[];
  policy: ProjectPolicy;
  auditChain: ChainCheck;
  auditHeadHash: string | null;
  generatedAt: number;
}

export interface ProjectAttestationInput {
  summary: ProjectSummary;
  policy: ProjectPolicy;
  gates: readonly GateView[];
  audit: readonly AuditEvent[];
  auditChain: ChainCheck;
  generatedAt: number;
}

const iso = (ms: number) => new Date(ms).toISOString();

/** Escapes Markdown table pipes/backticks and prevents Rovo from auto-linking `scheme://` inside code spans. */
function safeMdCode(value: string): string {
  return value.replace(/\|/g, '\\|').replace(/`/g, "'").replace(/:\/\//g, ':\u200B//');
}

/** Escapes a CSV cell per RFC 4180 and neutralizes spreadsheet formula prefixes. */
function csvCell(value: string | number | null | undefined): string {
  let str = value === null || value === undefined ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(str)) str = `'${str}`;
  return /[",\r\n]/.test(str) ? `"${str.replace(/"/g, '""')}"` : str;
}

function buildAuditCsv(events: readonly AuditEvent[]): string {
  const header = 'seq,timestamp,type,actor,issueKey,gateId,prevHash,hash,detail';
  const rows = [...events]
    .sort((a, b) => a.seq - b.seq)
    .map((e) =>
      [
        e.seq,
        iso(e.at),
        e.type,
        e.actor,
        e.issueKey ?? '',
        e.gateId ?? '',
        e.prevHash,
        e.hash,
        JSON.stringify(e.detail),
      ]
        .map(csvCell)
        .join(','),
    );
  return [header, ...rows].join('\n');
}

export function buildIssueAttestation(input: IssueAttestationInput): ReleaseAttestation {
  const generatedAt = iso(input.generatedAt);
  const openCount = input.findings.filter((f) => f.status === 'OPEN').length;
  const rotatedCount = input.findings.filter((f) => f.status === 'ROTATED').length;
  const dismissedCount = input.findings.filter((f) => f.status === 'DISMISSED').length;
  const activeGate = input.gates.find((g) => g.lifecycle === 'ACTIVE' && g.check?.valid !== false) ?? null;
  const driftedGates = input.gates.filter((g) => g.lifecycle === 'ACTIVE' && g.check?.valid === false).length;
  const complianceControls = buildComplianceControls({
    secretClean: input.assessment.verdict !== 'BLOCKED_SECRETS',
    humanApproved: Boolean(activeGate),
    auditVerified: input.auditChain.ok,
    dualApprovalUsed: Boolean(activeGate?.coApproverAccountId),
  });

  const payload = {
    schema: 'keyrook-shipgate/attestation/v1',
    generatedAt,
    workItem: {
      key: input.issueKey,
      projectKey: input.projectKey,
      summary: input.summary,
    },
    readiness: {
      score: input.assessment.score,
      verdict: input.assessment.verdict,
      contextHash: input.assessment.contextHash,
      twgStatus: input.assessment.twgStatus,
      reasons: input.assessment.reasons,
    },
    complianceControls,
    policy: input.policy,
    secrets: {
      open: openCount,
      rotated: rotatedCount,
      dismissed: dismissedCount,
      items: input.findings.map((f) => ({
        ruleId: f.ruleId,
        severity: f.severity,
        maskedPreview: f.maskedPreview,
        status: f.status,
        ...(f.rotatedAt ? { rotatedAt: iso(f.rotatedAt) } : {}),
        ...(f.dismissedAt ? { dismissedAt: iso(f.dismissedAt), dismissReason: f.dismissReason ?? '' } : {}),
      })),
    },
    activeGate: activeGate
      ? {
          gateId: activeGate.gateId,
          scope: activeGate.scope,
          lifecycle: activeGate.lifecycle,
          issuedAt: iso(activeGate.issuedAt),
          expiresAt: iso(activeGate.expiresAt),
          usesConsumed: activeGate.usesConsumed,
          maxUses: activeGate.maxUses,
          dualApproved: Boolean(activeGate.coApproverAccountId),
        }
      : null,
    driftedGates,
    auditChain: {
      verified: input.auditChain.ok,
      eventsChecked: input.auditChain.ok ? input.auditChain.length : 0,
      headHash: input.auditHeadHash,
    },
  };

  const lines: string[] = [
    `### Keyrook ShipGate Release Attestation (${input.issueKey})`,
    '',
    `- **Verdict:** \`${input.assessment.verdict}\` (**${input.assessment.score} / 100** Ship Confidence, policy minimum \`${input.policy.minShipScore}\`)`,
    `- **Context Hash:** \`${input.assessment.contextHash.slice(0, 16)}\` (Teamwork Graph: \`${input.assessment.twgStatus}\`)`,
    `- **Secret Hygiene:** ${openCount} open, ${rotatedCount} rotated${dismissedCount > 0 ? `, ${dismissedCount} dismissed` : ''} (zero raw secrets stored)`,
    activeGate
      ? `- **Release Gate:** \`${activeGate.gateId}\` (\`${activeGate.scope}\`${activeGate.coApproverAccountId ? ', 2/2 quorum' : ''}, ${activeGate.usesConsumed}/${activeGate.maxUses} uses, expires \`${iso(activeGate.expiresAt)}\`)`
      : driftedGates > 0
        ? `- **Release Gate:** None valid (${driftedGates} invalidated by context drift)`
        : `- **Release Gate:** None active`,
    `- **Audit Chain:** ${input.auditChain.ok ? `Verified (${input.auditChain.length} SHA-256 linked events${input.auditHeadHash ? `, head \`${input.auditHeadHash.slice(0, 16)}\`` : ''})` : 'Integrity check failed'}`,
    `- **Compliance Mapping:** ${complianceControls.map((c) => `\`${c.control}\` (${c.status})`).join(' · ')}`,
    `- **Generated:** \`${generatedAt}\``,
  ];

  if (input.findings.length > 0) {
    lines.push('', '| Severity | Detector | Masked Value | Status |', '|---|---|---|---|');
    for (const f of input.findings) {
      lines.push(`| ${f.severity} | ${f.ruleName} | \`${safeMdCode(f.maskedPreview)}\` | ${f.status} |`);
    }
  }

  return {
    generatedAt,
    markdown: lines.join('\n'),
    json: JSON.stringify(payload, null, 2),
  };
}

export function buildProjectAttestation(input: ProjectAttestationInput): ReleaseAttestation {
  const generatedAt = iso(input.generatedAt);
  const headHash = input.audit[0]?.hash ?? null;
  const totalOpen = input.summary.openFindings.CRITICAL + input.summary.openFindings.HIGH + input.summary.openFindings.MEDIUM;
  const complianceControls = buildComplianceControls({
    secretClean: input.summary.openFindings.CRITICAL === 0 && input.summary.openFindings.HIGH === 0,
    humanApproved: input.summary.gates.ACTIVE > 0,
    auditVerified: input.auditChain.ok,
  });

  const payload = {
    schema: 'keyrook-shipgate/project-attestation/v1',
    generatedAt,
    projectKey: input.summary.projectKey,
    hygieneScore: input.summary.hygieneScore,
    issuesScanned: input.summary.issuesScanned,
    issuesWithOpenSecrets: input.summary.issuesWithOpenFindings,
    openSecrets: input.summary.openFindings,
    rotatedSecrets: input.summary.rotatedFindings,
    dismissedSecrets: input.summary.dismissedFindings,
    sla: input.summary.sla,
    gates: input.summary.gates,
    policy: input.policy,
    complianceControls,
    auditChain: {
      verified: input.auditChain.ok,
      eventsChecked: input.auditChain.ok ? input.auditChain.length : 0,
      headHash,
    },
  };

  const lines: string[] = [
    `### Keyrook ShipGate Compliance Snapshot (${input.summary.projectKey})`,
    '',
    `- **Hygiene Score:** **${input.summary.hygieneScore}%** (${input.summary.issuesScanned} work items scanned, ${input.summary.issuesWithOpenFindings} with open secrets)`,
    `- **Open Secrets:** ${totalOpen} (${input.summary.openFindings.CRITICAL} critical, ${input.summary.openFindings.HIGH} high, ${input.summary.openFindings.MEDIUM} medium) · **Rotated:** ${input.summary.rotatedFindings}${input.summary.dismissedFindings > 0 ? ` · **Dismissed:** ${input.summary.dismissedFindings}` : ''}`,
    `- **Remediation SLA:** MTTR \`${formatDurationCompact(input.summary.sla.meanTimeToRotateMs)}\`${input.summary.sla.rotatedSampleCount > 0 ? ` (${input.summary.sla.rotatedSampleCount} rotated)` : ''} · **Overdue open:** ${input.summary.sla.overdueOpen} (SLA: 1h Critical, 24h High, 72h Medium)`,
    `- **Release Gates:** ${input.summary.gates.ACTIVE} active, ${input.summary.gates.pending} pending, ${input.summary.gates.REVOKED} revoked, ${input.summary.gates.EXHAUSTED} used`,
    `- **Policy:** min score \`${input.policy.minShipScore}\`, runbook required \`${input.policy.requireRunbook ? 'on' : 'off'}\`, auto-comment alert \`${input.policy.autoCommentOnLeak ? 'on' : 'off'}\`, four-eyes \`${input.policy.requireSeparateApprover ? 'on' : 'off'}\`, dual prod quorum \`${input.policy.requireDualProdApproval ? 'on' : 'off'}\`, scope-drift guard \`${input.policy.invalidateOnScopeChange ? 'on' : 'off'}\`, compliance PII/PCI \`${input.policy.detectCompliancePii ? 'on' : 'off'}\`, block medium \`${input.policy.blockOnMediumSecrets ? 'on' : 'off'}\`, allowlist \`${input.policy.allowlist.length}\`, custom prefixes \`${input.policy.customPrefixes.length}\``,
    `- **Audit Chain:** ${input.auditChain.ok ? `Verified (${input.auditChain.length} SHA-256 linked events${headHash ? `, head \`${headHash.slice(0, 16)}\`` : ''})` : 'Integrity check failed'}`,
    `- **Compliance Mapping:** ${complianceControls.map((c) => `\`${c.control}\` (${c.status})`).join(' · ')}`,
    `- **Generated:** \`${generatedAt}\``,
  ];

  return {
    generatedAt,
    markdown: lines.join('\n'),
    json: JSON.stringify(payload, null, 2),
    csv: buildAuditCsv(input.audit),
  };
}
