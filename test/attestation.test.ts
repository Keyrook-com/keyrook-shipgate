import { describe, expect, it } from 'vitest';
import { buildIssueAttestation, buildProjectAttestation } from '../src/core/attestation';
import { appendAudit, verifyAuditChain } from '../src/core/audit';
import { assessRelease } from '../src/core/context-engine';
import { EMPTY_SIGNALS } from '../src/core/context-parsers';
import { DEFAULT_PROJECT_POLICY, toShipPolicy } from '../src/core/policy';
import type { StoredFinding } from '../src/core/findings';
import type { GateView, ProjectSummary } from '../src/core/project-summary';

const NOW = Date.parse('2026-12-07T12:00:00Z');

describe('release attestation builder', () => {
  it('builds Markdown and JSON for an issue with active gate, findings, and verified audit head', () => {
    const finding: StoredFinding = {
      id: 'f-1',
      ruleId: 'github-pat-classic',
      ruleName: 'GitHub personal access token',
      severity: 'HIGH',
      fingerprint: 'a'.repeat(64),
      fingerprintAlgo: 'hmac-sha256',
      maskedPreview: 'ghp_****9a2b',
      entropy: 4.9,
      remediation: 'Revoke the personal access token in GitHub.',
      location: { kind: 'jira-description', ref: 'description' },
      line: 3,
      occurrences: 1,
      firstSeenAt: NOW - 600_000,
      lastSeenAt: NOW - 600_000,
      presentInText: false,
      status: 'ROTATED',
      rotatedAt: NOW - 120_000,
      rotatedBy: 'acc-lead',
    };

    const assessment = assessRelease(
      {
        issueKey: 'SHIP-42',
        issueStatusCategory: 'indeterminate',
        assigneeAccountId: 'acc-dev',
        openFindings: [],
        signals: {
          ...EMPTY_SIGNALS,
          linkedDocs: [{ pageId: '101', title: 'Runbook', owners: ['acc-lead'], lastUpdated: '2026-12-01T00:00:00Z', source: 'twg+rest' }],
        },
        twgStatus: 'ok',
        hasActiveApproval: true,
        now: NOW,
      },
      toShipPolicy(DEFAULT_PROJECT_POLICY),
    );

    const gate: GateView = {
      gateId: 'gate_abc123',
      issueKey: 'SHIP-42',
      scope: 'prod-release',
      lifecycle: 'ACTIVE',
      issuedAt: NOW - 60_000,
      expiresAt: NOW + 3_540_000,
      usesConsumed: 0,
      maxUses: 1,
      approverAccountId: 'acc-lead',
    };

    const event = appendAudit(null, { at: NOW - 60_000, type: 'GATE_APPROVED', actor: 'acc-lead', issueKey: 'SHIP-42', detail: { scope: 'prod-release' } });
    const chain = verifyAuditChain([event]);

    const att = buildIssueAttestation({
      issueKey: 'SHIP-42',
      projectKey: 'SHIP',
      summary: 'Roll out checkout v2',
      assessment,
      findings: [finding],
      gates: [gate],
      policy: DEFAULT_PROJECT_POLICY,
      auditChain: chain,
      auditHeadHash: event.hash,
      generatedAt: NOW,
    });

    expect(att.generatedAt).toBe('2026-12-07T12:00:00.000Z');
    expect(att.markdown).toContain('### Keyrook ShipGate Release Attestation (SHIP-42)');
    expect(att.markdown).toContain('`SHIP_READY`');
    expect(att.markdown).toContain('`gate_abc123`');
    expect(att.markdown).toContain('`ghp_****9a2b`');
    expect(att.markdown).toContain(event.hash.slice(0, 16));

    const parsed = JSON.parse(att.json);
    expect(parsed.schema).toBe('keyrook-shipgate/attestation/v1');
    expect(parsed.workItem.key).toBe('SHIP-42');
    expect(parsed.readiness.verdict).toBe('SHIP_READY');
    expect(parsed.secrets).toMatchObject({ open: 0, rotated: 1 });
    expect(parsed.activeGate.gateId).toBe('gate_abc123');
    expect(parsed.auditChain).toMatchObject({ verified: true, eventsChecked: 1, headHash: event.hash });
  });

  it('builds a project compliance snapshot including policy flags and audit chain head', () => {
    const summary: ProjectSummary = {
      projectKey: 'SHIP',
      issuesScanned: 10,
      issuesWithOpenFindings: 1,
      hygieneScore: 90,
      openFindings: { CRITICAL: 1, HIGH: 0, MEDIUM: 0 },
      rotatedFindings: 4,
      dismissedFindings: 0,
      gates: { ACTIVE: 2, EXPIRED: 1, EXHAUSTED: 3, REVOKED: 0, pending: 1 },
      riskiestIssues: [],
      recentFindings: [],
      sla: {
        meanTimeToRotateMs: 14 * 60 * 1000,
        rotatedSampleCount: 4,
        overdueOpen: 1,
        overdueBySeverity: { CRITICAL: 1, HIGH: 0, MEDIUM: 0 },
        oldestOpenMs: 2 * 60 * 60 * 1000,
      },
    };
    const event = appendAudit(null, { at: NOW, type: 'POLICY_UPDATED', actor: 'acc-lead', detail: { changes: 'autoCommentOnLeak off → on' } });
    const att = buildProjectAttestation({
      summary,
      policy: { ...DEFAULT_PROJECT_POLICY, autoCommentOnLeak: true },
      gates: [],
      audit: [event],
      auditChain: verifyAuditChain([event]),
      generatedAt: NOW,
    });

    expect(att.markdown).toContain('### Keyrook ShipGate Compliance Snapshot (SHIP)');
    expect(att.markdown).toContain('**90%**');
    expect(att.markdown).toContain('auto-comment alert `on`');
    expect(att.markdown).toContain(event.hash.slice(0, 16));

    const parsed = JSON.parse(att.json);
    expect(parsed.schema).toBe('keyrook-shipgate/project-attestation/v1');
    expect(parsed.hygieneScore).toBe(90);
    expect(parsed.policy.autoCommentOnLeak).toBe(true);
    expect(parsed.auditChain.headHash).toBe(event.hash);
  });
});
