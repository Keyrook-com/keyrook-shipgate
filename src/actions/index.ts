/**
 * Rovo actions. The same functions are exposed to Rovo agents (rovo:agent)
 * and to external coding agents over Atlassian MCP (rovo:mcp).
 *
 * Handler signature is (payload, context): `payload` holds the LLM-extracted
 * inputs plus `payload.context` (cloudId, jira/confluence location);
 * `context.principal.accountId` is the authenticated user. Authorization
 * always uses the latter; inputs are untrusted.
 */
import { isLicenseBlocked, LICENSE_INACTIVE_MESSAGE } from '../core/license';
import { evaluationForAgents, toErrorResult } from '../services/responses';
import * as shipgate from '../services/shipgate';

type ActionPayload = Record<string, unknown> & {
  context?: { cloudId?: string; jira?: { issueKey?: string }; confluence?: { contentId?: string } };
};

function caller(payload: ActionPayload, context: unknown): shipgate.Caller {
  return shipgate.callerFrom(context, 'user', 'rovo', payload?.context);
}

/** Falls back to the work item the user is looking at when the agent omits issueKey. */
function issueKeyFrom(payload: ActionPayload): unknown {
  const raw = payload?.issueKey;
  if (typeof raw === 'string' && raw.trim()) return raw.trim().toUpperCase();
  return payload?.context?.jira?.issueKey;
}

/** An integer the agent supplied, or undefined so the project's policy default applies. */
const optionalInt = (value: unknown): number | undefined => {
  const n = typeof value === 'string' ? Number.parseInt(value, 10) : typeof value === 'number' ? value : Number.NaN;
  return Number.isFinite(n) ? Math.trunc(n) : undefined;
};

async function run<T>(context: unknown, work: () => Promise<T>): Promise<T | ReturnType<typeof toErrorResult>> {
  try {
    if (isLicenseBlocked(context)) {
      throw new shipgate.ShipGateError('LICENSE_INACTIVE', LICENSE_INACTIVE_MESSAGE);
    }
    return await work();
  } catch (error) {
    return toErrorResult(error);
  }
}

export const evaluateReleaseReadiness = (payload: ActionPayload, context: unknown) =>
  run(context, async () => evaluationForAgents(await shipgate.evaluate(issueKeyFrom(payload), caller(payload, context))));

export const scanIssueAndDocs = (payload: ActionPayload, context: unknown) =>
  run(context, async () => {
    const who = caller(payload, context);
    const pageId = typeof payload?.pageId === 'string' && payload.pageId ? payload.pageId : payload?.context?.confluence?.contentId;
    if (!issueKeyFrom(payload) && pageId) {
      const scan = await shipgate.scanPage(String(pageId), who);
      const open = scan.record.findings.filter((f) => f.status === 'OPEN');
      return {
        ok: true,
        pageId: scan.record.pageId,
        title: scan.record.title,
        newFindings: scan.newFindings.length,
        openFindings: open.map((f) => ({
          rule: f.ruleName,
          severity: f.severity,
          maskedPreview: f.maskedPreview,
          howToFix: shipgate.withCurrentRemediation(f).remediation,
        })),
      };
    }
    const evaluation = await shipgate.evaluate(issueKeyFrom(payload), who);
    const result = evaluationForAgents(evaluation);
    return { ok: true, issueKey: result.issueKey, secrets: result.secrets, linkedDocs: result.linkedDocs, verdict: result.verdict };
  });

export const requestReleaseGate = (payload: ActionPayload, context: unknown) =>
  run(context, async () => {
    const result = await shipgate.requestGate(
      {
        issueKey: issueKeyFrom(payload),
        scope: payload?.scope,
        ttlMinutes: optionalInt(payload?.ttlMinutes),
        maxUses: optionalInt(payload?.maxUses),
      },
      caller(payload, context),
    );
    return {
      ok: true,
      status: 'PENDING_APPROVAL',
      gateId: result.pending.gateId,
      issueKey: result.pending.issueKey,
      scope: result.pending.scope,
      ttlMinutes: result.pending.ttlMinutes,
      maxUses: result.pending.maxUses,
      currentVerdict: result.verdict,
      shipConfidence: result.score,
      humanApprovalRequired: true,
      humanAction: `Open /browse/${result.pending.issueKey} -> ShipGate panel -> Approve release gate (approval is structurally excluded from MCP).`,
      message: 'Request recorded. A project admin must approve it in the ShipGate panel on the work item; nothing is allowed until then.',
    };
  });

const gateInput = (payload: ActionPayload) => ({
  issueKey: issueKeyFrom(payload),
  gateId: payload?.gateId,
  receipt: payload?.receipt,
  scope: payload?.scope,
});

export const verifyReleaseGate = (payload: ActionPayload, context: unknown) =>
  run(context, async () => ({ ok: true, ...(await shipgate.checkGate(gateInput(payload), caller(payload, context), { consume: false })) }));

export const consumeReleaseGate = (payload: ActionPayload, context: unknown) =>
  run(context, async () => ({ ok: true, ...(await shipgate.checkGate(gateInput(payload), caller(payload, context), { consume: true })) }));

export const reviewProjectHygiene = (payload: ActionPayload, context: unknown) =>
  run(context, async () => {
    const fromInput = typeof payload?.projectKey === 'string' ? payload.projectKey.trim().toUpperCase() : '';
    const fromIssue = typeof payload?.context?.jira?.issueKey === 'string' ? payload.context.jira.issueKey.replace(/-\d+$/, '') : '';
    const overview = await shipgate.projectOverview(fromInput || fromIssue, caller(payload, context));
    return {
      ok: true,
      projectKey: overview.summary.projectKey,
      hygieneScore: overview.summary.hygieneScore,
      issuesScanned: overview.summary.issuesScanned,
      issuesWithOpenSecrets: overview.summary.issuesWithOpenFindings,
      openSecrets: overview.summary.openFindings,
      riskiestIssues: overview.summary.riskiestIssues.map((i) => ({ issueKey: i.issueKey, open: i.open })),
      gates: overview.summary.gates,
      activeGates: overview.gates
        .filter((g) => g.lifecycle === 'ACTIVE')
        .map((g) => ({ gateId: g.gateId, issueKey: g.issueKey, scope: g.scope, usesLeft: g.maxUses - g.usesConsumed, expiresAt: new Date(g.expiresAt).toISOString() })),
      pendingRequests: overview.pending.map((p) => ({ gateId: p.gateId, issueKey: p.issueKey, scope: p.scope })),
      recentAudit: overview.audit.slice(0, 10).map((e) => ({ at: new Date(e.at).toISOString(), type: e.type, issueKey: e.issueKey ?? null, gateId: e.gateId ?? null })),
    };
  });

export const revokeReleaseGate = (payload: ActionPayload, context: unknown) =>
  run(context, async () => {
    const result = await shipgate.revokeGate({ ...gateInput(payload), reason: payload?.reason }, caller(payload, context));
    return { ok: true, revoked: true, alreadyRevoked: result.alreadyRevoked, gate: result.gate };
  });

export const sanitizeBeforePost = (payload: ActionPayload, context: unknown) =>
  run(context, async () => {
    const issueKey = typeof payload?.context?.jira?.issueKey === 'string' ? payload.context.jira.issueKey : '';
    const projectKey = issueKey ? issueKey.replace(/-\d+$/, '').toUpperCase() : undefined;
    const res = await shipgate.sanitizeDraft(payload?.text, caller(payload, context), projectKey);
    return {
      ok: true,
      safeToPost: res.findingsCount === 0,
      findingsCount: res.findingsCount,
      totalOccurrences: res.totalOccurrences,
      sanitizedText: res.sanitizedText,
      findings: res.findings.map((f) => ({
        rule: f.ruleName,
        ruleId: f.ruleId,
        severity: f.severity,
        maskedPreview: f.maskedPreview,
        line: f.line,
        occurrences: f.occurrences,
        howToFix: f.remediation,
      })),
      truncated: res.truncated,
      note: 'Processed in memory only; nothing was stored in Forge or written to Jira.',
    };
  });

export const exportReleaseAttestation = (payload: ActionPayload, context: unknown) =>
  run(context, async () => {
    const who = caller(payload, context);
    const issueKey = issueKeyFrom(payload);
    const projectKey = typeof payload?.projectKey === 'string' ? payload.projectKey.trim().toUpperCase() : '';
    if (!issueKey && projectKey) {
      const att = await shipgate.projectAttestation(projectKey, who);
      return { ok: true, scope: 'project' as const, projectKey, ...att };
    }
    const att = await shipgate.issueAttestation(issueKey, who);
    return { ok: true, scope: 'issue' as const, issueKey: String(issueKey ?? ''), ...att };
  });

export const evaluateReleaseVersion = (payload: ActionPayload, context: unknown) =>
  run(context, async () => {
    const fromInput = typeof payload?.projectKey === 'string' ? payload.projectKey.trim().toUpperCase() : '';
    const fromIssue = typeof payload?.context?.jira?.issueKey === 'string' ? payload.context.jira.issueKey.replace(/-\d+$/, '') : '';
    const result = await shipgate.evaluateReleaseVersion(
      { projectKey: fromInput || fromIssue, versionName: payload?.versionName },
      caller(payload, context),
    );
    const { report } = result;
    return {
      ok: true,
      projectKey: report.projectKey,
      versionName: report.versionName,
      verdict: report.verdict,
      readinessScore: report.readinessScore,
      totalIssues: report.totalIssues,
      shipReadyIssues: report.counts.shipReady,
      openSecrets: report.counts.openSecrets,
      blockingSecrets: report.counts.blockingSecrets,
      activeGates: report.counts.activeGates,
      driftedGates: report.counts.driftedGates,
      blockingReasons: report.blockingReasons,
      nextSteps: report.nextSteps,
      humanApprovalRequired: report.verdict !== 'GO',
      humanAction:
        report.verdict === 'GO'
          ? null
          : `Review blocked or unsigned work items in Jira (${report.projectKey} -> ShipGate -> Release trains -> ${report.versionName}).`,
      trustBoundary: {
        untrustedFields: ['versionName', 'items'],
        humanApprovalExcludedFromMcp: true,
      },
      items: report.items.map((i) => ({
        issueKey: i.issueKey,
        verdict: i.verdict,
        score: i.score,
        openSecrets: i.openSecrets,
        activeGates: i.activeGates,
      })),
      attestationMarkdown: result.attestation.markdown,
    };
  });
