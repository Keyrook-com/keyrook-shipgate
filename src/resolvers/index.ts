/**
 * UI Kit resolvers for the Jira issue panel, Jira project page and Confluence
 * byline item. The work item / project / page always comes from the Forge
 * render context, never from the frontend payload.
 */
import Resolver from '@forge/resolver';
import { projectKeyOf as projectOfIssue } from '../core/ari';
import { isIssueKey } from '../core/gate-engine';
import { isLicenseBlocked, LICENSE_INACTIVE_MESSAGE } from '../core/license';
import { toErrorResult } from '../services/responses';
import * as shipgate from '../services/shipgate';

type Ctx = {
  accountId?: string;
  cloudId?: string;
  extension?: {
    issue?: { key?: string };
    project?: { key?: string };
    content?: { id?: string | number };
  };
};

const resolver = new Resolver();

function caller(context: Ctx): shipgate.Caller {
  return shipgate.callerFrom(context, 'user', 'ui');
}

const issueKeyOf = (context: Ctx) => context.extension?.issue?.key;
const projectKeyOf = (context: Ctx) => context.extension?.project?.key ?? '';
const pageIdOf = (context: Ctx) => {
  const id = context.extension?.content?.id;
  return id === undefined ? '' : String(id);
};

/**
 * The work item an action applies to: the one in view on the issue panel, or, on
 * the project page, one named in the payload that must belong to the project in view.
 */
function issueKeyInView(payload: Record<string, unknown>, context: Ctx): string {
  const inView = issueKeyOf(context);
  if (inView) return inView;
  const named = payload.issueKey;
  if (isIssueKey(named) && projectOfIssue(named) === projectKeyOf(context)) return named;
  throw new shipgate.ShipGateError('INVALID_INPUT', 'The work item must belong to the project in view');
}

function define(name: string, handler: (payload: Record<string, unknown>, context: Ctx) => Promise<unknown>) {
  resolver.define(name, async ({ payload, context }) => {
    try {
      if (isLicenseBlocked(context)) {
        throw new shipgate.ShipGateError('LICENSE_INACTIVE', LICENSE_INACTIVE_MESSAGE);
      }
      return { ok: true, data: await handler((payload ?? {}) as Record<string, unknown>, context as Ctx) };
    } catch (error) {
      return toErrorResult(error);
    }
  });
}

// Jira issue panel, right sidebar issue context & project-page quick inspect
define('getIssueState', (payload, context) => shipgate.issuePanelState(issueKeyInView(payload, context), caller(context)));
define('getIssueContext', (_payload, context) => shipgate.issueContextSummary(issueKeyOf(context), caller(context)));
define('requestGate', (payload, context) =>
  shipgate.requestGate(
    { issueKey: issueKeyInView(payload, context), scope: payload.scope, ttlMinutes: payload.ttlMinutes, maxUses: payload.maxUses },
    caller(context),
  ),
);
define('approveGate', (payload, context) => shipgate.approveGate({ ...payload, issueKey: issueKeyInView(payload, context) }, caller(context)));
define('revokeGate', (payload, context) =>
  shipgate.revokeGate({ issueKey: issueKeyOf(context), gateId: payload.gateId, reason: payload.reason }, caller(context)),
);
define('markRotated', (payload, context) =>
  shipgate.markFindingRotated({ issueKey: issueKeyOf(context), findingId: payload.findingId, locationRef: payload.locationRef }, caller(context)),
);
define('markAllRotated', (_payload, context) =>
  shipgate.markAllFindingsRotated({ issueKey: issueKeyOf(context) }, caller(context)),
);
define('markRotatedEverywhere', (payload, context) =>
  shipgate.markFindingRotatedEverywhere(
    { issueKey: issueKeyOf(context), findingId: payload.findingId, locationRef: payload.locationRef },
    caller(context),
  ),
);
define('dismissFinding', (payload, context) =>
  shipgate.dismissFinding(
    { issueKey: issueKeyOf(context), findingId: payload.findingId, locationRef: payload.locationRef, reason: payload.reason },
    caller(context),
  ),
);
define('postSanitizedComment', (payload, context) =>
  shipgate.postSanitizedComment({ issueKey: issueKeyOf(context), text: payload.text }, caller(context)),
);
define('redactInJira', (payload, context) =>
  shipgate.redactSecretInJira({ issueKey: issueKeyOf(context), findingId: payload.findingId }, caller(context)),
);
define('verifyReceipt', (payload, context) =>
  shipgate.inspectGate({ issueKey: issueKeyOf(context), gateId: payload.gateId, receipt: payload.receipt }, caller(context)),
);
define('getIssueAttestation', (_payload, context) => shipgate.issueAttestation(issueKeyOf(context), caller(context)));

// Jira issue panel and project page
define('denyGate', (payload, context) =>
  shipgate.denyGateRequest(
    { issueKey: issueKeyInView(payload, context), pendingGateId: payload.pendingGateId, reason: payload.reason },
    caller(context),
  ),
);

// Jira project page
define('getProjectOverview', (_payload, context) => shipgate.projectOverview(projectKeyOf(context), caller(context)));
define('getProjectAttestation', (_payload, context) => shipgate.projectAttestation(projectKeyOf(context), caller(context)));
define('scanProject', (payload, context) =>
  shipgate.scanProject(projectKeyOf(context), caller(context), Date.now(), {
    ...(typeof payload.mode === 'string' ? { mode: payload.mode as 'recent' | 'backfill-90d' | 'custom-jql' } : {}),
    ...(typeof payload.customJql === 'string' ? { customJql: payload.customJql } : {}),
  }),
);
define('seedDemo', (_payload, context) => shipgate.seedDemoIssue(projectKeyOf(context), caller(context)));
define('saveProjectPolicy', (payload, context) => shipgate.saveProjectPolicy(projectKeyOf(context), payload.policy, caller(context)));
define('testPolicyDraft', (payload, context) => shipgate.simulatePolicyDraft(payload, caller(context)));
define('listProjectReleases', (_payload, context) => shipgate.listProjectReleases(projectKeyOf(context), caller(context)));
define('evaluateReleaseVersion', (payload, context) =>
  shipgate.evaluateReleaseVersion({ projectKey: projectKeyOf(context), versionName: payload.versionName }, caller(context)),
);
define('signReleaseDecision', (payload, context) =>
  shipgate.signReleaseDecisionRecord(
    {
      projectKey: projectKeyOf(context),
      versionName: payload.versionName,
      rationale: payload.rationale,
      acknowledgedRisks: payload.acknowledgedRisks,
    },
    caller(context),
  ),
);
define('sanitizeDraft', (payload, context) => {
  const issueKey = issueKeyOf(context);
  const projectKey = projectKeyOf(context) || (issueKey ? projectOfIssue(issueKey) : undefined);
  return shipgate.sanitizeDraft(payload.text, caller(context), projectKey);
});
define('getSanitizeSample', (_payload, context) => shipgate.sampleSanitizeDraft(caller(context)));

// Jira dashboard gadget
define('listProjects', (_payload, context) => shipgate.listAccessibleProjects(caller(context)));
define('getGadgetOverview', (payload, context) => shipgate.dashboardGadgetSummary(payload.projectKey, caller(context)));

// Confluence byline & native macro
define('getMacroState', (payload, context) => shipgate.confluenceMacroState(payload.issueKey, caller(context)));
define('getPageState', async (_payload, context) => {
  const scan = await shipgate.scanPage(pageIdOf(context), caller(context));
  return {
    pageId: scan.record.pageId,
    title: scan.record.title,
    scannedAt: scan.record.scannedAt,
    findings: scan.record.findings.map(shipgate.withCurrentRemediation),
  };
});
define('markPageRotated', (payload, context) =>
  shipgate.markFindingRotated({ pageId: pageIdOf(context), findingId: payload.findingId }, caller(context)),
);
define('dismissPageFinding', (payload, context) =>
  shipgate.dismissFinding({ pageId: pageIdOf(context), findingId: payload.findingId, reason: payload.reason }, caller(context)),
);

export const handler = resolver.getDefinitions();
