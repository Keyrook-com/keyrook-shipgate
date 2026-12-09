/**
 * ShipGate orchestration: the one place where Forge I/O meets the pure core.
 * UI resolvers, Rovo/MCP actions and product triggers all go through here, so
 * every entry point gets the same scanning, scoring, gating and audit rules.
 */
import { randomBytes, randomUUID } from 'node:crypto';
import { cloudIdFrom, confluencePageAri, jiraIssueAri, projectKeyOf, userAri } from '../core/ari';
import { buildIssueAttestation, buildProjectAttestation, type ReleaseAttestation } from '../core/attestation';
import { verifyAuditChain } from '../core/audit';
import { computeFindingBlastRadius, detectPromptInjectionSignals, type FindingBlastRadius } from '../core/blast-radius';
import { assessRelease, computeContextHash, type OpenFinding, type ScopeBinding, type ShipAssessment, type Verdict } from '../core/context-engine';
import { constantTimeEqual, sha256Hex } from '../core/crypto-utils';
import {
  EMPTY_SIGNALS,
  applyConfluencePageMetadata,
  mapTwgUsers,
  mergeSignals,
  parseIssueAssignee,
  parseIssueStatusCategory,
  parseJiraIssueLinks,
  parseJiraRemoteLinks,
  parseTwgConnection,
  type ContextSignals,
  type LinkedDoc,
  type PullRequestRef,
  type TwgStatus,
} from '../core/context-parsers';
import {
  buildReleaseTrainAttestation,
  parseReleaseMacroTarget,
  signReleaseDecision,
  summarizeReleaseTrain,
  verifyReleaseDecision,
  type ReleaseDecisionRecord,
  type ReleaseTrainItem,
  type ReleaseTrainReport,
} from '../core/release-train';
import { remediationFor } from '../core/detectors';
import { locationRef, markDismissed, markRotated, mergeFindings, openFindings, type StoredFinding } from '../core/findings';
import {
  VERDICT_EXPLANATIONS,
  VERDICT_MESSAGES,
  approveGate as signGate,
  createPendingGate,
  describeContextDrift,
  encodeReceipt,
  decodeReceipt,
  gateCheckSteps,
  isGateScope,
  isIssueKey,
  revokeGate as killGate,
  validateGateRequest,
  verifyGate,
  verifyReceiptSignature,
  type DriftDetails,
  type GateCheck,
  type GateRecord,
  type GateScope,
  type GateVerdict,
  type PendingGate,
} from '../core/gate-engine';
import {
  POLICY_OPTIONS,
  isUnsafeAllowlistEntry,
  isValidCustomPrefix,
  normalizeProjectPolicy,
  policyChanges,
  toShipPolicy,
  validateProjectPolicy,
  type ProjectPolicy,
} from '../core/policy';
import { isAccountId } from '../core/personal-data';
import { summarizeProject, toGateView, upsertProjectTrend, type GateView, type ProjectSummary, type ProjectTrendPoint } from '../core/project-summary';
import { sanitizeDraftText, type SanitizeResult } from '../core/sanitizer';
import { redactText, scanText, type ScanLocation, type SecretFinding } from '../core/secret-scanner';
import { adfToText, extractCustomFieldTexts, redactAdfDocument, redactTextByFingerprint, storageToText } from '../core/text-extract';
import * as atl from './atlassian';
import * as store from './storage';

export const ALERT_LABEL = 'shipgate-secret-alert';
export const DEMO_LABEL = 'shipgate-demo';
export const READINESS_PROPERTY_KEY = 'shipgate-readiness';
const MAX_LINKED_DOCS = 5;
const MAX_REASON_LENGTH = 500;
const PROJECT_KEY = /^[A-Z][A-Z0-9_]{1,19}$/;
export const CONFLUENCE_AUDIT_SCOPE = 'CONFLUENCE';

export interface Caller {
  accountId: string;
  principal: atl.Principal;
  via: 'ui' | 'rovo' | 'trigger';
  cloudId?: string;
}

export type ShipGateErrorCode = 'NOT_FOUND' | 'FORBIDDEN' | 'INVALID_INPUT' | 'BLOCKED' | 'CONFLICT' | 'LICENSE_INACTIVE';

export class ShipGateError extends Error {
  constructor(
    readonly code: ShipGateErrorCode,
    message: string,
  ) {
    super(message);
    this.name = 'ShipGateError';
  }
}

export function callerFrom(context: unknown, principal: atl.Principal, via: Caller['via'], ...extraContexts: unknown[]): Caller {
  const ctx = (context ?? {}) as { accountId?: unknown; principal?: { accountId?: unknown } };
  const accountId = typeof ctx.principal?.accountId === 'string' ? ctx.principal.accountId : typeof ctx.accountId === 'string' ? ctx.accountId : '';
  const cloudId = cloudIdFrom(context, ...extraContexts);
  return { accountId: accountId || (principal === 'app' ? 'app' : ''), principal, via, ...(cloudId ? { cloudId } : {}) };
}

function requireUser(caller: Caller): void {
  if (caller.principal !== 'user' || !caller.accountId) throw new ShipGateError('FORBIDDEN', 'A signed-in Atlassian user is required');
}

function requireIssueKey(issueKey: unknown): string {
  if (!isIssueKey(issueKey)) throw new ShipGateError('INVALID_INPUT', 'issueKey must look like PROJ-123');
  return issueKey;
}

function requireProjectKey(projectKey: unknown): string {
  if (typeof projectKey !== 'string' || !PROJECT_KEY.test(projectKey)) throw new ShipGateError('INVALID_INPUT', 'Invalid project key');
  return projectKey;
}

/** Free text people type (reasons) is redacted (including PII/PCI & optional custom prefixes) and bounded before it is stored or audited. */
function cleanReason(value: unknown, customPrefixes?: readonly string[]): string {
  return (
    redactText(typeof value === 'string' ? value : '', {
      includeCompliancePii: true,
      ...(customPrefixes && customPrefixes.length > 0 ? { customPrefixes } : {}),
    })
      .trim()
      .slice(0, MAX_REASON_LENGTH) || 'No reason given'
  );
}

/** A finding with the current remediation for its detector, even if it was stored before the wording changed. */
export function withCurrentRemediation<T extends Pick<StoredFinding, 'ruleId' | 'remediation'>>(finding: T): T {
  return { ...finding, remediation: remediationFor(finding.ruleId) ?? finding.remediation };
}

/** The project's release policy, or the defaults when an admin never changed it. */
export async function projectPolicy(projectKey: string): Promise<ProjectPolicy> {
  return normalizeProjectPolicy(await store.getProjectPolicy(projectKey));
}

async function guarded<T>(operation: () => Promise<T>, notFound: string): Promise<T> {
  try {
    return await operation();
  } catch (error) {
    if (error instanceof atl.AtlassianError && error.isNotFoundOrForbidden) throw new ShipGateError('NOT_FOUND', notFound);
    throw error;
  }
}

/** Zero-secret Scope-Drift Guard binding (description SHA-256 prefix + sorted Fix Versions) when enabled by project policy. */
function scopeBindingOf(issue: atl.JiraIssue, policy: ProjectPolicy): ScopeBinding | undefined {
  if (!policy.invalidateOnScopeChange) return undefined;
  const normalizedDesc = adfToText(issue.fields.description).replace(/\s+/g, ' ').trim();
  const rawVersions = Array.isArray(issue.fields.fixVersions)
    ? issue.fields.fixVersions
    : Array.isArray(issue.fields.fixversions)
      ? issue.fields.fixversions
      : [];
  const fixVersions = rawVersions
    .map((v) => (typeof v?.name === 'string' ? v.name.trim() : ''))
    .filter(Boolean)
    .sort();
  return {
    descriptionDigest: sha256Hex(normalizedDesc).slice(0, 16),
    fixVersions,
  };
}

// ───────────────────────────── Scanning ─────────────────────────────

export interface IssueScan {
  issue: atl.JiraIssue;
  record: store.IssueScanRecord;
  newFindings: StoredFinding[];
  /** Ephemeral in-memory comment plain text used for prompt-injection checks (never persisted). */
  commentTexts?: string[];
  /** Ephemeral in-memory custom field plain text used for prompt-injection checks (never persisted). */
  customFieldTexts?: string[];
}

export async function scanIssue(issueKeyInput: unknown, caller: Caller, now = Date.now()): Promise<IssueScan> {
  const issueKey = requireIssueKey(issueKeyInput);
  const issue = await guarded(() => atl.getIssue(caller.principal, issueKey), `Work item ${issueKey} was not found or you cannot see it`);
  const projectKey = issue.fields.project?.key ?? projectKeyOf(issueKey);
  const [comments, fingerprintKey, policy] = await Promise.all([
    atl.getIssueComments(caller.principal, issueKey).catch(() => []),
    store.derivedKey('fingerprint'),
    projectPolicy(projectKey),
  ]);

  const scanned: SecretFinding[] = [];
  const refs = new Set<string>();
  const commentTexts: string[] = [];
  const customFieldTexts: string[] = [];
  const scanInto = (text: string, location: ScanLocation) => {
    refs.add(locationRef(location));
    scanned.push(
      ...scanText(text, {
        location,
        fingerprintKey,
        allowlist: policy.allowlist,
        customPrefixes: policy.customPrefixes,
        includeCompliancePii: policy.detectCompliancePii,
      }).findings,
    );
  };
  scanInto(issue.fields.summary ?? '', { kind: 'jira-summary', ref: issueKey });
  scanInto(adfToText(issue.fields.description), { kind: 'jira-description', ref: issueKey });
  for (const comment of comments) {
    const commentText = adfToText(comment.body);
    if (commentText) commentTexts.push(commentText);
    scanInto(commentText, { kind: 'jira-comment', ref: comment.id, parentRef: issueKey });
  }
  for (const cf of extractCustomFieldTexts(issue.fields)) {
    customFieldTexts.push(cf.text);
    scanInto(cf.text, { kind: 'jira-custom-field', ref: cf.fieldKey, parentRef: issueKey });
  }

  const existing = await store.getIssueScan(issueKey);
  const merged = mergeFindings(existing?.findings ?? [], scanned, refs, now);
  const record: store.IssueScanRecord = {
    issueKey,
    issueId: issue.id,
    projectKey,
    // Summaries are user text too: store them redacted (respecting custom prefixes and compliance PII/PCI policy).
    summary: redactText(issue.fields.summary ?? '', {
      customPrefixes: policy.customPrefixes,
      includeCompliancePii: policy.detectCompliancePii,
    }).slice(0, 255),
    scannedAt: now,
    findings: merged.findings,
  };
  await store.saveIssueScan(record);
  return { issue, record, newFindings: merged.findings.filter((f) => merged.newIds.includes(f.id)), commentTexts, customFieldTexts };
}

export interface PageScan {
  page: atl.ConfluencePage;
  record: store.PageScanRecord;
  newFindings: StoredFinding[];
}

export async function scanPage(
  pageId: string,
  caller: Caller,
  now = Date.now(),
  allowlist?: readonly string[],
  customPrefixes?: readonly string[],
  includeCompliancePii = false,
): Promise<PageScan> {
  if (!/^\d{1,20}$/.test(pageId)) throw new ShipGateError('INVALID_INPUT', 'pageId must be a numeric Confluence page id');
  const page = await guarded(() => atl.getConfluencePage(caller.principal, pageId), `Page ${pageId} was not found or you cannot see it`);
  const fingerprintKey = await store.derivedKey('fingerprint');
  const location: ScanLocation = { kind: 'confluence-page', ref: pageId };
  const text = `${page.title ?? ''}\n${storageToText(page.body?.storage?.value)}`;
  const scanned = scanText(text, { location, fingerprintKey, allowlist, customPrefixes, includeCompliancePii }).findings;
  const existing = await store.getPageScan(pageId);
  const merged = mergeFindings(existing?.findings ?? [], scanned, new Set([locationRef(location)]), now);
  const record: store.PageScanRecord = {
    pageId,
    title: redactText(page.title ?? `Page ${pageId}`).slice(0, 255),
    scannedAt: now,
    findings: merged.findings,
  };
  await store.savePageScan(record);
  return { page, record, newFindings: merged.findings.filter((f) => merged.newIds.includes(f.id)) };
}

// ───────────────────────── Context & scoring ─────────────────────────

export interface DocView extends LinkedDoc {
  openFindings: number;
  accessible: boolean;
}

export interface OwnerWorkload {
  accountId: string;
  assignedWorkItems: number;
  hasMore: boolean;
  source: 'twg';
}

interface GatheredContext {
  signals: ContextSignals;
  twgStatus: TwgStatus;
  pageScans: store.PageScanRecord[];
  /** Ephemeral plain text of linked Confluence pages used for prompt-injection checks (never persisted). */
  pageTexts: string[];
  docs: DocView[];
  ownerWorkload: OwnerWorkload | null;
}

const TWG_PAGE_OWNERS = `query shipgate_pageOwners($id: ID!) {
  confluencePageOwners(id: $id, first: 10) {
    edges { node { __typename ... on AtlassianUser { accountId name } } }
    pageInfo { hasNextPage }
  }
}`;

const TWG_PAGE_CREATOR = `query shipgate_pageCreator($id: ID!) {
  confluencePageCreator(id: $id, first: 5) {
    edges { node { __typename ... on AtlassianUser { accountId name } } }
    pageInfo { hasNextPage }
  }
}`;

// Only __typename is selected until ExternalPullRequest fields are guaranteed across all tenants.
const TWG_LINKED_PRS = `query shipgate_linkedPullRequests($id: ID!) {
  jiraWorkItemLinkedExternalPullRequests(id: $id, first: 25) {
    edges { node { __typename } }
    pageInfo { hasNextPage }
  }
}`;

const TWG_USER_ASSIGNED_ITEMS = `query shipgate_userAssignedWorkItems($userId: ID!) {
  atlassianUserAssignedJiraWorkItems(userId: $userId, first: 25) {
    edges { node { __typename ... on JiraWorkItem { id } } }
    pageInfo { hasNextPage }
  }
}`;

/** Diagnostic only: an operation name plus HTTP status or GraphQL error codes, never data. */
function logTwgFailure(operation: string, detail: string) {
  console.warn('ShipGate TWG unavailable', operation, detail.slice(0, 160));
}

const TRANSIENT_TWG_DENIAL = /not permitted to query this organization/i;

/**
 * Runs a curated query and parses one connection field. Forge demo sites
 * intermittently answer "User is not permitted to query this organization"
 * for reads that succeed a moment later, so that one error gets one retry.
 */
async function queryTwg(query: string, variables: Record<string, unknown>, operationName: string, field: string) {
  let parsed = parseTwgConnection(await atl.teamworkGraph(query, variables, operationName), field);
  if (!parsed.ok && parsed.codes.some((code) => TRANSIENT_TWG_DENIAL.test(code))) {
    parsed = parseTwgConnection(await atl.teamworkGraph(query, variables, operationName), field);
  }
  return parsed;
}

async function teamworkGraphSignals(
  issue: atl.JiraIssue,
  docs: readonly LinkedDoc[],
  assigneeAccountId: string | null,
  caller: Caller,
): Promise<{ signals: ContextSignals; status: TwgStatus; ownerWorkload: OwnerWorkload | null }> {
  if (caller.principal !== 'user' || !caller.cloudId) return { signals: EMPTY_SIGNALS, status: 'unavailable', ownerWorkload: null };
  const cloudId = caller.cloudId;
  let answered = 0;
  let failed = 0;
  let found = 0;

  const linkedDocs: LinkedDoc[] = [];
  await Promise.all(
    docs.map(async (doc) => {
      try {
        const parsed = await queryTwg(TWG_PAGE_OWNERS, { id: confluencePageAri(cloudId, doc.pageId) }, 'shipgate_pageOwners', 'confluencePageOwners');
        if (!parsed.ok) {
          failed += 1;
          logTwgFailure('pageOwners', `${parsed.reason} ${parsed.codes.join(',')}`);
          return;
        }
        answered += 1;
        let owners = mapTwgUsers(parsed.nodes);
        if (owners.length === 0) {
          const creator = await queryTwg(TWG_PAGE_CREATOR, { id: confluencePageAri(cloudId, doc.pageId) }, 'shipgate_pageCreator', 'confluencePageCreator').catch(() => null);
          if (creator?.ok) {
            owners = mapTwgUsers(creator.nodes);
          }
        }
        found += owners.length;
        // Only claim Teamwork Graph as a source when it actually contributed something.
        if (owners.length > 0) linkedDocs.push({ ...doc, owners, source: 'twg' });
      } catch (error) {
        failed += 1;
        logTwgFailure('pageOwners', error instanceof atl.AtlassianError ? `HTTP ${error.status}` : error instanceof Error ? error.name : 'unknown');
      }
    }),
  );

  const pullRequests: PullRequestRef[] = [];
  try {
    const parsed = await queryTwg(TWG_LINKED_PRS, { id: jiraIssueAri(cloudId, issue.id) }, 'shipgate_linkedPullRequests', 'jiraWorkItemLinkedExternalPullRequests');
    if (parsed.ok) {
      answered += 1;
      parsed.nodes.forEach((_node, index) => pullRequests.push({ id: `twg-pr-${index + 1}`, status: 'UNKNOWN', source: 'twg' }));
      found += pullRequests.length;
    } else {
      failed += 1;
      logTwgFailure('linkedPullRequests', `${parsed.reason} ${parsed.codes.join(',')}`);
    }
  } catch (error) {
    failed += 1;
    logTwgFailure('linkedPullRequests', error instanceof atl.AtlassianError ? `HTTP ${error.status}` : error instanceof Error ? error.name : 'unknown');
  }

  let ownerWorkload: OwnerWorkload | null = null;
  if (assigneeAccountId && (answered > 0 || failed === 0)) {
    try {
      const parsed = await queryTwg(
        TWG_USER_ASSIGNED_ITEMS,
        { userId: userAri(assigneeAccountId) },
        'shipgate_userAssignedWorkItems',
        'atlassianUserAssignedJiraWorkItems',
      );
      if (parsed.ok) {
        answered += 1;
        if (parsed.nodes.length > 0) {
          found += parsed.nodes.length;
          ownerWorkload = {
            accountId: assigneeAccountId,
            assignedWorkItems: parsed.nodes.length,
            hasMore: parsed.hasNextPage,
            source: 'twg',
          };
        }
      } else {
        failed += 1;
        logTwgFailure('userAssignedWorkItems', `${parsed.reason} ${parsed.codes.join(',')}`);
      }
    } catch (error) {
      failed += 1;
      logTwgFailure('userAssignedWorkItems', error instanceof atl.AtlassianError ? `HTTP ${error.status}` : error instanceof Error ? error.name : 'unknown');
    }
  }

  const status: TwgStatus = answered === 0 ? (failed > 0 ? 'error' : 'unavailable') : found === 0 ? 'empty' : 'ok';
  return {
    signals: { blockers: [], linkedDocs, pullRequests, owners: uniq(linkedDocs.flatMap((d) => d.owners)) },
    status,
    ownerWorkload,
  };
}

async function flagPageFindings(pageId: string, newFindings: readonly StoredFinding[], actor: string, now: number): Promise<void> {
  const claimed: StoredFinding[] = [];
  for (const finding of newFindings) {
    if (await store.claimFindingFlag(`page:${pageId}`, finding.id, now)) claimed.push(finding);
  }
  if (claimed.length === 0) return;
  await store.recordAudit(CONFLUENCE_AUDIT_SCOPE, {
    at: now,
    type: 'SECRET_DETECTED',
    actor,
    detail: { pageId, count: claimed.length, rules: [...new Set(claimed.map((f) => f.ruleId))].join(',') },
  });
}

async function gatherContext(
  issue: atl.JiraIssue,
  caller: Caller,
  now: number,
  allowlist?: readonly string[],
  customPrefixes?: readonly string[],
  includeCompliancePii = false,
): Promise<GatheredContext> {
  const remoteLinks = await atl.getRemoteLinks(caller.principal, issue.key).catch(() => []);
  const linked = parseJiraRemoteLinks(remoteLinks).slice(0, MAX_LINKED_DOCS);

  const pageScans: store.PageScanRecord[] = [];
  const pageTexts: string[] = [];
  const restDocs: LinkedDoc[] = [];
  const accessible = new Set<string>();
  await Promise.all(
    linked.map(async (doc) => {
      try {
        const { page, record, newFindings } = await scanPage(doc.pageId, caller, now, allowlist, customPrefixes, includeCompliancePii);
        if (newFindings.length > 0) await flagPageFindings(doc.pageId, newFindings, caller.accountId || 'app', now);
        pageScans.push(record);
        const bodyText = storageToText(page.body?.storage?.value);
        if (bodyText) pageTexts.push(bodyText);
        accessible.add(doc.pageId);
        restDocs.push(applyConfluencePageMetadata(doc, page));
      } catch {
        restDocs.push(doc);
      }
    }),
  );

  const assignee = parseIssueAssignee(issue);
  const rest: ContextSignals = {
    blockers: parseJiraIssueLinks(issue),
    linkedDocs: restDocs,
    pullRequests: [],
    owners: assignee ? [assignee] : [],
  };
  const twg = await teamworkGraphSignals(issue, restDocs, assignee, caller);
  const signals = mergeSignals(rest, twg.status === 'ok' || twg.status === 'empty' ? twg.signals : null);

  const openByPage = new Map(pageScans.map((p) => [p.pageId, openFindings(p.findings).length]));
  const docs: DocView[] = signals.linkedDocs.map((doc) => ({
    ...doc,
    openFindings: openByPage.get(doc.pageId) ?? 0,
    accessible: accessible.has(doc.pageId),
  }));
  return { signals, twgStatus: twg.status, pageScans, pageTexts, docs, ownerWorkload: twg.ownerWorkload };
}

export interface GateStatusView extends GateView {
  check: Pick<GateCheck, 'verdict' | 'valid' | 'message'>;
}

export interface Evaluation {
  issue: { key: string; summary: string; status: string; assigneeAccountId: string | null; projectKey: string };
  assessment: ShipAssessment;
  findings: StoredFinding[];
  blastRadius: Record<string, FindingBlastRadius>;
  unresolvedBlockerKeys: string[];
  promptInjectionWarnings: string[];
  docs: DocView[];
  pullRequests: PullRequestRef[];
  ownerWorkload: OwnerWorkload | null;
  gates: GateStatusView[];
  pending: PendingGate[];
  policy: ProjectPolicy;
  scopeBinding?: ScopeBinding;
  evaluatedAt: number;
}

/**
 * Computes permission-filtered zero-knowledge blast radius for open findings
 * using keyed HMAC fingerprints (never raw secrets). Only runs when at least
 * one open finding exists and a signed-in user is viewing/querying.
 */
async function computeAccessibleBlastRadius(
  projectKey: string,
  openList: readonly StoredFinding[],
  caller: Caller,
): Promise<Record<string, FindingBlastRadius>> {
  if (openList.length === 0 || caller.principal !== 'user') return {};
  const [issueScans, pageScans] = await Promise.all([
    store.listIssueScans(projectKey).catch(() => []),
    store.listPageScans().catch(() => []),
  ]);

  const rawByFinding = new Map<string, FindingBlastRadius>();
  const candidateIssues = new Set<string>();
  const candidatePages = new Set<string>();

  for (const f of openList) {
    const radius = computeFindingBlastRadius(f, issueScans, pageScans);
    if (radius.totalLocations <= 1) continue;
    rawByFinding.set(f.id, radius);
    for (const hit of radius.otherIssues.slice(0, 8)) candidateIssues.add(hit.issueKey);
    for (const hit of radius.otherPages.slice(0, 5)) candidatePages.add(hit.pageId);
  }
  if (rawByFinding.size === 0) return {};

  const allowedIssues = new Set<string>();
  const allowedPages = new Set<string>();
  await Promise.all([
    ...[...candidateIssues].slice(0, 10).map(async (key) => {
      const ok = await atl.getIssue('user', key).then(() => true).catch(() => false);
      if (ok) allowedIssues.add(key);
    }),
    ...[...candidatePages].slice(0, 6).map(async (pageId) => {
      const ok = await atl.getConfluencePage('user', pageId).then(() => true).catch(() => false);
      if (ok) allowedPages.add(pageId);
    }),
  ]);

  const out: Record<string, FindingBlastRadius> = {};
  for (const [findingId, raw] of rawByFinding) {
    const otherIssues = raw.otherIssues.filter((h) => allowedIssues.has(h.issueKey));
    const otherPages = raw.otherPages.filter((h) => allowedPages.has(h.pageId));
    const totalLocations = 1 + otherIssues.length + otherPages.length;
    if (totalLocations <= 1) continue;
    const openLocations =
      1 + otherIssues.filter((h) => h.status === 'OPEN').length + otherPages.filter((h) => h.status === 'OPEN').length;
    out[findingId] = { totalLocations, openLocations, otherIssues, otherPages };
  }
  return out;
}

export async function evaluate(issueKeyInput: unknown, caller: Caller, now = Date.now()): Promise<Evaluation> {
  const scan = await scanIssue(issueKeyInput, caller, now);
  const { issue, record } = scan;
  const policy = await projectPolicy(record.projectKey);
  // Any path that discovers a new leak flags it, not only the product trigger.
  if (scan.newFindings.length > 0) await flagIssue(scan, caller.accountId || 'app', now);
  const context = await gatherContext(issue, caller, now, policy.allowlist, policy.customPrefixes, policy.detectCompliancePii);
  const allFindings = [...record.findings, ...context.pageScans.flatMap((p) => p.findings)];
  const openStored = openFindings(allFindings);
  const open: OpenFinding[] = openStored.map((f) => ({ id: f.id, ruleId: f.ruleId, severity: f.severity, location: f.location }));
  const unresolved = context.signals.blockers.filter((b) => b.statusCategory !== 'done').map((b) => b.key);
  const scopeBinding = scopeBindingOf(issue, policy);
  const contextHash = computeContextHash({
    issueKey: issue.key,
    openFindings: open,
    unresolvedBlockerKeys: unresolved,
    ...(scopeBinding ? { scopeBinding } : {}),
  });

  const gateKey = await store.derivedKey('gate-signing');
  const [gates, pending, blastRadius] = await Promise.all([
    store.listGates(`${issue.key}:`),
    store.listPending(`${issue.key}:`),
    computeAccessibleBlastRadius(record.projectKey, openStored, caller),
  ]);
  const gateViews: GateStatusView[] = gates
    .map((gate) => {
      const check = verifyGate(gate, { key: gateKey, now, currentContextHash: contextHash });
      return { ...toGateView(gate, now), check: { verdict: check.verdict, valid: check.valid, message: check.message } };
    })
    .sort((a, b) => b.issuedAt - a.issuedAt);

  const activeValidGates = gateViews.filter((g) => g.check.valid).length;
  const assessment = assessRelease({
    issueKey: issue.key,
    issueStatusCategory: parseIssueStatusCategory(issue),
    assigneeAccountId: parseIssueAssignee(issue),
    openFindings: open,
    signals: context.signals,
    twgStatus: context.twgStatus,
    hasActiveApproval: activeValidGates > 0,
    ...(scopeBinding ? { scopeBinding } : {}),
    now,
  }, toShipPolicy(policy));

  const promptInjectionWarnings = detectPromptInjectionSignals([
    issue.fields.summary,
    adfToText(issue.fields.description),
    ...(scan.commentTexts ?? []),
    ...(scan.customFieldTexts ?? []),
    ...context.docs.map((d) => d.title),
    ...context.pageTexts,
  ]);

  await syncIssueProperty(issue.key, assessment, open.length, activeValidGates, now);
  await syncAlertLabel(issue, open, policy);

  return {
    issue: {
      key: issue.key,
      summary: record.summary,
      status: issue.fields.status?.name ?? 'Unknown',
      assigneeAccountId: parseIssueAssignee(issue),
      projectKey: record.projectKey,
    },
    assessment,
    findings: allFindings.map(withCurrentRemediation),
    blastRadius,
    unresolvedBlockerKeys: unresolved,
    promptInjectionWarnings,
    docs: context.docs,
    pullRequests: context.signals.pullRequests,
    ownerWorkload: context.ownerWorkload,
    gates: gateViews,
    pending: pending.sort((a, b) => b.requestedAt - a.requestedAt),
    policy,
    ...(scopeBinding ? { scopeBinding } : {}),
    evaluatedAt: now,
  };
}

// ─────────────────────────── Release gates ───────────────────────────

/** Evaluation plus what the issue panel needs to decide which controls to show. */
export async function issuePanelState(issueKeyInput: unknown, caller: Caller, now = Date.now()) {
  const evaluation = await evaluate(issueKeyInput, caller, now);
  const canApprove = await atl.currentUserCanApprove(evaluation.issue.projectKey).catch(() => false);
  return { ...evaluation, canApprove, viewerAccountId: caller.accountId };
}

/** Compact live release-readiness summary for the always-visible Jira right sidebar (`jira:issueContext`). */
export async function issueContextSummary(issueKeyInput: unknown, caller: Caller, now = Date.now()) {
  const evaluation = await evaluate(issueKeyInput, caller, now);
  const blockingSevs = toShipPolicy(evaluation.policy).blockingSeverities;
  const open = openFindings(evaluation.findings);
  return {
    issueKey: evaluation.issue.key,
    score: evaluation.assessment.score,
    verdict: evaluation.assessment.verdict,
    minShipScore: evaluation.policy.minShipScore,
    openSecrets: open.length,
    blockingSecrets: open.filter((f) => blockingSevs.includes(f.severity)).length,
    unresolvedBlockers: evaluation.assessment.counts.unresolvedBlockers,
    activeGates: evaluation.gates.filter((g) => g.check.valid).length,
    pendingGates: evaluation.pending.length,
    promptInjectionCount: evaluation.promptInjectionWarnings.length,
    reason: evaluation.assessment.reasons[0] ?? '',
    evaluatedAt: evaluation.evaluatedAt,
  };
}

export async function requestGate(input: unknown, caller: Caller, now = Date.now()) {
  requireUser(caller);
  const source = (input ?? {}) as Record<string, unknown>;
  const issueKey = requireIssueKey(source.issueKey);
  // A requester (often an agent) that sets no lifetime or uses gets the project's defaults.
  const policy = await projectPolicy(projectKeyOf(issueKey));
  const validated = validateGateRequest({
    ...source,
    ttlMinutes: source.ttlMinutes ?? policy.defaultTtlMinutes,
    maxUses: source.maxUses ?? policy.defaultMaxUses,
  });
  if (!validated.ok) throw new ShipGateError('INVALID_INPUT', validated.errors.join('; '));
  const evaluation = await evaluate(validated.value.issueKey, caller, now);
  const basePending = createPendingGate(validated.value, {
    gateId: randomUUID(),
    requestedBy: caller.accountId,
    now,
    contextHash: evaluation.assessment.contextHash,
  });
  const pending: PendingGate =
    policy.requireDualProdApproval && validated.value.scope === 'prod-release'
      ? { ...basePending, requiredApprovals: 2, approvals: [] }
      : basePending;
  await store.savePending(pending);
  await store.recordAudit(evaluation.issue.projectKey, {
    at: now,
    type: 'GATE_REQUESTED',
    actor: caller.accountId,
    issueKey: pending.issueKey,
    gateId: pending.gateId,
    detail: {
      scope: pending.scope,
      ttlMinutes: pending.ttlMinutes,
      maxUses: pending.maxUses,
      ...(pending.requiredApprovals === 2 ? { requiredApprovals: 2 } : {}),
      via: caller.via,
    },
  });
  return { pending, verdict: evaluation.assessment.verdict, score: evaluation.assessment.score };
}

export type ApproveGateResult =
  | {
      status: 'APPROVED';
      gate: GateView;
      receipt: string;
    }
  | {
      status: 'AWAITING_SECOND_APPROVER';
      pending: PendingGate;
      approvalsCount: number;
      requiredApprovals: number;
      resetDueToDrift?: boolean;
    };

export async function approveGate(input: unknown, caller: Caller, now = Date.now()): Promise<ApproveGateResult> {
  requireUser(caller);
  const source = (input ?? {}) as Record<string, unknown>;
  const pendingGateId = typeof source.pendingGateId === 'string' ? source.pendingGateId : undefined;
  const issueKey = requireIssueKey(source.issueKey);
  const pending = pendingGateId ? await store.getPending(issueKey, pendingGateId) : undefined;
  if (pendingGateId && !pending) throw new ShipGateError('NOT_FOUND', 'That gate request no longer exists');
  // A pending request keeps its terms; a direct approval without terms gets the project's defaults.
  const policy = pending ? null : await projectPolicy(projectKeyOf(issueKey));
  const request = {
    issueKey,
    scope: source.scope ?? pending?.scope,
    ttlMinutes: source.ttlMinutes ?? pending?.ttlMinutes ?? policy?.defaultTtlMinutes,
    maxUses: source.maxUses ?? pending?.maxUses ?? policy?.defaultMaxUses,
  };
  const validated = validateGateRequest(request);
  if (!validated.ok) throw new ShipGateError('INVALID_INPUT', validated.errors.join('; '));

  const projectKey = projectKeyOf(issueKey);
  if (!(await atl.currentUserCanApprove(projectKey).catch(() => false))) {
    throw new ShipGateError('FORBIDDEN', 'Only project or Jira administrators can approve release gates');
  }
  const evaluation = await evaluate(issueKey, caller, now);
  if (evaluation.policy.requireSeparateApprover) {
    if (pending && pending.requestedBy === caller.accountId) {
      throw new ShipGateError(
        'FORBIDDEN',
        'This project policy requires a different project administrator to approve a gate you requested (four-eyes principle)',
      );
    }
    if (!pending && evaluation.issue.assigneeAccountId === caller.accountId) {
      throw new ShipGateError(
        'FORBIDDEN',
        'This project policy does not allow the assignee to self-approve a release gate; request a gate for another admin to approve (four-eyes principle)',
      );
    }
  }
  const verdict = evaluation.assessment.verdict;
  if (verdict === 'BLOCKED_SECRETS' || verdict === 'BLOCKED_DEPENDENCY') {
    throw new ShipGateError('BLOCKED', `Cannot approve while the work item is ${verdict}: ${evaluation.assessment.reasons[0] ?? ''}`);
  }

  let coApproverAccountId: string | undefined;
  const needsDualQuorum = evaluation.policy.requireDualProdApproval && validated.value.scope === 'prod-release';
  if (needsDualQuorum) {
    // Ignore any co-signature whose Atlassian account was closed & erased by GDPR reporting.
    const rawApprovals = (pending?.approvals ?? []).filter((a) => isAccountId(a.accountId));
    const contextMatches = Boolean(pending && constantTimeEqual(pending.contextHash, evaluation.assessment.contextHash));
    const effectiveApprovals = contextMatches ? rawApprovals : [];
    const resetDueToDrift = rawApprovals.length > 0 && !contextMatches;

    if (effectiveApprovals.some((a) => a.accountId === caller.accountId)) {
      throw new ShipGateError(
        'FORBIDDEN',
        'You already co-signed this production gate; a second distinct project administrator must complete the 2-of-2 quorum',
      );
    }

    if (effectiveApprovals.length === 0) {
      const nextPending: PendingGate = {
        ...(pending ??
          createPendingGate(validated.value, {
            gateId: randomUUID(),
            requestedBy: caller.accountId,
            now,
            contextHash: evaluation.assessment.contextHash,
          })),
        contextHash: evaluation.assessment.contextHash,
        requiredApprovals: 2,
        approvals: [{ accountId: caller.accountId, at: now }],
      };
      await store.savePending(nextPending);
      await store.recordAudit(evaluation.issue.projectKey, {
        at: now,
        type: 'GATE_COSIGNED',
        actor: caller.accountId,
        issueKey,
        gateId: nextPending.gateId,
        detail: {
          scope: nextPending.scope,
          approvals: 1,
          requiredApprovals: 2,
          contextHash: nextPending.contextHash,
          ...(resetDueToDrift ? { resetDueToDrift: true } : {}),
          via: caller.via,
        },
      });
      return {
        status: 'AWAITING_SECOND_APPROVER',
        pending: nextPending,
        approvalsCount: 1,
        requiredApprovals: 2,
        ...(resetDueToDrift ? { resetDueToDrift: true } : {}),
      };
    }

    coApproverAccountId = effectiveApprovals[0]!.accountId;
  }

  const openAtApproval = openFindings(evaluation.findings);
  const gate = signGate(
    {
      request: validated.value,
      gateId: pending?.gateId ?? randomUUID(),
      approverAccountId: caller.accountId,
      ...(coApproverAccountId ? { coApproverAccountId } : {}),
      contextHash: evaluation.assessment.contextHash,
      now,
      ...(pending ? { requestedBy: pending.requestedBy } : {}),
      approvedSnapshot: {
        findingIds: openAtApproval.map((f) => f.id),
        blockerKeys: evaluation.unresolvedBlockerKeys,
        ...(evaluation.scopeBinding
          ? {
              descriptionDigest: evaluation.scopeBinding.descriptionDigest,
              fixVersions: [...evaluation.scopeBinding.fixVersions],
            }
          : {}),
      },
    },
    await store.derivedKey('gate-signing'),
  );
  await store.saveGate(gate);
  if (pending) await store.deletePending(issueKey, pending.gateId);
  await store.recordAudit(evaluation.issue.projectKey, {
    at: now,
    type: 'GATE_APPROVED',
    actor: caller.accountId,
    issueKey,
    gateId: gate.claims.gateId,
    detail: {
      scope: gate.claims.scope,
      expiresAt: gate.claims.expiresAt,
      maxUses: gate.claims.maxUses,
      contextHash: gate.claims.contextHash,
      score: evaluation.assessment.score,
      ...(coApproverAccountId ? { quorum: '2/2' } : {}),
    },
  });
  const activeCount = evaluation.gates.filter((g) => g.check.valid).length + 1;
  // Recompute exact post-approval score (handles clamped score = 0 edge cases with multiple Medium findings).
  const nonSignoffDelta = evaluation.assessment.factors
    .filter((f) => f.id !== 'signoff')
    .reduce((sum, f) => sum + f.delta, 0);
  const postScore = Math.max(0, Math.min(100, 100 + nonSignoffDelta));
  const postVerdict: Verdict = postScore >= evaluation.policy.minShipScore ? 'SHIP_READY' : 'NEEDS_SIGNOFF';
  await syncIssueProperty(
    issueKey,
    { ...evaluation.assessment, score: postScore, verdict: postVerdict },
    openAtApproval.length,
    activeCount,
    now,
  );
  return { status: 'APPROVED', gate: toGateView(gate, now), receipt: encodeReceipt(gate) };
}

async function loadGate(issueKey: string, gateId: string): Promise<GateRecord> {
  const gate = await store.getGate(issueKey, gateId);
  if (!gate) throw new ShipGateError('NOT_FOUND', `Gate ${gateId} was not found for ${issueKey}`);
  return gate;
}

/** Resolves a gate from either (issueKey, gateId) or a portable receipt after enforcing Jira read access. */
async function resolveGate(input: Record<string, unknown>, caller: Caller): Promise<{ gate: GateRecord; expectedIssueKey?: string }> {
  if (typeof input.receipt === 'string' && input.receipt.trim().length > 0) {
    const decoded = decodeReceipt(input.receipt.trim());
    if (!decoded) throw new ShipGateError('INVALID_INPUT', 'Receipt is malformed');
    const explicitIssueKey = typeof input.issueKey === 'string' && input.issueKey.trim() ? requireIssueKey(input.issueKey.trim().toUpperCase()) : undefined;
    // Enforce Jira read permission before checking KVS to prevent gate existence probing across private issues.
    await guarded(
      () => atl.getIssue(caller.principal, decoded.claims.issueKey),
      `Work item ${decoded.claims.issueKey} was not found or you cannot see it`,
    );
    const gate = await loadGate(decoded.claims.issueKey, decoded.claims.gateId);
    if (!constantTimeEqual(gate.signature, decoded.signature)) {
      throw new ShipGateError('INVALID_INPUT', 'Receipt does not match the stored gate');
    }
    return { gate, ...(explicitIssueKey ? { expectedIssueKey: explicitIssueKey } : {}) };
  }
  const issueKey = requireIssueKey(input.issueKey);
  if (typeof input.gateId !== 'string' || !input.gateId) throw new ShipGateError('INVALID_INPUT', 'gateId or receipt is required');
  await guarded(() => atl.getIssue(caller.principal, issueKey), `Work item ${issueKey} was not found or you cannot see it`);
  return { gate: await loadGate(issueKey, input.gateId), expectedIssueKey: issueKey };
}

export async function checkGate(input: unknown, caller: Caller, options: { consume: boolean }, now = Date.now()) {
  requireUser(caller);
  const source = (input ?? {}) as Record<string, unknown>;
  let expectedScope: GateScope | undefined;
  if (source.scope !== undefined && source.scope !== null && source.scope !== '') {
    if (!isGateScope(source.scope)) {
      throw new ShipGateError('INVALID_INPUT', 'scope must be one of: staging-deploy, prod-release, agent-pr-merge');
    }
    expectedScope = source.scope;
  }
  const resolved = await resolveGate(source, caller);
  let gate = resolved.gate;
  const issueKey = gate.claims.issueKey;
  const evaluation = await evaluate(issueKey, caller, now);
  const key = await store.derivedKey('gate-signing');
  const verifyOptions = {
    key,
    now,
    currentContextHash: evaluation.assessment.contextHash,
    ...(resolved.expectedIssueKey ? { expectedIssueKey: resolved.expectedIssueKey } : {}),
    ...(expectedScope ? { expectedScope } : {}),
  };
  let check = verifyGate(gate, verifyOptions);

  if (check.valid && options.consume) {
    let claimed = false;
    for (let n = gate.usesConsumed + 1; n <= gate.claims.maxUses && !claimed; n += 1) {
      if (await store.claimGateUse(gate.claims.gateId, n, caller.accountId, now)) {
        gate = { ...gate, usesConsumed: n };
        claimed = true;
      }
    }
    if (claimed) {
      await store.saveGate(gate);
      check = { ...check, remainingUses: gate.claims.maxUses - gate.usesConsumed };
      if (check.remainingUses === 0) await syncIssuePropertyFromStored(issueKey, now);
    } else {
      gate = { ...gate, usesConsumed: gate.claims.maxUses };
      await store.saveGate(gate);
      check = verifyGate(gate, verifyOptions);
      await syncIssuePropertyFromStored(issueKey, now);
    }
  }

  const drift =
    check.verdict === 'DRIFT_DETECTED'
      ? describeContextDrift(gate.approvedSnapshot, {
          openFindings: openFindings(evaluation.findings),
          unresolvedBlockerKeys: evaluation.unresolvedBlockerKeys,
          ...(evaluation.scopeBinding
            ? {
                descriptionDigest: evaluation.scopeBinding.descriptionDigest,
                fixVersions: evaluation.scopeBinding.fixVersions,
              }
            : {}),
        })
      : null;

  await store.recordAudit(evaluation.issue.projectKey, {
    at: now,
    type: !check.valid ? 'GATE_REJECTED' : options.consume ? 'GATE_CONSUMED' : 'GATE_VERIFIED',
    actor: caller.accountId,
    issueKey,
    gateId: gate.claims.gateId,
    detail: {
      verdict: check.verdict,
      remainingUses: check.remainingUses,
      ...(expectedScope ? { expectedScope } : {}),
      via: caller.via,
    },
  });
  return {
    allowed: check.valid,
    verdict: check.verdict,
    message: check.message,
    ...(drift ? { drift } : {}),
    remainingUses: check.remainingUses,
    expiresInMinutes: Math.max(0, Math.floor(check.expiresInMs / 60_000)),
    gate: toGateView(gate, now),
    shipConfidence: { score: evaluation.assessment.score, verdict: evaluation.assessment.verdict },
  };
}

export async function revokeGate(input: unknown, caller: Caller, now = Date.now()) {
  requireUser(caller);
  const source = (input ?? {}) as Record<string, unknown>;
  const { gate, expectedIssueKey } = await resolveGate(source, caller);
  if (expectedIssueKey && expectedIssueKey !== gate.claims.issueKey) {
    throw new ShipGateError('INVALID_INPUT', 'Receipt was approved for a different work item');
  }
  const projectKey = projectKeyOf(gate.claims.issueKey);
  const isApprover =
    gate.claims.approverAccountId === caller.accountId || gate.claims.coApproverAccountId === caller.accountId;
  if (!isApprover && !(await atl.currentUserCanApprove(projectKey).catch(() => false))) {
    throw new ShipGateError('FORBIDDEN', 'Only an approver or a project administrator can revoke this gate');
  }
  if (gate.revocation) return { gate: toGateView(gate, now), alreadyRevoked: true };
  const policy = await projectPolicy(projectKey);
  const rawReason = typeof source.reason === 'string' ? source.reason : '';
  const reason = redactText(rawReason, {
    customPrefixes: policy.customPrefixes,
    includeCompliancePii: true,
  });
  const revoked = killGate(gate, { by: caller.accountId, reason, now });
  await store.saveGate(revoked);
  await store.recordAudit(projectKey, {
    at: now,
    type: 'GATE_REVOKED',
    actor: caller.accountId,
    issueKey: gate.claims.issueKey,
    gateId: gate.claims.gateId,
    detail: { reason: revoked.revocation?.reason ?? '', via: caller.via },
  });
  await syncIssuePropertyFromStored(gate.claims.issueKey, now);
  return { gate: toGateView(revoked, now), alreadyRevoked: false };
}

/**
 * A project admin turns down a pending gate request (often one an agent filed).
 * The request is removed, so it can never be approved, and the denial goes into
 * the audit chain with the admin's redacted reason. No account ID goes into the detail.
 */
export async function denyGateRequest(input: unknown, caller: Caller, now = Date.now()) {
  requireUser(caller);
  const source = (input ?? {}) as Record<string, unknown>;
  const issueKey = requireIssueKey(source.issueKey);
  const pendingGateId = typeof source.pendingGateId === 'string' ? source.pendingGateId : '';
  if (!pendingGateId) throw new ShipGateError('INVALID_INPUT', 'pendingGateId is required');
  const projectKey = projectKeyOf(issueKey);
  if (!(await atl.currentUserCanApprove(projectKey).catch(() => false))) {
    throw new ShipGateError('FORBIDDEN', 'Only project or Jira administrators can deny gate requests');
  }
  const pending = await store.getPending(issueKey, pendingGateId);
  if (!pending) throw new ShipGateError('NOT_FOUND', 'That gate request no longer exists');
  const reason = cleanReason(source.reason);
  await store.deletePending(issueKey, pending.gateId);
  await store.recordAudit(projectKey, {
    at: now,
    type: 'GATE_DENIED',
    actor: caller.accountId,
    issueKey,
    gateId: pending.gateId,
    detail: { scope: pending.scope, reason, via: caller.via },
  });
  return { denied: true, gateId: pending.gateId, issueKey, reason };
}

export interface GateInspection {
  source: 'gate' | 'receipt';
  verdict: GateVerdict;
  valid: boolean;
  message: string;
  explanation: string;
  drift?: DriftDetails;
  steps: ReturnType<typeof gateCheckSteps>;
  remainingUses: number | null;
  expiresInMinutes: number | null;
  gate: GateView | null;
  checkedAt: number;
}

/**
 * Checks a gate of the work item in view, by gate id or by pasted receipt, without
 * using it. The work item is rescanned first, so a secret pasted after approval
 * shows up as DRIFT_DETECTED right away with an explainable diff.
 */
export async function inspectGate(input: unknown, caller: Caller, now = Date.now()): Promise<GateInspection> {
  requireUser(caller);
  const source = (input ?? {}) as Record<string, unknown>;
  const issueKey = requireIssueKey(source.issueKey);
  const receipt = typeof source.receipt === 'string' ? source.receipt.trim() : '';
  const projectKey = projectKeyOf(issueKey);
  const key = await store.derivedKey('gate-signing');
  // Enforce Jira read permission before checking KVS or verifying receipts.
  await guarded(() => atl.getIssue('user', issueKey), `Work item ${issueKey} was not found or you cannot see it`);

  const report = async (verdict: GateVerdict, gate: GateRecord | null, check?: GateCheck, drift?: DriftDetails): Promise<GateInspection> => {
    await store.recordAudit(projectKey, {
      at: now,
      type: verdict === 'VALID' ? 'GATE_VERIFIED' : 'GATE_REJECTED',
      actor: caller.accountId,
      issueKey,
      // A gate id from an unverified receipt is untrusted input, so only stored gates are named.
      ...(gate ? { gateId: gate.claims.gateId } : {}),
      detail: { verdict, via: caller.via, source: receipt ? 'receipt' : 'gate' },
    });
    return {
      source: receipt ? 'receipt' : 'gate',
      verdict,
      valid: verdict === 'VALID',
      message: check?.message ?? VERDICT_MESSAGES[verdict],
      explanation: VERDICT_EXPLANATIONS[verdict],
      ...(drift ? { drift } : {}),
      steps: gateCheckSteps(verdict, { signatureChecked: !gate?.erasedAt }),
      remainingUses: check ? check.remainingUses : null,
      expiresInMinutes: check ? Math.max(0, Math.floor(check.expiresInMs / 60_000)) : null,
      gate: gate ? toGateView(gate, now) : null,
      checkedAt: now,
    };
  };

  let gate: GateRecord;
  if (receipt) {
    const decoded = decodeReceipt(receipt);
    if (!decoded) throw new ShipGateError('INVALID_INPUT', 'That is not a ShipGate receipt (expected sg1.<claims>.<signature>)');
    if (!verifyReceiptSignature(receipt, key)) return report('INVALID_SIGNATURE', null);
    // Signed by this site, but for another work item: say so without revealing anything about that gate.
    if (decoded.claims.issueKey !== issueKey) return report('ISSUE_MISMATCH', null);
    const stored = await store.getGate(issueKey, decoded.claims.gateId);
    if (!stored) throw new ShipGateError('NOT_FOUND', 'No gate on this work item matches that receipt');
    if (!constantTimeEqual(stored.signature, decoded.signature)) return report('INVALID_SIGNATURE', null);
    gate = stored;
  } else {
    if (typeof source.gateId !== 'string' || !source.gateId) throw new ShipGateError('INVALID_INPUT', 'gateId or receipt is required');
    gate = await loadGate(issueKey, source.gateId);
  }

  const evaluation = await evaluate(issueKey, caller, now);
  const check = verifyGate(gate, { key, now, currentContextHash: evaluation.assessment.contextHash, expectedIssueKey: issueKey });
  const drift =
    check.verdict === 'DRIFT_DETECTED'
      ? describeContextDrift(gate.approvedSnapshot, {
          openFindings: openFindings(evaluation.findings),
          unresolvedBlockerKeys: evaluation.unresolvedBlockerKeys,
          ...(evaluation.scopeBinding
            ? {
                descriptionDigest: evaluation.scopeBinding.descriptionDigest,
                fixVersions: evaluation.scopeBinding.fixVersions,
              }
            : {}),
        })
      : undefined;
  return report(check.verdict, gate, check, drift);
}

// ───────────────────────── Findings lifecycle ─────────────────────────

export async function markFindingRotated(input: unknown, caller: Caller, now = Date.now()) {
  requireUser(caller);
  const source = (input ?? {}) as Record<string, unknown>;
  const findingId = typeof source.findingId === 'string' ? source.findingId : '';
  if (!findingId) throw new ShipGateError('INVALID_INPUT', 'findingId is required');

  if (typeof source.pageId === 'string') {
    const pageId = source.pageId;
    await guarded(() => atl.getConfluencePage('user', pageId), `Page ${pageId} was not found or you cannot see it`);
    const record = await store.getPageScan(pageId);
    const result = markRotated(record?.findings ?? [], findingId, caller.accountId, now);
    if (!record || !result.changed) throw new ShipGateError('NOT_FOUND', 'Open finding not found on this page');
    await store.savePageScan({ ...record, findings: result.findings });
    await store.recordAudit(CONFLUENCE_AUDIT_SCOPE, { at: now, type: 'SECRET_ROTATED', actor: caller.accountId, detail: { pageId, findingId } });
    return { rotated: true };
  }

  const issueKey = requireIssueKey(source.issueKey);
  await guarded(() => atl.getIssue('user', issueKey), `Work item ${issueKey} was not found or you cannot see it`);
  const record = await store.getIssueScan(issueKey);
  // Findings on linked pages are shown in the issue panel too.
  if (record && record.findings.some((f) => f.id === findingId)) {
    const result = markRotated(record.findings, findingId, caller.accountId, now);
    if (!result.changed) throw new ShipGateError('CONFLICT', 'Finding is already marked rotated');
    await store.saveIssueScan({ ...record, findings: result.findings });
  } else {
    const pageId = typeof source.locationRef === 'string' ? source.locationRef : '';
    if (!/^\d{1,20}$/.test(pageId)) throw new ShipGateError('NOT_FOUND', 'Open finding not found');
    // Verify the Confluence page is actually linked to this work item (prevents cross-project tampering).
    const remoteLinks = await atl.getRemoteLinks('user', issueKey).catch(() => []);
    const linkedIds = new Set(parseJiraRemoteLinks(remoteLinks).slice(0, MAX_LINKED_DOCS).map((d) => d.pageId));
    if (!linkedIds.has(pageId)) throw new ShipGateError('NOT_FOUND', 'Open finding not found on this work item or its linked pages');
    await guarded(() => atl.getConfluencePage('user', pageId), `Page ${pageId} was not found or you cannot see it`);
    const page = await store.getPageScan(pageId);
    const result = markRotated(page?.findings ?? [], findingId, caller.accountId, now);
    if (!page || !result.changed) throw new ShipGateError('NOT_FOUND', 'Open finding not found');
    await store.savePageScan({ ...page, findings: result.findings });
  }
  await store.recordAudit(projectKeyOf(issueKey), { at: now, type: 'SECRET_ROTATED', actor: caller.accountId, issueKey, detail: { findingId } });
  await syncIssuePropertyFromStored(issueKey, now);
  return { rotated: true };
}

/**
 * Zero-knowledge blast-radius rotation: marks EVERY accessible open finding
 * sharing the same keyed HMAC fingerprint rotated across the project's Jira
 * work items and Confluence pages in one audited operation.
 */
export async function markFindingRotatedEverywhere(input: unknown, caller: Caller, now = Date.now()) {
  requireUser(caller);
  const source = (input ?? {}) as Record<string, unknown>;
  const findingId = typeof source.findingId === 'string' ? source.findingId : '';
  if (!findingId) throw new ShipGateError('INVALID_INPUT', 'findingId is required');
  const issueKey = requireIssueKey(source.issueKey);
  const projectKey = projectKeyOf(issueKey);
  await guarded(() => atl.getIssue('user', issueKey), `Work item ${issueKey} was not found or you cannot see it`);

  const record = await store.getIssueScan(issueKey);
  let target = record?.findings.find((f) => f.id === findingId);
  if (!target) {
    const pageId = typeof source.locationRef === 'string' ? source.locationRef : '';
    if (!/^\d{1,20}$/.test(pageId)) throw new ShipGateError('NOT_FOUND', 'Open finding not found');
    const remoteLinks = await atl.getRemoteLinks('user', issueKey).catch(() => []);
    const linkedIds = new Set(parseJiraRemoteLinks(remoteLinks).slice(0, MAX_LINKED_DOCS).map((d) => d.pageId));
    if (!linkedIds.has(pageId)) throw new ShipGateError('NOT_FOUND', 'Open finding not found on this work item or its linked pages');
    await guarded(() => atl.getConfluencePage('user', pageId), `Page ${pageId} was not found or you cannot see it`);
    const page = await store.getPageScan(pageId);
    target = page?.findings.find((f) => f.id === findingId);
  }
  if (!target) throw new ShipGateError('NOT_FOUND', 'Open finding not found');

  const fingerprint = target.fingerprint;
  const [issueScans, pageScans] = await Promise.all([store.listIssueScans(projectKey), store.listPageScans()]);
  const rotatedIssues: string[] = [];
  const rotatedPages: string[] = [];
  let count = 0;

  for (const scan of issueScans) {
    const matches = scan.findings.filter((f) => f.fingerprint === fingerprint && f.status === 'OPEN');
    if (matches.length === 0) continue;
    const canRead = scan.issueKey === issueKey || (await atl.getIssue('user', scan.issueKey).then(() => true).catch(() => false));
    if (!canRead) continue;
    let nextFindings = scan.findings;
    let changed = false;
    for (const m of matches) {
      const res = markRotated(nextFindings, m.id, caller.accountId, now);
      if (res.changed) {
        nextFindings = res.findings;
        count += 1;
        changed = true;
      }
    }
    if (changed) {
      await store.saveIssueScan({ ...scan, findings: nextFindings });
      rotatedIssues.push(scan.issueKey);
    }
  }

  for (const page of pageScans) {
    const matches = page.findings.filter((f) => f.fingerprint === fingerprint && f.status === 'OPEN');
    if (matches.length === 0) continue;
    const canRead = await atl.getConfluencePage('user', page.pageId).then(() => true).catch(() => false);
    if (!canRead) continue;
    let nextFindings = page.findings;
    let changed = false;
    for (const m of matches) {
      const res = markRotated(nextFindings, m.id, caller.accountId, now);
      if (res.changed) {
        nextFindings = res.findings;
        count += 1;
        changed = true;
      }
    }
    if (changed) {
      await store.savePageScan({ ...page, findings: nextFindings });
      rotatedPages.push(page.pageId);
    }
  }

  if (count === 0) throw new ShipGateError('CONFLICT', 'Finding is already marked rotated across all accessible locations');

  await store.recordAudit(projectKey, {
    at: now,
    type: 'SECRET_ROTATED',
    actor: caller.accountId,
    issueKey,
    detail: {
      findingId,
      blastRadius: true,
      count,
      issues: rotatedIssues.slice(0, 10).join(','),
      pages: rotatedPages.slice(0, 10).join(','),
    },
  });
  await Promise.all(
    [...new Set([issueKey, ...rotatedIssues])].map((key) => syncIssuePropertyFromStored(key, now)),
  );
  return { rotated: true, count, issuesRotated: rotatedIssues, pagesRotated: rotatedPages };
}

/**
 * Bulk-marks every open finding on a work item and its accessible linked
 * Confluence pages as rotated in a single audited operation (ideal after
 * rotating an accidentally pasted `.env` block).
 */
export async function markAllFindingsRotated(input: unknown, caller: Caller, now = Date.now()) {
  requireUser(caller);
  const source = (input ?? {}) as Record<string, unknown>;
  const issueKey = requireIssueKey(source.issueKey);
  await guarded(() => atl.getIssue('user', issueKey), `Work item ${issueKey} was not found or you cannot see it`);

  const rotatedIds: string[] = [];
  const record = await store.getIssueScan(issueKey);
  if (record) {
    let findings = record.findings;
    for (const f of openFindings(record.findings)) {
      const res = markRotated(findings, f.id, caller.accountId, now);
      if (res.changed) {
        findings = res.findings;
        rotatedIds.push(f.id);
      }
    }
    if (rotatedIds.length > 0) await store.saveIssueScan({ ...record, findings });
  }

  const remoteLinks = await atl.getRemoteLinks('user', issueKey).catch(() => []);
  const linked = parseJiraRemoteLinks(remoteLinks).slice(0, MAX_LINKED_DOCS);
  for (const doc of linked) {
    const canRead = await atl.getConfluencePage('user', doc.pageId).then(() => true).catch(() => false);
    if (!canRead) continue;
    const page = await store.getPageScan(doc.pageId);
    if (!page) continue;
    let pageFindings = page.findings;
    let pageChanged = false;
    for (const f of openFindings(page.findings)) {
      const res = markRotated(pageFindings, f.id, caller.accountId, now);
      if (res.changed) {
        pageFindings = res.findings;
        rotatedIds.push(f.id);
        pageChanged = true;
      }
    }
    if (pageChanged) await store.savePageScan({ ...page, findings: pageFindings });
  }

  if (rotatedIds.length === 0) throw new ShipGateError('CONFLICT', 'There are no open findings left to mark rotated');
  await store.recordAudit(projectKeyOf(issueKey), {
    at: now,
    type: 'SECRET_ROTATED',
    actor: caller.accountId,
    issueKey,
    detail: { count: rotatedIds.length, bulk: true, findingIds: rotatedIds.slice(0, 10).join(',') },
  });
  await syncIssuePropertyFromStored(issueKey, now);
  return { rotated: true, count: rotatedIds.length };
}

/**
 * Dismisses an open finding as a false positive (for example, a synthetic test
 * fixture) with a mandatory audited reason. High and critical Jira findings
 * require a project administrator to dismiss.
 */
export async function dismissFinding(input: unknown, caller: Caller, now = Date.now()) {
  requireUser(caller);
  const source = (input ?? {}) as Record<string, unknown>;
  const findingId = typeof source.findingId === 'string' ? source.findingId : '';
  if (!findingId) throw new ShipGateError('INVALID_INPUT', 'findingId is required');
  const rawReason = typeof source.reason === 'string' ? source.reason.trim() : '';
  if (!rawReason) throw new ShipGateError('INVALID_INPUT', 'A short reason is required to dismiss a finding');
  const reason = cleanReason(rawReason);

  if (typeof source.pageId === 'string') {
    const pageId = source.pageId;
    await guarded(() => atl.getConfluencePage('user', pageId), `Page ${pageId} was not found or you cannot see it`);
    const record = await store.getPageScan(pageId);
    const result = markDismissed(record?.findings ?? [], findingId, caller.accountId, reason, now);
    if (!record || !result.changed) throw new ShipGateError('NOT_FOUND', 'Open finding not found on this page');
    await store.savePageScan({ ...record, findings: result.findings });
    await store.recordAudit(CONFLUENCE_AUDIT_SCOPE, {
      at: now,
      type: 'SECRET_DISMISSED',
      actor: caller.accountId,
      detail: { pageId, findingId, reason },
    });
    return { dismissed: true, reason };
  }

  const issueKey = requireIssueKey(source.issueKey);
  const projectKey = projectKeyOf(issueKey);
  await guarded(() => atl.getIssue('user', issueKey), `Work item ${issueKey} was not found or you cannot see it`);
  const record = await store.getIssueScan(issueKey);

  const checkAdminForSeverity = async (severity: StoredFinding['severity']) => {
    if (severity === 'CRITICAL' || severity === 'HIGH') {
      if (!(await atl.currentUserCanApprove(projectKey).catch(() => false))) {
        throw new ShipGateError('FORBIDDEN', 'Only project or Jira administrators can dismiss high or critical findings as false positives');
      }
    }
  };

  const issueMatch = record?.findings.find((f) => f.id === findingId);
  if (record && issueMatch) {
    await checkAdminForSeverity(issueMatch.severity);
    const result = markDismissed(record.findings, findingId, caller.accountId, reason, now);
    if (!result.changed) throw new ShipGateError('CONFLICT', 'Finding is already resolved');
    await store.saveIssueScan({ ...record, findings: result.findings });
  } else {
    const pageId = typeof source.locationRef === 'string' ? source.locationRef : '';
    if (!/^\d{1,20}$/.test(pageId)) throw new ShipGateError('NOT_FOUND', 'Open finding not found');
    // Verify the Confluence page is actually linked to this work item before applying this project's admin role.
    const remoteLinks = await atl.getRemoteLinks('user', issueKey).catch(() => []);
    const linkedIds = new Set(parseJiraRemoteLinks(remoteLinks).slice(0, MAX_LINKED_DOCS).map((d) => d.pageId));
    if (!linkedIds.has(pageId)) throw new ShipGateError('NOT_FOUND', 'Open finding not found on this work item or its linked pages');
    await guarded(() => atl.getConfluencePage('user', pageId), `Page ${pageId} was not found or you cannot see it`);
    const page = await store.getPageScan(pageId);
    const pageMatch = page?.findings.find((f) => f.id === findingId);
    if (!page || !pageMatch) throw new ShipGateError('NOT_FOUND', 'Open finding not found');
    await checkAdminForSeverity(pageMatch.severity);
    const result = markDismissed(page.findings, findingId, caller.accountId, reason, now);
    if (!result.changed) throw new ShipGateError('CONFLICT', 'Finding is already resolved');
    await store.savePageScan({ ...page, findings: result.findings });
  }
  await store.recordAudit(projectKey, { at: now, type: 'SECRET_DISMISSED', actor: caller.accountId, issueKey, detail: { findingId, reason } });
  await syncIssuePropertyFromStored(issueKey, now);
  return { dismissed: true, reason };
}

/** Scrubs secrets from a draft in memory and posts the clean, redacted text as a Jira comment as the signed-in user. */
export async function postSanitizedComment(input: unknown, caller: Caller, now = Date.now()) {
  requireUser(caller);
  const source = (input ?? {}) as Record<string, unknown>;
  const issueKey = requireIssueKey(source.issueKey);
  if (typeof source.text !== 'string' || source.text.trim().length === 0) {
    throw new ShipGateError('INVALID_INPUT', 'Comment text is required');
  }
  await guarded(() => atl.getIssue('user', issueKey), `Work item ${issueKey} was not found or you cannot see it`);
  const policy = await projectPolicy(projectKeyOf(issueKey));
  const sanitized = sanitizeDraftText(source.text, {
    allowlist: policy.allowlist,
    customPrefixes: policy.customPrefixes,
    includeCompliancePii: policy.detectCompliancePii,
  });
  const lines = sanitized.sanitizedText.split(/\r?\n/);
  await guarded(() => atl.addIssueComment('user', issueKey, adfParagraphs(...lines)), `Could not post comment to ${issueKey}`);
  await store.recordAudit(projectKeyOf(issueKey), {
    at: now,
    type: 'SANITIZED_COMMENT_POSTED',
    actor: caller.accountId,
    issueKey,
    detail: { findingsScrubbed: sanitized.findingsCount, occurrencesScrubbed: sanitized.totalOccurrences, via: caller.via },
  });
  return {
    posted: true,
    issueKey,
    findingsScrubbed: sanitized.findingsCount,
    totalOccurrences: sanitized.totalOccurrences,
    sanitizedText: sanitized.sanitizedText,
  };
}

/**
 * 1-click in-place Jira redaction: scrubs ONLY the targeted exposed credential
 * out of a Jira summary, description (ADF), or comment (ADF) using the signed-in
 * user's own Jira edit permissions (`asUser`), while keeping the finding OPEN
 * (`Removed, not rotated`) so teams still rotate the credential at its issuer.
 */
export async function redactSecretInJira(input: unknown, caller: Caller, now = Date.now()) {
  requireUser(caller);
  const source = (input ?? {}) as Record<string, unknown>;
  const issueKey = requireIssueKey(source.issueKey);
  const findingId = typeof source.findingId === 'string' ? source.findingId : '';
  if (!findingId) throw new ShipGateError('INVALID_INPUT', 'findingId is required');

  const issue = await guarded(() => atl.getIssue('user', issueKey), `Work item ${issueKey} was not found or you cannot see it`);
  const record = await store.getIssueScan(issueKey);
  const target = record?.findings.find((f) => f.id === findingId);
  if (!record || !target) throw new ShipGateError('NOT_FOUND', 'Finding not found on this work item');
  if (target.status !== 'OPEN') throw new ShipGateError('CONFLICT', 'Only open findings can be redacted in Jira');
  if (target.location.kind === 'confluence-page' || target.location.kind === 'text') {
    throw new ShipGateError('INVALID_INPUT', 'In-place redaction is available for Jira summaries, descriptions, comments, and custom fields');
  }

  const projectKey = issue.fields.project?.key ?? projectKeyOf(issueKey);
  const [fingerprintKey, policy] = await Promise.all([store.derivedKey('fingerprint'), projectPolicy(projectKey)]);
  const redactOpts = {
    allowlist: policy.allowlist,
    customPrefixes: policy.customPrefixes,
    includeCompliancePii: policy.detectCompliancePii,
    fingerprintKey,
    targetFingerprint: target.fingerprint,
  };

  let redactedCount = 0;
  if (target.location.kind === 'jira-summary') {
    const res = redactTextByFingerprint(issue.fields.summary ?? '', redactOpts);
    redactedCount = res.redactedCount;
    if (redactedCount > 0) {
      await guarded(
        () => atl.updateIssueSummary('user', issueKey, res.text),
        `You do not have Jira permission to edit ${issueKey}`,
      );
    }
  } else if (target.location.kind === 'jira-description') {
    const res = redactAdfDocument(issue.fields.description, redactOpts);
    redactedCount = res.redactedCount;
    if (redactedCount > 0) {
      await guarded(
        () => atl.updateIssueDescription('user', issueKey, res.document),
        `You do not have Jira permission to edit ${issueKey}`,
      );
    }
  } else if (target.location.kind === 'jira-comment') {
    const commentId = target.location.ref;
    if (!/^\d{1,20}$/.test(commentId)) throw new ShipGateError('INVALID_INPUT', 'Invalid Jira comment reference');
    const comment = await guarded(
      () => atl.getIssueComment('user', issueKey, commentId),
      `Comment ${commentId} on ${issueKey} was not found or you cannot edit it`,
    );
    const res = redactAdfDocument(comment.body, redactOpts);
    redactedCount = res.redactedCount;
    if (redactedCount > 0) {
      await guarded(
        () => atl.updateIssueComment('user', issueKey, commentId, res.document),
        `You do not have Jira permission to edit comment ${commentId} on ${issueKey}`,
      );
    }
  } else if (target.location.kind === 'jira-custom-field') {
    const fieldKey = target.location.ref;
    if (!/^customfield_\d{1,12}$/.test(fieldKey)) throw new ShipGateError('INVALID_INPUT', 'Invalid Jira custom field reference');
    const rawVal = issue.fields[fieldKey];
    if (typeof rawVal === 'string') {
      const res = redactTextByFingerprint(rawVal, redactOpts);
      redactedCount = res.redactedCount;
      if (redactedCount > 0) {
        await guarded(
          () => atl.updateIssueCustomField('user', issueKey, fieldKey, res.text),
          `You do not have Jira permission to edit ${fieldKey} on ${issueKey}`,
        );
      }
    } else if (rawVal && typeof rawVal === 'object' && (rawVal as { type?: unknown }).type === 'doc') {
      const res = redactAdfDocument(rawVal, redactOpts);
      redactedCount = res.redactedCount;
      if (redactedCount > 0) {
        await guarded(
          () => atl.updateIssueCustomField('user', issueKey, fieldKey, res.document),
          `You do not have Jira permission to edit ${fieldKey} on ${issueKey}`,
        );
      }
    }
  }

  if (redactedCount === 0) {
    await scanIssue(issueKey, caller, now).catch(() => undefined);
    throw new ShipGateError(
      'CONFLICT',
      'This secret is no longer present in the Jira text. Rotate the credential at its issuer and click Mark rotated.',
    );
  }

  const rescanned = await scanIssue(issueKey, caller, now);
  await store.recordAudit(projectKey, {
    at: now,
    type: 'SECRET_REDACTED_IN_JIRA',
    actor: caller.accountId,
    issueKey,
    detail: {
      findingId: target.id,
      ruleId: target.ruleId,
      locationKind: target.location.kind,
      occurrences: redactedCount,
      via: caller.via,
    },
  });
  await syncIssuePropertyFromScan(rescanned, now);
  return {
    redacted: true,
    issueKey,
    findingId: target.id,
    locationKind: target.location.kind,
    occurrences: redactedCount,
    stillRequiresRotation: true,
  };
}

// ─────────────────────────── Project views ───────────────────────────

export async function projectOverview(projectKey: string, caller: Caller, now = Date.now()) {
  requireUser(caller);
  requireProjectKey(projectKey);
  if (!(await atl.currentUserCanBrowseProject(projectKey).catch(() => false))) {
    throw new ShipGateError('NOT_FOUND', `Project ${projectKey} was not found or you cannot see it`);
  }
  const [scans, gates, pending, audit, storedPolicy, storedTrend] = await Promise.all([
    store.listIssueScans(projectKey),
    store.listGates(`${projectKey}-`),
    store.listPending(`${projectKey}-`),
    store.listAudit(projectKey, 100),
    store.getProjectPolicy(projectKey),
    store.getProjectTrend(projectKey).catch(() => undefined),
  ]);
  const summary: ProjectSummary = summarizeProject(projectKey, scans, gates, pending, now);
  const trend: ProjectTrendPoint[] = upsertProjectTrend(storedTrend, summary, now);
  await store.saveProjectTrend(projectKey, trend).catch(() => undefined);
  const openByIssue = new Map(scans.map((s) => [s.issueKey, openFindings(s.findings)]));
  const gateViews = gates
    .map((g) => {
      const view = toGateView(g, now);
      if (view.lifecycle === 'ACTIVE') {
        const drifted = openByIssue.get(view.issueKey)?.some((f) => f.firstSeenAt > view.issuedAt) ?? false;
        if (drifted) return { ...view, likelyDrifted: true };
      }
      return view;
    })
    .sort((a, b) => b.issuedAt - a.issuedAt)
    .slice(0, 20);
  return {
    summary,
    trend,
    gates: gateViews,
    pending: pending.sort((a, b) => b.requestedAt - a.requestedAt).slice(0, 20),
    audit,
    // listAudit returns newest first; the chain check walks oldest to newest.
    auditChain: verifyAuditChain([...audit].reverse()),
    canApprove: await atl.currentUserCanApprove(projectKey).catch(() => false),
    policy: {
      ...normalizeProjectPolicy(storedPolicy),
      updatedAt: storedPolicy?.updatedAt ?? null,
      updatedBy: storedPolicy?.updatedBy ?? null,
    },
    policyOptions: POLICY_OPTIONS,
  };
}

/** Project admins change the project's release policy; every change is audited. */
export async function saveProjectPolicy(projectKeyInput: unknown, input: unknown, caller: Caller, now = Date.now()) {
  requireUser(caller);
  const projectKey = requireProjectKey(projectKeyInput);
  if (!(await atl.currentUserCanApprove(projectKey).catch(() => false))) {
    throw new ShipGateError('FORBIDDEN', 'Only project or Jira administrators can change the ShipGate policy');
  }
  const validated = validateProjectPolicy(input);
  if (!validated.ok) throw new ShipGateError('INVALID_INPUT', validated.errors.join('; '));
  const before = await projectPolicy(projectKey);
  const changes = policyChanges(before, validated.value);
  if (changes.length === 0) return { policy: validated.value, changed: false, changes };
  await store.saveProjectPolicy({ ...validated.value, projectKey, updatedAt: now, updatedBy: caller.accountId });
  await store.recordAudit(projectKey, {
    at: now,
    type: 'POLICY_UPDATED',
    actor: caller.accountId,
    detail: {
      changes: changes.join('; '),
      minShipScore: validated.value.minShipScore,
      requireRunbook: validated.value.requireRunbook,
      defaultTtlMinutes: validated.value.defaultTtlMinutes,
      defaultMaxUses: validated.value.defaultMaxUses,
      autoCommentOnLeak: validated.value.autoCommentOnLeak,
      requireSeparateApprover: validated.value.requireSeparateApprover,
      blockOnMediumSecrets: validated.value.blockOnMediumSecrets,
      invalidateOnScopeChange: validated.value.invalidateOnScopeChange,
      requireDualProdApproval: validated.value.requireDualProdApproval,
      detectCompliancePii: validated.value.detectCompliancePii,
      allowlist: validated.value.allowlist.join(','),
      customPrefixes: validated.value.customPrefixes.join(','),
    },
  });
  return { policy: validated.value, changed: true, changes };
}

export async function scanProject(
  projectKey: string,
  caller: Caller,
  now = Date.now(),
  options: { mode?: atl.ProjectScanMode; customJql?: string } = {},
) {
  requireUser(caller);
  const safeProject = requireProjectKey(projectKey);
  if (!(await atl.currentUserCanBrowseProject(safeProject).catch(() => false))) {
    throw new ShipGateError('NOT_FOUND', `Project ${safeProject} was not found or you cannot see it`);
  }
  const mode: atl.ProjectScanMode =
    options.mode === 'backfill-90d' || options.mode === 'custom-jql' ? options.mode : 'recent';
  const customJql = typeof options.customJql === 'string' ? options.customJql.trim() : undefined;
  let issueKeys: string[];
  try {
    issueKeys = await atl.searchProjectIssueKeys('user', safeProject, {
      mode,
      ...(customJql ? { customJql } : {}),
      max: mode === 'recent' ? 20 : 50,
    });
  } catch (error) {
    if (error instanceof atl.AtlassianError && error.status === 400) {
      throw new ShipGateError('INVALID_INPUT', 'Invalid Jira JQL filter syntax (omit ORDER BY; project scope is added automatically)');
    }
    if (error instanceof atl.AtlassianError && error.isNotFoundOrForbidden) {
      throw new ShipGateError('NOT_FOUND', `Project ${safeProject} was not found`);
    }
    throw error;
  }
  let scannedIssues = 0;
  let newFindings = 0;
  const queue = [...issueKeys];
  await Promise.all(
    Array.from({ length: 5 }, async () => {
      for (let key = queue.shift(); key; key = queue.shift()) {
        const result = await scanIssue(key, caller, now).catch(() => null);
        if (!result) continue;
        scannedIssues += 1;
        newFindings += result.newFindings.length;
        if (result.newFindings.length > 0) await flagIssue(result, caller.accountId, now);
        await syncIssuePropertyFromScan(result, now);
      }
    }),
  );
  return { scannedIssues, newFindings, mode };
}

/** Adds the alert label, optional redacted warning comment, and an audit event for newly claimed findings on an issue. */
async function flagIssue(scan: IssueScan, actor: string, now: number): Promise<void> {
  const claimed: StoredFinding[] = [];
  for (const finding of scan.newFindings) {
    if (await store.claimFindingFlag(scan.record.issueKey, finding.id, now)) claimed.push(finding);
  }
  if (claimed.length === 0) return;

  const policy = await projectPolicy(scan.record.projectKey);
  const blockingSevs = toShipPolicy(policy).blockingSeverities;
  const blockingNew = claimed.filter((f) => blockingSevs.includes(f.severity));
  if (blockingNew.length > 0 && !(scan.issue.fields.labels ?? []).includes(ALERT_LABEL)) {
    await atl.addIssueLabel(scan.record.issueKey, ALERT_LABEL).catch(() => undefined);
  }
  if (blockingNew.length > 0 && policy.autoCommentOnLeak) {
    const lines = [
      `Keyrook ShipGate detected ${blockingNew.length} newly exposed ${blockingNew.length === 1 ? 'credential' : 'credentials'} on ${scan.record.issueKey}:`,
      ...blockingNew.slice(0, 5).map((f) => {
        const rem = withCurrentRemediation(f).remediation;
        return `• [${f.severity}] ${f.ruleName} (${f.maskedPreview}): ${rem ?? 'Rotate this credential at its issuer.'}`;
      }),
      'Deleting text from Jira does not un-leak a secret. Rotate the credential at its issuer, then click Mark rotated in the ShipGate panel.',
    ];
    await atl.addIssueComment('app', scan.record.issueKey, adfParagraphs(...lines)).catch(() => undefined);
  }
  await store.recordAudit(scan.record.projectKey, {
    at: now,
    type: 'SECRET_DETECTED',
    actor,
    issueKey: scan.record.issueKey,
    detail: {
      count: claimed.length,
      rules: [...new Set(claimed.map((f) => f.ruleId))].join(','),
      highestSeverity: claimed[0]?.severity ?? null,
    },
  });
}

/** Keeps the shipgate-secret-alert label aligned with open blocking findings across both Jira and linked Confluence pages. */
async function syncAlertLabel(issue: atl.JiraIssue, open: readonly Pick<OpenFinding, 'severity'>[], policy: ProjectPolicy): Promise<void> {
  const labels = issue.fields.labels ?? [];
  const blockingSevs = toShipPolicy(policy).blockingSeverities;
  const hasBlocking = open.some((f) => blockingSevs.includes(f.severity));
  if (hasBlocking && !labels.includes(ALERT_LABEL)) {
    await atl.addIssueLabel(issue.key, ALERT_LABEL).catch(() => undefined);
  } else if (!hasBlocking && labels.includes(ALERT_LABEL)) {
    await atl.removeIssueLabel(issue.key, ALERT_LABEL).catch(() => undefined);
  }
}

// ───────────────────── Workflow validators & tools ──────────────────────

export type WorkflowValidatorMode = 'release-gate' | 'secrets-only';

/**
 * Enforces ShipGate policy directly on Jira workflow transitions.
 * Fails closed without echoing raw secrets or stack details.
 */
export async function validateWorkflowTransition(
  issueKeyInput: unknown,
  mode: WorkflowValidatorMode,
  now = Date.now(),
): Promise<{ result: boolean; errorMessage?: string }> {
  if (!isIssueKey(issueKeyInput)) {
    return { result: false, errorMessage: 'ShipGate could not identify the work item key for this transition.' };
  }
  const caller: Caller = { accountId: 'app', principal: 'app', via: 'trigger' };
  try {
    if (mode === 'secrets-only') {
      const scan = await scanIssue(issueKeyInput, caller, now);
      const policy = await projectPolicy(scan.record.projectKey);
      if (scan.newFindings.length > 0) await flagIssue(scan, 'app', now);
      const remoteLinks = await atl.getRemoteLinks(caller.principal, scan.record.issueKey).catch(() => []);
      const linked = parseJiraRemoteLinks(remoteLinks).slice(0, MAX_LINKED_DOCS);
      const linkedDocs: LinkedDoc[] = [];
      const pageFindings: StoredFinding[] = [];
      await Promise.all(
        linked.map(async (doc) => {
          const pageScan = await scanPage(doc.pageId, caller, now, policy.allowlist, policy.customPrefixes, policy.detectCompliancePii).catch(() => null);
          if (pageScan) {
            if (pageScan.newFindings.length > 0) await flagPageFindings(doc.pageId, pageScan.newFindings, 'app', now);
            linkedDocs.push(applyConfluencePageMetadata(doc, pageScan.page));
            pageFindings.push(...pageScan.record.findings);
          } else {
            linkedDocs.push(doc);
          }
        }),
      );
      await syncIssuePropertyFromScan(scan, now, { linkedDocs, pageFindings });
      const blockingSevs = toShipPolicy(policy).blockingSeverities;
      const allFindings = [...scan.record.findings, ...pageFindings];
      const blocking = openFindings(allFindings).filter((f) => blockingSevs.includes(f.severity));
      if (blocking.length === 0) return { result: true };
      const top = blocking[0]!;
      const severityScope = policy.blockOnMediumSecrets ? 'open secret' : 'open high/critical secret';
      const where = top.location.kind === 'confluence-page' ? `linked Confluence page ${top.location.ref}` : issueKeyInput;
      return {
        result: false,
        errorMessage: `ShipGate blocked this transition: ${blocking.length} ${severityScope}${blocking.length === 1 ? '' : 's'} on ${where} (${top.ruleName} ${top.maskedPreview}). Rotate and click Mark rotated in the ShipGate panel.`,
      };
    }

    const evaluation = await evaluate(issueKeyInput, caller, now);
    if (evaluation.assessment.verdict === 'SHIP_READY') return { result: true };
    const rawReason = evaluation.assessment.reasons[0] ?? 'Release gate approval is required.';
    const reason = /[.!?]$/.test(rawReason) ? rawReason : `${rawReason}.`;
    return {
      result: false,
      errorMessage: `ShipGate blocked this transition (${evaluation.assessment.score}/100, ${evaluation.assessment.verdict}): ${reason} Open the ShipGate panel to resolve.`,
    };
  } catch {
    return {
      result: false,
      errorMessage: `ShipGate could not verify ${issueKeyInput} for this transition. Open the ShipGate panel and retry.`,
    };
  }
}

/** Pure in-memory pre-paste sanitizer: stores nothing, logs nothing. Respects the project's literal allowlist & custom prefixes when a project key is supplied. */
export async function sanitizeDraft(textInput: unknown, caller: Caller, projectKeyInput?: string): Promise<SanitizeResult> {
  requireUser(caller);
  if (typeof textInput !== 'string') throw new ShipGateError('INVALID_INPUT', 'Text to sanitize is required');
  const policy = projectKeyInput && PROJECT_KEY.test(projectKeyInput) ? await projectPolicy(projectKeyInput) : undefined;
  return sanitizeDraftText(textInput, {
    allowlist: policy?.allowlist,
    customPrefixes: policy?.customPrefixes,
    includeCompliancePii: policy?.detectCompliancePii,
  });
}

export interface PolicySimulationResult {
  wouldBlock: boolean;
  blockingCount: number;
  totalFindings: number;
  ignoredByAllowlist: number;
  rejectedAllowlistEntries: string[];
  rejectedCustomPrefixes: string[];
  sanitizedText: string;
  findings: SanitizeResult['findings'];
}

/**
 * Pure in-memory dry-run simulator for unsaved project policy settings.
 * Lets security leads verify `Safe literal allowlist`, `Custom token prefixes`,
 * and `Block on Medium` toggles against a sample snippet before clicking Save. Stores nothing.
 */
export async function simulatePolicyDraft(input: unknown, caller: Caller): Promise<PolicySimulationResult> {
  requireUser(caller);
  const body = (typeof input === 'object' && input !== null ? input : {}) as Record<string, unknown>;
  if (typeof body.text !== 'string' || !body.text.trim()) {
    throw new ShipGateError('INVALID_INPUT', 'Paste a sample snippet to test against the draft policy');
  }
  const blockOnMedium = Boolean(body.blockOnMediumSecrets);
  const includeCompliancePii = Boolean(body.detectCompliancePii);
  const rawAllowlist = Array.isArray(body.allowlist) ? body.allowlist.filter((x): x is string => typeof x === 'string') : [];
  const rejectedAllowlistEntries: string[] = [];
  const allowlist: string[] = [];
  for (const raw of rawAllowlist) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    if (trimmed.length < 4 || trimmed.length > 48 || isUnsafeAllowlistEntry(trimmed)) {
      rejectedAllowlistEntries.push(trimmed);
      continue;
    }
    allowlist.push(trimmed);
    if (allowlist.length >= 10) break;
  }

  const rawCustomPrefixes = Array.isArray(body.customPrefixes) ? body.customPrefixes.filter((x): x is string => typeof x === 'string') : [];
  const rejectedCustomPrefixes: string[] = [];
  const customPrefixes: string[] = [];
  for (const raw of rawCustomPrefixes) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    if (!isValidCustomPrefix(trimmed)) {
      rejectedCustomPrefixes.push(trimmed);
      continue;
    }
    customPrefixes.push(trimmed);
    if (customPrefixes.length >= 10) break;
  }

  const baseline = sanitizeDraftText(body.text, { customPrefixes, includeCompliancePii });
  const withAllowlist = sanitizeDraftText(body.text, { allowlist, customPrefixes, includeCompliancePii });
  const blockingSeverities = blockOnMedium ? new Set(['CRITICAL', 'HIGH', 'MEDIUM']) : new Set(['CRITICAL', 'HIGH']);
  const blockingCount = withAllowlist.findings.filter((f) => blockingSeverities.has(f.severity)).length;
  return {
    wouldBlock: blockingCount > 0,
    blockingCount,
    totalFindings: withAllowlist.findingsCount,
    ignoredByAllowlist: Math.max(0, baseline.findingsCount - withAllowlist.findingsCount),
    rejectedAllowlistEntries,
    rejectedCustomPrefixes,
    sanitizedText: withAllowlist.sanitizedText,
    findings: withAllowlist.findings,
  };
}

/** Generates a synthetic leaky log snippet for trying the pre-paste sanitizer without real credentials. */
export async function sampleSanitizeDraft(caller: Caller): Promise<{ sample: string }> {
  requireUser(caller);
  const sample = [
    '# Sample deployment error log (synthetic values, never issued by any provider)',
    `AWS_ACCESS_KEY_ID=AKIA${syntheticCredential(16, UPPER)}`,
    `GITHUB_TOKEN=ghp_${syntheticCredential(36)}`,
    `DATABASE_URL=postgres://deploy:${syntheticCredential(20)}@checkout-db.internal:5432/checkout`,
    'Error: migration timed out on step 3/5 (retry with increased pool timeout).',
  ].join('\n');
  return { sample };
}

/** Portable Markdown + JSON release attestation for a single Jira work item. */
export async function issueAttestation(issueKeyInput: unknown, caller: Caller, now = Date.now()): Promise<ReleaseAttestation> {
  requireUser(caller);
  const evaluation = await evaluate(issueKeyInput, caller, now);
  const audit = await store.listAudit(evaluation.issue.projectKey, 100);
  return buildIssueAttestation({
    issueKey: evaluation.issue.key,
    projectKey: evaluation.issue.projectKey,
    summary: evaluation.issue.summary,
    assessment: evaluation.assessment,
    findings: evaluation.findings,
    gates: evaluation.gates,
    policy: evaluation.policy,
    auditChain: verifyAuditChain([...audit].reverse()),
    auditHeadHash: audit[0]?.hash ?? null,
    generatedAt: now,
  });
}

/** Portable Markdown + JSON compliance snapshot for an entire Jira project. */
export async function projectAttestation(projectKey: string, caller: Caller, now = Date.now()): Promise<ReleaseAttestation> {
  const overview = await projectOverview(projectKey, caller, now);
  return buildProjectAttestation({
    summary: overview.summary,
    policy: overview.policy,
    gates: overview.gates,
    audit: overview.audit,
    auditChain: overview.auditChain,
    generatedAt: now,
  });
}

/** Lists Jira projects visible to the signed-in user for the dashboard gadget picker. */
export async function listAccessibleProjects(caller: Caller): Promise<Array<{ key: string; name: string }>> {
  requireUser(caller);
  const projects = await atl.listProjects('user').catch(() => []);
  return projects.sort((a, b) => a.name.localeCompare(b.name));
}

/** Lists non-archived Jira Fix Versions for a project (unreleased first). */
export async function listProjectReleases(projectKeyInput: string, caller: Caller): Promise<atl.JiraVersion[]> {
  requireUser(caller);
  const projectKey = requireProjectKey(projectKeyInput);
  return atl.listProjectVersions('user', projectKey).catch(() => []);
}

export interface SignedReleaseDecisionView extends ReleaseDecisionRecord {
  verified: boolean;
}

export interface ReleaseTrainEvaluation {
  report: ReleaseTrainReport;
  attestation: ReleaseAttestation;
  decisions: SignedReleaseDecisionView[];
  auditChainOk: boolean;
  auditCount: number;
  auditHeadHash: string | null;
}

const MAX_RELEASE_ISSUES = 15;
const RELEASE_BATCH_SIZE = 5;

/**
 * Evaluates every Jira work item in a Fix Version (Release Train) and its linked
 * Confluence runbooks to produce a single fail-closed Go / No-Go release verdict.
 */
export async function evaluateReleaseVersion(
  input: { projectKey?: unknown; versionName?: unknown },
  caller: Caller,
  now = Date.now(),
): Promise<ReleaseTrainEvaluation> {
  requireUser(caller);
  const rawProject = typeof input.projectKey === 'string' ? input.projectKey.trim().toUpperCase() : '';
  const projectKey = requireProjectKey(rawProject);
  if (!(await atl.currentUserCanBrowseProject(projectKey).catch(() => false))) {
    throw new ShipGateError('NOT_FOUND', `Project ${projectKey} was not found or you cannot see it`);
  }
  const versions = await atl.listProjectVersions('user', projectKey).catch(() => []);

  let versionName = typeof input.versionName === 'string' ? input.versionName.trim() : '';
  let matchedVersion: atl.JiraVersion | undefined;
  if (versionName) {
    matchedVersion = versions.find((v) => v.name.toLowerCase() === versionName.toLowerCase());
    if (matchedVersion) versionName = matchedVersion.name;
  } else {
    matchedVersion = versions.find((v) => !v.released) ?? versions[0];
    versionName = matchedVersion?.name ?? '';
  }

  if (!versionName) {
    throw new ShipGateError('INVALID_INPUT', `Specify a Fix Version name or create a Release version in Jira project ${projectKey}`);
  }

  const { keys, truncated } = await atl.searchVersionIssueKeys('user', projectKey, versionName, MAX_RELEASE_ISSUES);
  const items: ReleaseTrainItem[] = [];

  for (let i = 0; i < keys.length; i += RELEASE_BATCH_SIZE) {
    const chunk = keys.slice(i, i + RELEASE_BATCH_SIZE);
    const settled = await Promise.all(
      chunk.map(async (key): Promise<ReleaseTrainItem | null> => {
        try {
          const ev = await evaluate(key, caller, now);
          const open = openFindings(ev.findings);
          const blockingSevs = toShipPolicy(ev.policy).blockingSeverities;
          const activeValid = ev.gates.filter((g) => g.lifecycle === 'ACTIVE' && g.check.valid).length;
          const drifted = ev.gates.filter((g) => g.lifecycle === 'ACTIVE' && !g.check.valid).length;
          return {
            issueKey: ev.issue.key,
            summary: ev.issue.summary,
            status: ev.issue.status,
            verdict: ev.assessment.verdict,
            score: ev.assessment.score,
            openSecrets: open.length,
            blockingSecrets: open.filter((f) => blockingSevs.includes(f.severity)).length,
            unresolvedBlockers: ev.assessment.counts.unresolvedBlockers,
            activeGates: activeValid,
            driftedGates: drifted,
            pendingGates: ev.pending.length,
            reasons: ev.assessment.reasons,
          };
        } catch {
          return null;
        }
      }),
    );
    for (const item of settled) if (item) items.push(item);
  }

  const report = summarizeReleaseTrain({
    projectKey,
    versionName,
    ...(matchedVersion?.id ? { versionId: matchedVersion.id } : {}),
    released: matchedVersion?.released ?? false,
    ...(matchedVersion?.releaseDate ? { releaseDate: matchedVersion.releaseDate } : {}),
    items,
    truncated: truncated || items.length < keys.length,
    evaluatedAt: now,
  });

  const [audit, rawDecisions, gateKey] = await Promise.all([
    store.listAudit(projectKey, 100),
    store.listReleaseDecisions(projectKey, versionName).catch(() => []),
    store.derivedKey('gate-signing'),
  ]);
  const decisions: SignedReleaseDecisionView[] = rawDecisions.map((d) => ({ ...d, verified: verifyReleaseDecision(d, gateKey) }));
  const auditChain = verifyAuditChain([...audit].reverse());
  const auditHeadHash = audit[0]?.hash ?? null;
  const attestation = buildReleaseTrainAttestation({ report, auditChain, auditHeadHash, latestDecision: decisions[0] ?? null });

  return {
    report,
    attestation,
    decisions,
    auditChainOk: auditChain.ok,
    auditCount: audit.length,
    auditHeadHash: auditHeadHash ? auditHeadHash.slice(0, 12) : null,
  };
}

/**
 * Cryptographically locks and signs an immutable, numbered Release-Train Go / Conditional-Go
 * Decision Record (`#1`, `#2`, ...) with HMAC-SHA256 for SOC 2 / ISO 27001 change-advisory evidence.
 * Fails closed whenever blocking secrets remain open.
 */
export async function signReleaseDecisionRecord(
  input: { projectKey?: unknown; versionName?: unknown; rationale?: unknown; acknowledgedRisks?: unknown },
  caller: Caller,
  now = Date.now(),
): Promise<{ decision: SignedReleaseDecisionView }> {
  requireUser(caller);
  const rawProject = typeof input.projectKey === 'string' ? input.projectKey.trim().toUpperCase() : '';
  const projectKey = requireProjectKey(rawProject);
  if (!(await atl.currentUserCanApprove(projectKey).catch(() => false))) {
    throw new ShipGateError('FORBIDDEN', 'Only project or Jira administrators can lock and sign release-train decisions');
  }
  const evaluation = await evaluateReleaseVersion({ projectKey, versionName: input.versionName }, caller, now);
  const { report } = evaluation;
  if (report.verdict === 'NO_GO_SECRETS') {
    throw new ShipGateError('BLOCKED', 'Cannot sign a release decision while unrotated blocking secrets remain open in this Fix Version');
  }
  if (report.verdict === 'EMPTY') {
    throw new ShipGateError('INVALID_INPUT', 'Cannot sign a release decision for a Fix Version with zero work items');
  }
  const acknowledgedRisks = typeof input.acknowledgedRisks === 'string' ? input.acknowledgedRisks.trim() : '';
  if (report.verdict !== 'GO' && acknowledgedRisks.length < 5) {
    throw new ShipGateError(
      'INVALID_INPUT',
      'Provide a brief risk acknowledgement (at least 5 characters) to sign a Conditional Go decision',
    );
  }
  const outcome = report.verdict === 'GO' ? 'APPROVED_GO' : 'CONDITIONAL_GO';
  const [existing, gateKey, latestAudit, policy] = await Promise.all([
    store.listReleaseDecisions(projectKey, report.versionName),
    store.derivedKey('gate-signing'),
    store.listAudit(projectKey, 1),
    projectPolicy(projectKey),
  ]);
  const decisionNumber = (existing[0]?.decisionNumber ?? 0) + 1;
  const redactOpts = { customPrefixes: policy.customPrefixes, includeCompliancePii: true };
  const record = signReleaseDecision(
    {
      decisionId: randomUUID(),
      decisionNumber,
      projectKey,
      versionName: report.versionName,
      outcome,
      verdict: report.verdict,
      readinessScore: report.readinessScore,
      totalIssues: report.totalIssues,
      shipReadyIssues: report.counts.shipReady,
      openSecrets: report.counts.openSecrets,
      blockingSecrets: report.counts.blockingSecrets,
      driftedGates: report.counts.driftedGates,
      truncated: report.truncated,
      itemSnapshots: report.items.map((item) => ({
        issueKey: item.issueKey,
        verdict: item.verdict,
        score: item.score,
        openSecrets: item.openSecrets,
      })),
      rationale: redactText(typeof input.rationale === 'string' ? input.rationale : '', redactOpts),
      acknowledgedRisks: redactText(acknowledgedRisks, redactOpts),
      signedBy: caller.accountId,
      signedAt: now,
      auditHeadHash: latestAudit[0]?.hash ?? null,
    },
    gateKey,
  );
  await store.saveReleaseDecision(record);
  await store.recordAudit(projectKey, {
    at: now,
    type: 'RELEASE_DECISION_SIGNED',
    actor: caller.accountId,
    detail: {
      versionName: record.versionName,
      decisionNumber: record.decisionNumber,
      outcome: record.outcome,
      verdict: record.verdict,
      readinessScore: record.readinessScore,
      totalIssues: record.totalIssues,
      signaturePrefix: record.signature.slice(0, 16),
    },
  });
  return { decision: { ...record, verified: true } };
}

/** Live release readiness (work item), release train (PROJECT@version), or security hygiene (project) card payload for the Confluence native macro. */
export async function confluenceMacroState(targetInput: unknown, caller: Caller, now = Date.now()) {
  requireUser(caller);
  const target = parseReleaseMacroTarget(targetInput);
  if (target?.mode === 'issue') {
    const evaluation = await evaluate(target.issueKey, caller, now);
    const audit = await store.listAudit(evaluation.issue.projectKey, 100);
    const auditChain = verifyAuditChain([...audit].reverse());
    const open = openFindings(evaluation.findings);
    const blockingSevs = toShipPolicy(evaluation.policy).blockingSeverities;
    const activeValid = evaluation.gates.filter((g) => g.check.valid);
    const topGate = activeValid[0] ?? null;
    return {
      mode: 'issue' as const,
      issueKey: evaluation.issue.key,
      summary: evaluation.issue.summary,
      status: evaluation.issue.status,
      projectKey: evaluation.issue.projectKey,
      score: evaluation.assessment.score,
      verdict: evaluation.assessment.verdict,
      minShipScore: evaluation.policy.minShipScore,
      reasons: evaluation.assessment.reasons,
      openSecrets: open.length,
      blockingSecrets: open.filter((f) => blockingSevs.includes(f.severity)).length,
      unresolvedBlockers: evaluation.assessment.counts.unresolvedBlockers,
      linkedDocs: evaluation.docs.length,
      activeGates: activeValid.length,
      pendingGates: evaluation.pending.length,
      activeGate: topGate
        ? {
            gateId: topGate.gateId,
            scope: topGate.scope,
            expiresAt: topGate.expiresAt,
            remainingUses: Math.max(0, topGate.maxUses - topGate.usesConsumed),
            approverAccountId: topGate.approverAccountId,
            ...(topGate.coApproverAccountId ? { coApproverAccountId: topGate.coApproverAccountId } : {}),
          }
        : null,
      twgStatus: evaluation.assessment.twgStatus,
      auditChainOk: auditChain.ok,
      auditCount: audit.length,
      auditHeadHash: audit[0]?.hash ? audit[0].hash.slice(0, 12) : null,
      contextHash: evaluation.assessment.contextHash.slice(0, 12),
      evaluatedAt: evaluation.evaluatedAt,
    };
  }
  if (target?.mode === 'release') {
    const train = await evaluateReleaseVersion({ projectKey: target.projectKey, versionName: target.versionName }, caller, now);
    return {
      mode: 'release' as const,
      projectKey: train.report.projectKey,
      versionName: train.report.versionName,
      released: train.report.released,
      ...(train.report.releaseDate ? { releaseDate: train.report.releaseDate } : {}),
      verdict: train.report.verdict,
      readinessScore: train.report.readinessScore,
      totalIssues: train.report.totalIssues,
      truncated: train.report.truncated,
      counts: train.report.counts,
      blockingReasons: train.report.blockingReasons,
      items: train.report.items.slice(0, 8),
      latestDecision: train.decisions[0]
        ? {
            decisionNumber: train.decisions[0].decisionNumber,
            outcome: train.decisions[0].outcome,
            signedAt: train.decisions[0].signedAt,
            verified: train.decisions[0].verified,
          }
        : null,
      auditChainOk: train.auditChainOk,
      auditCount: train.auditCount,
      auditHeadHash: train.auditHeadHash,
      evaluatedAt: train.report.evaluatedAt,
    };
  }
  if (target?.mode === 'project') {
    const overview = await projectOverview(target.projectKey, caller, now);
    return {
      mode: 'project' as const,
      projectKey: overview.summary.projectKey,
      hygieneScore: overview.summary.hygieneScore,
      issuesScanned: overview.summary.issuesScanned,
      issuesWithOpenFindings: overview.summary.issuesWithOpenFindings,
      openFindings: overview.summary.openFindings,
      rotatedFindings: overview.summary.rotatedFindings,
      dismissedFindings: overview.summary.dismissedFindings,
      sla: overview.summary.sla,
      gates: overview.summary.gates,
      auditChainOk: overview.auditChain.ok,
      auditCount: overview.audit.length,
      auditHeadHash: overview.audit[0]?.hash ? overview.audit[0].hash.slice(0, 12) : null,
      riskiestIssues: overview.summary.riskiestIssues.slice(0, 3),
      evaluatedAt: now,
    };
  }
  throw new ShipGateError('INVALID_INPUT', 'Enter a Jira work item (PLAT-33510), release version (PLAT@v2.4.0), or project key (PLAT)');
}

/** Fast dynamic Confluence byline label driven by stored scan findings (no extra Confluence API call). */
export async function pageBylineProperties(pageId: unknown): Promise<{ title: string; tooltip: string }> {
  const id = typeof pageId === 'string' || typeof pageId === 'number' ? String(pageId) : '';
  if (!/^\d{1,20}$/.test(id)) {
    return { title: 'ShipGate', tooltip: 'Scan this page for exposed secrets or sanitize a draft' };
  }
  const record = await store.getPageScan(id).catch(() => undefined);
  if (!record) {
    return { title: 'ShipGate', tooltip: 'Scan this page for exposed secrets or sanitize a draft' };
  }
  const open = openFindings(record.findings);
  if (open.length > 0) {
    return {
      title: `ShipGate: ${open.length} secret${open.length === 1 ? '' : 's'}`,
      tooltip: `${open.length} exposed credential${open.length === 1 ? '' : 's'} detected on this page. Open to inspect rotation steps.`,
    };
  }
  return {
    title: 'ShipGate: Clean',
    tooltip: 'No exposed credentials detected on this page. Open to rescan or sanitize a draft.',
  };
}

/** Compact project hygiene summary for the Jira dashboard gadget. */
export async function dashboardGadgetSummary(projectKeyInput: unknown, caller: Caller, now = Date.now()) {
  const projectKey = requireProjectKey(typeof projectKeyInput === 'string' ? projectKeyInput.trim().toUpperCase() : '');
  const overview = await projectOverview(projectKey, caller, now);
  return {
    projectKey: overview.summary.projectKey,
    hygieneScore: overview.summary.hygieneScore,
    issuesScanned: overview.summary.issuesScanned,
    issuesWithOpenFindings: overview.summary.issuesWithOpenFindings,
    openFindings: overview.summary.openFindings,
    rotatedFindings: overview.summary.rotatedFindings,
    sla: overview.summary.sla,
    gates: overview.summary.gates,
    auditChainOk: overview.auditChain.ok,
    auditCount: overview.audit.length,
    riskiestIssues: overview.summary.riskiestIssues.slice(0, 3),
    updatedAt: now,
  };
}

export interface IssueReadinessProperty {
  verdict: Verdict;
  score: number;
  openSecrets: number;
  activeGates: number;
  updatedAt: string;
}

/** Syncs zero-secret, JQL-indexed readiness metadata onto a Jira work item entity property. */
async function syncIssueProperty(
  issueKey: string,
  assessment: Pick<ShipAssessment, 'verdict' | 'score'>,
  openSecrets: number,
  activeGates: number,
  now: number,
): Promise<void> {
  const prop: IssueReadinessProperty = {
    verdict: assessment.verdict,
    score: assessment.score,
    openSecrets,
    activeGates,
    updatedAt: new Date(now).toISOString(),
  };
  await atl.setIssueProperty('app', issueKey, READINESS_PROPERTY_KEY, prop).catch(() => undefined);
}

/** Entity-property sync for background triggers, batch scans, and mutations — includes linked Confluence docs so JQL stays consistent with the panel. */
async function syncIssuePropertyFromScan(
  scan: IssueScan,
  now: number,
  preloaded?: { linkedDocs: LinkedDoc[]; pageFindings: StoredFinding[] },
): Promise<void> {
  let linkedDocs: LinkedDoc[];
  let pageFindings: StoredFinding[];
  if (preloaded) {
    linkedDocs = preloaded.linkedDocs;
    pageFindings = preloaded.pageFindings;
  } else {
    const remoteLinks = await atl.getRemoteLinks('app', scan.record.issueKey).catch(() => []);
    const linked = parseJiraRemoteLinks(remoteLinks).slice(0, MAX_LINKED_DOCS);
    linkedDocs = [];
    pageFindings = [];
    await Promise.all(
      linked.map(async (doc) => {
        const [page, storedPage] = await Promise.all([
          atl.getConfluencePage('app', doc.pageId).catch(() => null),
          store.getPageScan(doc.pageId).catch(() => undefined),
        ]);
        linkedDocs.push(page ? applyConfluencePageMetadata(doc, page) : doc);
        if (storedPage) pageFindings.push(...storedPage.findings);
      }),
    );
  }

  const allFindings = [...scan.record.findings, ...pageFindings];
  const open = openFindings(allFindings);
  const openRefs: OpenFinding[] = open.map((f) => ({ id: f.id, ruleId: f.ruleId, severity: f.severity, location: f.location }));
  const blockers = parseJiraIssueLinks(scan.issue);
  const unresolved = blockers.filter((b) => b.statusCategory !== 'done').map((b) => b.key);
  const [gates, policy, gateKey] = await Promise.all([
    store.listGates(`${scan.record.issueKey}:`),
    projectPolicy(scan.record.projectKey),
    store.derivedKey('gate-signing'),
  ]);
  const scopeBinding = scopeBindingOf(scan.issue, policy);
  const contextHash = computeContextHash({
    issueKey: scan.record.issueKey,
    openFindings: openRefs,
    unresolvedBlockerKeys: unresolved,
    ...(scopeBinding ? { scopeBinding } : {}),
  });
  const activeValidGates = gates.filter((g) => verifyGate(g, { key: gateKey, now, currentContextHash: contextHash }).valid).length;
  const assessment = assessRelease(
    {
      issueKey: scan.record.issueKey,
      issueStatusCategory: parseIssueStatusCategory(scan.issue),
      assigneeAccountId: parseIssueAssignee(scan.issue),
      openFindings: openRefs,
      signals: { ...EMPTY_SIGNALS, blockers, linkedDocs },
      twgStatus: 'unavailable',
      hasActiveApproval: activeValidGates > 0,
      ...(scopeBinding ? { scopeBinding } : {}),
      now,
    },
    toShipPolicy(policy),
  );
  await syncIssueProperty(scan.record.issueKey, assessment, open.length, activeValidGates, now);
  await syncAlertLabel(scan.issue, openRefs, policy);
}

/** Refreshes the JQL entity property from stored scan + gate state (no extra Confluence or TWG calls). */
async function syncIssuePropertyFromStored(issueKey: string, now: number): Promise<void> {
  const [issue, record] = await Promise.all([atl.getIssue('app', issueKey).catch(() => null), store.getIssueScan(issueKey)]);
  if (!issue || !record) return;
  await syncIssuePropertyFromScan({ issue, record, newFindings: [] }, now);
}

// ─────────────────────────────── Triggers ───────────────────────────────

export async function handleIssueEvent(issueKey: unknown, now = Date.now()): Promise<{ newFindings: number }> {
  const caller: Caller = { accountId: 'trigger', principal: 'app', via: 'trigger' };
  const scan = await scanIssue(issueKey, caller, now);
  if (scan.newFindings.length > 0) await flagIssue(scan, 'trigger', now);
  await syncIssuePropertyFromScan(scan, now);
  return { newFindings: scan.newFindings.length };
}

export async function handlePageEvent(pageId: unknown, now = Date.now()): Promise<{ newFindings: number }> {
  if (typeof pageId !== 'string' && typeof pageId !== 'number') return { newFindings: 0 };
  const caller: Caller = { accountId: 'trigger', principal: 'app', via: 'trigger' };
  const scan = await scanPage(String(pageId), caller, now);
  if (scan.newFindings.length > 0) {
    await flagPageFindings(String(pageId), scan.newFindings, 'trigger', now);
  }
  return { newFindings: scan.newFindings.length };
}

// ───────────────────────────── Demo seeding ─────────────────────────────

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';

/** Random, structurally valid but never-issued credentials for the demo issue. */
function syntheticCredential(length: number, alphabet = ALNUM): string {
  const bytes = randomBytes(length);
  let out = '';
  for (let i = 0; i < length; i += 1) out += alphabet[(bytes[i] ?? 0) % alphabet.length];
  return out;
}

const adfParagraphs = (...lines: string[]) => ({
  type: 'doc',
  version: 1,
  content: lines.map((line) => ({ type: 'paragraph', content: line ? [{ type: 'text', text: line }] : [] })),
});

/** Creates a realistic "leaky deploy ticket" so judges see detection in seconds. */
export async function seedDemoIssue(projectKey: string, caller: Caller, now = Date.now()) {
  requireUser(caller);
  requireProjectKey(projectKey);
  const description = adfParagraphs(
    'Deploy checkout-service v2.4 to production this Friday.',
    'Pipeline kept failing, so I pasted the deploy credentials here for whoever picks this up:',
    `AWS_ACCESS_KEY_ID=AKIA${syntheticCredential(16, UPPER)}`,
    `GITHUB_TOKEN=ghp_${syntheticCredential(36)}`,
    '',
    'These are ShipGate synthetic demo credentials: random values that were never issued by any provider.',
  );
  const issueType = await atl.pickCreatableIssueType('user', projectKey);
  const created = await guarded(
    () => atl.createIssue('user', { projectKey, summary: 'ShipGate demo: deploy checkout-service v2.4', description, labels: [DEMO_LABEL], issueType }),
    `Could not create a demo work item in ${projectKey}`,
  );
  await atl
    .addIssueComment('user', created.key, adfParagraphs(`DB for the smoke test: postgres://deploy:${syntheticCredential(20)}@checkout-db.prod.internal:5432/checkout`))
    .catch(() => undefined);
  const scan = await scanIssue(created.key, caller, now);
  if (scan.newFindings.length > 0) await flagIssue(scan, caller.accountId, now);
  await syncIssuePropertyFromScan(scan, now);
  return { issueKey: created.key, findings: scan.newFindings.length };
}

function uniq(values: readonly string[]): string[] {
  return [...new Set(values)].sort();
}
