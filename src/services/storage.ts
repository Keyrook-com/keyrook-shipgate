/**
 * Forge KVS persistence. Only redacted data is stored: masked previews,
 * fingerprints, rule ids, locations. The master key lives in the KVS secret
 * store and is never returned to any caller.
 *
 * Key layout (prefix queries keep project views cheap):
 *   scan:issue:<ISSUE-KEY>             IssueScanRecord
 *   scan:page:<pageId>                 PageScanRecord
 *   pending:<ISSUE-KEY>:<gateId>       PendingGate
 *   gate:<ISSUE-KEY>:<gateId>          GateRecord
 *   gateuse:<gateId>:<n>               marker claimed atomically per use
 *   audit:<SCOPE>:<inverted seq>       AuditEvent (newest first in key order)
 *   audit-head:<SCOPE>                 last AuditEvent of the scope
 *   privacy:report                     PersonalDataReportState
 *   policy:<PROJECT>                   StoredProjectPolicy (updatedBy is swept by services/privacy.ts)
 */
import { kvs, WhereConditions } from '@forge/kvs';
import { appendAudit, type AuditEvent, type AuditInput } from '../core/audit';
import { generateKey, hmacSha256Hex } from '../core/crypto-utils';
import type { StoredFinding } from '../core/findings';
import type { GateRecord, PendingGate } from '../core/gate-engine';
import type { StoredProjectPolicy } from '../core/policy';
import type { ProjectTrendPoint } from '../core/project-summary';
import type { ReleaseDecisionRecord } from '../core/release-train';

const MASTER_KEY = 'shipgate:master-key';
const MAX_SEQ = 9_999_999_999;

export interface IssueScanRecord {
  issueKey: string;
  issueId: string;
  projectKey: string;
  summary: string;
  scannedAt: number;
  findings: StoredFinding[];
}

export interface PageScanRecord {
  pageId: string;
  title: string;
  scannedAt: number;
  findings: StoredFinding[];
}

export interface PersonalDataReportState {
  lastReportAt: number;
  accounts: number;
  closed: number;
}

export const keys = {
  issueScan: (issueKey: string) => `scan:issue:${issueKey}`,
  pageScan: (pageId: string) => `scan:page:${pageId}`,
  pending: (issueKey: string, gateId: string) => `pending:${issueKey}:${gateId}`,
  gate: (issueKey: string, gateId: string) => `gate:${issueKey}:${gateId}`,
  gateUse: (gateId: string, n: number) => `gateuse:${gateId}:${n}`,
  findingFlag: (scopeRef: string, findingId: string) => `flag:${scopeRef}:${findingId}`,
  audit: (scope: string, seq: number) => `audit:${scope}:${String(MAX_SEQ - seq).padStart(10, '0')}`,
  auditHead: (scope: string) => `audit-head:${scope}`,
  personalDataReport: 'privacy:report',
  policy: (projectKey: string) => `policy:${projectKey}`,
  releaseDecision: (projectKey: string, versionKey: string, num: number) =>
    `release-decision:${projectKey}:${versionKey}:${String(num).padStart(6, '0')}`,
  projectTrend: (projectKey: string) => `trend:${projectKey}`,
};

/** FAIL_IF_EXISTS rejections surface as ForgeKvsAPIError (HTTP 409); the exact code string is undocumented. */
function isKeyConflict(error: unknown): boolean {
  const details = error as { code?: unknown; responseDetails?: { status?: number } };
  if (details?.responseDetails?.status === 409) return true;
  const message = error instanceof Error ? error.message : '';
  return /already.?exists|FAIL_IF_EXISTS|conflict/i.test(`${String(details?.code ?? '')} ${message}`);
}

/** Per-installation master key, created on first use. Purpose-specific keys are derived from it. */
async function masterKey(): Promise<string> {
  const existing = await kvs.getSecret<string>(MASTER_KEY);
  if (existing) return existing;
  try {
    await kvs.setSecret(MASTER_KEY, generateKey(), { keyPolicy: 'FAIL_IF_EXISTS' });
  } catch (error) {
    if (!isKeyConflict(error)) throw error;
  }
  const created = await kvs.getSecret<string>(MASTER_KEY);
  if (!created) throw new Error('ShipGate could not initialise its signing key');
  return created;
}

export async function derivedKey(purpose: 'gate-signing' | 'fingerprint'): Promise<string> {
  return hmacSha256Hex(await masterKey(), `shipgate:${purpose}:v1`);
}

export const getIssueScan = (issueKey: string) => kvs.get<IssueScanRecord>(keys.issueScan(issueKey));
export const saveIssueScan = (record: IssueScanRecord) => kvs.set(keys.issueScan(record.issueKey), record);
export const getPageScan = (pageId: string) => kvs.get<PageScanRecord>(keys.pageScan(pageId));
export const savePageScan = (record: PageScanRecord) => kvs.set(keys.pageScan(record.pageId), record);

export const getGate = (issueKey: string, gateId: string) => kvs.get<GateRecord>(keys.gate(issueKey, gateId));
export const saveGate = (record: GateRecord) => kvs.set(keys.gate(record.claims.issueKey, record.claims.gateId), record);
export const getPending = (issueKey: string, gateId: string) => kvs.get<PendingGate>(keys.pending(issueKey, gateId));
export const savePending = (pending: PendingGate) => kvs.set(keys.pending(pending.issueKey, pending.gateId), pending);
export const deletePending = (issueKey: string, gateId: string) => kvs.delete(keys.pending(issueKey, gateId));

/** Claims use number `n` of a gate. Returns false if another caller claimed it first. */
export async function claimGateUse(gateId: string, n: number, by: string, at: number): Promise<boolean> {
  try {
    await kvs.set(keys.gateUse(gateId, n), { by, at }, { keyPolicy: 'FAIL_IF_EXISTS' });
    return true;
  } catch (error) {
    if (isKeyConflict(error)) return false;
    throw error;
  }
}

/** Atomically claims first-time alerting for a finding so concurrent triggers and UI scans never double-comment or double-audit. */
export async function claimFindingFlag(scopeRef: string, findingId: string, at: number): Promise<boolean> {
  try {
    await kvs.set(keys.findingFlag(scopeRef, findingId), { at }, { keyPolicy: 'FAIL_IF_EXISTS' });
    return true;
  } catch (error) {
    if (isKeyConflict(error)) return false;
    throw error;
  }
}

/** All values whose key starts with `prefix`, up to `max` (KVS query pages are ≤ 100). */
export async function listByPrefix<T>(prefix: string, max = 200): Promise<Array<{ key: string; value: T }>> {
  const out: Array<{ key: string; value: T }> = [];
  let cursor: string | undefined;
  do {
    let query = kvs.query().where('key', WhereConditions.beginsWith(prefix)).limit(Math.min(100, max - out.length));
    if (cursor) query = query.cursor(cursor);
    const page = await query.getMany<T>();
    out.push(...page.results.map((r) => ({ key: r.key, value: r.value })));
    cursor = page.nextCursor;
  } while (cursor && out.length < max);
  return out;
}

/** Every value whose key starts with `prefix`, one KVS page at a time, for full sweeps. */
export async function* iterateByPrefix(prefix: string): AsyncGenerator<{ key: string; value: unknown }> {
  let cursor: string | undefined;
  do {
    let query = kvs.query().where('key', WhereConditions.beginsWith(prefix)).limit(100);
    if (cursor) query = query.cursor(cursor);
    const page = await query.getMany<unknown>();
    for (const r of page.results) yield { key: r.key, value: r.value };
    cursor = page.nextCursor;
  } while (cursor);
}

/** Overwrites a record found by a sweep. Only the personal data eraser uses this. */
export const replaceRecord = (key: string, value: unknown) => kvs.set(key, value);

export const getProjectPolicy = (projectKey: string) => kvs.get<StoredProjectPolicy>(keys.policy(projectKey));
export const saveProjectPolicy = (record: StoredProjectPolicy) => kvs.set(keys.policy(record.projectKey), record);

export function releaseVersionKey(versionName: string): string {
  return versionName
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '_')
    .slice(0, 64) || 'version';
}

export const saveReleaseDecision = (record: ReleaseDecisionRecord) =>
  kvs.set(keys.releaseDecision(record.projectKey, releaseVersionKey(record.versionName), record.decisionNumber), record);

export const listReleaseDecisions = (projectKey: string, versionName: string, max = 25) =>
  listByPrefix<ReleaseDecisionRecord>(`release-decision:${projectKey}:${releaseVersionKey(versionName)}:`, max).then((rows) =>
    rows.map((r) => r.value).sort((a, b) => b.decisionNumber - a.decisionNumber),
  );

export const getProjectTrend = (projectKey: string) => kvs.get<ProjectTrendPoint[]>(keys.projectTrend(projectKey));
export const saveProjectTrend = (projectKey: string, points: ProjectTrendPoint[]) => kvs.set(keys.projectTrend(projectKey), points);

export const getPersonalDataReportState = () => kvs.get<PersonalDataReportState>(keys.personalDataReport);
export const savePersonalDataReportState = (state: PersonalDataReportState) => kvs.set(keys.personalDataReport, state);

export const listIssueScans = (projectKey: string, max = 200) =>
  listByPrefix<IssueScanRecord>(`scan:issue:${projectKey}-`, max).then((rows) => rows.map((r) => r.value));
export const listPageScans = (max = 200) =>
  listByPrefix<PageScanRecord>('scan:page:', max).then((rows) => rows.map((r) => r.value));
export const listGates = (issueOrProjectPrefix: string, max = 200) =>
  listByPrefix<GateRecord>(`gate:${issueOrProjectPrefix}`, max).then((rows) => rows.map((r) => r.value));
export const listPending = (issueOrProjectPrefix: string, max = 200) =>
  listByPrefix<PendingGate>(`pending:${issueOrProjectPrefix}`, max).then((rows) => rows.map((r) => r.value));
export const listAudit = (scope: string, max = 25) =>
  listByPrefix<AuditEvent>(`audit:${scope}:`, max).then((rows) => rows.map((r) => r.value));

/**
 * Appends to a scope's hash chain. Each sequence slot is claimed with
 * FAIL_IF_EXISTS, so concurrent writers can't fork the chain; a loser re-reads
 * the head and retries.
 */
export async function recordAudit(scope: string, input: AuditInput, attempts = 5): Promise<AuditEvent> {
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    const head = await kvs.get<AuditEvent>(keys.auditHead(scope));
    const previous = head ? await latestFrom(scope, head) : null;
    const event = appendAudit(previous, input);
    try {
      await kvs.set(keys.audit(scope, event.seq), event, { keyPolicy: 'FAIL_IF_EXISTS' });
    } catch (error) {
      if (isKeyConflict(error)) continue;
      throw error;
    }
    await kvs.set(keys.auditHead(scope), event);
    return event;
  }
  throw new Error('Audit trail is busy; try again');
}

/** The head pointer can lag behind a concurrent writer; walk forward to the real tail. */
async function latestFrom(scope: string, head: AuditEvent): Promise<AuditEvent> {
  let current = head;
  for (let i = 0; i < 10; i += 1) {
    const next = await kvs.get<AuditEvent>(keys.audit(scope, current.seq + 1));
    if (!next) return current;
    current = next;
  }
  return current;
}
