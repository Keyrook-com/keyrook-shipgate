/**
 * Personal data reporting, as Atlassian requires of apps that store account IDs
 * (https://developer.atlassian.com/platform/forge/user-privacy-guidelines/).
 *
 * A daily scheduled trigger calls runPersonalDataReport. At most once per
 * 7-day cycle, it reports every account ID in storage with the time it was
 * first stored. It then erases the IDs of accounts that Atlassian reports as
 * closed. A failed run saves no state, so the next day's run retries it.
 * "updated" needs no action because ShipGate stores no profile data, only IDs.
 */
import { privacy } from '@forge/api';
import { projectKeyOf } from '../core/ari';
import { accountRefs, eraseAccounts, oldestByAccount, type RecordKind } from '../core/personal-data';
import { CONFLUENCE_AUDIT_SCOPE } from './shipgate';
import * as store from './storage';

/** Atlassian's default cycle. The Forge helper does not expose a Cycle-Period override, so the default applies. */
export const REPORT_CYCLE_MS = 7 * 24 * 60 * 60 * 1000;

/** Every key prefix whose records can hold an account ID. */
const SWEEPS: ReadonlyArray<{ prefix: string; kind: RecordKind }> = [
  { prefix: 'scan:issue:', kind: 'scan' },
  { prefix: 'scan:page:', kind: 'scan' },
  { prefix: 'pending:', kind: 'pending' },
  { prefix: 'gate:', kind: 'gate' },
  { prefix: 'gateuse:', kind: 'gateUse' },
  { prefix: 'audit:', kind: 'audit' },
  { prefix: 'audit-head:', kind: 'audit' },
  { prefix: 'policy:', kind: 'policy' },
  { prefix: 'release-decision:', kind: 'releaseDecision' },
];

export interface PersonalDataReportResult {
  skipped: boolean;
  accounts: number;
  closed: number;
  updated: number;
  recordsErased: number;
  gatesRevoked: number;
}

type ReportFn = typeof privacy.reportPersonalData;

/** The audit trail a stored record belongs to, so each affected trail notes the erasure. */
export function auditScopeOfKey(key: string): string | null {
  const [head, second, third] = key.split(':');
  switch (head) {
    case 'audit':
    case 'audit-head':
    case 'policy':
    case 'release-decision':
      return second ?? null;
    case 'gate':
    case 'pending':
      return second ? projectKeyOf(second) : null;
    case 'scan':
      if (second === 'page') return CONFLUENCE_AUDIT_SCOPE;
      return second === 'issue' && third ? projectKeyOf(third) : null;
    default:
      return null; // gateuse:<gateId>:<n> names no work item; its GATE_CONSUMED audit event covers the scope.
  }
}

export async function collectAccounts(): Promise<Map<string, number>> {
  const oldest = new Map<string, number>();
  for (const { prefix, kind } of SWEEPS) {
    for await (const row of store.iterateByPrefix(prefix)) oldestByAccount(accountRefs(kind, row.value), oldest);
  }
  return oldest;
}

export async function eraseClosedAccounts(closed: ReadonlySet<string>, now: number): Promise<{ records: number; gatesRevoked: number }> {
  let records = 0;
  let gatesRevoked = 0;
  const perScope = new Map<string, number>();
  for (const { prefix, kind } of SWEEPS) {
    for await (const row of store.iterateByPrefix(prefix)) {
      const erasure = eraseAccounts(kind, row.value, closed, now);
      if (!erasure) continue;
      await store.replaceRecord(row.key, erasure.value);
      records += 1;
      if (erasure.revokedGate) gatesRevoked += 1;
      const scope = auditScopeOfKey(row.key);
      if (scope) perScope.set(scope, (perScope.get(scope) ?? 0) + 1);
    }
  }
  for (const [scope, count] of perScope) {
    await store.recordAudit(scope, { at: now, type: 'ACCOUNT_DATA_ERASED', actor: 'app', detail: { records: count } });
  }
  return { records, gatesRevoked };
}

export async function runPersonalDataReport(now = Date.now(), report: ReportFn = privacy.reportPersonalData): Promise<PersonalDataReportResult> {
  const result: PersonalDataReportResult = { skipped: false, accounts: 0, closed: 0, updated: 0, recordsErased: 0, gatesRevoked: 0 };
  const state = await store.getPersonalDataReportState();
  // Scheduled triggers can fire twice, and Atlassian asks apps not to report an account more than once per cycle.
  if (state && now - state.lastReportAt < REPORT_CYCLE_MS) return { ...result, skipped: true };

  const oldest = await collectAccounts();
  result.accounts = oldest.size;
  const accounts = [...oldest].map(([accountId, at]) => ({ accountId, updatedAt: new Date(at).toISOString() }));
  const updates = await report(accounts);

  const closed = new Set(updates.filter((u) => u.status === 'closed').map((u) => u.accountId));
  result.closed = closed.size;
  result.updated = updates.filter((u) => u.status === 'updated').length;
  if (closed.size > 0) {
    const erased = await eraseClosedAccounts(closed, now);
    result.recordsErased = erased.records;
    result.gatesRevoked = erased.gatesRevoked;
  }
  await store.savePersonalDataReportState({ lastReportAt: now, accounts: result.accounts, closed: result.closed });
  return result;
}
