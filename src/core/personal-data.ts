/**
 * The only personal data ShipGate stores is Atlassian account IDs: who rotated
 * a secret, who requested, approved, used or revoked a gate, who last changed a
 * project's policy, and who acted in the audit trail (including who denied a
 * gate request). Atlassian's personal data reporting API says which of those
 * accounts were closed; this module finds the IDs in each kind of stored record
 * and erases the closed ones.
 *
 * Erasure replaces an ID with ERASED_ACCOUNT. Two records need care:
 * - Audit events are hash-chained. An erased event keeps its stored hash and
 *   gets `erasedAt`. The next event's `prevHash` still pins that hash, so the
 *   chain stays linked. The verifier only skips recomputing the erased event's
 *   own hash.
 * - Gate claims are signed, so erasing the approver breaks the signature. Such a
 *   gate is revoked (if it was not already) and gets `erasedAt`. Verification
 *   rejects it before it checks the signature.
 */
import type { AuditEvent } from './audit';
import type { StoredFinding } from './findings';
import type { GateRecord, PendingGate } from './gate-engine';
import type { StoredProjectPolicy } from './policy';

export const ERASED_ACCOUNT = 'erased-account';
/** Actor names the app uses for automated events. They are not account IDs. */
export const AUTOMATED_ACTORS: ReadonlySet<string> = new Set(['app', 'trigger', 'system']);
export const APPROVER_CLOSED_REASON = "The approver's Atlassian account was closed";

export const isAccountId = (value: unknown): value is string =>
  typeof value === 'string' && value.length > 0 && value !== ERASED_ACCOUNT && !AUTOMATED_ACTORS.has(value);

/** Stored record shapes that can hold an account ID. */
export type RecordKind = 'scan' | 'pending' | 'gate' | 'gateUse' | 'audit' | 'policy' | 'releaseDecision';

export interface AccountRef {
  accountId: string;
  /** When ShipGate stored this ID in the record. */
  at: number;
}

interface ScanLike {
  findings?: StoredFinding[];
}

interface GateUseMarker {
  by: string;
  at: number;
}

interface ReleaseDecisionLike {
  signedBy?: string;
  signedAt?: number;
  erasedAt?: number;
}

const asObject = (value: unknown): Record<string, unknown> | null =>
  typeof value === 'object' && value !== null ? (value as Record<string, unknown>) : null;

function ref(accountId: unknown, at: unknown, out: AccountRef[]): void {
  if (isAccountId(accountId) && typeof at === 'number' && Number.isFinite(at)) out.push({ accountId, at });
}

/** Every account ID in one stored record, with the time it was stored. */
export function accountRefs(kind: RecordKind, value: unknown): AccountRef[] {
  const out: AccountRef[] = [];
  if (!asObject(value)) return out;
  switch (kind) {
    case 'scan':
      for (const f of (value as ScanLike).findings ?? []) {
        ref(f.rotatedBy, f.rotatedAt ?? f.lastSeenAt, out);
        ref(f.dismissedBy, f.dismissedAt ?? f.lastSeenAt, out);
      }
      break;
    case 'pending': {
      const p = value as PendingGate;
      ref(p.requestedBy, p.requestedAt, out);
      for (const a of p.approvals ?? []) ref(a.accountId, a.at, out);
      break;
    }
    case 'gate': {
      const g = value as GateRecord;
      ref(g.claims?.approverAccountId, g.claims?.issuedAt, out);
      ref(g.claims?.coApproverAccountId, g.claims?.issuedAt, out);
      ref(g.requestedBy, g.claims?.issuedAt, out);
      ref(g.revocation?.by, g.revocation?.at, out);
      break;
    }
    case 'gateUse': {
      const u = value as GateUseMarker;
      ref(u.by, u.at, out);
      break;
    }
    case 'audit': {
      const e = value as AuditEvent;
      ref(e.actor, e.at, out);
      break;
    }
    case 'policy': {
      const p = value as StoredProjectPolicy;
      ref(p.updatedBy, p.updatedAt, out);
      break;
    }
    case 'releaseDecision': {
      const d = value as ReleaseDecisionLike;
      ref(d.signedBy, d.signedAt, out);
      break;
    }
  }
  return out;
}

/** Oldest storage time per account ID, which is what the reporting API calls `updatedAt`. */
export function oldestByAccount(refs: Iterable<AccountRef>, into = new Map<string, number>()): Map<string, number> {
  for (const { accountId, at } of refs) {
    const seen = into.get(accountId);
    if (seen === undefined || at < seen) into.set(accountId, at);
  }
  return into;
}

export interface Erasure<T> {
  value: T;
  /** True when a gate still in force was revoked because its approver is gone. */
  revokedGate: boolean;
}

const swap = (id: string | undefined, closed: ReadonlySet<string>) => (id !== undefined && closed.has(id) ? ERASED_ACCOUNT : id);

/**
 * Returns the record with every closed account ID replaced by ERASED_ACCOUNT,
 * or null when it holds none of them.
 */
export function eraseAccounts(kind: RecordKind, value: unknown, closed: ReadonlySet<string>, now: number): Erasure<unknown> | null {
  if (!asObject(value) || closed.size === 0) return null;
  switch (kind) {
    case 'scan': {
      const scan = value as ScanLike;
      if (
        !scan.findings?.some(
          (f) => (f.rotatedBy !== undefined && closed.has(f.rotatedBy)) || (f.dismissedBy !== undefined && closed.has(f.dismissedBy)),
        )
      ) {
        return null;
      }
      const findings = scan.findings.map((f) => {
        const next = { ...f };
        if (next.rotatedBy !== undefined && closed.has(next.rotatedBy)) next.rotatedBy = ERASED_ACCOUNT;
        if (next.dismissedBy !== undefined && closed.has(next.dismissedBy)) next.dismissedBy = ERASED_ACCOUNT;
        return next;
      });
      return { value: { ...scan, findings }, revokedGate: false };
    }
    case 'pending': {
      const p = value as PendingGate;
      const reqClosed = closed.has(p.requestedBy);
      const coClosed = Boolean(p.approvals?.some((a) => closed.has(a.accountId)));
      if (!reqClosed && !coClosed) return null;
      return {
        value: {
          ...p,
          ...(reqClosed ? { requestedBy: ERASED_ACCOUNT } : {}),
          ...(p.approvals
            ? { approvals: p.approvals.map((a) => (closed.has(a.accountId) ? { ...a, accountId: ERASED_ACCOUNT } : a)) }
            : {}),
        },
        revokedGate: false,
      };
    }
    case 'gate':
      return eraseFromGate(value as GateRecord, closed, now);
    case 'gateUse': {
      const u = value as GateUseMarker;
      return closed.has(u.by) ? { value: { ...u, by: ERASED_ACCOUNT }, revokedGate: false } : null;
    }
    case 'audit': {
      const e = value as AuditEvent;
      return closed.has(e.actor) ? { value: { ...e, actor: ERASED_ACCOUNT, erasedAt: now }, revokedGate: false } : null;
    }
    case 'policy': {
      const p = value as StoredProjectPolicy;
      return closed.has(p.updatedBy) ? { value: { ...p, updatedBy: ERASED_ACCOUNT }, revokedGate: false } : null;
    }
    case 'releaseDecision': {
      const d = value as ReleaseDecisionLike;
      return d.signedBy && closed.has(d.signedBy) ? { value: { ...d, signedBy: ERASED_ACCOUNT, erasedAt: now }, revokedGate: false } : null;
    }
  }
}

function eraseFromGate(gate: GateRecord, closed: ReadonlySet<string>, now: number): Erasure<GateRecord> | null {
  const approverClosed = closed.has(gate.claims?.approverAccountId);
  const coApproverClosed = gate.claims?.coApproverAccountId !== undefined && closed.has(gate.claims.coApproverAccountId);
  const requesterClosed = gate.requestedBy !== undefined && closed.has(gate.requestedBy);
  const revokerClosed = gate.revocation !== undefined && closed.has(gate.revocation.by);
  if (!approverClosed && !coApproverClosed && !requesterClosed && !revokerClosed) return null;

  const next: GateRecord = { ...gate };
  if (requesterClosed) next.requestedBy = ERASED_ACCOUNT;
  if (gate.revocation) next.revocation = { ...gate.revocation, by: swap(gate.revocation.by, closed) as string };
  let revokedGate = false;
  if (approverClosed || coApproverClosed) {
    next.claims = {
      ...gate.claims,
      ...(approverClosed ? { approverAccountId: ERASED_ACCOUNT } : {}),
      ...(coApproverClosed ? { coApproverAccountId: ERASED_ACCOUNT } : {}),
    };
    next.erasedAt = now;
    // An expired or used-up gate keeps its lifecycle; verifyGate rejects any erased gate anyway.
    if (!next.revocation && now < gate.claims.expiresAt && gate.usesConsumed < gate.claims.maxUses) {
      next.revocation = { at: now, by: 'app', reason: APPROVER_CLOSED_REASON };
      revokedGate = true;
    }
  }
  return { value: next, revokedGate };
}
