/**
 * Tamper-evident audit trail: each event stores the hash of the previous one,
 * so editing or deleting a past event breaks every later link. String details
 * pass through the secret redactor before they are hashed and stored.
 */
import { canonicalJson, sha256Hex } from './crypto-utils';
import { redactText } from './secret-scanner';

export type AuditType =
  | 'SCAN_COMPLETED'
  | 'SECRET_DETECTED'
  | 'SECRET_ROTATED'
  | 'SECRET_DISMISSED'
  | 'SECRET_REDACTED_IN_JIRA'
  | 'SANITIZED_COMMENT_POSTED'
  | 'GATE_REQUESTED'
  | 'GATE_COSIGNED'
  | 'GATE_APPROVED'
  | 'GATE_VERIFIED'
  | 'GATE_CONSUMED'
  | 'GATE_REJECTED'
  | 'GATE_REVOKED'
  | 'GATE_DENIED'
  | 'RELEASE_DECISION_SIGNED'
  | 'POLICY_UPDATED'
  | 'ACCOUNT_DATA_ERASED';

export type AuditDetail = Record<string, string | number | boolean | null>;

export interface AuditInput {
  at: number;
  type: AuditType;
  /** Atlassian account id, or `app` / `trigger` for automated events. */
  actor: string;
  issueKey?: string;
  gateId?: string;
  detail?: AuditDetail;
}

export interface AuditEvent extends Required<Pick<AuditInput, 'at' | 'type' | 'actor'>> {
  seq: number;
  issueKey?: string;
  gateId?: string;
  detail: AuditDetail;
  prevHash: string;
  hash: string;
  /**
   * Set when a closed account's ID was erased from `actor` (see core/personal-data.ts).
   * The stored hash is kept, so the next event still links to it, but it can no longer be recomputed.
   */
  erasedAt?: number;
}

export const GENESIS_HASH = '0'.repeat(64);
const MAX_DETAIL_STRING = 500;

function sanitizeDetail(detail: AuditDetail | undefined): AuditDetail {
  const out: AuditDetail = {};
  for (const [key, value] of Object.entries(detail ?? {})) {
    out[key] = typeof value === 'string' ? redactText(value).slice(0, MAX_DETAIL_STRING) : value;
  }
  return out;
}

function hashEvent(event: Omit<AuditEvent, 'hash'>): string {
  return sha256Hex(canonicalJson(event));
}

export function appendAudit(previous: AuditEvent | null, input: AuditInput): AuditEvent {
  const base: Omit<AuditEvent, 'hash'> = {
    seq: previous ? previous.seq + 1 : 1,
    at: input.at,
    type: input.type,
    actor: input.actor,
    ...(input.issueKey ? { issueKey: input.issueKey } : {}),
    ...(input.gateId ? { gateId: input.gateId } : {}),
    detail: sanitizeDetail(input.detail),
    prevHash: previous ? previous.hash : GENESIS_HASH,
  };
  return { ...base, hash: hashEvent(base) };
}

export type ChainCheck =
  | { ok: true; length: number; erased?: number }
  | { ok: false; brokenAtSeq: number; reason: 'hash-mismatch' | 'broken-link' | 'sequence-gap' };

/**
 * Events must be in ascending `seq` order, starting from the first one stored.
 * Every link is checked. An erased event's own hash cannot be recomputed, so only its links are checked.
 */
export function verifyAuditChain(events: readonly AuditEvent[]): ChainCheck {
  let previous: AuditEvent | null = null;
  let erased = 0;
  for (const event of events) {
    const { hash, ...rest } = event;
    if (previous && event.seq !== previous.seq + 1) return { ok: false, brokenAtSeq: event.seq, reason: 'sequence-gap' };
    if (previous && event.prevHash !== previous.hash) return { ok: false, brokenAtSeq: event.seq, reason: 'broken-link' };
    if (!previous && event.seq === 1 && event.prevHash !== GENESIS_HASH) {
      return { ok: false, brokenAtSeq: event.seq, reason: 'broken-link' };
    }
    if (event.erasedAt !== undefined) erased += 1;
    else if (hashEvent(rest) !== hash) return { ok: false, brokenAtSeq: event.seq, reason: 'hash-mismatch' };
    previous = event;
  }
  return erased > 0 ? { ok: true, length: events.length, erased } : { ok: true, length: events.length };
}
