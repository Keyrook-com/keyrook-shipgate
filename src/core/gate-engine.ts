/**
 * Human-in-the-loop release gates.
 *
 * A lead approves a time-boxed gate for one work item and one scope. The
 * approval is a set of claims signed with HMAC-SHA256 using a per-installation
 * key (kept in Forge secret storage), bound to the `contextHash` the lead saw.
 * Verification fails closed: bad signature, revocation, wrong issue or scope,
 * expiry, exhausted uses, or any drift in the risk context all reject.
 */
import {
  canonicalJson,
  constantTimeEqual,
  fromBase64Url,
  hmacSha256Base64Url,
  toBase64Url,
} from './crypto-utils';
import { redactText } from './secret-scanner';

export const GATE_SCOPES = ['staging-deploy', 'prod-release', 'agent-pr-merge'] as const;
export type GateScope = (typeof GATE_SCOPES)[number];

export const GATE_LIMITS = Object.freeze({ minTtlMinutes: 5, maxTtlMinutes: 24 * 60, minUses: 1, maxUses: 10 });
export const MIN_KEY_LENGTH = 32;
const SIGNING_DOMAIN = 'shipgate.gate.v1.';
const RECEIPT_PREFIX = 'sg1';
const ISSUE_KEY = /^[A-Z][A-Z0-9_]{1,19}-[1-9][0-9]{0,8}$/;
const MAX_REASON_LENGTH = 500;

export interface GateClaims {
  v: 1;
  gateId: string;
  issueKey: string;
  contextHash: string;
  approverAccountId: string;
  /** Optional first co-signer account ID when Dual-Approver Quorum (2-of-N) was satisfied for prod-release. */
  coApproverAccountId?: string;
  scope: GateScope;
  issuedAt: number;
  expiresAt: number;
  maxUses: number;
}

export interface ApprovedContextSnapshot {
  findingIds: string[];
  blockerKeys: string[];
  /** Zero-secret digest of description text at approval time (when Scope-Drift Guard is enabled). */
  descriptionDigest?: string;
  /** Sorted Jira Fix Version names at approval time (when Scope-Drift Guard is enabled). */
  fixVersions?: string[];
}

export interface GateRecord {
  claims: GateClaims;
  signature: string;
  usesConsumed: number;
  requestedBy?: string;
  /** Zero-secret snapshot of open finding ids & unresolved blockers at approval time, used to explain DRIFT_DETECTED. */
  approvedSnapshot?: ApprovedContextSnapshot;
  revocation?: { at: number; by: string; reason: string };
  /**
   * Set when a closed approver's account ID was erased from the claims (see core/personal-data.ts).
   * The signature can no longer match, so such a gate never verifies as valid.
   */
  erasedAt?: number;
}

export interface GateRequest {
  issueKey: string;
  scope: GateScope;
  ttlMinutes: number;
  maxUses: number;
}

export interface GateCoSignature {
  accountId: string;
  at: number;
}

export interface PendingGate extends GateRequest {
  gateId: string;
  requestedBy: string;
  requestedAt: number;
  contextHash: string;
  /** Required distinct project admin approvals (2 when Dual-Approver Production Quorum is enabled). */
  requiredApprovals?: number;
  /** Co-signatures recorded so far while awaiting quorum completion. */
  approvals?: GateCoSignature[];
}

export type GateVerdict =
  | 'VALID'
  | 'INVALID_SIGNATURE'
  | 'REVOKED'
  | 'ISSUE_MISMATCH'
  | 'SCOPE_MISMATCH'
  | 'EXPIRED'
  | 'EXHAUSTED'
  | 'DRIFT_DETECTED';

export interface GateCheck {
  verdict: GateVerdict;
  valid: boolean;
  remainingUses: number;
  expiresInMs: number;
  message: string;
}

export type GateErrorCode = 'INVALID_INPUT' | 'WEAK_KEY' | 'SELF_APPROVAL' | 'NOT_VALID' | 'ALREADY_REVOKED';

export class GateError extends Error {
  constructor(
    readonly code: GateErrorCode,
    message: string,
  ) {
    super(message);
    this.name = 'GateError';
  }
}

export function isGateScope(value: unknown): value is GateScope {
  return typeof value === 'string' && (GATE_SCOPES as readonly string[]).includes(value);
}

export function isIssueKey(value: unknown): value is string {
  return typeof value === 'string' && ISSUE_KEY.test(value);
}

export function validateGateRequest(
  input: unknown,
): { ok: true; value: GateRequest } | { ok: false; errors: string[] } {
  const source = (typeof input === 'object' && input !== null ? input : {}) as Record<string, unknown>;
  const errors: string[] = [];
  const ttl = Number(source.ttlMinutes);
  const uses = Number(source.maxUses);

  if (!isIssueKey(source.issueKey)) errors.push('issueKey must look like PROJ-123');
  if (!isGateScope(source.scope)) errors.push(`scope must be one of: ${GATE_SCOPES.join(', ')}`);
  if (!Number.isInteger(ttl) || ttl < GATE_LIMITS.minTtlMinutes || ttl > GATE_LIMITS.maxTtlMinutes) {
    errors.push(`ttlMinutes must be an integer between ${GATE_LIMITS.minTtlMinutes} and ${GATE_LIMITS.maxTtlMinutes}`);
  }
  if (!Number.isInteger(uses) || uses < GATE_LIMITS.minUses || uses > GATE_LIMITS.maxUses) {
    errors.push(`maxUses must be an integer between ${GATE_LIMITS.minUses} and ${GATE_LIMITS.maxUses}`);
  }
  if (errors.length > 0) return { ok: false, errors };
  return {
    ok: true,
    value: { issueKey: source.issueKey as string, scope: source.scope as GateScope, ttlMinutes: ttl, maxUses: uses },
  };
}

function assertKey(key: string): void {
  if (typeof key !== 'string' || key.length < MIN_KEY_LENGTH) {
    throw new GateError('WEAK_KEY', `Signing key must be at least ${MIN_KEY_LENGTH} characters`);
  }
}

function requireRequest(input: unknown): GateRequest {
  const result = validateGateRequest(input);
  if (!result.ok) throw new GateError('INVALID_INPUT', result.errors.join('; '));
  return result.value;
}

/** A gate requested by an engineer or agent; it grants nothing until a lead approves it. */
export function createPendingGate(
  input: unknown,
  meta: { gateId: string; requestedBy: string; now: number; contextHash: string },
): PendingGate {
  return {
    ...requireRequest(input),
    gateId: meta.gateId,
    requestedBy: meta.requestedBy,
    requestedAt: meta.now,
    contextHash: meta.contextHash,
  };
}

export function signClaims(claims: GateClaims, key: string): string {
  assertKey(key);
  return hmacSha256Base64Url(key, SIGNING_DOMAIN + canonicalJson(claims));
}

export function approveGate(
  params: {
    request: unknown;
    gateId: string;
    approverAccountId: string;
    coApproverAccountId?: string;
    contextHash: string;
    now: number;
    requestedBy?: string;
    requireSeparateApprover?: boolean;
    approvedSnapshot?: ApprovedContextSnapshot;
  },
  key: string,
): GateRecord {
  assertKey(key);
  const request = requireRequest(params.request);
  if (!params.approverAccountId) throw new GateError('INVALID_INPUT', 'approverAccountId is required');
  if (params.coApproverAccountId && params.coApproverAccountId === params.approverAccountId) {
    throw new GateError('SELF_APPROVAL', 'Dual-approver quorum requires two distinct administrators');
  }
  if (!/^[0-9a-f]{64}$/.test(params.contextHash)) throw new GateError('INVALID_INPUT', 'contextHash must be a SHA-256 hex digest');
  if (params.requireSeparateApprover && params.requestedBy && params.requestedBy === params.approverAccountId) {
    throw new GateError('SELF_APPROVAL', 'This project requires a different person to approve the gate');
  }
  const claims: GateClaims = {
    v: 1,
    gateId: params.gateId,
    issueKey: request.issueKey,
    contextHash: params.contextHash,
    approverAccountId: params.approverAccountId,
    ...(params.coApproverAccountId ? { coApproverAccountId: params.coApproverAccountId } : {}),
    scope: request.scope,
    issuedAt: params.now,
    expiresAt: params.now + request.ttlMinutes * 60_000,
    maxUses: request.maxUses,
  };
  return {
    claims,
    signature: signClaims(claims, key),
    usesConsumed: 0,
    ...(params.requestedBy ? { requestedBy: params.requestedBy } : {}),
    ...(params.approvedSnapshot
      ? {
          approvedSnapshot: {
            findingIds: [...new Set(params.approvedSnapshot.findingIds)].sort(),
            blockerKeys: [...new Set(params.approvedSnapshot.blockerKeys)].sort(),
            ...(params.approvedSnapshot.descriptionDigest ? { descriptionDigest: params.approvedSnapshot.descriptionDigest } : {}),
            ...(params.approvedSnapshot.fixVersions ? { fixVersions: [...new Set(params.approvedSnapshot.fixVersions)].sort() } : {}),
          },
        }
      : {}),
  };
}

export interface DriftDetails {
  addedSecrets: Array<{ id: string; ruleName: string; severity: string; where: string }>;
  resolvedFindingIds: string[];
  addedBlockers: string[];
  resolvedBlockers: string[];
  /** Human-readable scope changes (description edits or Fix Version changes) detected by Scope-Drift Guard. */
  scopeChanges: string[];
  summary: string[];
}

/** Explains exactly what changed between gate approval and the current live context (zero raw secrets). */
export function describeContextDrift(
  snapshot: ApprovedContextSnapshot | undefined,
  current: {
    openFindings: ReadonlyArray<{ id: string; ruleName: string; severity: string; location: { kind: string; ref: string } }>;
    unresolvedBlockerKeys: readonly string[];
    descriptionDigest?: string;
    fixVersions?: readonly string[];
  },
): DriftDetails {
  if (!snapshot) {
    return {
      addedSecrets: [],
      resolvedFindingIds: [],
      addedBlockers: [],
      resolvedBlockers: [],
      scopeChanges: [],
      summary: ['Risk context changed since approval (approved before drift snapshots were recorded); a lead must re-approve.'],
    };
  }
  const prevFindings = new Set(snapshot.findingIds);
  const currFindingIds = new Set(current.openFindings.map((f) => f.id));
  const prevBlockers = new Set(snapshot.blockerKeys);
  const currBlockers = new Set(current.unresolvedBlockerKeys);

  const addedSecrets = current.openFindings
    .filter((f) => !prevFindings.has(f.id))
    .map((f) => ({ id: f.id, ruleName: f.ruleName, severity: f.severity, where: `${f.location.kind}:${f.location.ref}` }));
  const resolvedFindingIds = snapshot.findingIds.filter((id) => !currFindingIds.has(id));
  const addedBlockers = [...currBlockers].filter((k) => !prevBlockers.has(k)).sort();
  const resolvedBlockers = [...prevBlockers].filter((k) => !currBlockers.has(k)).sort();
  const scopeChanges: string[] = [];

  if (snapshot.descriptionDigest && current.descriptionDigest && snapshot.descriptionDigest !== current.descriptionDigest) {
    scopeChanges.push('Work item description was edited after gate approval');
  }
  if (snapshot.fixVersions && current.fixVersions) {
    const prevVersions = [...new Set(snapshot.fixVersions)].sort();
    const currVersions = [...new Set(current.fixVersions)].sort();
    if (prevVersions.join('|') !== currVersions.join('|')) {
      const show = (list: string[]) => (list.length > 0 ? list.join(', ') : 'none');
      scopeChanges.push(`Fix Versions changed from [${show(prevVersions)}] to [${show(currVersions)}]`);
    }
  }

  const summary: string[] = [];
  if (addedSecrets.length > 0) {
    const names = addedSecrets
      .slice(0, 3)
      .map((s) => `${s.ruleName} (${s.severity})`)
      .join(', ');
    summary.push(
      `+${addedSecrets.length} new leaked secret${addedSecrets.length === 1 ? '' : 's'} detected after approval: ${names}${addedSecrets.length > 3 ? `, and ${addedSecrets.length - 3} more` : ''}`,
    );
  }
  if (addedBlockers.length > 0) {
    summary.push(`+${addedBlockers.length} new unresolved blocker${addedBlockers.length === 1 ? '' : 's'} added after approval: ${addedBlockers.join(', ')}`);
  }
  if (resolvedFindingIds.length > 0) {
    summary.push(`-${resolvedFindingIds.length} open finding${resolvedFindingIds.length === 1 ? '' : 's'} closed since approval`);
  }
  if (resolvedBlockers.length > 0) {
    summary.push(`-${resolvedBlockers.length} blocker${resolvedBlockers.length === 1 ? '' : 's'} resolved since approval: ${resolvedBlockers.join(', ')}`);
  }
  for (const sc of scopeChanges) summary.push(sc);
  if (summary.length === 0) {
    summary.push('Context hash changed since approval; a lead must re-approve.');
  }
  return { addedSecrets, resolvedFindingIds, addedBlockers, resolvedBlockers, scopeChanges, summary };
}

export interface VerifyOptions {
  key: string;
  now: number;
  currentContextHash: string;
  expectedIssueKey?: string;
  expectedScope?: GateScope;
}

export const VERDICT_MESSAGES: Readonly<Record<GateVerdict, string>> = {
  VALID: 'Gate is valid',
  INVALID_SIGNATURE: 'Receipt signature does not match; the gate may have been tampered with',
  REVOKED: 'Gate was revoked',
  ISSUE_MISMATCH: 'Gate was approved for a different work item',
  SCOPE_MISMATCH: 'Gate was approved for a different scope',
  EXPIRED: 'Gate has expired',
  EXHAUSTED: 'Gate has no uses left',
  DRIFT_DETECTED: 'Context changed since approval (new secret or blocker); a lead must re-approve',
};

/** Longer explanations for people checking a gate in the UI. */
export const VERDICT_EXPLANATIONS: Readonly<Record<GateVerdict, string>> = Object.freeze({
  VALID:
    'The HMAC-SHA256 signature matches the claims, the gate is not revoked, it is inside its time window, it has uses left, and the risk context still matches what the approver saw.',
  INVALID_SIGNATURE:
    "The claims do not match their HMAC-SHA256 signature. The receipt was edited, belongs to another site, or does not match the stored gate. Nothing it claims can be trusted.",
  REVOKED: 'The gate was revoked (kill switch), or its approver account was closed. Every check fails from now on; approve a new gate to ship.',
  ISSUE_MISMATCH: 'The signature is genuine, but the gate was approved for a different work item, so it grants nothing here.',
  SCOPE_MISMATCH: 'The signature is genuine, but the gate was approved for a different scope.',
  EXPIRED: 'The signature is genuine, but the time window the approver set has passed.',
  EXHAUSTED: 'The signature is genuine, but every allowed deploy or merge was already used.',
  DRIFT_DETECTED:
    'The signature is genuine, but the risk context changed after approval: a new secret or blocker appeared, or a finding was closed. The gate fails closed until a lead approves again.',
});

export type GateCheckStepId = 'signature' | 'revocation' | 'binding' | 'expiry' | 'uses' | 'context';
export type GateCheckStepStatus = 'passed' | 'failed' | 'not-checked';

export const GATE_CHECK_STEPS: ReadonlyArray<{ id: GateCheckStepId; label: string }> = [
  { id: 'signature', label: 'HMAC-SHA256 signature matches the claims' },
  { id: 'revocation', label: 'Not revoked' },
  { id: 'binding', label: 'Bound to this work item and scope' },
  { id: 'expiry', label: 'Inside its time window' },
  { id: 'uses', label: 'Has uses left' },
  { id: 'context', label: 'Risk context unchanged since approval' },
];

const FAILED_STEP: Readonly<Record<GateVerdict, GateCheckStepId | null>> = {
  VALID: null,
  INVALID_SIGNATURE: 'signature',
  REVOKED: 'revocation',
  ISSUE_MISMATCH: 'binding',
  SCOPE_MISMATCH: 'binding',
  EXPIRED: 'expiry',
  EXHAUSTED: 'uses',
  DRIFT_DETECTED: 'context',
};

/**
 * The checks verifyGate runs, in its order, with the result of each. Verification
 * stops at the first failure (fail closed), so later steps are reported as not checked.
 * An erased gate (closed approver account) skips the signature check, because its claims were changed on purpose.
 */
export function gateCheckSteps(
  verdict: GateVerdict,
  options: { signatureChecked?: boolean } = {},
): Array<{ id: GateCheckStepId; label: string; status: GateCheckStepStatus }> {
  const failed = FAILED_STEP[verdict];
  let reachedFailure = false;
  return GATE_CHECK_STEPS.map((step) => {
    if (reachedFailure) return { ...step, status: 'not-checked' as const };
    if (step.id === 'signature' && options.signatureChecked === false) return { ...step, status: 'not-checked' as const };
    if (step.id === failed) {
      reachedFailure = true;
      return { ...step, status: 'failed' as const };
    }
    return { ...step, status: 'passed' as const };
  });
}

export function verifyGate(record: GateRecord, options: VerifyOptions): GateCheck {
  const remainingUses = Math.max(0, record.claims.maxUses - record.usesConsumed);
  const expiresInMs = record.claims.expiresAt - options.now;
  const result = (verdict: GateVerdict): GateCheck => ({
    verdict,
    valid: verdict === 'VALID',
    remainingUses,
    expiresInMs,
    message: VERDICT_MESSAGES[verdict],
  });

  const erased = record.erasedAt !== undefined;
  if (!erased) {
    let expected: string;
    try {
      expected = signClaims(record.claims, options.key);
    } catch {
      return result('INVALID_SIGNATURE');
    }
    if (!constantTimeEqual(expected, record.signature)) return result('INVALID_SIGNATURE');
  }
  if (record.revocation) return result('REVOKED');
  if (options.expectedIssueKey && options.expectedIssueKey !== record.claims.issueKey) return result('ISSUE_MISMATCH');
  if (options.expectedScope && options.expectedScope !== record.claims.scope) return result('SCOPE_MISMATCH');
  if (options.now >= record.claims.expiresAt) return result('EXPIRED');
  if (remainingUses <= 0) return result('EXHAUSTED');
  // Its signature was not checked above, so an erased gate must never pass.
  if (erased) return result('REVOKED');
  if (!constantTimeEqual(options.currentContextHash, record.claims.contextHash)) return result('DRIFT_DETECTED');
  return result('VALID');
}

/** Verifies and, only when valid, returns a new record with one more use consumed. */
export function consumeGate(record: GateRecord, options: VerifyOptions): { record: GateRecord; check: GateCheck } {
  const check = verifyGate(record, options);
  if (!check.valid) return { record, check };
  const next: GateRecord = { ...record, usesConsumed: record.usesConsumed + 1 };
  return { record: next, check: { ...check, remainingUses: check.remainingUses - 1 } };
}

/** Kill-switch. The reason is redacted in case someone pastes a credential into it. */
export function revokeGate(record: GateRecord, params: { by: string; reason: string; now: number }): GateRecord {
  if (record.revocation) throw new GateError('ALREADY_REVOKED', 'Gate is already revoked');
  if (!params.by) throw new GateError('INVALID_INPUT', 'Revoker account id is required');
  const reason = redactText(params.reason ?? '', { includeCompliancePii: true }).trim().slice(0, MAX_REASON_LENGTH) || 'No reason given';
  return { ...record, revocation: { at: params.now, by: params.by, reason } };
}

/** Portable receipt an agent can hand back later: `sg1.<claims>.<signature>`. */
export function encodeReceipt(record: GateRecord): string {
  return `${RECEIPT_PREFIX}.${toBase64Url(canonicalJson(record.claims))}.${record.signature}`;
}

export function decodeReceipt(receipt: string): { claims: GateClaims; signature: string } | null {
  const parts = typeof receipt === 'string' ? receipt.split('.') : [];
  if (parts.length !== 3 || parts[0] !== RECEIPT_PREFIX || !parts[1] || !parts[2]) return null;
  try {
    const claims = JSON.parse(fromBase64Url(parts[1])) as Partial<GateClaims>;
    const valid =
      claims.v === 1 &&
      typeof claims.gateId === 'string' &&
      isIssueKey(claims.issueKey) &&
      typeof claims.contextHash === 'string' &&
      typeof claims.approverAccountId === 'string' &&
      (claims.coApproverAccountId === undefined || typeof claims.coApproverAccountId === 'string') &&
      isGateScope(claims.scope) &&
      Number.isFinite(claims.issuedAt) &&
      Number.isFinite(claims.expiresAt) &&
      Number.isInteger(claims.maxUses);
    return valid ? { claims: claims as GateClaims, signature: parts[2] } : null;
  } catch {
    return null;
  }
}

export function verifyReceiptSignature(receipt: string, key: string): boolean {
  const decoded = decodeReceipt(receipt);
  if (!decoded) return false;
  try {
    return constantTimeEqual(signClaims(decoded.claims, key), decoded.signature);
  } catch {
    return false;
  }
}
