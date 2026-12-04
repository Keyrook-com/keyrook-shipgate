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
  scope: GateScope;
  issuedAt: number;
  expiresAt: number;
  maxUses: number;
}

export interface GateRecord {
  claims: GateClaims;
  signature: string;
  usesConsumed: number;
  requestedBy?: string;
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

export interface PendingGate extends GateRequest {
  gateId: string;
  requestedBy: string;
  requestedAt: number;
  contextHash: string;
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
    contextHash: string;
    now: number;
    requestedBy?: string;
    requireSeparateApprover?: boolean;
  },
  key: string,
): GateRecord {
  assertKey(key);
  const request = requireRequest(params.request);
  if (!params.approverAccountId) throw new GateError('INVALID_INPUT', 'approverAccountId is required');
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
  };
}

export interface VerifyOptions {
  key: string;
  now: number;
  currentContextHash: string;
  expectedIssueKey?: string;
  expectedScope?: GateScope;
}

const MESSAGES: Record<GateVerdict, string> = {
  VALID: 'Gate is valid',
  INVALID_SIGNATURE: 'Receipt signature does not match; the gate may have been tampered with',
  REVOKED: 'Gate was revoked',
  ISSUE_MISMATCH: 'Gate was approved for a different work item',
  SCOPE_MISMATCH: 'Gate was approved for a different scope',
  EXPIRED: 'Gate has expired',
  EXHAUSTED: 'Gate has no uses left',
  DRIFT_DETECTED: 'Context changed since approval (new secret or blocker); a lead must re-approve',
};

export function verifyGate(record: GateRecord, options: VerifyOptions): GateCheck {
  const remainingUses = Math.max(0, record.claims.maxUses - record.usesConsumed);
  const expiresInMs = record.claims.expiresAt - options.now;
  const result = (verdict: GateVerdict): GateCheck => ({
    verdict,
    valid: verdict === 'VALID',
    remainingUses,
    expiresInMs,
    message: MESSAGES[verdict],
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
  const reason = redactText(params.reason ?? '').trim().slice(0, MAX_REASON_LENGTH) || 'No reason given';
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
