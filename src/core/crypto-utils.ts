import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

/**
 * Deterministic JSON: object keys sorted recursively, `undefined` members dropped.
 * Every hash and signature in ShipGate is computed over this form so that the
 * same logical value always produces the same bytes.
 */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(normalize(value));
}

function normalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(normalize);
  if (value !== null && typeof value === 'object') {
    const source = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(source).sort()) {
      const member = source[key];
      if (member !== undefined) out[key] = normalize(member);
    }
    return out;
  }
  return value;
}

export function sha256Hex(input: string): string {
  return createHash('sha256').update(input, 'utf8').digest('hex');
}

export function hmacSha256Hex(key: string, input: string): string {
  return createHmac('sha256', key).update(input, 'utf8').digest('hex');
}

export function hmacSha256Base64Url(key: string, input: string): string {
  return createHmac('sha256', key).update(input, 'utf8').digest('base64url');
}

export function toBase64Url(input: string): string {
  return Buffer.from(input, 'utf8').toString('base64url');
}

export function fromBase64Url(input: string): string {
  return Buffer.from(input, 'base64url').toString('utf8');
}

/** Constant-time string comparison (length leak only). */
export function constantTimeEqual(a: string, b: string): boolean {
  const left = Buffer.from(a, 'utf8');
  const right = Buffer.from(b, 'utf8');
  if (left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}

/** 256-bit random key, base64url encoded (43 chars). */
export function generateKey(): string {
  return randomBytes(32).toString('base64url');
}
