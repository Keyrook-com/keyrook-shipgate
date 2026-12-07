import { describe, expect, it } from 'vitest';
import { MAX_SANITIZE_CHARS, sanitizeDraftText } from '../src/core/sanitizer';
import { scanText } from '../src/core/secret-scanner';
import { makeRandom } from './helpers/synthetic';

const r = makeRandom(42);
const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

describe('pre-paste secret sanitizer', () => {
  it('returns clean text unchanged with zero findings', () => {
    const clean = 'Deployment failed on step 2: readiness probe timed out after 30s.\nCheck pod checkout-api-7d4b.';
    const res = sanitizeDraftText(clean);
    expect(res.sanitizedText).toBe(clean);
    expect(res.findingsCount).toBe(0);
    expect(res.totalOccurrences).toBe(0);
    expect(res.findings).toEqual([]);
    expect(res.truncated).toBe(false);
    expect(res.scannedChars).toBe(clean.length);
  });

  it('handles empty or nullish input safely', () => {
    expect(sanitizeDraftText('')).toMatchObject({ sanitizedText: '', findingsCount: 0, totalOccurrences: 0, truncated: false });
    expect(sanitizeDraftText(null)).toMatchObject({ sanitizedText: '', findingsCount: 0, totalOccurrences: 0, truncated: false });
    expect(sanitizeDraftText(undefined)).toMatchObject({ sanitizedText: '', findingsCount: 0, totalOccurrences: 0, truncated: false });
  });

  it('scrubs multiple credentials, never echoes raw secrets, and produces idempotent output', () => {
    const awsKey = `AKIA${r(16, UPPER)}`;
    const ghToken = `ghp_${r(36)}`;
    const stripeKey = `sk_live_${r(32)}`;
    const dbPass = r(22);
    const dbUrl = `postgres://deploy:${dbPass}@db.internal.acme.io:5432/checkout`;

    const raw = [
      'Crash report from staging:',
      `AWS_ACCESS_KEY_ID=${awsKey}`,
      `GITHUB_TOKEN=${ghToken}`,
      `STRIPE_KEY=${stripeKey}`,
      `DATABASE_URL=${dbUrl}`,
      `Retry header repeated AWS key: ${awsKey}`,
      'Non-secret footer: exit code 137',
    ].join('\n');

    const res = sanitizeDraftText(raw);

    expect(res.findingsCount).toBe(4);
    expect(res.totalOccurrences).toBe(5);
    expect(res.sanitizedText).toContain('[REDACTED:AWS_ACCESS_KEY_ID]');
    expect(res.sanitizedText).toContain('[REDACTED:GITHUB_PAT_CLASSIC]');
    expect(res.sanitizedText).toContain('[REDACTED:STRIPE_LIVE_KEY]');
    expect(res.sanitizedText).toContain('[REDACTED:DATABASE_CONNECTION_STRING]');
    expect(res.sanitizedText).toContain('Non-secret footer: exit code 137');

    // Zero raw credential leakage anywhere in sanitized text or findings JSON
    const serialized = JSON.stringify(res);
    for (const secret of [awsKey, ghToken, stripeKey, dbPass, dbUrl]) {
      expect(serialized).not.toContain(secret);
    }

    // Idempotency: pasting sanitized output into Jira must yield zero secret alerts
    const rescan = scanText(res.sanitizedText, { location: { kind: 'jira-description', ref: 'description' } });
    expect(rescan.findings).toHaveLength(0);
  });

  it('truncates oversized drafts at MAX_SANITIZE_CHARS while still scrubbing secrets inside the cap', () => {
    const token = `ghp_${r(36)}`;
    const oversized = `token=${token}\n` + 'x'.repeat(MAX_SANITIZE_CHARS + 500);
    const res = sanitizeDraftText(oversized);
    expect(res.truncated).toBe(true);
    expect(res.scannedChars).toBe(MAX_SANITIZE_CHARS);
    expect(res.findingsCount).toBe(1);
    expect(res.sanitizedText).not.toContain(token);
    expect(res.sanitizedText).toContain('[REDACTED:GITHUB_PAT_CLASSIC]');
  });
});
