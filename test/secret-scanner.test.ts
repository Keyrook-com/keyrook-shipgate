import { describe, expect, it } from 'vitest';
import { DETECTORS } from '../src/core/detectors';
import {
  MAX_SCAN_CHARS,
  fingerprintSecret,
  isPlaceholder,
  maskSecret,
  redactText,
  scanText,
  shannonEntropy,
  summarizeFindings,
  type ScanLocation,
} from '../src/core/secret-scanner';
import { buildSamples, makeRandom } from './helpers/synthetic';

const LOC: ScanLocation = { kind: 'jira-description', ref: 'SHIP-1' };
const SAMPLES = buildSamples();
const r = makeRandom(7);

/** The secret minus any public prefix and the last 4 chars — none of it may ever appear in output. */
function hiddenCore(secret: string): string {
  return secret.slice(Math.min(12, Math.floor(secret.length / 3)), -4);
}

describe('detector catalogue', () => {
  it('ships at least 25 detectors with unique ids', () => {
    const ids = DETECTORS.map((d) => d.id);
    expect(ids.length).toBeGreaterThanOrEqual(25);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('has a synthetic sample for every detector', () => {
    expect(new Set(SAMPLES.map((s) => s.ruleId))).toEqual(new Set(DETECTORS.map((d) => d.id)));
  });
});

describe('scanText: detection', () => {
  it.each(SAMPLES.map((s) => [s.ruleId, s] as const))('detects %s', (ruleId, sample) => {
    const { findings } = scanText(sample.text, { location: LOC });
    expect(findings.map((f) => f.ruleId)).toEqual([ruleId]);
    const detector = DETECTORS.find((d) => d.id === ruleId);
    expect(findings[0]?.severity).toBe(detector?.severity);
  });

  it('never returns the raw secret for any detector (zero-raw-secret contract)', () => {
    for (const sample of SAMPLES) {
      const result = scanText(sample.text, { location: LOC });
      const serialized = JSON.stringify(result);
      expect(serialized, sample.ruleId).not.toContain(sample.secret);
      expect(serialized, sample.ruleId).not.toContain(hiddenCore(sample.secret));
    }
  });

  it('prefers the specific provider rule over the generic assignment rule', () => {
    const token = `ghp_${r(36)}`;
    const { findings } = scanText(`GITHUB_TOKEN=${token}`, { location: LOC });
    expect(findings).toHaveLength(1);
    expect(findings[0]?.ruleId).toBe('github-pat-classic');
  });

  it('finds every secret in a pasted .env block with correct line numbers', () => {
    const text = [
      '# staging env',
      `STRIPE_KEY=sk_live_${r(32)}`,
      'LOG_LEVEL=debug',
      `NPM_TOKEN=npm_${r(36)}`,
      `DATABASE_URL=mysql://deploy:${r(16)}@mysql.staging.acme.io/app`,
    ].join('\n');
    const { findings } = scanText(text, { location: LOC });
    expect(findings.map((f) => [f.ruleId, f.line])).toEqual([
      ['stripe-live-key', 2],
      ['npm-token', 4],
      ['database-connection-string', 5],
    ]);
  });

  it('collapses repeated pastes of the same secret into one finding with an occurrence count', () => {
    const token = `glpat-${r(20)}`;
    const { findings } = scanText(`first ${token}\nagain ${token}`, { location: LOC });
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ occurrences: 2, line: 1 });
  });

  it('orders findings by severity, then line', () => {
    const text = `jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4eXoifQ.${r(43)}\nkey ghp_${r(36)}`;
    const { findings } = scanText(text, { location: LOC });
    expect(findings.map((f) => f.severity)).toEqual(['CRITICAL', 'MEDIUM']);
  });

  it('respects maxFindings', () => {
    const text = Array.from({ length: 10 }, () => `npm_${r(36)}`).join('\n');
    expect(scanText(text, { location: LOC, maxFindings: 3 }).findings).toHaveLength(3);
  });

  it('returns nothing for empty input', () => {
    expect(scanText('', { location: LOC }).findings).toEqual([]);
    expect(scanText(null, { location: LOC }).findings).toEqual([]);
    expect(scanText(undefined, { location: LOC }).scannedChars).toBe(0);
  });

  it('flags input beyond the scan limit as truncated', () => {
    const result = scanText('a'.repeat(MAX_SCAN_CHARS + 10), { location: LOC });
    expect(result.truncated).toBe(true);
    expect(result.scannedChars).toBe(MAX_SCAN_CHARS);
  });
});

describe('scanText: false-positive control', () => {
  it.each([
    ['AWS docs example key', 'AKIAIOSFODNN7EXAMPLE'],
    ['AWS docs example secret', 'aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'],
    ['repeated filler token', `ghp_${'x'.repeat(36)}`],
    ['template placeholder', 'GITHUB_TOKEN=${GITHUB_TOKEN}'],
    ['angle-bracket placeholder', 'OPENAI_API_KEY=<your-openai-api-key-here>'],
    ['YOUR_API_KEY placeholder', 'api_key = "YOUR_API_KEY_GOES_HERE_123"'],
    ['redacted value', `stripe sk_live_REDACTED${r(20)}`],
    ['local dev database', 'postgres://postgres:s3cretLocal99@localhost:5432/dev'],
    ['placeholder database password', 'postgres://admin:password@db.acme.io/app'],
    ['secret manager reference', 'DB_PASSWORD=process.env.DB_PASSWORD'],
    ['prose with no digits', 'password: correcthorsebatterystaple'],
    ['short value', 'token=abc123'],
  ])('ignores %s', (_label, text) => {
    expect(scanText(text, { location: LOC }).findings).toEqual([]);
  });

  it('rejects low-entropy look-alikes', () => {
    expect(scanText(`ghp_${'aB'.repeat(18)}`, { location: LOC }).findings).toEqual([]);
  });

  it('rejects JWT-shaped strings whose header is not JSON', () => {
    const fake = `eyJ${r(20)}.eyJ${r(20)}.${r(30)}`;
    expect(scanText(fake, { location: LOC, detectorIds: ['jwt'] }).findings).toEqual([]);
  });

  it('stays fast on hostile input (no catastrophic backtracking)', () => {
    const hostile = `${'secret_'.repeat(20_000)}${'a'.repeat(100_000)}=${'-'.repeat(50_000)}`;
    const started = Date.now();
    scanText(hostile, { location: LOC });
    expect(Date.now() - started).toBeLessThan(3000);
  });
});

describe('masking & fingerprints', () => {
  it('masks provider tokens as prefix + **** + last four', () => {
    const token = `ghp_${r(36)}`;
    const [finding] = scanText(token, { location: LOC }).findings;
    expect(finding?.maskedPreview).toBe(`ghp_****${token.slice(-4)}`);
  });

  it('shows scheme, user and host for connection strings but never the password', () => {
    const password = r(20);
    const [finding] = scanText(`mongodb+srv://svc:${password}@cluster0.acme.net/db`, { location: LOC }).findings;
    expect(finding?.maskedPreview).toBe('mongodb+srv://svc:****@cluster0.acme.net');
  });

  it('shows only the header of a private key', () => {
    const sample = SAMPLES.find((s) => s.ruleId === 'private-key');
    const [finding] = scanText(sample?.text, { location: LOC }).findings;
    expect(finding?.maskedPreview).toBe(`-----BEGIN ${'RSA PRIVATE'} KEY-----****`);
  });

  it('maskSecret hides short bodies completely', () => {
    expect(maskSecret('sk_test_abc', 'sk_test_')).toBe('sk_test_****');
    expect(maskSecret('0123456789abcdefWXYZ')).toBe('****WXYZ');
    expect(maskSecret('0123456789abcdefWXYZ', '', false)).toBe('****');
  });

  it('uses keyed HMAC fingerprints when an installation key is supplied', () => {
    const token = `npm_${r(36)}`;
    const plain = scanText(token, { location: LOC }).findings[0];
    const keyedA = scanText(token, { location: LOC, fingerprintKey: 'install-key-A'.padEnd(32, '!') }).findings[0];
    const keyedB = scanText(token, { location: LOC, fingerprintKey: 'install-key-B'.padEnd(32, '!') }).findings[0];
    expect(plain?.fingerprintAlgo).toBe('sha256');
    expect(plain?.fingerprint).toBe(fingerprintSecret(token));
    expect(keyedA?.fingerprintAlgo).toBe('hmac-sha256');
    expect(keyedA?.fingerprint).not.toBe(plain?.fingerprint);
    expect(keyedA?.fingerprint).not.toBe(keyedB?.fingerprint);
  });

  it('gives a stable finding id per location across rescans', () => {
    const text = `hf_${r(34)}`;
    const first = scanText(text, { location: LOC }).findings[0];
    const again = scanText(`moved down\n\n${text}`, { location: LOC }).findings[0];
    const elsewhere = scanText(text, { location: { kind: 'jira-comment', ref: '10001', parentRef: 'SHIP-1' } }).findings[0];
    expect(again?.id).toBe(first?.id);
    expect(elsewhere?.id).not.toBe(first?.id);
  });
});

describe('helpers', () => {
  it('computes Shannon entropy in bits per character', () => {
    expect(shannonEntropy('')).toBe(0);
    expect(shannonEntropy('aaaa')).toBe(0);
    expect(shannonEntropy('ab')).toBeCloseTo(1);
    expect(shannonEntropy('abcd')).toBeCloseTo(2);
  });

  it('recognises placeholders', () => {
    expect(isPlaceholder('YOUR_API_KEY')).toBe(true);
    expect(isPlaceholder('sk_live_example_123')).toBe(true);
    expect(isPlaceholder('aaaaaaaaaaaaaaaa')).toBe(true);
    expect(isPlaceholder(r(32))).toBe(false);
  });

  it('redactText removes every secret but keeps the surrounding text', () => {
    const token = `ghp_${r(36)}`;
    const password = r(18);
    const text = `please rotate ${token} and postgres://ops:${password}@db.acme.io/x soon`;
    const redacted = redactText(text);
    expect(redacted).not.toContain(token);
    expect(redacted).not.toContain(password);
    expect(redacted).toBe(`please rotate ghp_****${token.slice(-4)} and postgres://ops:****@db.acme.io/x soon`);
  });

  it('summarizes findings by severity', () => {
    expect(summarizeFindings([{ severity: 'HIGH' }, { severity: 'HIGH' }, { severity: 'MEDIUM' }])).toEqual({
      CRITICAL: 0,
      HIGH: 2,
      MEDIUM: 1,
    });
  });
});
