import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { buildProjectAttestation } from '../src/core/attestation';
import { appendAudit, verifyAuditChain } from '../src/core/audit';
import { DETECTOR_COUNT, DETECTORS } from '../src/core/detectors';
import type { StoredFinding } from '../src/core/findings';
import { DEFAULT_PROJECT_POLICY } from '../src/core/policy';
import { formatDurationCompact, isOverdueFinding, summarizeProject } from '../src/core/project-summary';
import {
  buildReleaseTrainAttestation,
  parseReleaseMacroTarget,
  summarizeReleaseTrain,
  type ReleaseTrainItem,
} from '../src/core/release-train';
import { sanitizeDraftText } from '../src/core/sanitizer';
import { scanText } from '../src/core/secret-scanner';
import { simulatePolicyDraft } from '../src/services/shipgate';

const LOC = { kind: 'text' as const, ref: 'v312-test' };

describe('v3.12.0 encoded & cloud URL secret detectors (54 total)', () => {
  it('detects base64 Kubernetes Secret YAML credentials and redacts cleanly', () => {
    const b64 = Buffer.from('ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8', 'utf8').toString('base64');
    const yaml = ['apiVersion: v1', 'kind: Secret', 'metadata:', '  name: checkout-secrets', 'data:', `  deploy_token: ${b64}`].join('\n');

    const scan = scanText(yaml, { location: LOC });
    expect(scan.findings).toHaveLength(1);
    expect(scan.findings[0]?.ruleId).toBe('kubernetes-secret-yaml');
    expect(scan.findings[0]?.severity).toBe('CRITICAL');
    expect(scan.findings[0]?.maskedPreview).toBe('deploy_token: base64(****)');
    expect(JSON.stringify(scan)).not.toContain(b64);
    expect(JSON.stringify(scan)).not.toContain('ghp_A1b2');

    const sanitized = sanitizeDraftText(yaml);
    expect(sanitized.sanitizedText).toContain('deploy_token: [REDACTED:KUBERNETES_SECRET_YAML]');
    expect(sanitized.sanitizedText).not.toContain(b64);
  });

  it('ignores non-secret or placeholder base64 values in YAML', () => {
    const placeholderB64 = Buffer.from('changeme-example-token-value', 'utf8').toString('base64');
    const yaml = `data:\n  api_token: ${placeholderB64}\n  app_label: aGVsbG8td29ybGQ=\n`;
    expect(scanText(yaml, { location: LOC }).findings).toHaveLength(0);
  });

  it('detects Docker config.json base64 auth credentials without echoing raw values', () => {
    const auth = Buffer.from('ci_deployer:Sup3rS3cretReg!99', 'utf8').toString('base64');
    const json = `{"auths":{"ghcr.io":{"auth":"${auth}"}}}`;
    const scan = scanText(json, { location: LOC });
    expect(scan.findings).toHaveLength(1);
    expect(scan.findings[0]?.ruleId).toBe('docker-config-auth');
    expect(scan.findings[0]?.maskedPreview).toBe('"auth": "base64(****)"');
    expect(sanitizeDraftText(json).sanitizedText).toContain('[REDACTED:DOCKER_CONFIG_AUTH]');
  });

  it('detects GCP service account JSON keys, Azure SAS URLs, AWS presigned URLs, and URL query secrets', () => {
    const gcp = `{"type": "service_account", "project_id": "acme-prod", "private_key_id": "a1b2c3d4e5f60718293a4b5c6d7e8f901234abcd"}`;
    const azure = `https://acme.blob.core.windows.net/backup?sv=2022-11-02&ss=b&sp=r&sig=Kq9xP2mN4vR7wT8yB1cF3hJ5lM6nQ0sU2vW4zX8aE9c`;
    const awsSig = `https://bucket.s3.amazonaws.com/dump.sql?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08`;
    const query = `https://api.acme.internal/v1/export?api_key=ak_live_98f7a6e5d4c3b2a19081726354&limit=10`;

    expect(scanText(gcp, { location: LOC }).findings.map((f) => f.ruleId)).toContain('gcp-service-account-key');
    expect(scanText(azure, { location: LOC }).findings.map((f) => f.ruleId)).toContain('azure-sas-token');
    expect(scanText(awsSig, { location: LOC }).findings.map((f) => f.ruleId)).toContain('aws-presigned-url');
    expect(scanText(query, { location: LOC }).findings.map((f) => f.ruleId)).toContain('url-query-secret');

    // Redacting Azure SAS preserves host/path while scrubbing the signature
    const scrubbedAzure = sanitizeDraftText(azure);
    expect(scrubbedAzure.sanitizedText).toContain('https://acme.blob.core.windows.net/backup?sv=2022-11-02');
    expect(scrubbedAzure.sanitizedText).toContain('&sig=[REDACTED:AZURE_SAS_TOKEN]');
  });

  it('keeps DETECTOR_COUNT synced across backend and frontend at 54', () => {
    expect(DETECTORS).toHaveLength(54);
    expect(DETECTOR_COUNT).toBe(54);
    const sharedSrc = readFileSync(join(process.cwd(), 'src/frontend/shared.tsx'), 'utf8');
    expect(sharedSrc).toContain('export const DETECTOR_COUNT = 54;');
  });
});

describe('v3.12.0 Policy dry-run simulator', () => {
  const userCaller = { principal: 'user' as const, accountId: 'acc-admin', via: 'ui' as const };

  it('reports allowlist suppressions and Medium blocking in memory without writing storage', async () => {
    const snippet = [
      'MOCK_TOKEN=TEST_MOCK_Zx8kQ3nR9vW2mP5j',
      'SERVICE_PASSWORD=K9p2L7m4Q8r1W5x3Z6',
    ].join('\n');

    const relaxed = await simulatePolicyDraft(
      { text: snippet, allowlist: ['TEST_MOCK_'], blockOnMediumSecrets: false },
      userCaller,
    );
    expect(relaxed.ignoredByAllowlist).toBe(1);
    expect(relaxed.totalFindings).toBe(1);
    expect(relaxed.wouldBlock).toBe(false);

    const strict = await simulatePolicyDraft(
      { text: snippet, allowlist: ['TEST_MOCK_'], blockOnMediumSecrets: true },
      userCaller,
    );
    expect(strict.ignoredByAllowlist).toBe(1);
    expect(strict.totalFindings).toBe(1);
    expect(strict.wouldBlock).toBe(true);
    expect(strict.blockingCount).toBe(1);
  });
});

describe('v3.12.0 Secret rotation MTTR & Overdue Exposure SLA', () => {
  const NOW = 1_750_000_000_000;
  const HOUR = 60 * 60 * 1000;

  const mkFinding = (overrides: Partial<StoredFinding>): StoredFinding => ({
    id: 'f-1',
    ruleId: 'github-pat-classic',
    ruleName: 'GitHub PAT',
    severity: 'CRITICAL',
    fingerprint: 'fp1',
    fingerprintAlgo: 'hmac-sha256',
    maskedPreview: 'ghp_****1234',
    location: { kind: 'jira-description', ref: 'PLAT-1' },
    line: 1,
    occurrences: 1,
    entropy: 4.5,
    remediation: 'Rotate it',
    status: 'OPEN',
    firstSeenAt: NOW - 2 * HOUR,
    lastSeenAt: NOW,
    presentInText: true,
    ...overrides,
  });

  it('computes meanTimeToRotateMs and overdue SLA counts accurately', () => {
    const fRotated1 = mkFinding({ id: 'r1', status: 'ROTATED', firstSeenAt: NOW - 40 * 60_000, rotatedAt: NOW - 20 * 60_000 });
    const fRotated2 = mkFinding({ id: 'r2', status: 'ROTATED', firstSeenAt: NOW - 60 * 60_000, rotatedAt: NOW - 20 * 60_000 });
    const fOverdueCrit = mkFinding({ id: 'o1', severity: 'CRITICAL', status: 'OPEN', firstSeenAt: NOW - 2 * HOUR });
    const fFreshHigh = mkFinding({ id: 'o2', severity: 'HIGH', status: 'OPEN', firstSeenAt: NOW - 3 * HOUR });

    expect(isOverdueFinding(fOverdueCrit, NOW)).toBe(true);
    expect(isOverdueFinding(fFreshHigh, NOW)).toBe(false);
    expect(isOverdueFinding(fRotated1, NOW)).toBe(false);

    const summary = summarizeProject(
      'PLAT',
      [{ issueKey: 'PLAT-1', summary: 'Demo', findings: [fRotated1, fRotated2, fOverdueCrit, fFreshHigh] }],
      [],
      [],
      NOW,
    );
    expect(summary.sla.rotatedSampleCount).toBe(2);
    expect(summary.sla.meanTimeToRotateMs).toBe(30 * 60_000);
    expect(summary.sla.overdueOpen).toBe(1);
    expect(summary.sla.overdueBySeverity).toEqual({ CRITICAL: 1, HIGH: 0, MEDIUM: 0 });
    expect(summary.sla.oldestOpenMs).toBe(3 * HOUR);

    const event = appendAudit(null, { at: NOW, type: 'SECRET_ROTATED', actor: 'acc-1', issueKey: 'PLAT-1' });
    const att = buildProjectAttestation({
      summary,
      policy: DEFAULT_PROJECT_POLICY,
      gates: [],
      audit: [event],
      auditChain: verifyAuditChain([event]),
      generatedAt: NOW,
    });
    expect(att.markdown).toContain('MTTR `30m`');
    expect(att.markdown).toContain('**Overdue open:** 1');
  });

  it('formats compact durations cleanly', () => {
    expect(formatDurationCompact(null)).toBe('n/a');
    expect(formatDurationCompact(15_000)).toBe('< 1m');
    expect(formatDurationCompact(14 * 60_000)).toBe('14m');
    expect(formatDurationCompact(135 * 60_000)).toBe('2h 15m');
    expect(formatDurationCompact(27 * HOUR)).toBe('1d 3h');
  });
});

describe('v3.12.0 Release Train Gate (Fix Version) & tri-mode Confluence macro', () => {
  const NOW = 1_750_000_000_000;
  const item = (overrides: Partial<ReleaseTrainItem>): ReleaseTrainItem => ({
    issueKey: 'PLAT-1',
    summary: 'Checkout update',
    status: 'Done',
    verdict: 'SHIP_READY',
    score: 100,
    openSecrets: 0,
    blockingSecrets: 0,
    unresolvedBlockers: 0,
    activeGates: 1,
    driftedGates: 0,
    pendingGates: 0,
    reasons: [],
    ...overrides,
  });

  it('returns GO only when every work item in the Fix Version is SHIP_READY', () => {
    const report = summarizeReleaseTrain({
      projectKey: 'PLAT',
      versionName: 'v2.4.0',
      items: [item({ issueKey: 'PLAT-1', score: 100 }), item({ issueKey: 'PLAT-2', score: 90 })],
      evaluatedAt: NOW,
    });
    expect(report.verdict).toBe('GO');
    expect(report.readinessScore).toBe(95);
    expect(report.counts.shipReady).toBe(2);
  });

  it('fails closed with NO_GO_SECRETS and caps readinessScore <= 40 when any item leaks a secret', () => {
    const report = summarizeReleaseTrain({
      projectKey: 'PLAT',
      versionName: 'v2.4.0',
      items: [
        item({ issueKey: 'PLAT-1', score: 100, verdict: 'SHIP_READY' }),
        item({ issueKey: 'PLAT-2', score: 100, verdict: 'SHIP_READY' }),
        item({ issueKey: 'PLAT-3', score: 5, verdict: 'BLOCKED_SECRETS', openSecrets: 2, blockingSecrets: 2, activeGates: 0 }),
      ],
      evaluatedAt: NOW,
    });
    expect(report.verdict).toBe('NO_GO_SECRETS');
    expect(report.readinessScore).toBeLessThanOrEqual(40);
    expect(report.items[0]?.issueKey).toBe('PLAT-3'); // riskiest first

    const att = buildReleaseTrainAttestation({
      report,
      auditChain: { ok: true, length: 5, erased: 0 },
      auditHeadHash: 'abcdef1234567890abcdef',
    });
    expect(att.markdown).toContain('PLAT @ v2.4.0');
    expect(att.markdown).toContain('`NO_GO_SECRETS`');
    expect(JSON.parse(att.json).schema).toBe('keyrook-shipgate/release-train/v1');
  });

  it('parses tri-mode Confluence macro targets while preserving version casing', () => {
    expect(parseReleaseMacroTarget('plat-33510')).toEqual({ mode: 'issue', issueKey: 'PLAT-33510' });
    expect(parseReleaseMacroTarget('plat@v2.4.0-rc1')).toEqual({ mode: 'release', projectKey: 'PLAT', versionName: 'v2.4.0-rc1' });
    expect(parseReleaseMacroTarget('plat')).toEqual({ mode: 'project', projectKey: 'PLAT' });
    expect(parseReleaseMacroTarget('bad@')).toBeNull();
  });

  it('exposes all 10 tools consistently across manifest.yml (rovo:agent, rovo:skill, rovo:mcp) and SKILL.md', () => {
    const manifest = readFileSync(join(process.cwd(), 'manifest.yml'), 'utf8');
    const skill = readFileSync(join(process.cwd(), 'skills/shipgate-preflight/SKILL.md'), 'utf8');
    expect(manifest.match(/- evaluate-release-version/g)?.length).toBeGreaterThanOrEqual(4);
    expect(skill).toContain('evaluate-release-version');
    // Still structurally excludes human approval from MCP
    expect(manifest).not.toContain('approve-release-gate');
  });
});
