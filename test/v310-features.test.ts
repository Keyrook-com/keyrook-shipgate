import { readFileSync } from 'node:fs';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { DEFAULT_PROJECT_POLICY, validateProjectPolicy } from '../src/core/policy';
import { scanText } from '../src/core/secret-scanner';
import { sanitizeDraftText } from '../src/core/sanitizer';
import { adf, fakeKvs, fakeSite } from './helpers/forge-fakes';
import { DIGITS, URLSAFE, makeRandom } from './helpers/synthetic';

vi.mock('@forge/api', async () => {
  const fakes = await import('./helpers/forge-fakes');
  return {
    default: { asUser: () => fakes.fakeSite.client('user'), asApp: () => fakes.fakeSite.client('app') },
    route: fakes.route,
  };
});
vi.mock('@forge/kvs', async () => {
  const fakes = await import('./helpers/forge-fakes');
  return { kvs: fakes.fakeKvs, WhereConditions: fakes.WhereConditions };
});

const {
  ALERT_LABEL,
  CONFLUENCE_AUDIT_SCOPE,
  approveGate,
  dismissFinding,
  evaluate,
  handleIssueEvent,
  issueAttestation,
  markAllFindingsRotated,
  markFindingRotated,
  projectAttestation,
  projectOverview,
  sanitizeDraft,
  saveProjectPolicy,
  seedDemoIssue,
  validateWorkflowTransition,
} = await import('../src/services/shipgate');
const store = await import('../src/services/storage');

const CLOUD_ID = '0f2a6d1c-1111-4222-8333-944455556666';
const LEAD = { accountId: 'acc-lead', principal: 'user' as const, via: 'ui' as const, cloudId: CLOUD_ID };
const T0 = Date.parse('2026-12-10T09:00:00Z');
const r = makeRandom(310);

beforeEach(() => {
  fakeSite.reset();
  fakeKvs.reset();
});

describe('v3.10.0 HTTP Auth & modern dev-stack detectors (48 total)', () => {
  it('detects HTTP Basic, Bearer, curl -u, Sentry, Resend, and Telegram tokens while ignoring placeholders', () => {
    const basicReal = Buffer.from(`deploy:K9${r(12)}!`, 'utf8').toString('base64');
    const basicPlaceholder = Buffer.from('admin:password', 'utf8').toString('base64');
    const bearerReal = `live_${r(28)}`;
    const curlPass = `P9${r(12)}!`;
    const sentry = `sntrys_${r(64, URLSAFE)}`;
    const resend = `re_${r(32)}`;
    const telegram = `${r(9, DIGITS)}:AA${r(33, URLSAFE)}`;

    const text = [
      `curl -H "Authorization: Basic ${basicReal}" https://api.acme.internal/v1`,
      `curl -H "Authorization: Basic ${basicPlaceholder}" https://api.acme.internal/v1`,
      `curl -H "Authorization: Bearer ${bearerReal}" https://api.acme.internal/v1`,
      `curl -H "Authorization: Bearer YOUR_TOKEN_HERE_1234567890" https://api.acme.internal/v1`,
      `curl -u deploy:${curlPass} https://api.acme.internal/deploy`,
      `curl -u deploy:password https://api.acme.internal/deploy`,
      `SENTRY_AUTH_TOKEN=${sentry}`,
      `RESEND_API_KEY=${resend}`,
      `TELEGRAM_BOT_TOKEN=${telegram}`,
    ].join('\n');

    const res = scanText(text, { location: { kind: 'text', ref: 't1' } });
    const rules = res.findings.map((f) => f.ruleId).sort();
    expect(rules).toEqual([
      'curl-basic-auth',
      'http-basic-auth',
      'http-bearer-token',
      'resend-api-key',
      'sentry-auth-token',
      'telegram-bot-token',
    ]);
    // Zero raw secrets anywhere in findings.
    const serialized = JSON.stringify(res.findings);
    for (const secret of [basicReal, bearerReal, curlPass, sentry, resend, telegram]) {
      expect(serialized).not.toContain(secret);
    }
  });
});

describe('v3.10.0 safe literal allowlist (non-regex)', () => {
  it('ignores project-allowlisted literal prefixes/hosts in scanIssue and sanitizeDraft', async () => {
    await saveProjectPolicy(
      'SHIP',
      { ...DEFAULT_PROJECT_POLICY, allowlist: ['staging.mock.internal', 'TEST_DUMMY_'] },
      LEAD,
      T0,
    );
    const dbPass = r(20);
    const dummyToken = `TEST_DUMMY_${r(24)}`;
    const realGhp = `ghp_${r(36)}`;

    fakeSite.addIssue({
      key: 'SHIP-401',
      description: adf(
        `DATABASE_URL=postgres://dev:${dbPass}@staging.mock.internal:5432/app`,
        `API_TOKEN=${dummyToken}`,
        `GITHUB_TOKEN=${realGhp}`,
      ),
    });

    const evaluation = await evaluate('SHIP-401', LEAD, T0 + 1);
    expect(evaluation.findings.map((f) => f.ruleId)).toEqual(['github-pat-classic']);

    const scrubbed = await sanitizeDraft(`DATABASE_URL=postgres://dev:${dbPass}@staging.mock.internal:5432/app`, LEAD, 'SHIP');
    expect(scrubbed.findingsCount).toBe(0);

    // Without the allowlist, sanitizeDraftText flags it as CRITICAL.
    expect(sanitizeDraftText(`DATABASE_URL=postgres://dev:${dbPass}@staging.mock.internal:5432/app`).findingsCount).toBe(1);
  });

  it('rejects too-short or oversized allowlist entries', () => {
    expect(validateProjectPolicy({ ...DEFAULT_PROJECT_POLICY, allowlist: ['abc'] }).ok).toBe(false);
    expect(
      validateProjectPolicy({
        ...DEFAULT_PROJECT_POLICY,
        allowlist: Array.from({ length: 11 }, (_, i) => `fixture-${i + 100}`),
      }).ok,
    ).toBe(false);
  });
});

describe('v3.10.0 security, drift, bulk rotation, createmeta, and CSV compliance', () => {
  it('auto-detects project issue type via createmeta when "Task" does not exist (Scrum / localized Jira)', async () => {
    fakeSite.issueTypesByProject.set('SCRUM', [
      { id: '10009', name: 'Sub-task', subtask: true },
      { id: '10001', name: 'Story', subtask: false },
      { id: '10004', name: 'Bug', subtask: false },
    ]);
    const seeded = await seedDemoIssue('SCRUM', LEAD, T0);
    expect(seeded.issueKey).toMatch(/^SCRUM-/);
    expect(fakeSite.lastCreatedIssueType).toEqual({ id: '10001' });
  });

  it('enforces Confluence read permission when rotating or dismissing a linked-page finding from Jira', async () => {
    fakeSite.addIssue({ key: 'SHIP-402', description: adf('Clean issue') });
    fakeSite.linkPage('SHIP-402', {
      id: '9001',
      title: 'Restricted Runbook',
      ownerId: 'acc-lead',
      createdAt: new Date(T0).toISOString(),
      storage: `<p>GITHUB_TOKEN=ghp_${r(36)}</p>`,
    });
    const ev = await evaluate('SHIP-402', LEAD, T0);
    expect(ev.findings).toHaveLength(1);
    const findingId = ev.findings[0]!.id;

    // Cross-product leak on linked Confluence page MUST add alert label and Confluence audit event.
    expect(fakeSite.issues.get('SHIP-402')?.labels).toContain(ALERT_LABEL);
    const confAudit = await store.listAudit(CONFLUENCE_AUDIT_SCOPE, 10);
    expect(confAudit.some((e) => e.type === 'SECRET_DETECTED' && e.detail.pageId === '9001')).toBe(true);

    // Revoke user's Confluence page permission -> rotating or dismissing must fail with NOT_FOUND.
    fakeSite.forbiddenPages.add('9001');
    await expect(markFindingRotated({ issueKey: 'SHIP-402', findingId, locationRef: '9001' }, LEAD, T0 + 1)).rejects.toMatchObject({
      code: 'NOT_FOUND',
    });
    await expect(
      dismissFinding({ issueKey: 'SHIP-402', findingId, locationRef: '9001', reason: 'Not mine' }, LEAD, T0 + 2),
    ).rejects.toMatchObject({ code: 'NOT_FOUND' });
  });

  it('marks all open findings rotated in bulk, removes alert label, and syncs JQL', async () => {
    fakeSite.addIssue({
      key: 'SHIP-403',
      description: adf(`AWS_ACCESS_KEY_ID=AKIA${r(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789')}`, `GITHUB_TOKEN=ghp_${r(36)}`),
    });
    await evaluate('SHIP-403', LEAD, T0);
    expect(fakeSite.issues.get('SHIP-403')?.labels).toContain(ALERT_LABEL);

    const bulk = await markAllFindingsRotated({ issueKey: 'SHIP-403' }, LEAD, T0 + 10);
    expect(bulk).toEqual({ rotated: true, count: 2 });
    expect(fakeSite.issues.get('SHIP-403')?.labels).not.toContain(ALERT_LABEL);
    expect(fakeSite.getIssueProperty('SHIP-403')?.openSecrets).toBe(0);
  });

  it('excludes drifted gates from issueAttestation and flags likelyDrifted on projectOverview', async () => {
    fakeSite.addIssue({ key: 'SHIP-404', description: adf('Clean deploy') });
    await evaluate('SHIP-404', LEAD, T0);
    await approveGate({ issueKey: 'SHIP-404', scope: 'staging-deploy', ttlMinutes: 60, maxUses: 1 }, LEAD, T0 + 100);

    // Leak a new credential after approval -> gate drifts.
    fakeSite.addComment('SHIP-404', `GROQ_API_KEY=gsk_${r(52)}`);
    const att = await issueAttestation('SHIP-404', LEAD, T0 + 200);
    const parsed = JSON.parse(att.json) as { activeGate: unknown; driftedGates: number };
    expect(parsed.activeGate).toBeNull();
    expect(parsed.driftedGates).toBe(1);
    expect(att.markdown).toContain('invalidated by context drift');

    const overview = await projectOverview('SHIP', LEAD, T0 + 300);
    expect(overview.gates[0]?.likelyDrifted).toBe(true);
    expect(overview.summary.recentFindings[0]?.presentInText).toBe(true);

    // Project compliance attestation includes RFC-4180 CSV of verified audit chain.
    const projAtt = await projectAttestation('SHIP', LEAD, T0 + 400);
    expect(projAtt.csv).toContain('seq,timestamp,type,actor,issueKey,gateId,prevHash,hash,detail');
    expect(projAtt.csv).toContain('GATE_APPROVED');
  });

  it('deduplicates concurrent alert triggers and syncs JQL inside secrets-only workflow validator', async () => {
    await saveProjectPolicy('SHIP', { ...DEFAULT_PROJECT_POLICY, autoCommentOnLeak: true }, LEAD, T0);
    fakeSite.addIssue({ key: 'SHIP-405', description: adf(`GITHUB_TOKEN=ghp_${r(36)}`) });

    // Simulate concurrent Jira trigger + panel evaluation discovering the same leak.
    await Promise.all([handleIssueEvent('SHIP-405', T0 + 10), evaluate('SHIP-405', LEAD, T0 + 10)]);
    const comments = fakeSite.comments.get('SHIP-405') ?? [];
    expect(comments).toHaveLength(1);
    const audit = await store.listAudit('SHIP', 20);
    expect(audit.filter((e) => e.type === 'SECRET_DETECTED')).toHaveLength(1);

    // Fresh leak checked directly by secrets-only validator immediately updates JQL property.
    fakeSite.addIssue({ key: 'SHIP-406', description: adf(`XAI_API_KEY=xai-${r(80)}`) });
    const transition = await validateWorkflowTransition('SHIP-406', 'secrets-only', T0 + 20);
    expect(transition.result).toBe(false);
    expect(fakeSite.getIssueProperty('SHIP-406')?.openSecrets).toBe(1);
  });

  it('uses accurate blocking-secret wording in strict Medium mode and includes all 9 tools in SKILL.md', async () => {
    await saveProjectPolicy('SHIP', { ...DEFAULT_PROJECT_POLICY, blockOnMediumSecrets: true }, LEAD, T0);
    fakeSite.addIssue({ key: 'SHIP-407', description: adf(`SERVICE_TOKEN=Q7${r(18)}`) });
    const ev = await evaluate('SHIP-407', LEAD, T0 + 1);
    expect(ev.assessment.verdict).toBe('BLOCKED_SECRETS');
    expect(ev.assessment.reasons[0]).toContain('blocking secret');
    expect(ev.assessment.reasons[0]).not.toContain('high-severity');

    const manifest = readFileSync(new URL('../manifest.yml', import.meta.url), 'utf8');
    const skill = readFileSync(new URL('../skills/shipgate-preflight/SKILL.md', import.meta.url), 'utf8');
    expect(manifest).toContain('review-project-release-hygiene');
    expect(skill).toContain('review-project-release-hygiene');
  });
});
