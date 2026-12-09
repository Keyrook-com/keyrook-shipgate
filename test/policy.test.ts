import { describe, expect, it } from 'vitest';
import { DEFAULT_POLICY, assessRelease, type ReleaseContext } from '../src/core/context-engine';
import { EMPTY_SIGNALS } from '../src/core/context-parsers';
import { DETECTORS, remediationFor } from '../src/core/detectors';
import { ROTATE_STEP } from '../src/core/findings';
import { GATE_CHECK_STEPS, VERDICT_EXPLANATIONS, VERDICT_MESSAGES, gateCheckSteps, type GateVerdict } from '../src/core/gate-engine';
import {
  DEFAULT_PROJECT_POLICY,
  POLICY_OPTIONS,
  normalizeProjectPolicy,
  policyChanges,
  toShipPolicy,
  validateProjectPolicy,
  type ProjectPolicy,
} from '../src/core/policy';

const NOW = Date.parse('2026-12-05T10:00:00Z');

/** Clean work item with an assignee and an approved gate, but no linked runbook: 85 by default. */
const context = (overrides: Partial<ReleaseContext> = {}): ReleaseContext => ({
  issueKey: 'SHIP-1',
  issueStatusCategory: 'indeterminate',
  assigneeAccountId: 'acc-dev',
  openFindings: [],
  signals: EMPTY_SIGNALS,
  twgStatus: 'ok',
  hasActiveApproval: true,
  now: NOW,
  ...overrides,
});

const policy = (overrides: Partial<ProjectPolicy> = {}): ProjectPolicy => ({ ...DEFAULT_PROJECT_POLICY, ...overrides });

describe('project policy', () => {
  it('defaults to exactly the built-in scoring', () => {
    expect(DEFAULT_PROJECT_POLICY).toEqual({
      minShipScore: 70,
      requireRunbook: true,
      defaultTtlMinutes: 60,
      defaultMaxUses: 1,
      autoCommentOnLeak: false,
      requireSeparateApprover: false,
      blockOnMediumSecrets: false,
      invalidateOnScopeChange: false,
      requireDualProdApproval: false,
      detectCompliancePii: false,
      allowlist: [],
      customPrefixes: [],
    });
    expect(toShipPolicy(DEFAULT_PROJECT_POLICY)).toEqual(DEFAULT_POLICY);
    expect(normalizeProjectPolicy(undefined)).toEqual(DEFAULT_PROJECT_POLICY);
  });

  it('accepts only the offered values', () => {
    for (const minShipScore of POLICY_OPTIONS.minShipScore) {
      for (const defaultTtlMinutes of POLICY_OPTIONS.defaultTtlMinutes) {
        for (const defaultMaxUses of POLICY_OPTIONS.defaultMaxUses) {
          expect(validateProjectPolicy({ minShipScore, requireRunbook: false, defaultTtlMinutes, defaultMaxUses }).ok).toBe(true);
          expect(
            validateProjectPolicy({ minShipScore, requireRunbook: false, defaultTtlMinutes, defaultMaxUses, autoCommentOnLeak: true }).ok,
          ).toBe(true);
        }
      }
    }
    const rejected = [
      { ...DEFAULT_PROJECT_POLICY, minShipScore: 65 },
      { ...DEFAULT_PROJECT_POLICY, minShipScore: 100 },
      { ...DEFAULT_PROJECT_POLICY, minShipScore: '70' },
      { ...DEFAULT_PROJECT_POLICY, requireRunbook: 'yes' },
      { ...DEFAULT_PROJECT_POLICY, defaultTtlMinutes: 30 },
      { ...DEFAULT_PROJECT_POLICY, defaultTtlMinutes: 1440 },
      { ...DEFAULT_PROJECT_POLICY, defaultMaxUses: 2 },
      { ...DEFAULT_PROJECT_POLICY, defaultMaxUses: 10 },
      { ...DEFAULT_PROJECT_POLICY, autoCommentOnLeak: 'yes' },
      { ...DEFAULT_PROJECT_POLICY, requireSeparateApprover: 'yes' },
      { ...DEFAULT_PROJECT_POLICY, blockOnMediumSecrets: 1 },
    ];
    for (const input of rejected) expect(validateProjectPolicy(input).ok).toBe(false);
    expect(validateProjectPolicy(null)).toMatchObject({ ok: false, errors: expect.arrayContaining([expect.stringMatching(/minShipScore/)]) });
    expect((validateProjectPolicy({}) as { errors: string[] }).errors).toHaveLength(4);
  });

  it('reads damaged stored records field by field', () => {
    expect(
      normalizeProjectPolicy({
        minShipScore: 90,
        requireRunbook: 'no',
        defaultTtlMinutes: 7,
        defaultMaxUses: 5,
        autoCommentOnLeak: 'bad',
        requireSeparateApprover: 'nope',
        blockOnMediumSecrets: 42,
        extra: true,
      }),
    ).toEqual({
      minShipScore: 90,
      requireRunbook: true,
      defaultTtlMinutes: 60,
      defaultMaxUses: 5,
      autoCommentOnLeak: false,
      requireSeparateApprover: false,
      blockOnMediumSecrets: false,
      invalidateOnScopeChange: false,
      requireDualProdApproval: false,
      detectCompliancePii: false,
      allowlist: [],
      customPrefixes: [],
    });
    expect(normalizeProjectPolicy({ autoCommentOnLeak: true }).autoCommentOnLeak).toBe(true);
  });

  it('raises the bar for Ship ready with minShipScore', () => {
    const lenient = assessRelease(context(), toShipPolicy(policy()));
    expect(lenient).toMatchObject({ score: 85, verdict: 'SHIP_READY' });

    const strict = assessRelease(context(), toShipPolicy(policy({ minShipScore: 90 })));
    expect(strict).toMatchObject({ score: 85, verdict: 'NEEDS_SIGNOFF' });
    expect(strict.reasons[0]).toMatch(/below the 90 threshold/);
    // The policy changes the verdict, never the context a gate is bound to.
    expect(strict.contextHash).toBe(lenient.contextHash);
  });

  it('drops the missing-runbook penalty when the runbook rule is off', () => {
    const required = assessRelease(context(), toShipPolicy(policy()));
    expect(required.factors.map((f) => f.id)).toContain('docs-missing');

    const optional = assessRelease(context(), toShipPolicy(policy({ requireRunbook: false })));
    expect(optional.score).toBe(100);
    expect(optional.factors.map((f) => f.id)).not.toContain('docs-missing');
  });

  it('lists what changed for the audit trail', () => {
    expect(policyChanges(policy(), policy())).toEqual([]);
    expect(policyChanges(policy(), policy({ minShipScore: 80, requireRunbook: false, autoCommentOnLeak: true }))).toEqual([
      'minShipScore 70 → 80',
      'requireRunbook on → off',
      'autoCommentOnLeak off → on',
    ]);
  });
});

describe('gate check explanation', () => {
  const verdicts = Object.keys(VERDICT_MESSAGES) as GateVerdict[];

  it('explains every verdict', () => {
    for (const verdict of verdicts) expect(VERDICT_EXPLANATIONS[verdict].length).toBeGreaterThan(40);
  });

  it('passes every step for a valid gate', () => {
    expect(gateCheckSteps('VALID').map((s) => s.status)).toEqual(GATE_CHECK_STEPS.map(() => 'passed'));
  });

  it('stops at the first failure, like verifyGate', () => {
    expect(gateCheckSteps('INVALID_SIGNATURE').map((s) => s.status)).toEqual(['failed', 'not-checked', 'not-checked', 'not-checked', 'not-checked', 'not-checked']);
    expect(gateCheckSteps('EXPIRED').map((s) => s.status)).toEqual(['passed', 'passed', 'passed', 'failed', 'not-checked', 'not-checked']);
    expect(gateCheckSteps('DRIFT_DETECTED').map((s) => s.status)).toEqual(['passed', 'passed', 'passed', 'passed', 'passed', 'failed']);
    for (const verdict of verdicts.filter((v) => v !== 'VALID')) {
      expect(gateCheckSteps(verdict).filter((s) => s.status === 'failed')).toHaveLength(1);
    }
  });

  it('does not claim a signature check for an erased gate', () => {
    expect(gateCheckSteps('REVOKED', { signatureChecked: false }).slice(0, 2).map((s) => s.status)).toEqual(['not-checked', 'failed']);
  });
});

describe('remediation guidance', () => {
  it('gives every detector one concrete, provider-specific step', () => {
    expect(DETECTORS).toHaveLength(54);
    for (const detector of DETECTORS) {
      expect(detector.remediation.length, detector.id).toBeGreaterThan(30);
      expect(detector.remediation.length, detector.id).toBeLessThanOrEqual(180);
      expect(detector.remediation, detector.id).toMatch(/\.$/);
      // The shared "mark rotated" step is shown once, not repeated in every row.
      expect(detector.remediation, detector.id).not.toMatch(/mark (it|the finding)? ?rotated/i);
      expect(remediationFor(detector.id)).toBe(detector.remediation);
    }
    expect(new Set(DETECTORS.map((d) => d.remediation)).size).toBe(DETECTORS.length);
    expect(remediationFor('not-a-detector')).toBeUndefined();
    expect(ROTATE_STEP).toMatch(/rotated in ShipGate/);
  });

  it('names the provider console or command for the most common leaks', () => {
    expect(remediationFor('aws-access-key-id')).toMatch(/IAM.*aws iam delete-access-key/);
    expect(remediationFor('github-pat-classic')).toMatch(/GitHub → Settings → Developer settings → Personal access tokens/);
    expect(remediationFor('stripe-live-key')).toMatch(/Stripe Dashboard/);
    expect(remediationFor('atlassian-api-token')).toMatch(/id\.atlassian\.com/);
    expect(remediationFor('private-key')).toMatch(/generate a new pair/);
    expect(remediationFor('database-connection-string')).toMatch(/password/);
  });
});
