/**
 * Per-project release policy. Project admins tune a few settings in the
 * project page; everything else in the scoring stays fixed so verdicts remain
 * comparable across projects. An untouched project behaves exactly like the
 * built-in defaults.
 */
import { DEFAULT_POLICY, type ShipPolicy } from './context-engine';

export const MIN_SHIP_SCORE_OPTIONS = [60, 70, 80, 90] as const;
export const DEFAULT_TTL_OPTIONS = [15, 60, 120, 240] as const;
export const DEFAULT_USES_OPTIONS = [1, 3, 5] as const;
export const MAX_ALLOWLIST_ENTRIES = 10;
export const MIN_ALLOWLIST_LENGTH = 4;
export const MAX_ALLOWLIST_LENGTH = 48;
export const MAX_CUSTOM_PREFIXES = 10;
export const MIN_CUSTOM_PREFIX_LENGTH = 4;
export const MAX_CUSTOM_PREFIX_LENGTH = 24;

const CUSTOM_PREFIX_PATTERN = /^[A-Za-z][A-Za-z0-9_-]{2,22}[_-]$/;
const GENERIC_CUSTOM_PREFIXES = new Set([
  'api_',
  'api-',
  'key_',
  'key-',
  'sec_',
  'sec-',
  'tok_',
  'tok-',
  'pwd_',
  'pwd-',
  'pass_',
  'pass-',
  'auth_',
  'auth-',
  'test_',
  'test-',
  'demo_',
  'demo-',
  'http_',
  'https_',
  'user_',
  'user-',
  'name_',
  'data_',
  'data-',
  'item_',
  'task_',
  'proj_',
  'jira_',
]);

export function customPrefixError(entry: string): string | null {
  const trimmed = entry.trim();
  if (trimmed.length < MIN_CUSTOM_PREFIX_LENGTH || trimmed.length > MAX_CUSTOM_PREFIX_LENGTH) {
    return `custom token prefixes must be ${MIN_CUSTOM_PREFIX_LENGTH} to ${MAX_CUSTOM_PREFIX_LENGTH} characters long`;
  }
  if (!CUSTOM_PREFIX_PATTERN.test(trimmed)) {
    return `"${trimmed}" must start with a letter, use only letters/digits/_/-, and end with "_" or "-" (e.g. acme_sk_)`;
  }
  if (GENERIC_CUSTOM_PREFIXES.has(trimmed.toLowerCase())) {
    return `"${trimmed}" is too generic; include a company or service prefix (e.g. acme_sk_)`;
  }
  return null;
}

export function isValidCustomPrefix(entry: string): boolean {
  return customPrefixError(entry) === null;
}

/** Generic tokens or real provider prefixes that would silently disable detectors if allowlisted. */
const UNSAFE_ALLOWLIST_ENTRIES = new Set([
  'ghp_',
  'gho_',
  'ghu_',
  'ghs_',
  'ghr_',
  'github_pat_',
  'glpat-',
  'akia',
  'asia',
  'abia',
  'acca',
  'sk_live',
  'sk_live_',
  'rk_live',
  'rk_live_',
  'sk_test',
  'sk_test_',
  'sk-proj',
  'sk-ant',
  'xoxb',
  'xoxp',
  'xoxa',
  'xapp',
  'atatt3',
  'atbb',
  'aiza',
  'gocspx',
  'npm_',
  'pypi-',
  'whsec_',
  'sntrys_',
  'sntryu_',
  'http',
  'https',
  'http://',
  'https://',
  'bearer',
  'basic',
  'secret',
  'token',
  'password',
  'passwd',
  'apikey',
  'api_key',
  'private',
  'auth',
]);

export function isUnsafeAllowlistEntry(entry: string): boolean {
  return UNSAFE_ALLOWLIST_ENTRIES.has(entry.trim().toLowerCase());
}

/** The choices the project page offers. Sent to the UI so it never imports scoring code. */
export const POLICY_OPTIONS = Object.freeze({
  minShipScore: MIN_SHIP_SCORE_OPTIONS,
  defaultTtlMinutes: DEFAULT_TTL_OPTIONS,
  defaultMaxUses: DEFAULT_USES_OPTIONS,
});

export type MinShipScore = (typeof MIN_SHIP_SCORE_OPTIONS)[number];
export type DefaultTtlMinutes = (typeof DEFAULT_TTL_OPTIONS)[number];
export type DefaultMaxUses = (typeof DEFAULT_USES_OPTIONS)[number];

export interface ProjectPolicy {
  /** Lowest Ship Confidence that still earns a "Ship ready" verdict once a gate is approved. */
  minShipScore: MinShipScore;
  /** When false, a work item without a linked runbook or ADR loses no points. */
  requireRunbook: boolean;
  /** Lifetime of a requested gate when the requester does not set one. */
  defaultTtlMinutes: DefaultTtlMinutes;
  /** Uses of a requested gate when the requester does not set them. */
  defaultMaxUses: DefaultMaxUses;
  /** When true, ShipGate posts a redacted warning comment on newly detected high/critical leaks. */
  autoCommentOnLeak: boolean;
  /** When true, a project admin cannot approve a pending gate request they themselves filed (four-eyes principle). */
  requireSeparateApprover: boolean;
  /** When true, MEDIUM severity secret findings also block shipping (BLOCKED_SECRETS). */
  blockOnMediumSecrets: boolean;
  /** When true, editing the Jira description or Fix Versions after gate sign-off invalidates the gate (DRIFT_DETECTED). */
  invalidateOnScopeChange: boolean;
  /** When true, production release gates (`prod-release`) require two distinct project administrators to co-sign (2-of-N quorum). */
  requireDualProdApproval: boolean;
  /** When true, enables opt-in high-precision PII/PCI compliance detectors (Luhn payment cards, US SSN, ISO Mod-97 IBAN). */
  detectCompliancePii: boolean;
  /** Safe literal (non-regex) prefixes or internal mock hosts ignored by this project's secret scanner. */
  allowlist: readonly string[];
  /** Organization-specific literal token prefixes (e.g. `acme_sk_`, `corp_live_`) detected with linear zero-ReDoS scanning. */
  customPrefixes: readonly string[];
}

/** What is stored at `policy:<PROJECT>`. `updatedBy` is an account ID, so the personal data sweep covers it. */
export interface StoredProjectPolicy extends ProjectPolicy {
  projectKey: string;
  updatedAt: number;
  updatedBy: string;
}

export const DEFAULT_PROJECT_POLICY: Readonly<ProjectPolicy> = Object.freeze({
  minShipScore: DEFAULT_POLICY.shipThreshold as MinShipScore,
  requireRunbook: true,
  defaultTtlMinutes: 60,
  defaultMaxUses: 1,
  autoCommentOnLeak: false,
  requireSeparateApprover: false,
  blockOnMediumSecrets: false,
  invalidateOnScopeChange: false,
  requireDualProdApproval: false,
  detectCompliancePii: false,
  allowlist: Object.freeze([]),
  customPrefixes: Object.freeze([]),
});

const oneOf = <T extends number>(options: readonly T[], value: unknown): value is T =>
  typeof value === 'number' && (options as readonly number[]).includes(value);

const SCALAR_POLICY_FIELDS = [
  'minShipScore',
  'requireRunbook',
  'defaultTtlMinutes',
  'defaultMaxUses',
  'autoCommentOnLeak',
  'requireSeparateApprover',
  'blockOnMediumSecrets',
  'invalidateOnScopeChange',
  'requireDualProdApproval',
  'detectCompliancePii',
] as const;

function sanitizeAllowlist(input: unknown): string[] {
  if (!Array.isArray(input)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of input) {
    if (typeof raw !== 'string') continue;
    const trimmed = raw.trim();
    if (trimmed.length < MIN_ALLOWLIST_LENGTH || trimmed.length > MAX_ALLOWLIST_LENGTH) continue;
    if (isUnsafeAllowlistEntry(trimmed)) continue;
    const key = trimmed.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(trimmed);
    if (out.length >= MAX_ALLOWLIST_ENTRIES) break;
  }
  return out;
}

function sanitizeCustomPrefixes(input: unknown): string[] {
  if (!Array.isArray(input)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of input) {
    if (typeof raw !== 'string') continue;
    const trimmed = raw.trim();
    if (!isValidCustomPrefix(trimmed)) continue;
    const key = trimmed.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(trimmed);
    if (out.length >= MAX_CUSTOM_PREFIXES) break;
  }
  return out;
}

/** Strict validation for a save: every required field must be one of the offered values. */
export function validateProjectPolicy(input: unknown): { ok: true; value: ProjectPolicy } | { ok: false; errors: string[] } {
  const source = (typeof input === 'object' && input !== null ? input : {}) as Record<string, unknown>;
  const errors: string[] = [];
  if (!oneOf(MIN_SHIP_SCORE_OPTIONS, source.minShipScore)) errors.push(`minShipScore must be one of ${MIN_SHIP_SCORE_OPTIONS.join(', ')}`);
  if (typeof source.requireRunbook !== 'boolean') errors.push('requireRunbook must be true or false');
  if (!oneOf(DEFAULT_TTL_OPTIONS, source.defaultTtlMinutes)) errors.push(`defaultTtlMinutes must be one of ${DEFAULT_TTL_OPTIONS.join(', ')}`);
  if (!oneOf(DEFAULT_USES_OPTIONS, source.defaultMaxUses)) errors.push(`defaultMaxUses must be one of ${DEFAULT_USES_OPTIONS.join(', ')}`);
  if (source.autoCommentOnLeak !== undefined && typeof source.autoCommentOnLeak !== 'boolean') {
    errors.push('autoCommentOnLeak must be true or false');
  }
  if (source.requireSeparateApprover !== undefined && typeof source.requireSeparateApprover !== 'boolean') {
    errors.push('requireSeparateApprover must be true or false');
  }
  if (source.blockOnMediumSecrets !== undefined && typeof source.blockOnMediumSecrets !== 'boolean') {
    errors.push('blockOnMediumSecrets must be true or false');
  }
  if (source.invalidateOnScopeChange !== undefined && typeof source.invalidateOnScopeChange !== 'boolean') {
    errors.push('invalidateOnScopeChange must be true or false');
  }
  if (source.requireDualProdApproval !== undefined && typeof source.requireDualProdApproval !== 'boolean') {
    errors.push('requireDualProdApproval must be true or false');
  }
  if (source.detectCompliancePii !== undefined && typeof source.detectCompliancePii !== 'boolean') {
    errors.push('detectCompliancePii must be true or false');
  }
  let allowlist: string[] = [];
  if (source.allowlist !== undefined) {
    if (!Array.isArray(source.allowlist)) {
      errors.push('allowlist must be a list of literal strings');
    } else {
      const seen = new Set<string>();
      for (const raw of source.allowlist) {
        if (typeof raw !== 'string') {
          errors.push('allowlist entries must be strings');
          break;
        }
        const trimmed = raw.trim();
        if (!trimmed) continue;
        if (trimmed.length < MIN_ALLOWLIST_LENGTH || trimmed.length > MAX_ALLOWLIST_LENGTH) {
          errors.push(`allowlist entries must be ${MIN_ALLOWLIST_LENGTH} to ${MAX_ALLOWLIST_LENGTH} characters long`);
          break;
        }
        if (isUnsafeAllowlistEntry(trimmed)) {
          errors.push(`"${trimmed}" is too broad or matches a real credential prefix; use a specific internal host or fixture prefix`);
          break;
        }
        const key = trimmed.toLowerCase();
        if (!seen.has(key)) {
          seen.add(key);
          allowlist.push(trimmed);
        }
      }
      if (allowlist.length > MAX_ALLOWLIST_ENTRIES) {
        errors.push(`allowlist can hold at most ${MAX_ALLOWLIST_ENTRIES} entries`);
      }
    }
  }
  let customPrefixes: string[] = [];
  if (source.customPrefixes !== undefined) {
    if (!Array.isArray(source.customPrefixes)) {
      errors.push('customPrefixes must be a list of literal prefixes');
    } else {
      const seen = new Set<string>();
      for (const raw of source.customPrefixes) {
        if (typeof raw !== 'string') {
          errors.push('custom token prefixes must be strings');
          break;
        }
        const trimmed = raw.trim();
        if (!trimmed) continue;
        const problem = customPrefixError(trimmed);
        if (problem) {
          errors.push(problem);
          break;
        }
        const key = trimmed.toLowerCase();
        if (!seen.has(key)) {
          seen.add(key);
          customPrefixes.push(trimmed);
        }
      }
      if (customPrefixes.length > MAX_CUSTOM_PREFIXES) {
        errors.push(`customPrefixes can hold at most ${MAX_CUSTOM_PREFIXES} entries`);
      }
    }
  }
  if (errors.length > 0) return { ok: false, errors };
  return {
    ok: true,
    value: {
      minShipScore: source.minShipScore as MinShipScore,
      requireRunbook: source.requireRunbook as boolean,
      defaultTtlMinutes: source.defaultTtlMinutes as DefaultTtlMinutes,
      defaultMaxUses: source.defaultMaxUses as DefaultMaxUses,
      autoCommentOnLeak: typeof source.autoCommentOnLeak === 'boolean' ? source.autoCommentOnLeak : DEFAULT_PROJECT_POLICY.autoCommentOnLeak,
      requireSeparateApprover:
        typeof source.requireSeparateApprover === 'boolean' ? source.requireSeparateApprover : DEFAULT_PROJECT_POLICY.requireSeparateApprover,
      blockOnMediumSecrets:
        typeof source.blockOnMediumSecrets === 'boolean' ? source.blockOnMediumSecrets : DEFAULT_PROJECT_POLICY.blockOnMediumSecrets,
      invalidateOnScopeChange:
        typeof source.invalidateOnScopeChange === 'boolean' ? source.invalidateOnScopeChange : DEFAULT_PROJECT_POLICY.invalidateOnScopeChange,
      requireDualProdApproval:
        typeof source.requireDualProdApproval === 'boolean' ? source.requireDualProdApproval : DEFAULT_PROJECT_POLICY.requireDualProdApproval,
      detectCompliancePii:
        typeof source.detectCompliancePii === 'boolean' ? source.detectCompliancePii : DEFAULT_PROJECT_POLICY.detectCompliancePii,
      allowlist,
      customPrefixes,
    },
  };
}

/** Lenient read of a stored record: any missing or unknown field falls back to its default. */
export function normalizeProjectPolicy(stored: unknown): ProjectPolicy {
  const source = (typeof stored === 'object' && stored !== null ? stored : {}) as Record<string, unknown>;
  return {
    minShipScore: oneOf(MIN_SHIP_SCORE_OPTIONS, source.minShipScore) ? source.minShipScore : DEFAULT_PROJECT_POLICY.minShipScore,
    requireRunbook: typeof source.requireRunbook === 'boolean' ? source.requireRunbook : DEFAULT_PROJECT_POLICY.requireRunbook,
    defaultTtlMinutes: oneOf(DEFAULT_TTL_OPTIONS, source.defaultTtlMinutes) ? source.defaultTtlMinutes : DEFAULT_PROJECT_POLICY.defaultTtlMinutes,
    defaultMaxUses: oneOf(DEFAULT_USES_OPTIONS, source.defaultMaxUses) ? source.defaultMaxUses : DEFAULT_PROJECT_POLICY.defaultMaxUses,
    autoCommentOnLeak: typeof source.autoCommentOnLeak === 'boolean' ? source.autoCommentOnLeak : DEFAULT_PROJECT_POLICY.autoCommentOnLeak,
    requireSeparateApprover:
      typeof source.requireSeparateApprover === 'boolean' ? source.requireSeparateApprover : DEFAULT_PROJECT_POLICY.requireSeparateApprover,
    blockOnMediumSecrets:
      typeof source.blockOnMediumSecrets === 'boolean' ? source.blockOnMediumSecrets : DEFAULT_PROJECT_POLICY.blockOnMediumSecrets,
    invalidateOnScopeChange:
      typeof source.invalidateOnScopeChange === 'boolean' ? source.invalidateOnScopeChange : DEFAULT_PROJECT_POLICY.invalidateOnScopeChange,
    requireDualProdApproval:
      typeof source.requireDualProdApproval === 'boolean' ? source.requireDualProdApproval : DEFAULT_PROJECT_POLICY.requireDualProdApproval,
    detectCompliancePii:
      typeof source.detectCompliancePii === 'boolean' ? source.detectCompliancePii : DEFAULT_PROJECT_POLICY.detectCompliancePii,
    allowlist: sanitizeAllowlist(source.allowlist),
    customPrefixes: sanitizeCustomPrefixes(source.customPrefixes),
  };
}

/** The scoring policy for a project: the built-in weights with the project's threshold and runbook rule. */
export function toShipPolicy(policy: ProjectPolicy, base: ShipPolicy = DEFAULT_POLICY): ShipPolicy {
  return {
    ...base,
    shipThreshold: policy.minShipScore,
    missingDocPenalty: policy.requireRunbook ? base.missingDocPenalty : 0,
    blockingSeverities: policy.blockOnMediumSecrets ? (['CRITICAL', 'HIGH', 'MEDIUM'] as const) : base.blockingSeverities,
  };
}

const show = (value: boolean | number) => (typeof value === 'boolean' ? (value ? 'on' : 'off') : String(value));
const allowlistKey = (entries: readonly string[]) => entries.map((e) => e.trim().toLowerCase()).join('|');

/** Human-readable list of changed fields, for the audit trail. Empty when nothing changed. */
export function policyChanges(before: ProjectPolicy, after: ProjectPolicy): string[] {
  const out = SCALAR_POLICY_FIELDS.filter((field) => before[field] !== after[field]).map(
    (field) => `${field} ${show(before[field])} → ${show(after[field])}`,
  );
  if (allowlistKey(before.allowlist) !== allowlistKey(after.allowlist)) {
    out.push(`allowlist ${before.allowlist.length} → ${after.allowlist.length} entries`);
  }
  if (allowlistKey(before.customPrefixes) !== allowlistKey(after.customPrefixes)) {
    out.push(`customPrefixes ${before.customPrefixes.length} → ${after.customPrefixes.length} entries`);
  }
  return out;
}
