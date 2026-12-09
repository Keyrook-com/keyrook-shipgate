/**
 * Deterministic secret & credential scanner.
 *
 * Output contract (zero raw secret): a `SecretFinding` never contains the
 * secret value. It carries a fingerprint (keyed HMAC-SHA256 when an
 * installation key is supplied, plain SHA-256 otherwise), a masked preview that
 * shows at most a known public prefix plus the last four characters, the rule
 * that fired, and where it was found. `redactText` is the only function that
 * returns text derived from the input, and it replaces every detected secret.
 */
import { DETECTORS, SEVERITY_RANK, type Detector, type MatchGroups, type Severity } from './detectors';
import { hmacSha256Hex, sha256Hex } from './crypto-utils';
import { isValidCustomPrefix } from './policy';

export type { Severity } from './detectors';

export type LocationKind = 'jira-summary' | 'jira-description' | 'jira-comment' | 'jira-custom-field' | 'confluence-page' | 'text';

export interface ScanLocation {
  kind: LocationKind;
  /** Non-secret reference: issue key, comment id, page id… */
  ref: string;
  /** Optional parent reference, e.g. the issue key that owns a comment. */
  parentRef?: string;
}

export interface SecretFinding {
  /** Stable across rescans: same secret in the same place → same id. */
  id: string;
  ruleId: string;
  ruleName: string;
  severity: Severity;
  fingerprint: string;
  fingerprintAlgo: 'hmac-sha256' | 'sha256';
  maskedPreview: string;
  location: ScanLocation;
  /** 1-based line of the first occurrence. */
  line: number;
  occurrences: number;
  /** Shannon entropy of the secret body, rounded to 2 decimals. */
  entropy: number;
  remediation: string;
}

export interface ScanOptions {
  location: ScanLocation;
  /** Per-installation key. When set, fingerprints are HMAC-SHA256 so they cannot be brute-forced offline. */
  fingerprintKey?: string;
  maxFindings?: number;
  /** Restrict to a subset of detector ids (tests, tuning). */
  detectorIds?: readonly string[];
  /** Project-configured safe literal substrings/prefixes (case-insensitive, non-regex) to ignore. */
  allowlist?: readonly string[];
  /** Organization-specific literal token prefixes (non-regex, e.g. `acme_sk_`) to detect alongside built-in rules. */
  customPrefixes?: readonly string[];
  /** Opt-in compliance PII/PCI detectors (Luhn payment cards, US SSN, ISO Mod-97 IBAN); off by default. */
  includeCompliancePii?: boolean;
}

export interface ScanResult {
  findings: SecretFinding[];
  truncated: boolean;
  scannedChars: number;
}

export const MAX_SCAN_CHARS = 1_000_000;
const DEFAULT_MAX_FINDINGS = 200;

interface CompiledDetector {
  detector: Detector;
  regex: RegExp;
}

const COMPILED: readonly CompiledDetector[] = DETECTORS.map((detector) => {
  const flags = new Set([...detector.pattern.flags, 'g', 'd']);
  return { detector, regex: new RegExp(detector.pattern.source, [...flags].join('')) };
});

export const DETECTOR_COUNT = DETECTORS.length;

function luhnValid(digits: string): boolean {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = digits.charCodeAt(i) - 48;
    if (n < 0 || n > 9) return false;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

const KNOWN_TEST_CARDS = new Set([
  '4242424242424242',
  '4111111111111111',
  '4000000000000002',
  '4012888888881881',
  '5555555555554444',
  '5105105105105100',
  '378282246310005',
  '371449635398431',
  '6011111111111117',
]);

const IBAN_LENGTHS: Readonly<Record<string, number>> = {
  AT: 20, BE: 16, CH: 21, DE: 22, DK: 18, ES: 24, FI: 18, FR: 27, GB: 22, IE: 22, IT: 27, NL: 18, NO: 15, PL: 28, PT: 25, SE: 24,
};

function ibanMod97Valid(raw: string): boolean {
  const compact = raw.replace(/\s+/g, '').toUpperCase();
  const expectedLen = IBAN_LENGTHS[compact.slice(0, 2)];
  if (!expectedLen || compact.length !== expectedLen) return false;
  const rearranged = compact.slice(4) + compact.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i += 1) {
    const code = rearranged.charCodeAt(i);
    const chunk = code >= 65 && code <= 90 ? String(code - 55) : rearranged[i]!;
    for (let j = 0; j < chunk.length; j += 1) {
      remainder = (remainder * 10 + (chunk.charCodeAt(j) - 48)) % 97;
    }
  }
  return remainder === 1;
}

/** Opt-in compliance PII/PCI detectors (enabled per project via Policy -> detectCompliancePii). */
export const COMPLIANCE_PII_DETECTORS: readonly Detector[] = [
  {
    id: 'pci-payment-card',
    name: 'Payment Card Number (PCI)',
    severity: 'HIGH',
    priority: 30,
    pattern: /(?<![0-9-])((?:4[0-9]{3}|5[1-5][0-9]{2}|2(?:2[2-9][0-9]|[3-6][0-9]{2}|7[01][0-9]|720)|6(?:011|5[0-9]{2}))(?:[ -]?[0-9]{4}){2,3}(?:[ -]?[0-9]{1,3})?|3[47][0-9]{2}[ -]?[0-9]{6}[ -]?[0-9]{5})(?![0-9-])/,
    group: 1,
    revealSuffix: true,
    validate: (secret) => {
      const digits = secret.replace(/[ -]/g, '');
      if (digits.length < 13 || digits.length > 19) return false;
      if (KNOWN_TEST_CARDS.has(digits) || new Set(digits).size <= 3) return false;
      return luhnValid(digits);
    },
    preview: (_masked, groups) => {
      const digits = (groups[1] ?? '').replace(/[ -]/g, '');
      return `${digits.slice(0, 4)}****${digits.slice(-4)}`;
    },
    remediation: 'Redact this payment card number immediately (use Redact in Jira), notify your PCI compliance owner, and purge any downstream copies.',
  },
  {
    id: 'pii-us-ssn',
    name: 'US Social Security Number (PII)',
    severity: 'HIGH',
    priority: 32,
    pattern: /\b(?:ssn|social[\s_-]*security(?:\s*(?:number|num|no|#))?)[\s:=#-]{1,6}(\d{3}-\d{2}-\d{4})\b/i,
    group: 1,
    revealSuffix: false,
    validate: (secret) => {
      const [area, group, serial] = secret.split('-');
      if (!area || !group || !serial) return false;
      const a = Number(area);
      if (a === 0 || a === 666 || a >= 900) return false;
      if (group === '00' || serial === '0000') return false;
      if (secret === '123-45-6789') return false;
      return true;
    },
    preview: (_masked, groups) => `***-**-${(groups[1] ?? '').slice(-4)}`,
    remediation: 'Redact this Social Security Number immediately (use Redact in Jira) and log the PII exposure per your GDPR/CCPA/HIPAA incident procedure.',
  },
  {
    id: 'pii-iban',
    name: 'Bank Account IBAN (PII)',
    severity: 'MEDIUM',
    priority: 35,
    pattern: /\b([A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,6}(?:[ ]?[A-Z0-9]{1,4})?)\b/,
    group: 1,
    revealSuffix: true,
    validate: (secret) => ibanMod97Valid(secret),
    preview: (_masked, groups) => {
      const compact = (groups[1] ?? '').replace(/\s+/g, '');
      return `${compact.slice(0, 4)}****${compact.slice(-4)}`;
    },
    remediation: 'Redact this IBAN from the ticket or page if banking details are not required for the workflow.',
  },
];

const COMPILED_COMPLIANCE_PII: readonly CompiledDetector[] = COMPLIANCE_PII_DETECTORS.map((detector) => {
  const flags = new Set([...detector.pattern.flags, 'g', 'd']);
  return { detector, regex: new RegExp(detector.pattern.source, [...flags].join('')) };
});

/** Shannon entropy in bits per character. */
export function shannonEntropy(value: string): number {
  if (value.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  const length = [...value].length;
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const PLACEHOLDER_MARKERS = [
  'example',
  'sample',
  'dummy',
  'placeholder',
  'redacted',
  'changeme',
  'change_me',
  'your_',
  'your-',
  'yourkey',
  'yourtoken',
  'insert',
  'replace',
  'lorem',
  'xxxxxx',
  '******',
  'abcdefgh',
  '12345678',
  'qwerty',
  '<',
  '>',
  '${',
  '{{',
  '...',
  '…',
];

/** True for documentation placeholders and obviously synthetic filler values. */
export function isPlaceholder(value: string): boolean {
  const lower = value.toLowerCase();
  if (PLACEHOLDER_MARKERS.some((marker) => lower.includes(marker))) return true;
  return lower.length >= 12 && new Set(lower).size <= 4;
}

/** Safe literal (non-regex) project allowlist check: ignores known internal mock hosts or fixture prefixes. */
export function isAllowlisted(value: string, allowlist?: readonly string[]): boolean {
  if (!allowlist || allowlist.length === 0) return false;
  const lower = value.toLowerCase();
  return allowlist.some((entry) => {
    const clean = entry.trim().toLowerCase();
    return clean.length >= 4 && lower.includes(clean);
  });
}

/**
 * Masks a secret: keeps the public prefix, hides the body, and optionally shows
 * the last four characters when the body is long enough that four characters
 * reveal nothing useful (≥ 16).
 */
export function maskSecret(secret: string, visiblePrefix = '', revealSuffix = true): string {
  const body = secret.slice(visiblePrefix.length);
  const suffix = revealSuffix && body.length >= 16 ? body.slice(-4) : '';
  return `${visiblePrefix}****${suffix}`;
}

export function fingerprintSecret(secret: string, key?: string): string {
  return key ? hmacSha256Hex(key, secret) : sha256Hex(secret);
}

interface Candidate {
  compiled: CompiledDetector;
  secret: string;
  groups: MatchGroups;
  start: number;
  end: number;
  /** Matched literal prefix for organization-configured custom token detectors. */
  customPrefix?: string;
}

const CUSTOM_ENTERPRISE_COMPILED: CompiledDetector = {
  detector: {
    id: 'custom-enterprise-token',
    name: 'Custom Enterprise Token',
    severity: 'HIGH',
    priority: 25,
    pattern: /$^/g,
    group: 0,
    revealSuffix: true,
    remediation: 'Revoke and rotate this organization-specific credential in your internal secret manager, then click Mark rotated.',
  },
  regex: /$^/g,
};

const TOKEN_BODY_CHAR = /[A-Za-z0-9_.\-/+=]/;
const IDENT_BOUNDARY_CHAR = /[A-Za-z0-9_-]/;
const MIN_CUSTOM_BODY_LEN = 12;
const MAX_CUSTOM_BODY_LEN = 128;
const MIN_CUSTOM_ENTROPY = 2.8;

/**
 * Linear O(n) zero-ReDoS matcher for project-configured internal token prefixes
 * (such as `acme_sk_` or `corp_live_`). Never compiles user input into a RegExp.
 */
function collectCustomPrefixCandidates(
  clean: string,
  toOriginal: number[] | null,
  customPrefixes: readonly string[] | undefined,
  allowlist?: readonly string[],
): Candidate[] {
  if (!customPrefixes || customPrefixes.length === 0) return [];
  const validPrefixes = customPrefixes.map((p) => p.trim()).filter((p) => isValidCustomPrefix(p));
  if (validPrefixes.length === 0) return [];

  const lower = clean.toLowerCase();
  const out: Candidate[] = [];
  for (const prefix of validPrefixes) {
    const needle = prefix.toLowerCase();
    let pos = 0;
    while (pos <= lower.length - needle.length) {
      const idx = lower.indexOf(needle, pos);
      if (idx === -1) break;
      pos = idx + needle.length;
      if (idx > 0 && IDENT_BOUNDARY_CHAR.test(clean[idx - 1]!)) continue;
      let endIdx = idx + needle.length;
      const limit = Math.min(clean.length, endIdx + MAX_CUSTOM_BODY_LEN);
      while (endIdx < limit && TOKEN_BODY_CHAR.test(clean[endIdx]!)) endIdx += 1;
      const bodyLen = endIdx - (idx + needle.length);
      if (bodyLen < MIN_CUSTOM_BODY_LEN) continue;
      const secret = clean.slice(idx, endIdx);
      const body = clean.slice(idx + needle.length, endIdx);
      if (isPlaceholder(secret) || isAllowlisted(secret, allowlist)) continue;
      if (shannonEntropy(body) < MIN_CUSTOM_ENTROPY) continue;
      const start = toOriginal ? (toOriginal[idx] ?? idx) : idx;
      const end = toOriginal ? ((toOriginal[endIdx - 1] ?? endIdx - 1) + 1) : endIdx;
      out.push({
        compiled: CUSTOM_ENTERPRISE_COMPILED,
        secret,
        groups: [secret],
        start,
        end,
        customPrefix: clean.slice(idx, idx + needle.length),
      });
      pos = endIdx;
    }
  }
  return out;
}

const INVISIBLE_CHAR_RE = /[\u200B-\u200D\u2060\uFEFF\u00AD]/;

/**
 * Strips invisible zero-width / soft-hyphen characters while preserving a map
 * back to original string indices so copy-paste artifacts or deliberate
 * zero-width obfuscation (`ghp_\u200B...`) cannot evade detection or redaction.
 */
function stripInvisibleWithMap(text: string): { clean: string; toOriginal: number[] | null } {
  if (!INVISIBLE_CHAR_RE.test(text)) return { clean: text, toOriginal: null };
  let clean = '';
  const toOriginal: number[] = [];
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]!;
    if (!INVISIBLE_CHAR_RE.test(ch)) {
      clean += ch;
      toOriginal.push(i);
    }
  }
  return { clean, toOriginal };
}

function visiblePrefixOf(detector: Detector, secret: string): string {
  if (!detector.prefix) return '';
  const match = detector.prefix.exec(secret);
  return match && match.index === 0 ? match[0] : '';
}

function isCandidateAllowlisted(detector: Detector, secret: string, groups: MatchGroups, allowlist?: readonly string[]): boolean {
  if (!allowlist || allowlist.length === 0) return false;
  if (isAllowlisted(secret, allowlist)) return true;
  if (detector.allowlistGroup !== undefined) {
    const secondary = groups[detector.allowlistGroup];
    if (secondary && isAllowlisted(secondary, allowlist)) return true;
  }
  return false;
}

function collectCandidates(
  text: string,
  detectorIds?: readonly string[],
  allowlist?: readonly string[],
  customPrefixes?: readonly string[],
  includeCompliancePii?: boolean,
): Candidate[] {
  const { clean, toOriginal } = stripInvisibleWithMap(text);
  const candidates: Candidate[] = [];
  const activeDetectors = includeCompliancePii ? [...COMPILED, ...COMPILED_COMPLIANCE_PII] : COMPILED;
  for (const compiled of activeDetectors) {
    const { detector, regex } = compiled;
    if (detectorIds && !detectorIds.includes(detector.id)) continue;
    for (const match of clean.matchAll(regex)) {
      const secret = match[detector.group];
      const span = match.indices?.[detector.group];
      if (!secret || !span) continue;
      if (isPlaceholder(secret)) continue;
      const groups: MatchGroups = Array.from(match);
      if (isCandidateAllowlisted(detector, secret, groups, allowlist)) continue;
      const body = secret.slice(visiblePrefixOf(detector, secret).length);
      if (detector.minEntropy !== undefined && shannonEntropy(body) < detector.minEntropy) continue;
      if (detector.validate && !detector.validate(secret, groups)) continue;
      const start = toOriginal ? (toOriginal[span[0]] ?? span[0]) : span[0];
      const end = toOriginal ? ((toOriginal[span[1] - 1] ?? span[1] - 1) + 1) : span[1];
      candidates.push({ compiled, secret, groups, start, end });
    }
  }
  if (!detectorIds || detectorIds.includes(CUSTOM_ENTERPRISE_COMPILED.detector.id)) {
    candidates.push(...collectCustomPrefixCandidates(clean, toOriginal, customPrefixes, allowlist));
  }
  return candidates;
}

/** Keeps the most specific detector when spans overlap (priority, then earliest, then longest). */
function resolveOverlaps(candidates: Candidate[]): Candidate[] {
  const ordered = [...candidates].sort(
    (a, b) =>
      a.compiled.detector.priority - b.compiled.detector.priority || a.start - b.start || b.end - a.end,
  );
  const accepted: Candidate[] = [];
  for (const candidate of ordered) {
    const overlaps = accepted.some((other) => candidate.start < other.end && other.start < candidate.end);
    if (!overlaps) accepted.push(candidate);
  }
  return accepted.sort((a, b) => a.start - b.start);
}

function lineAt(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index; i += 1) if (text.charCodeAt(i) === 10) line += 1;
  return line;
}

export interface DetectedSpan {
  ruleId: string;
  start: number;
  end: number;
  /** Keyed HMAC or SHA-256 fingerprint matching `scanText` (used for surgical in-place redaction). */
  fingerprint?: string;
}

/** Shared non-overlapping span detector used by `sanitizeDraftText` and in-place Jira redaction so scanner & redactor always match identically. */
export function findSecretSpans(
  text: string,
  options?: {
    detectorIds?: readonly string[];
    allowlist?: readonly string[];
    customPrefixes?: readonly string[];
    includeCompliancePii?: boolean;
    fingerprintKey?: string;
    maxChars?: number;
  },
): { spans: DetectedSpan[]; input: string; truncated: boolean } {
  const limit = options?.maxChars ?? MAX_SCAN_CHARS;
  const truncated = text.length > limit;
  const input = truncated ? text.slice(0, limit) : text;
  const candidates = resolveOverlaps(
    collectCandidates(input, options?.detectorIds, options?.allowlist, options?.customPrefixes, options?.includeCompliancePii),
  );
  return {
    spans: candidates.map((c) => ({
      ruleId: c.compiled.detector.id,
      start: c.start,
      end: c.end,
      ...(options?.fingerprintKey !== undefined ? { fingerprint: fingerprintSecret(c.secret, options.fingerprintKey) } : {}),
    })),
    input,
    truncated,
  };
}

function detectSpans(
  text: string,
  detectorIds?: readonly string[],
  allowlist?: readonly string[],
  customPrefixes?: readonly string[],
  includeCompliancePii?: boolean,
): { candidates: Candidate[]; input: string; truncated: boolean } {
  const truncated = text.length > MAX_SCAN_CHARS;
  const input = truncated ? text.slice(0, MAX_SCAN_CHARS) : text;
  return {
    candidates: resolveOverlaps(collectCandidates(input, detectorIds, allowlist, customPrefixes, includeCompliancePii)),
    input,
    truncated,
  };
}

function displayPreview(candidate: Candidate): string {
  const { detector } = candidate.compiled;
  const prefix = candidate.customPrefix ?? visiblePrefixOf(detector, candidate.secret);
  const masked = maskSecret(candidate.secret, prefix, detector.revealSuffix);
  return detector.preview ? detector.preview(masked, candidate.groups) : masked;
}

export function scanText(text: string | null | undefined, options: ScanOptions): ScanResult {
  if (!text) return { findings: [], truncated: false, scannedChars: 0 };
  const { candidates, input, truncated } = detectSpans(
    text,
    options.detectorIds,
    options.allowlist,
    options.customPrefixes,
    options.includeCompliancePii,
  );
  const algo: SecretFinding['fingerprintAlgo'] = options.fingerprintKey ? 'hmac-sha256' : 'sha256';
  const byId = new Map<string, SecretFinding>();

  for (const candidate of candidates) {
    const { detector } = candidate.compiled;
    const fingerprint = fingerprintSecret(candidate.secret, options.fingerprintKey);
    const id = sha256Hex(
      [options.location.kind, options.location.parentRef ?? '', options.location.ref, detector.id, fingerprint].join('|'),
    ).slice(0, 24);
    const existing = byId.get(id);
    if (existing) {
      existing.occurrences += 1;
      continue;
    }
    const prefix = candidate.customPrefix ?? visiblePrefixOf(detector, candidate.secret);
    const body = candidate.secret.slice(prefix.length);
    byId.set(id, {
      id,
      ruleId: detector.id,
      ruleName: detector.name,
      severity: detector.severity,
      fingerprint,
      fingerprintAlgo: algo,
      maskedPreview: displayPreview(candidate),
      location: { ...options.location },
      line: lineAt(input, candidate.start),
      occurrences: 1,
      entropy: Math.round(shannonEntropy(body) * 100) / 100,
      remediation: detector.remediation,
    });
  }

  const findings = [...byId.values()]
    .sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.line - b.line)
    .slice(0, options.maxFindings ?? DEFAULT_MAX_FINDINGS);
  return { findings, truncated, scannedChars: input.length };
}

/**
 * Returns the text with every detected secret replaced by its mask. Safe to
 * hand to an LLM, a log line, or an audit record. Text beyond MAX_SCAN_CHARS is
 * dropped rather than passed through unscanned.
 */
export function redactText(
  text: string | null | undefined,
  options?: { customPrefixes?: readonly string[]; includeCompliancePii?: boolean },
): string {
  if (!text) return '';
  const { candidates, input } = detectSpans(
    text,
    undefined,
    undefined,
    options?.customPrefixes,
    options?.includeCompliancePii,
  );
  let output = '';
  let cursor = 0;
  for (const candidate of candidates) {
    const { detector } = candidate.compiled;
    output += input.slice(cursor, candidate.start);
    output += maskSecret(
      candidate.secret,
      candidate.customPrefix ?? visiblePrefixOf(detector, candidate.secret),
      detector.revealSuffix,
    );
    cursor = candidate.end;
  }
  return output + input.slice(cursor);
}

export function summarizeFindings(findings: readonly Pick<SecretFinding, 'severity'>[]): Record<Severity, number> {
  const summary: Record<Severity, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0 };
  for (const finding of findings) summary[finding.severity] += 1;
  return summary;
}
