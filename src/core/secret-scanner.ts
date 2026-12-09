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

export type { Severity } from './detectors';

export type LocationKind = 'jira-summary' | 'jira-description' | 'jira-comment' | 'confluence-page' | 'text';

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

function collectCandidates(text: string, detectorIds?: readonly string[], allowlist?: readonly string[]): Candidate[] {
  const { clean, toOriginal } = stripInvisibleWithMap(text);
  const candidates: Candidate[] = [];
  for (const compiled of COMPILED) {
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
}

/** Shared non-overlapping span detector used by `sanitizeDraftText` so scanner & sanitizer always match identically. */
export function findSecretSpans(
  text: string,
  options?: { detectorIds?: readonly string[]; allowlist?: readonly string[]; maxChars?: number },
): { spans: DetectedSpan[]; input: string; truncated: boolean } {
  const limit = options?.maxChars ?? MAX_SCAN_CHARS;
  const truncated = text.length > limit;
  const input = truncated ? text.slice(0, limit) : text;
  const candidates = resolveOverlaps(collectCandidates(input, options?.detectorIds, options?.allowlist));
  return {
    spans: candidates.map((c) => ({ ruleId: c.compiled.detector.id, start: c.start, end: c.end })),
    input,
    truncated,
  };
}

function detectSpans(
  text: string,
  detectorIds?: readonly string[],
  allowlist?: readonly string[],
): { candidates: Candidate[]; input: string; truncated: boolean } {
  const truncated = text.length > MAX_SCAN_CHARS;
  const input = truncated ? text.slice(0, MAX_SCAN_CHARS) : text;
  return { candidates: resolveOverlaps(collectCandidates(input, detectorIds, allowlist)), input, truncated };
}

function displayPreview(candidate: Candidate): string {
  const { detector } = candidate.compiled;
  const masked = maskSecret(candidate.secret, visiblePrefixOf(detector, candidate.secret), detector.revealSuffix);
  return detector.preview ? detector.preview(masked, candidate.groups) : masked;
}

export function scanText(text: string | null | undefined, options: ScanOptions): ScanResult {
  if (!text) return { findings: [], truncated: false, scannedChars: 0 };
  const { candidates, input, truncated } = detectSpans(text, options.detectorIds, options.allowlist);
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
    const body = candidate.secret.slice(visiblePrefixOf(detector, candidate.secret).length);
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
export function redactText(text: string | null | undefined): string {
  if (!text) return '';
  const { candidates, input } = detectSpans(text);
  let output = '';
  let cursor = 0;
  for (const candidate of candidates) {
    const { detector } = candidate.compiled;
    output += input.slice(cursor, candidate.start);
    output += maskSecret(candidate.secret, visiblePrefixOf(detector, candidate.secret), detector.revealSuffix);
    cursor = candidate.end;
  }
  return output + input.slice(cursor);
}

export function summarizeFindings(findings: readonly Pick<SecretFinding, 'severity'>[]): Record<Severity, number> {
  const summary: Record<Severity, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0 };
  for (const finding of findings) summary[finding.severity] += 1;
  return summary;
}
