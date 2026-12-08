/**
 * Pure in-memory pre-paste secret sanitizer.
 *
 * Developers paste logs, .env blocks or stack traces here BEFORE pasting them
 * into Jira or Confluence. Nothing is written to Forge storage or logged: the
 * output replaces every detected secret with a clear, non-secret placeholder
 * (`[REDACTED:<RULE>]`) that will not re-trigger ShipGate once pasted.
 */
import { DETECTORS, type Detector, type Severity } from './detectors';
import { isAllowlisted, isPlaceholder, scanText, shannonEntropy } from './secret-scanner';

export const MAX_SANITIZE_CHARS = 50_000;

export interface SanitizedFinding {
  id: string;
  ruleId: string;
  ruleName: string;
  severity: Severity;
  maskedPreview: string;
  line: number;
  occurrences: number;
  remediation: string;
}

export interface SanitizeResult {
  sanitizedText: string;
  findingsCount: number;
  totalOccurrences: number;
  findings: SanitizedFinding[];
  truncated: boolean;
  scannedChars: number;
}

interface CompiledRule {
  detector: Detector;
  regex: RegExp;
}

const COMPILED: readonly CompiledRule[] = DETECTORS.map((detector) => {
  const flags = new Set([...detector.pattern.flags, 'g', 'd']);
  return { detector, regex: new RegExp(detector.pattern.source, [...flags].join('')) };
});

function visiblePrefixOf(detector: Detector, secret: string): string {
  if (!detector.prefix) return '';
  const match = detector.prefix.exec(secret);
  return match && match.index === 0 ? match[0] : '';
}

function placeholderTag(ruleId: string): string {
  return `[REDACTED:${ruleId.toUpperCase().replace(/[^A-Z0-9]+/g, '_')}]`;
}

/**
 * Scrubs all credentials from a draft snippet in memory. Every detected span is
 * replaced with `[REDACTED:<RULE_ID>]` so the result can be pasted into Jira or
 * Confluence safely without leaking values or re-triggering secret alerts.
 */
export function sanitizeDraftText(raw: string | null | undefined, options?: { allowlist?: readonly string[] }): SanitizeResult {
  if (!raw) {
    return {
      sanitizedText: '',
      findingsCount: 0,
      totalOccurrences: 0,
      findings: [],
      truncated: false,
      scannedChars: 0,
    };
  }
  const truncated = raw.length > MAX_SANITIZE_CHARS;
  const input = truncated ? raw.slice(0, MAX_SANITIZE_CHARS) : raw;
  const allowlist = options?.allowlist;

  // Reuse scanText for the exact deduplicated finding summary & masked previews.
  const scan = scanText(input, { location: { kind: 'text', ref: 'pre-paste' }, allowlist });

  // Collect exact non-overlapping spans using identical detector rules & priority.
  interface Span {
    priority: number;
    ruleId: string;
    start: number;
    end: number;
  }
  const candidates: Span[] = [];
  for (const { detector, regex } of COMPILED) {
    for (const match of input.matchAll(regex)) {
      const secret = match[detector.group];
      const span = match.indices?.[detector.group];
      if (!secret || !span) continue;
      if (isPlaceholder(secret)) continue;
      if (isAllowlisted(secret, allowlist) || isAllowlisted(match[0], allowlist)) continue;
      const body = secret.slice(visiblePrefixOf(detector, secret).length);
      if (detector.minEntropy !== undefined && shannonEntropy(body) < detector.minEntropy) continue;
      if (detector.validate && !detector.validate(secret, Array.from(match))) continue;
      candidates.push({ priority: detector.priority, ruleId: detector.id, start: span[0], end: span[1] });
    }
  }
  candidates.sort((a, b) => a.priority - b.priority || a.start - b.start || b.end - a.end);
  const accepted: Span[] = [];
  for (const candidate of candidates) {
    if (!accepted.some((other) => candidate.start < other.end && other.start < candidate.end)) {
      accepted.push(candidate);
    }
  }
  accepted.sort((a, b) => a.start - b.start);

  let sanitizedText = '';
  let cursor = 0;
  for (const span of accepted) {
    sanitizedText += input.slice(cursor, span.start);
    sanitizedText += placeholderTag(span.ruleId);
    cursor = span.end;
  }
  sanitizedText += input.slice(cursor);

  const findings: SanitizedFinding[] = scan.findings.map((f) => ({
    id: f.id,
    ruleId: f.ruleId,
    ruleName: f.ruleName,
    severity: f.severity,
    maskedPreview: f.maskedPreview,
    line: f.line,
    occurrences: f.occurrences,
    remediation: f.remediation,
  }));

  return {
    sanitizedText,
    findingsCount: findings.length,
    totalOccurrences: accepted.length,
    findings,
    truncated,
    scannedChars: input.length,
  };
}
