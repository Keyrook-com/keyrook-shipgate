/**
 * Pure in-memory pre-paste secret sanitizer.
 *
 * Developers paste logs, .env blocks or stack traces here BEFORE pasting them
 * into Jira or Confluence. Nothing is written to Forge storage or logged: the
 * output replaces every detected secret with a clear, non-secret placeholder
 * (`[REDACTED:<RULE>]`) that will not re-trigger ShipGate once pasted.
 */
import type { Severity } from './detectors';
import { findSecretSpans, scanText } from './secret-scanner';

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

export function placeholderTag(ruleId: string): string {
  return `[REDACTED:${ruleId.toUpperCase().replace(/[^A-Z0-9]+/g, '_')}]`;
}

/**
 * Scrubs all credentials from a draft snippet in memory. Every detected span is
 * replaced with `[REDACTED:<RULE_ID>]` so the result can be pasted into Jira or
 * Confluence safely without leaking values or re-triggering secret alerts.
 */
export function sanitizeDraftText(
  raw: string | null | undefined,
  options?: { allowlist?: readonly string[]; customPrefixes?: readonly string[]; includeCompliancePii?: boolean },
): SanitizeResult {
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
  const allowlist = options?.allowlist;
  const customPrefixes = options?.customPrefixes;
  const includeCompliancePii = options?.includeCompliancePii;
  const { spans, input, truncated } = findSecretSpans(raw, {
    allowlist,
    customPrefixes,
    includeCompliancePii,
    maxChars: MAX_SANITIZE_CHARS,
  });
  // Reuse scanText for the exact deduplicated finding summary & masked previews.
  const scan = scanText(input, { location: { kind: 'text', ref: 'pre-paste' }, allowlist, customPrefixes, includeCompliancePii });

  let sanitizedText = '';
  let cursor = 0;
  for (const span of spans) {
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
    totalOccurrences: spans.length,
    findings,
    truncated,
    scannedChars: input.length,
  };
}
