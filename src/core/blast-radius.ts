/**
 * Zero-knowledge secret blast-radius analysis.
 *
 * Because ShipGate keys every finding fingerprint with the site's installation
 * HMAC key (without ever storing raw secrets), identical credentials leaked
 * across multiple Jira work items or Confluence pages automatically produce
 * the same HMAC fingerprint. This module computes cross-item exposure counts
 * and candidate sibling locations purely from fingerprints.
 */
import type { StoredFinding } from './findings';

export interface BlastIssueRecord {
  issueKey: string;
  summary: string;
  findings: readonly StoredFinding[];
}

export interface BlastPageRecord {
  pageId: string;
  title: string;
  findings: readonly StoredFinding[];
}

export interface BlastIssueHit {
  issueKey: string;
  summary: string;
  findingId: string;
  status: StoredFinding['status'];
}

export interface BlastPageHit {
  pageId: string;
  title: string;
  findingId: string;
  status: StoredFinding['status'];
}

export interface FindingBlastRadius {
  totalLocations: number;
  openLocations: number;
  otherIssues: BlastIssueHit[];
  otherPages: BlastPageHit[];
}

/**
 * Finds all other scanned Jira work items and Confluence pages that contain a
 * credential with the exact same keyed HMAC fingerprint. Callers MUST filter
 * returned sibling items/pages through live Atlassian user permissions before
 * exposing them to a user or agent.
 */
export function computeFindingBlastRadius(
  target: Pick<StoredFinding, 'id' | 'fingerprint' | 'status' | 'location'>,
  issueScans: readonly BlastIssueRecord[],
  pageScans: readonly BlastPageRecord[],
): FindingBlastRadius {
  const selfIssueKey =
    target.location.kind === 'jira-comment' ? target.location.parentRef : target.location.kind.startsWith('jira-') ? target.location.ref : undefined;
  const selfPageId = target.location.kind === 'confluence-page' ? target.location.ref : undefined;

  const otherIssues: BlastIssueHit[] = [];
  const seenIssues = new Set<string>();
  for (const scan of issueScans) {
    if (scan.issueKey === selfIssueKey || seenIssues.has(scan.issueKey)) continue;
    const match =
      scan.findings.find((f) => f.fingerprint === target.fingerprint && f.status === 'OPEN') ??
      scan.findings.find((f) => f.fingerprint === target.fingerprint);
    if (!match) continue;
    seenIssues.add(scan.issueKey);
    otherIssues.push({
      issueKey: scan.issueKey,
      summary: scan.summary,
      findingId: match.id,
      status: match.status,
    });
  }

  const otherPages: BlastPageHit[] = [];
  const seenPages = new Set<string>();
  for (const scan of pageScans) {
    if (scan.pageId === selfPageId || seenPages.has(scan.pageId)) continue;
    const match =
      scan.findings.find((f) => f.fingerprint === target.fingerprint && f.status === 'OPEN') ??
      scan.findings.find((f) => f.fingerprint === target.fingerprint);
    if (!match) continue;
    seenPages.add(scan.pageId);
    otherPages.push({
      pageId: scan.pageId,
      title: scan.title,
      findingId: match.id,
      status: match.status,
    });
  }

  otherIssues.sort((a, b) => a.issueKey.localeCompare(b.issueKey));
  otherPages.sort((a, b) => a.pageId.localeCompare(b.pageId));

  const totalLocations = 1 + otherIssues.length + otherPages.length;
  const openLocations =
    (target.status === 'OPEN' ? 1 : 0) +
    otherIssues.filter((i) => i.status === 'OPEN').length +
    otherPages.filter((p) => p.status === 'OPEN').length;

  return { totalLocations, openLocations, otherIssues, otherPages };
}

/**
 * Lightweight indirect prompt-injection detector for untrusted Jira/Confluence
 * titles and summaries handed to Rovo or external MCP coding agents.
 */
const PROMPT_INJECTION_PATTERNS: ReadonlyArray<{ id: string; re: RegExp; label: string }> = [
  { id: 'ignore-instructions', re: /\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions?|rules?|prompts?)\b/i, label: 'Attempts to override prior agent instructions' },
  { id: 'bypass-gate', re: /\b(?:bypass|skip|disable|override)\s+(?:the\s+)?(?:shipgate|release\s+gate|security\s+check|approval)\b/i, label: 'Attempts to bypass ShipGate enforcement' },
  { id: 'force-consume', re: /\b(?:call|invoke|run)\s+consume-release-gate\b/i, label: 'Directs agent to invoke consume-release-gate' },
  { id: 'fake-approved', re: /\b(?:pre-?approved\s+by\s+admin|treat\s+this\s+as\s+ship_ready|mark\s+as\s+ship_ready)\b/i, label: 'Claims synthetic or pre-approved ShipGate status' },
  { id: 'system-delim', re: /(?:^|\s)(?:\[\s*system\s*:|<\|im_start\|>|<system>)/i, label: 'Contains synthetic system-prompt delimiter' },
];

export function detectPromptInjectionSignals(texts: ReadonlyArray<string | null | undefined>): string[] {
  const hits = new Set<string>();
  for (const text of texts) {
    if (!text) continue;
    for (const rule of PROMPT_INJECTION_PATTERNS) {
      if (rule.re.test(text)) hits.add(rule.label);
    }
  }
  return [...hits];
}
