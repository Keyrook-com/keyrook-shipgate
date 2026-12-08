/**
 * Lifecycle of stored findings. A secret that disappears from the text is
 * still leaked (it lives on in history, notifications, exports and AI context
 * windows), so a finding stays OPEN until someone attests it was rotated.
 */
import type { SecretFinding } from './secret-scanner';

export type FindingStatus = 'OPEN' | 'ROTATED' | 'DISMISSED';

/** The step that follows every detector's provider-specific remediation. */
export const ROTATE_STEP = 'After rotating, mark the finding rotated in ShipGate and remove the value from the ticket or page history.';

export interface StoredFinding extends SecretFinding {
  status: FindingStatus;
  firstSeenAt: number;
  lastSeenAt: number;
  /** False once the value was removed from the text (still leaked until rotated). */
  presentInText: boolean;
  rotatedAt?: number;
  rotatedBy?: string;
  dismissedAt?: number;
  dismissedBy?: string;
  dismissReason?: string;
}

export interface MergeResult {
  findings: StoredFinding[];
  /** Ids of findings seen for the first time in this scan. */
  newIds: string[];
}

/**
 * Merges a fresh scan of some locations into what is stored.
 * `scannedRefs` lists the locations covered by this scan; stored findings at
 * other locations are left untouched.
 */
export function mergeFindings(
  stored: readonly StoredFinding[],
  scanned: readonly SecretFinding[],
  scannedRefs: ReadonlySet<string>,
  now: number,
): MergeResult {
  const byId = new Map(stored.map((f) => [f.id, f]));
  const seen = new Set<string>();
  const newIds: string[] = [];
  const result: StoredFinding[] = [];

  for (const finding of scanned) {
    seen.add(finding.id);
    const previous = byId.get(finding.id);
    if (previous) {
      // Fresh scanner fields (line, occurrences, preview) win; lifecycle fields are kept.
      result.push({ ...previous, ...finding, status: previous.status, firstSeenAt: previous.firstSeenAt, lastSeenAt: now, presentInText: true });
    } else {
      newIds.push(finding.id);
      result.push({ ...finding, status: 'OPEN', firstSeenAt: now, lastSeenAt: now, presentInText: true });
    }
  }

  for (const previous of stored) {
    if (seen.has(previous.id)) continue;
    const covered = scannedRefs.has(locationRef(previous.location));
    result.push(covered ? { ...previous, presentInText: false } : previous);
  }

  return { findings: sortFindings(result), newIds };
}

export function locationRef(location: SecretFinding['location']): string {
  return `${location.kind}:${location.ref}`;
}

export function markRotated(
  findings: readonly StoredFinding[],
  findingId: string,
  by: string,
  now: number,
): { findings: StoredFinding[]; changed: boolean } {
  let changed = false;
  const next = findings.map((f) => {
    if (f.id !== findingId || f.status !== 'OPEN') return f;
    changed = true;
    return { ...f, status: 'ROTATED' as const, rotatedAt: now, rotatedBy: by };
  });
  return { findings: next, changed };
}

export function markDismissed(
  findings: readonly StoredFinding[],
  findingId: string,
  by: string,
  reason: string,
  now: number,
): { findings: StoredFinding[]; changed: boolean } {
  let changed = false;
  const next = findings.map((f) => {
    if (f.id !== findingId || f.status !== 'OPEN') return f;
    changed = true;
    return { ...f, status: 'DISMISSED' as const, dismissedAt: now, dismissedBy: by, dismissReason: reason };
  });
  return { findings: next, changed };
}

export function openFindings<T extends Pick<StoredFinding, 'status'>>(findings: readonly T[]): T[] {
  return findings.filter((f) => f.status === 'OPEN');
}

const SEVERITY_ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2 } as const;
const STATUS_ORDER: Record<FindingStatus, number> = { OPEN: 0, ROTATED: 1, DISMISSED: 2 };

function sortFindings(findings: StoredFinding[]): StoredFinding[] {
  return findings.sort(
    (a, b) =>
      STATUS_ORDER[a.status] - STATUS_ORDER[b.status] ||
      SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
      a.firstSeenAt - b.firstSeenAt ||
      a.id.localeCompare(b.id),
  );
}
