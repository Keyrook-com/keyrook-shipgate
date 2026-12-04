/**
 * Forge function entry points.
 *
 * Phase 0 exposes only a health-check action so the manifest can be linted
 * end to end. The real triggers, resolvers and Rovo actions arrive in Phase 2.
 */

export interface PingPayload {
  note?: unknown;
  context?: { cloudId?: string; moduleKey?: string };
}

export interface PingResult {
  ok: true;
  service: 'keyrook-shipgate';
  receivedNote: boolean;
}

// The note may come from LLM extraction, so it could contain anything,
// including a pasted secret: acknowledge it without storing or echoing it.
export function ping(payload: PingPayload | undefined): PingResult {
  const receivedNote = typeof payload?.note === 'string' && payload.note.length > 0;
  return { ok: true, service: 'keyrook-shipgate', receivedNote };
}
