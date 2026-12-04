import { describe, expect, it } from 'vitest';
import { ping } from '../src/index';

describe('ping action (Phase 0 smoke test)', () => {
  it('reports the service as reachable', () => {
    expect(ping({})).toEqual({ ok: true, service: 'keyrook-shipgate', receivedNote: false });
  });

  it('acknowledges a note without echoing its content', () => {
    const note = 'ghp_' + 'x'.repeat(36);
    const result = ping({ note });
    expect(result.receivedNote).toBe(true);
    expect(JSON.stringify(result)).not.toContain(note);
  });

  it('tolerates a missing payload', () => {
    expect(ping(undefined).ok).toBe(true);
  });
});
