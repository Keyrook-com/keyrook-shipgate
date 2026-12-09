import { describe, expect, it } from 'vitest';
import { isLicenseBlocked, LICENSE_INACTIVE_MESSAGE } from '../src/core/license';
import { evaluateReleaseReadiness, sanitizeBeforePost } from '../src/actions';
import { onConfluenceBylineProperties } from '../src/triggers';
import { validateNoLeakedSecretsTransition, validateReleaseGateTransition } from '../src/validators';

describe('Marketplace licensing enforcement', () => {
  it('allows missing or active license contexts and blocks only explicit active === false', () => {
    expect(isLicenseBlocked(undefined)).toBe(false);
    expect(isLicenseBlocked({})).toBe(false);
    expect(isLicenseBlocked({ license: undefined })).toBe(false);
    expect(isLicenseBlocked({ license: { active: true } })).toBe(false);
    expect(isLicenseBlocked({ license: { active: true, isEvaluation: true } })).toBe(false);
    expect(isLicenseBlocked({ license: { active: false } })).toBe(true);
  });

  it('returns LICENSE_INACTIVE on Rovo/MCP actions when license is inactive', async () => {
    const ctx = { principal: { accountId: 'acc-1' }, license: { active: false } };
    const r1 = (await evaluateReleaseReadiness({ issueKey: 'PLAT-1' }, ctx)) as { ok: boolean; error?: string; message?: string };
    expect(r1.ok).toBe(false);
    expect(r1.error).toBe('LICENSE_INACTIVE');
    expect(r1.message).toBe(LICENSE_INACTIVE_MESSAGE);

    const r2 = (await sanitizeBeforePost({ text: 'hello' }, ctx)) as { ok: boolean; error?: string };
    expect(r2.ok).toBe(false);
    expect(r2.error).toBe('LICENSE_INACTIVE');
  });

  it('shows inactive status on Confluence byline and fails open on workflow validators so expired apps never deadlock Jira', async () => {
    const inactiveCtx = { license: { active: false } };
    const byline = await onConfluenceBylineProperties({ content: { id: '123' } }, inactiveCtx);
    expect(byline.title).toContain('License inactive');

    const v1 = await validateReleaseGateTransition({ issue: { key: 'PLAT-1' } }, inactiveCtx);
    const v2 = await validateNoLeakedSecretsTransition({ issue: { key: 'PLAT-1' } }, inactiveCtx);
    expect(v1.result).toBe(true);
    expect(v2.result).toBe(true);
  });
});
