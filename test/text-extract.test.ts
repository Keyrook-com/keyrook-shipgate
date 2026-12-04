import { describe, expect, it } from 'vitest';
import { scanText } from '../src/core/secret-scanner';
import { adfToText, storageToText } from '../src/core/text-extract';
import { makeRandom } from './helpers/synthetic';

const r = makeRandom(11);

const doc = (...content: unknown[]) => ({ type: 'doc', version: 1, content });
const para = (...content: unknown[]) => ({ type: 'paragraph', content });
const text = (value: string, marks?: unknown[]) => ({ type: 'text', text: value, ...(marks ? { marks } : {}) });

describe('adfToText', () => {
  it('flattens paragraphs, hard breaks and code blocks', () => {
    const adf = doc(
      para(text('Deploy steps'), { type: 'hardBreak' }, text('run the script')),
      { type: 'codeBlock', attrs: { language: 'bash' }, content: [text('export A=1')] },
    );
    expect(adfToText(adf)).toBe('Deploy steps\nrun the script\nexport A=1');
  });

  it('keeps link targets and smart-card URLs', () => {
    const hook = `https://hooks.slack.com/services/T${r(10, 'ABCDEFGHJK0123456789')}/B${r(10, 'ABCDEFGHJK0123456789')}/${r(24)}`;
    const adf = doc(
      para(text('alerts channel', [{ type: 'link', attrs: { href: hook } }])),
      para({ type: 'inlineCard', attrs: { url: 'https://acme.atlassian.net/wiki/spaces/OPS/pages/42' } }),
    );
    const flat = adfToText(adf);
    expect(flat).toContain(hook);
    expect(flat).toContain('/pages/42');
  });

  it('lets the scanner catch a token split across formatted text nodes', () => {
    const tail = r(36);
    const adf = doc(para(text('token is ghp_'), text(tail.slice(0, 4), [{ type: 'strong' }]), text(tail.slice(4))));
    const { findings } = scanText(adfToText(adf), { location: { kind: 'jira-comment', ref: '1' } });
    expect(findings.map((f) => f.ruleId)).toEqual(['github-pat-classic']);
  });

  it('tolerates malformed and hostile input', () => {
    expect(adfToText(null)).toBe('');
    expect(adfToText('not adf')).toBe('');
    expect(adfToText({ type: 'doc', content: 'oops' })).toBe('');
    let deep: Record<string, unknown> = text('bottom');
    for (let i = 0; i < 5000; i += 1) deep = { type: 'blockquote', content: [deep] };
    expect(() => adfToText(deep)).not.toThrow();
  });
});

describe('storageToText', () => {
  it('strips markup, decodes entities and keeps hrefs', () => {
    const xhtml =
      '<h1>Runbook</h1><p>Use <strong>A&amp;B</strong> &lt;prod&gt;&#33;</p>' +
      '<p><a href="https://example.org/doc?x=1&amp;y=2">docs</a></p>';
    const flat = storageToText(xhtml);
    expect(flat).toContain('Runbook');
    expect(flat).toContain('Use A&B <prod>!');
    expect(flat).toContain('https://example.org/doc?x=1&y=2');
    expect(flat).not.toContain('<strong>');
  });

  it('keeps code-macro CDATA verbatim, including angle brackets', () => {
    const password = r(20);
    const xhtml =
      '<ac:structured-macro ac:name="code"><ac:plain-text-body><![CDATA[if (a < b) {\n' +
      `  connect("postgres://svc:${password}@pg.acme.io/app")\n}]]></ac:plain-text-body></ac:structured-macro>`;
    const flat = storageToText(xhtml);
    expect(flat).toContain('if (a < b) {');
    const { findings } = scanText(flat, { location: { kind: 'confluence-page', ref: '42' } });
    expect(findings.map((f) => f.ruleId)).toEqual(['database-connection-string']);
  });

  it('returns an empty string for empty input', () => {
    expect(storageToText('')).toBe('');
    expect(storageToText(null)).toBe('');
  });
});
