#!/usr/bin/env node
/**
 * Builds docs/index.html: the 0-login ShipGate Playground for GitHub Pages.
 *
 *   npm run playground:build    write docs/index.html (and docs/.nojekyll)
 *   npm run playground:check    exit 1 if docs/index.html differs from what the current sources produce
 *
 * The page inlines the real src/core engines (bundled by tools/lib/core-loader.mjs
 * with pure-JS crypto/Buffer stand-ins), the sample scenarios and the UI. It has a
 * strict Content-Security-Policy with hashed inline script and style and no network
 * permissions at all, so the page cannot call out even by mistake.
 *
 * Before writing, the build checks that every sample scenario produces its expected
 * score, verdict, findings and warnings with the Node build of src/core, that each
 * redacted output rescans clean, and that the finished HTML itself contains nothing
 * the scanner (all detectors + PII/PCI) would flag.
 */
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { bundleCoreForBrowser, loadCoreForNode, ROOT } from './lib/core-loader.mjs';

const CHECK = process.argv.includes('--check');
const OUT = path.join(ROOT, 'docs/index.html');
const NOJEKYLL = path.join(ROOT, 'docs/.nojekyll');
const read = (file) => readFileSync(path.join(ROOT, file), 'utf8');

const shim = read('tools/playground/browser-shims.js');
const scenariosSource = read('tools/playground/scenarios.js');
const appSource = read('tools/playground/app.js');
const style = read('tools/playground/style.css');
const template = read('tools/playground/template.html');
const logo = read('static/icons/shipgate.svg').trim();

// The judge install link has one source of truth: the README.
const installMatch = read('README.md').match(/https:\/\/developer\.atlassian\.com\/console\/install\/e52c9a1c-6cf8-4e16-acc0-39763fa91a6b\?[^)\s"]+/);
if (!installMatch) throw new Error('build-playground: Eval install link not found in README.md');
const installUrl = installMatch[0];

// ───────────────────────────── Scenario self-check ─────────────────────────────

const { core, graph } = loadCoreForNode();
const buildScenarios = vm.runInNewContext(`${scenariosSource}\nbuildScenarios;`, {});
const scenarios = buildScenarios((text) => Buffer.from(text, 'latin1').toString('base64'));
const LOCATION = { kind: 'jira-description', ref: 'PLAYGROUND-1' };
const NOW = 1_766_000_000_000;
const problems = [];

for (const scenario of scenarios) {
  const prefixes = scenario.options.customPrefixes.split(/[\s,]+/).filter(Boolean);
  const options = { includeCompliancePii: scenario.options.includeCompliancePii, customPrefixes: prefixes };
  const scan = core['secret-scanner'].scanText(scenario.text, { location: LOCATION, ...options });
  const sanitized = core.sanitizer.sanitizeDraftText(scenario.text, options);
  const warnings = core['blast-radius'].detectPromptInjectionSignals([scenario.text]);
  const assessment = core['context-engine'].assessRelease({
    issueKey: 'PLAYGROUND-1',
    issueStatusCategory: 'indeterminate',
    assigneeAccountId: scenario.context.assignee ? 'playground-assignee' : null,
    openFindings: scan.findings.map((f) => ({ id: f.id, ruleId: f.ruleId, severity: f.severity, location: f.location })),
    signals: {
      blockers: [],
      linkedDocs: scenario.context.runbook ? [{ pageId: 'runbook', title: 'runbook', owners: ['owner'], lastUpdated: new Date(NOW).toISOString(), source: 'rest' }] : [],
      pullRequests: [],
      owners: [],
    },
    twgStatus: 'ok',
    hasActiveApproval: scenario.context.gate,
    now: NOW,
  });
  const rescan = core['secret-scanner'].scanText(sanitized.sanitizedText, { location: LOCATION, ...options });
  const invisible = (scenario.text.match(/[\u200B-\u200D\u2060\uFEFF\u00AD]/g) ?? []).length;
  const e = scenario.expect;
  const fail = (what) => problems.push(`${scenario.id}: ${what}`);
  if (scan.findings.length !== e.findings) fail(`expected ${e.findings} findings, got ${scan.findings.length} (${scan.findings.map((f) => f.ruleId).join(', ')})`);
  if (assessment.score !== e.score) fail(`expected score ${e.score}, got ${assessment.score}`);
  if (assessment.verdict !== e.verdict) fail(`expected ${e.verdict}, got ${assessment.verdict}`);
  if (e.warnings !== undefined && warnings.length !== e.warnings) fail(`expected ${e.warnings} shield warnings, got ${warnings.length}`);
  if (e.minWarnings !== undefined && warnings.length < e.minWarnings) fail(`expected at least ${e.minWarnings} shield warnings, got ${warnings.length}`);
  if (e.invisible !== undefined && invisible !== e.invisible) fail(`expected ${e.invisible} invisible characters, got ${invisible}`);
  if (e.rules) {
    const found = new Set(scan.findings.map((f) => f.ruleId));
    for (const rule of e.rules) if (!found.has(rule)) fail(`expected rule ${rule}`);
  }
  if (rescan.findings.length > 0) fail(`redacted text still has findings: ${rescan.findings.map((f) => f.ruleId).join(', ')}`);
}
if (problems.length > 0) {
  console.error(`Playground scenarios do not match src/core:\n- ${problems.join('\n- ')}`);
  process.exit(1);
}

// ───────────────────────────── Assemble the page ─────────────────────────────

/** Keeps HTML's script parser out of comment/escape states without changing what the JS means. */
const safeInlineScript = (code) => code.replace(/<(?=!--|\/?script)/gi, '\\x3C');
const sha256Base64 = (text) => createHash('sha256').update(text, 'utf8').digest('base64');
const escapeAttr = (text) => text.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');

const bundle = bundleCoreForBrowser(shim);
const script = safeInlineScript(`
(function () {
  'use strict';
  var SHIPGATE_CORE = ${bundle.code};
${scenariosSource}
${appSource}
})();
`);
if (/<\/script|<!--|<script/i.test(script)) throw new Error('build-playground: inline script still contains an HTML-sensitive sequence');
const styleText = `\n${style}`;

const csp = [
  "default-src 'none'",
  `script-src 'sha256-${sha256Base64(script)}'`,
  `style-src 'sha256-${sha256Base64(styleText)}'`,
  'img-src data:',
  "base-uri 'none'",
  "form-action 'none'",
].join('; ');

const favicon = `data:image/svg+xml,${encodeURIComponent(logo.replace(/\s*<title>[^<]*<\/title>/, '').replace(/\s+/g, ' '))}`;

const values = {
  CSP: csp,
  FAVICON: escapeAttr(favicon),
  STYLE: styleText,
  LOGO_SVG: logo,
  INSTALL_URL: escapeAttr(installUrl),
  CORE_FILES: String(graph.size),
  CORE_DIGEST_SHORT: bundle.digest.slice(0, 16),
  DETECTOR_COUNT: String(core['secret-scanner'].DETECTOR_COUNT),
  PII_COUNT: String(core['secret-scanner'].COMPLIANCE_PII_DETECTORS.length),
  SCRIPT: script,
};
const html = template.replace(/\{\{([A-Z_]+)\}\}/g, (match, key) => {
  if (!(key in values)) throw new Error(`build-playground: unknown placeholder ${match}`);
  return values[key];
});

// Everything the Playground adds to the page (markup, scenarios, UI, shims) must not contain anything
// ShipGate would flag, so no synthetic token ever sits in the published source. The bundled src/core
// is left out of this scan: it is the public src/core code, and its own regex sources (for example
// `TOKEN_BODY_CHAR = /[A-Za-z0-9_.\-/+=]/`) look like an assignment to the generic detector.
const coreInPage = safeInlineScript(bundle.code);
if (!html.includes(coreInPage)) throw new Error('build-playground: bundled core not found in the page');
const authored = html.replace(coreInPage, '/* src/core bundle */');
const selfScan = core['secret-scanner'].scanText(authored, { location: { kind: 'text', ref: 'docs/index.html' }, includeCompliancePii: true });
if (selfScan.findings.length > 0) {
  console.error(`docs/index.html would contain secret-like literals: ${selfScan.findings.map((f) => `${f.ruleId} ${f.maskedPreview}`).join('; ')}`);
  process.exit(1);
}

if (CHECK) {
  const current = existsSync(OUT) ? readFileSync(OUT, 'utf8') : '';
  if (current !== html) {
    console.error('docs/index.html is out of date: run npm run playground:build');
    process.exit(1);
  }
  console.log(`docs/index.html is current (${(html.length / 1024).toFixed(1)} KB, core sha256:${bundle.digest.slice(0, 16)}).`);
} else {
  writeFileSync(OUT, html);
  if (!existsSync(NOJEKYLL)) writeFileSync(NOJEKYLL, '');
  console.log(
    `Wrote docs/index.html (${(html.length / 1024).toFixed(1)} KB): ${graph.size} core modules, sha256:${bundle.digest.slice(0, 16)}, ${scenarios.length} scenarios checked against src/core.`,
  );
}
