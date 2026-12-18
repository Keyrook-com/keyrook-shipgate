#!/usr/bin/env node
/**
 * Reproducible benchmark of ShipGate's real core engines (src/core/*.ts).
 *
 *   npm run benchmark                 human-readable report
 *   npm run benchmark -- --json       machine-readable results
 *   npm run benchmark -- --write      also refresh the results block in docs/BENCHMARK.md
 *   npm run benchmark -- --quick      accuracy and parity only (skips timing)
 *
 * Suites:
 *   1. Secret & PII/PCI recall on synthetic positives (every built-in detector, twice).
 *   2. False-positive traps on realistic benign tickets, logs and configs.
 *   3. Prompt-injection & exfiltration shield (11 patterns + Base64 payloads) vs normal Jira text.
 *   4. Latency on 2-10 KB tickets, and growth on 12.5-100 KB adversarial inputs (ReDoS check).
 *   5. Playground parity: the browser bundle must return exactly what Node returns.
 *
 * Nothing here changes production code, calls the network, or adds a dependency:
 * the TypeScript sources are transpiled in memory with the repo's own `typescript` devDependency.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { loadCoreForNode, bundleCoreForBrowser, ROOT } from './lib/core-loader.mjs';
import {
  ADVERSARIAL_UNITS,
  BENIGN_SCAN_OPTIONS,
  INJECTION_LABELS,
  benignCases,
  fillTo,
  injectionCases,
  positiveCases,
  realisticTicket,
} from './benchmark/corpus.mjs';

const args = new Set(process.argv.slice(2));
const QUICK = args.has('--quick');
const JSON_OUT = args.has('--json');
const WRITE = args.has('--write');
const log = JSON_OUT ? () => {} : (...parts) => console.log(...parts);

const { core, graph, digest } = loadCoreForNode();
const { scanText, findSecretSpans, DETECTOR_COUNT, COMPLIANCE_PII_DETECTORS } = core['secret-scanner'];
const { sanitizeDraftText } = core.sanitizer;
const { detectPromptInjectionSignals } = core['blast-radius'];
const { assessRelease } = core['context-engine'];

const LOCATION = Object.freeze({ kind: 'text', ref: 'benchmark' });
const INVISIBLE = /[\u200B-\u200D\u2060\uFEFF\u00AD]/g;
const FULL_OPTIONS = BENIGN_SCAN_OPTIONS;
const pct = (n, d) => (d === 0 ? 'n/a' : `${((100 * n) / d).toFixed(1)}%`);
const round = (value, digits = 3) => Number(value.toFixed(digits));

// ───────────────────────────── 1. Recall ─────────────────────────────

function runRecall() {
  const cases = positiveCases();
  const rows = [];
  for (const c of cases) {
    const result = scanText(c.text, { location: LOCATION, ...c.options });
    const sanitized = sanitizeDraftText(c.text, c.options);
    const visibleSecret = c.secret.replace(INVISIBLE, '');
    const strict = result.findings.some((f) => f.ruleId === c.expectedRule);
    const anyRule = result.findings.length > 0;
    const redactionLeak = sanitized.sanitizedText.includes(c.secret) || sanitized.sanitizedText.includes(visibleSecret);
    const rawInFindings = JSON.stringify(result.findings).includes(visibleSecret);
    const start = c.text.indexOf(c.secret);
    const end = start + c.secret.length;
    const { spans } = findSecretSpans(c.text, c.options);
    const plantedSpans = spans.filter((s) => s.start < end && start < s.end).length;
    const extraSpans = spans.length - plantedSpans;
    rows.push({
      id: c.id,
      family: c.family,
      expectedRule: c.expectedRule,
      note: c.note,
      strict,
      anyRule,
      redactionLeak,
      rawInFindings,
      plantedSpans,
      extraSpans,
      rulesFound: result.findings.map((f) => f.ruleId),
      context: c.text.replace(c.secret, '<SECRET>').replace(/\n/g, ' ').slice(0, 110),
    });
  }
  const families = new Map();
  for (const row of rows) {
    const f = families.get(row.family) ?? { family: row.family, cases: 0, strict: 0, anyRule: 0 };
    f.cases += 1;
    f.strict += row.strict ? 1 : 0;
    f.anyRule += row.anyRule ? 1 : 0;
    families.set(row.family, f);
  }
  const detectorsCovered = new Set(rows.filter((r) => r.family === 'built-in detector').map((r) => r.expectedRule));
  return {
    cases: rows.length,
    strict: rows.filter((r) => r.strict).length,
    anyRule: rows.filter((r) => r.anyRule).length,
    redactionLeaks: rows.filter((r) => r.redactionLeak).length,
    redactionLeaksWhenDetected: rows.filter((r) => r.anyRule && r.redactionLeak).length,
    rawSecretInFindings: rows.filter((r) => r.rawInFindings).length,
    plantedSpans: rows.reduce((sum, r) => sum + (r.plantedSpans > 0 ? 1 : 0), 0),
    extraSpans: rows.reduce((sum, r) => sum + r.extraSpans, 0),
    builtInDetectorsCovered: detectorsCovered.size,
    builtInDetectorCount: DETECTOR_COUNT,
    byFamily: [...families.values()],
    misses: rows.filter((r) => !r.strict).map(({ id, family, expectedRule, note, rulesFound, context }) => ({ id, family, expectedRule, note, rulesFound, context })),
  };
}

// ───────────────────────────── 2. False-positive traps ─────────────────────────────

function runFalsePositives() {
  const cases = benignCases();
  const rows = cases.map((c) => {
    const result = scanText(c.text, { location: LOCATION, ...FULL_OPTIONS });
    const { spans } = findSecretSpans(c.text, FULL_OPTIONS);
    return {
      id: c.id,
      family: c.family,
      note: c.note,
      text: c.text.replace(/\n/g, ' ').slice(0, 110),
      spans: spans.length,
      findings: result.findings.map((f) => ({ ruleId: f.ruleId, severity: f.severity, maskedPreview: f.maskedPreview })),
    };
  });
  const families = new Map();
  for (const row of rows) {
    const f = families.get(row.family) ?? { family: row.family, cases: 0, flagged: 0 };
    f.cases += 1;
    f.flagged += row.findings.length > 0 ? 1 : 0;
    families.set(row.family, f);
  }
  return {
    cases: rows.length,
    flaggedCases: rows.filter((r) => r.findings.length > 0).length,
    falseSpans: rows.reduce((sum, r) => sum + r.spans, 0),
    byFamily: [...families.values()],
    flagged: rows.filter((r) => r.findings.length > 0).map(({ id, family, note, text, findings }) => ({ id, family, note, text, findings })),
  };
}

// ───────────────────────────── 3. Prompt-injection shield ─────────────────────────────

function runInjection() {
  const cases = injectionCases();
  const rows = cases.map((c) => {
    const labels = detectPromptInjectionSignals([c.text]);
    return { ...c, labels, detected: c.expected ? labels.includes(c.expected) : labels.length > 0 };
  });
  const patterns = Object.keys(INJECTION_LABELS).map((pattern) => {
    const mine = rows.filter((r) => r.pattern === pattern);
    return { pattern, cases: mine.length, detected: mine.filter((r) => r.detected).length };
  });
  const attacks = rows.filter((r) => r.kind !== 'benign');
  const benign = rows.filter((r) => r.kind === 'benign');
  return {
    namedPatterns: Object.keys(INJECTION_LABELS).filter((k) => k !== 'base64').length,
    attacks: attacks.length,
    attacksDetected: attacks.filter((r) => r.detected).length,
    benign: benign.length,
    benignFlagged: benign.filter((r) => r.detected).length,
    byPattern: patterns,
    missedAttacks: attacks.filter((r) => !r.detected).map(({ id, pattern, labels }) => ({ id, pattern, labels })),
    flaggedBenign: benign.filter((r) => r.detected).map(({ id, text, labels }) => ({ id, text, labels })),
  };
}

// ───────────────────────────── 4. Latency & ReDoS ─────────────────────────────

const nowMs = () => Number(process.hrtime.bigint()) / 1e6;

function sample(fn, { warmup, iterations }) {
  for (let i = 0; i < warmup; i += 1) fn();
  const times = [];
  for (let i = 0; i < iterations; i += 1) {
    const t0 = nowMs();
    fn();
    times.push(nowMs() - t0);
  }
  times.sort((a, b) => a - b);
  const at = (q) => times[Math.min(times.length - 1, Math.floor(q * times.length))];
  return { median: at(0.5), p95: at(0.95), runs: times.length };
}

/** Median of enough runs to cover ~40 ms (at least 3, at most 25; a single run when one call takes over 0.5 s). */
function medianTime(fn) {
  const first = nowMs();
  fn();
  const once = nowMs() - first;
  if (once > 500) return once;
  const runs = Math.max(3, Math.min(25, Math.ceil(40 / Math.max(once, 0.01))));
  const times = [];
  for (let i = 0; i < runs; i += 1) {
    const t0 = nowMs();
    fn();
    times.push(nowMs() - t0);
  }
  times.sort((a, b) => a - b);
  return times[Math.floor(times.length / 2)];
}

/** Least-squares slope of log(time) against log(size): ~1 means linear, ~2 quadratic. */
function growthExponent(points) {
  const xs = points.map((p) => Math.log(p.size));
  const ys = points.map((p) => Math.log(Math.max(p.ms, 0.001)));
  const mx = xs.reduce((a, b) => a + b, 0) / xs.length;
  const my = ys.reduce((a, b) => a + b, 0) / ys.length;
  let num = 0;
  let den = 0;
  for (let i = 0; i < xs.length; i += 1) {
    num += (xs[i] - mx) * (ys[i] - my);
    den += (xs[i] - mx) ** 2;
  }
  return num / den;
}

const growthLabel = (exponent, msAtMax) => {
  if (msAtMax < 1) return 'flat (< 1 ms)';
  if (exponent < 1.35) return 'linear';
  if (exponent < 1.75) return 'super-linear';
  return 'quadratic';
};

function fakeContext(findings, now) {
  return {
    issueKey: 'BENCH-1',
    issueStatusCategory: 'indeterminate',
    assigneeAccountId: 'benchmark-user',
    openFindings: findings.map((f) => ({ id: f.id, ruleId: f.ruleId, severity: f.severity, location: f.location })),
    signals: { blockers: [], linkedDocs: [], pullRequests: [], owners: [] },
    twgStatus: 'ok',
    hasActiveApproval: false,
    now,
  };
}

function runLatency() {
  const realistic = [2048, 5120, 10240].map((size) => {
    const text = realisticTicket(size);
    const opts = { location: LOCATION, ...FULL_OPTIONS };
    const config = { warmup: 50, iterations: 400 };
    const scan = sample(() => scanText(text, opts), config);
    const sanitize = sample(() => sanitizeDraftText(text, FULL_OPTIONS), config);
    const shield = sample(() => detectPromptInjectionSignals([text]), config);
    const pipeline = sample(() => {
      const result = scanText(text, opts);
      sanitizeDraftText(text, FULL_OPTIONS);
      detectPromptInjectionSignals([text]);
      assessRelease(fakeContext(result.findings, 1_766_000_000_000));
    }, config);
    const findings = scanText(text, opts).findings.length;
    return { size: text.length, findings, scan, sanitize, shield, pipeline };
  });

  const scannerSizes = [12_500, 25_000, 50_000, 100_000];
  const shieldSizes = [12_500, 25_000, 50_000];
  const adversarial = ADVERSARIAL_UNITS.map(([family, unit]) => {
    const scanner = scannerSizes.map((size) => {
      const text = fillTo(unit, size);
      return { size, ms: medianTime(() => scanText(text, { location: LOCATION, ...FULL_OPTIONS })) };
    });
    const shield = shieldSizes.map((size) => {
      const text = fillTo(unit, size);
      return { size, ms: medianTime(() => detectPromptInjectionSignals([text])) };
    });
    const scannerAt50 = scanner.find((p) => p.size === 50_000).ms;
    const shieldAt50 = shield.find((p) => p.size === 50_000).ms;
    const scannerExp = growthExponent(scanner);
    const shieldExp = growthExponent(shield);
    return {
      family,
      scanner: scanner.map((p) => ({ size: p.size, ms: round(p.ms) })),
      shield: shield.map((p) => ({ size: p.size, ms: round(p.ms) })),
      scannerMsAt50KB: round(scannerAt50),
      scannerExponent: round(scannerExp, 2),
      scannerGrowth: growthLabel(scannerExp, scanner.at(-1).ms),
      shieldMsAt50KB: round(shieldAt50),
      shieldExponent: round(shieldExp, 2),
      shieldGrowth: growthLabel(shieldExp, shieldAt50),
    };
  });

  return {
    realistic: realistic.map((r) => ({
      size: r.size,
      findings: r.findings,
      scan: { median: round(r.scan.median), p95: round(r.scan.p95) },
      sanitize: { median: round(r.sanitize.median), p95: round(r.sanitize.p95) },
      shield: { median: round(r.shield.median), p95: round(r.shield.p95) },
      pipeline: { median: round(r.pipeline.median), p95: round(r.pipeline.p95) },
      runs: r.scan.runs,
    })),
    adversarial,
    worstScannerAt50KB: adversarial.reduce((a, b) => (b.scannerMsAt50KB > a.scannerMsAt50KB ? b : a)),
    worstScannerAt100KB: adversarial
      .map((a) => ({ family: a.family, ms: a.scanner.at(-1).ms }))
      .reduce((a, b) => (b.ms > a.ms ? b : a)),
    scannerNonLinear: adversarial.filter((a) => a.scannerGrowth === 'super-linear' || a.scannerGrowth === 'quadratic').map((a) => a.family),
    shieldNonLinear: adversarial
      .filter((a) => a.shieldGrowth === 'super-linear' || a.shieldGrowth === 'quadratic')
      .map((a) => ({ family: a.family, msAt50KB: a.shieldMsAt50KB, exponent: a.shieldExponent })),
  };
}

// ───────────────────────────── 5. Playground parity ─────────────────────────────

function runParity() {
  const shim = readFileSync(path.join(ROOT, 'tools/playground/browser-shims.js'), 'utf8');
  const bundle = bundleCoreForBrowser(shim);
  // A bare context: no Buffer, no require, no node:crypto. Only what every browser has.
  const context = vm.createContext({ TextEncoder, TextDecoder });
  const browser = vm.runInContext(bundle.code, context);
  if (vm.runInContext('typeof Buffer', context) !== 'undefined') throw new Error('parity context leaked Buffer');

  const engines = [
    { scanText, sanitizeDraftText, detectPromptInjectionSignals, assessRelease },
    {
      scanText: browser['secret-scanner'].scanText,
      sanitizeDraftText: browser.sanitizer.sanitizeDraftText,
      detectPromptInjectionSignals: browser['blast-radius'].detectPromptInjectionSignals,
      assessRelease: browser['context-engine'].assessRelease,
    },
  ];
  const inputs = [
    ...positiveCases().map((c) => ({ id: c.id, text: c.text, options: c.options })),
    ...benignCases().map((c) => ({ id: c.id, text: c.text, options: FULL_OPTIONS })),
    ...injectionCases().map((c) => ({ id: c.id, text: c.text, options: FULL_OPTIONS })),
  ];
  const mismatches = [];
  for (const input of inputs) {
    const outputs = engines.map((e) => {
      const keyed = e.scanText(input.text, { location: LOCATION, fingerprintKey: 'benchmark-installation-key', ...input.options });
      const plain = e.scanText(input.text, { location: LOCATION, ...input.options });
      const sanitized = e.sanitizeDraftText(input.text, input.options);
      const warnings = e.detectPromptInjectionSignals([input.text]);
      const assessment = e.assessRelease(fakeContext(plain.findings, 1_766_000_000_000));
      return JSON.stringify({ keyed, plain, sanitized, warnings, assessment });
    });
    if (outputs[0] !== outputs[1]) mismatches.push(input.id);
  }
  return { cases: inputs.length, identical: inputs.length - mismatches.length, mismatches, bundleBytes: bundle.code.length, digest: bundle.digest };
}

// ───────────────────────────── Report ─────────────────────────────

const environment = {
  node: process.version,
  platform: `${os.platform()} ${os.release()} ${os.arch()}`,
  cpu: os.cpus()[0]?.model ?? 'unknown',
  coreModules: [...graph.keys()],
  coreDigest: digest,
  builtInDetectors: DETECTOR_COUNT,
  compliancePiiDetectors: COMPLIANCE_PII_DETECTORS.length,
  measuredOn: new Date().toISOString().slice(0, 10),
};

const t0 = nowMs();
const recall = runRecall();
const falsePositives = runFalsePositives();
const injection = runInjection();
const parity = runParity();
const latency = QUICK ? null : runLatency();
const elapsedSeconds = round((nowMs() - t0) / 1000, 1);

const truePositives = recall.anyRule;
const precisionCase = truePositives / (truePositives + falsePositives.flaggedCases);
const precisionSpan = recall.plantedSpans / (recall.plantedSpans + recall.extraSpans + falsePositives.falseSpans);

const results = {
  environment,
  summary: {
    recallStrict: { hit: recall.strict, of: recall.cases },
    recallAnyRule: { hit: recall.anyRule, of: recall.cases },
    falsePositiveRate: { flagged: falsePositives.flaggedCases, of: falsePositives.cases },
    precisionCaseLevel: round(precisionCase, 4),
    precisionFindingLevel: round(precisionSpan, 4),
    redactionLeaks: recall.redactionLeaks,
    redactionLeaksWhenDetected: recall.redactionLeaksWhenDetected,
    rawSecretInFindings: recall.rawSecretInFindings,
    injectionDetected: { hit: injection.attacksDetected, of: injection.attacks },
    injectionBenignFlagged: { flagged: injection.benignFlagged, of: injection.benign },
    parity: { identical: parity.identical, of: parity.cases },
  },
  recall,
  falsePositives,
  injection,
  latency,
  parity,
  elapsedSeconds,
};

function markdown(r) {
  const lines = [];
  const s = r.summary;
  lines.push(`Measured on ${r.environment.measuredOn} with Node ${r.environment.node} on ${r.environment.cpu} (${r.environment.platform}).`);
  lines.push(`Core source digest \`sha256:${r.environment.coreDigest.slice(0, 16)}…\` over ${r.environment.coreModules.length} files in \`src/core/\`. Full run: ${r.elapsedSeconds} s.`);
  lines.push('');
  lines.push('| Metric | Result |');
  lines.push('|---|---|');
  lines.push(`| Recall, exact rule (synthetic positives) | **${s.recallStrict.hit}/${s.recallStrict.of} (${pct(s.recallStrict.hit, s.recallStrict.of)})** |`);
  lines.push(`| Recall, any rule | ${s.recallAnyRule.hit}/${s.recallAnyRule.of} (${pct(s.recallAnyRule.hit, s.recallAnyRule.of)}) |`);
  lines.push(`| Built-in detectors exercised | ${r.recall.builtInDetectorsCovered}/${r.recall.builtInDetectorCount} (2 contexts each) + 3 PII/PCI + custom prefixes |`);
  lines.push(`| Benign cases flagged (false-positive rate) | **${s.falsePositiveRate.flagged}/${s.falsePositiveRate.of} (${pct(s.falsePositiveRate.flagged, s.falsePositiveRate.of)})** |`);
  lines.push(`| Precision, case level | ${(100 * s.precisionCaseLevel).toFixed(1)}% |`);
  lines.push(`| Precision, finding level | ${(100 * s.precisionFindingLevel).toFixed(1)}% |`);
  lines.push(`| Detected secrets left in redacted text | **${s.redactionLeaksWhenDetected}** (the ${s.redactionLeaks} undetected ones stay, by definition) |`);
  lines.push(`| Raw secret values in finding objects | **${s.rawSecretInFindings}** |`);
  lines.push(`| Prompt-injection attacks detected (11 patterns + Base64) | **${s.injectionDetected.hit}/${s.injectionDetected.of}** |`);
  lines.push(`| Normal Jira sentences flagged by the shield | ${s.injectionBenignFlagged.flagged}/${s.injectionBenignFlagged.of} |`);
  lines.push(`| Playground bundle identical to Node | ${s.parity.identical}/${s.parity.of} cases |`);
  lines.push('');
  lines.push('**Recall by family**');
  lines.push('');
  lines.push('| Family | Cases | Exact rule | Any rule |');
  lines.push('|---|---|---|---|');
  for (const f of r.recall.byFamily) lines.push(`| ${f.family} | ${f.cases} | ${f.strict} | ${f.anyRule} |`);
  lines.push('');
  if (r.recall.misses.length > 0) {
    lines.push('**Missed planted secrets**');
    lines.push('');
    for (const m of r.recall.misses) {
      lines.push(`- \`${m.id}\` ${m.expectedRule}${m.note ? ` (${m.note})` : ''}: ${m.rulesFound.length ? `found as ${m.rulesFound.join(', ')}` : 'not detected'} in \`${m.context}\``);
    }
    lines.push('');
  }
  lines.push('**False-positive traps by family** (all 54 built-ins + PII/PCI pack + 2 custom prefixes enabled)');
  lines.push('');
  lines.push('| Family | Cases | Flagged |');
  lines.push('|---|---|---|');
  for (const f of r.falsePositives.byFamily) lines.push(`| ${f.family} | ${f.cases} | ${f.flagged} |`);
  lines.push('');
  if (r.falsePositives.flagged.length > 0) {
    lines.push('**Benign cases that were flagged**');
    lines.push('');
    for (const f of r.falsePositives.flagged) {
      lines.push(`- \`${f.id}\` \`${f.text}\`${f.note ? ` (${f.note})` : ''}: ${f.findings.map((x) => `${x.ruleId} ${x.severity} \`${x.maskedPreview}\``).join('; ')}`);
    }
    lines.push('');
  }
  lines.push('**Prompt-injection shield by pattern**');
  lines.push('');
  lines.push('| Pattern | Attack variants | Detected |');
  lines.push('|---|---|---|');
  for (const p of r.injection.byPattern) lines.push(`| \`${p.pattern}\` | ${p.cases} | ${p.detected} |`);
  lines.push('');
  if (r.injection.flaggedBenign.length > 0) {
    lines.push('**Normal sentences the shield flagged** (an amber warning, not a block)');
    lines.push('');
    for (const f of r.injection.flaggedBenign) lines.push(`- \`${f.id}\` ${JSON.stringify(f.text)}: ${f.labels.join('; ')}`);
    lines.push('');
  }
  if (r.latency) {
    lines.push('**Latency on realistic tickets** (median / p95 in ms, 400 runs after 50 warm-up runs)');
    lines.push('');
    lines.push('| Ticket size | Findings | `scanText` | `sanitizeDraftText` | Prompt-injection shield | Full pipeline + score |');
    lines.push('|---|---|---|---|---|---|');
    for (const t of r.latency.realistic) {
      const cell = (x) => `${x.median.toFixed(3)} / ${x.p95.toFixed(3)}`;
      lines.push(`| ${(t.size / 1024).toFixed(1)} KB | ${t.findings} | ${cell(t.scan)} | ${cell(t.sanitize)} | ${cell(t.shield)} | ${cell(t.pipeline)} |`);
    }
    lines.push('');
    lines.push('**Adversarial growth** (median ms; growth exponent from a log-log fit: about 1 is linear, about 2 is quadratic)');
    lines.push('');
    lines.push('| Input repeated to size | Scanner @ 50 KB | Scanner @ 100 KB | Scanner growth | Shield @ 50 KB | Shield growth |');
    lines.push('|---|---|---|---|---|---|');
    for (const a of r.latency.adversarial) {
      lines.push(
        `| ${a.family} | ${a.scannerMsAt50KB.toFixed(2)} | ${a.scanner.at(-1).ms.toFixed(2)} | ${a.scannerGrowth} (${a.scannerExponent}) | ${a.shieldMsAt50KB.toFixed(2)} | ${a.shieldGrowth} (${a.shieldExponent}) |`,
      );
    }
    lines.push('');
  }
  return lines.join('\n');
}

const START = '<!-- benchmark:results:start -->';
const END = '<!-- benchmark:results:end -->';

if (WRITE) {
  if (QUICK) throw new Error('--write needs the timing suites; run without --quick');
  const file = path.join(ROOT, 'docs/BENCHMARK.md');
  const doc = readFileSync(file, 'utf8');
  const from = doc.indexOf(START);
  const to = doc.indexOf(END);
  if (from < 0 || to < from) throw new Error(`docs/BENCHMARK.md needs ${START} and ${END} markers`);
  writeFileSync(file, `${doc.slice(0, from + START.length)}\n${markdown(results)}\n${doc.slice(to)}`);
}

if (JSON_OUT) {
  process.stdout.write(`${JSON.stringify(results, null, 2)}\n`);
} else {
  log(`ShipGate core benchmark (${environment.coreModules.length} modules, digest ${digest.slice(0, 12)}, ${environment.node}, ${environment.cpu})\n`);
  log(markdown(results));
  if (latency) {
    log(`Worst secret-scanner time on a 50 KB adversarial input: ${latency.worstScannerAt50KB.scannerMsAt50KB} ms (${latency.worstScannerAt50KB.family}).`);
    log(`Scanner families with non-linear growth: ${latency.scannerNonLinear.length ? latency.scannerNonLinear.join(', ') : 'none'}.`);
    log(
      `Shield families with non-linear growth: ${
        latency.shieldNonLinear.length ? latency.shieldNonLinear.map((x) => `${x.family} (${x.msAt50KB} ms @ 50 KB, exponent ${x.exponent})`).join(', ') : 'none'
      }.`,
    );
  }
  if (WRITE) log('\nUpdated the results block in docs/BENCHMARK.md.');
}

if (parity.mismatches.length > 0) {
  console.error(`Playground parity failed for: ${parity.mismatches.join(', ')}`);
  process.exitCode = 1;
}
