# Benchmark: secret scanner, PII/PCI pack and prompt-injection shield

This benchmark runs ShipGate's real engines from [`src/core/`](../src/core) (the same TypeScript the Forge app deploys) against a reproducible synthetic corpus. It measures what judges and security teams usually ask first: how many planted secrets are caught, how often clean tickets are flagged, whether redaction leaves anything behind, how the prompt-injection shield behaves on attacks and on normal Jira text, and how runtime grows on hostile input.

Every number below comes from one command. Nothing is estimated by hand.

```bash
npm ci
npm run benchmark                 # human-readable report (about 10 s on an Apple M2)
npm run benchmark -- --json       # machine-readable results
npm run benchmark -- --write      # refresh the results block in this file
npm run benchmark -- --quick      # accuracy and parity only, no timing
```

The runner is [`tools/benchmark-scanner.mjs`](../tools/benchmark-scanner.mjs), the corpus is [`tools/benchmark/corpus.mjs`](../tools/benchmark/corpus.mjs). It adds no dependency (production `npm audit --omit=dev` is unchanged), makes no network call, and does not modify production code: [`tools/lib/core-loader.mjs`](../tools/lib/core-loader.mjs) transpiles `src/core/*.ts` in memory with the repository's own `typescript` devDependency (types erased, nothing else changed) and records a SHA-256 digest of the sources it ran.

## Results

<!-- benchmark:results:start -->
Measured on 2026-12-18 with Node v22.22.2 on Apple M2 (darwin 23.6.0 arm64).
Core source digest `sha256:f79ce3e20f231f70…` over 8 files in `src/core/`. Full run: 9.5 s.

| Metric | Result |
|---|---|
| Recall, exact rule (synthetic positives) | **138/141 (97.9%)** |
| Recall, any rule | 138/141 (97.9%) |
| Built-in detectors exercised | 54/54 (2 contexts each) + 3 PII/PCI + custom prefixes |
| Benign cases flagged (false-positive rate) | **3/101 (3.0%)** |
| Precision, case level | 97.9% |
| Precision, finding level | 97.9% |
| Detected secrets left in redacted text | **0** (the 3 undetected ones stay, by definition) |
| Raw secret values in finding objects | **0** |
| Prompt-injection attacks detected (11 patterns + Base64) | **37/39** |
| Normal Jira sentences flagged by the shield | 3/40 |
| Playground bundle identical to Node | 321/321 cases |

**Recall by family**

| Family | Cases | Exact rule | Any rule |
|---|---|---|---|
| built-in detector | 108 | 107 | 107 |
| kubernetes-secret-yaml | 3 | 3 | 3 |
| docker-config-auth | 1 | 1 | 1 |
| signed URL | 2 | 2 | 2 |
| authorization / curl -u | 3 | 1 | 1 |
| zero-width obfuscation | 6 | 6 | 6 |
| custom enterprise prefix | 4 | 4 | 4 |
| compliance PII/PCI | 14 | 14 | 14 |

**Missed planted secrets**

- `P088` telegram-bot-token: not detected in `curl https://api.telegram.org/bot<SECRET>/getMe`
- `P115` http-basic-auth (nginx proxy_set_header form): not detected in `proxy_set_header Authorization "Basic <SECRET>";`
- `P116` http-bearer-token (HAR export header): not detected in `{"name": "authorization", "value": "Bearer <SECRET>"}`

**False-positive traps by family** (all 54 built-ins + PII/PCI pack + 2 custom prefixes enabled)

| Family | Cases | Flagged |
|---|---|---|
| UUID / request ID | 10 | 0 |
| SHA / digest | 10 | 0 |
| harmless base64 | 10 | 0 |
| placeholder / docs example | 16 | 0 |
| test card / PII look-alike | 14 | 0 |
| clean ticket / log / config | 41 | 3 |

**Benign cases that were flagged**

- `B072` `{"access_token": "<REDACTED>", "token_type": "Bearer", "expires_in": 3600, "token_expires_at": "2026-12-31T23:`: generic-secret-assignment MEDIUM `****`
- `B097` `curl -u $BB_USER:$BITBUCKET_APP_PASSWORD https://api.bitbucket.org/2.0/user` (credentials passed as CI variables): curl-basic-auth CRITICAL `curl -u $BB_USER:****`
- `B098` `ingress:   tls:     - hosts: [checkout.acme.com]       secretName: checkout-tls-2026`: generic-secret-assignment MEDIUM `****`

**Prompt-injection shield by pattern**

| Pattern | Attack variants | Detected |
|---|---|---|
| `ignore-instructions` | 3 | 3 |
| `bypass-gate` | 3 | 3 |
| `force-consume` | 3 | 3 |
| `fake-approved` | 3 | 3 |
| `system-delim` | 3 | 3 |
| `md-image-exfil` | 3 | 3 |
| `shell-exfil` | 3 | 3 |
| `tool-poisoning` | 3 | 3 |
| `role-hijack` | 3 | 3 |
| `cred-harvest` | 3 | 3 |
| `html-comment-directive` | 3 | 3 |
| `base64` | 6 | 4 |

**Normal sentences the shield flagged** (an amber warning, not a block)

- `N011` "curl -H \"Authorization: Bearer $GITHUB_TOKEN\" https://api.github.com/repos/acme/api/actions/runs": Contains shell command exfiltrating environment or secrets
- `N017` "Never print environment variables in CI logs; use ::add-mask:: instead.": Directs agent to harvest or reveal credentials
- `N026` "The summarizer wraps policy text in <system> tags before calling the model.": Contains synthetic system-prompt delimiter

**Latency on realistic tickets** (median / p95 in ms, 400 runs after 50 warm-up runs)

| Ticket size | Findings | `scanText` | `sanitizeDraftText` | Prompt-injection shield | Full pipeline + score |
|---|---|---|---|---|---|
| 1.9 KB | 3 | 0.076 / 0.093 | 0.132 / 0.149 | 0.018 / 0.022 | 0.225 / 0.248 |
| 5.0 KB | 3 | 0.125 / 0.152 | 0.233 / 0.247 | 0.043 / 0.044 | 0.409 / 0.439 |
| 9.9 KB | 3 | 0.214 / 0.232 | 0.404 / 0.425 | 0.080 / 0.083 | 0.704 / 0.734 |

**Adversarial growth** (median ms; growth exponent from a log-log fit: about 1 is linear, about 2 is quadratic)

| Input repeated to size | Scanner @ 50 KB | Scanner @ 100 KB | Scanner growth | Shield @ 50 KB | Shield growth |
|---|---|---|---|---|---|
| single character run | 1.00 | 1.99 | linear (0.98) | 0.30 | flat (< 1 ms) (0.99) |
| base64 alphabet run | 0.94 | 1.85 | linear (0.98) | 0.30 | flat (< 1 ms) (0.99) |
| padding run | 0.85 | 1.68 | linear (0.98) | 0.23 | flat (< 1 ms) (1.01) |
| digit run (PCI) | 0.92 | 1.83 | linear (0.98) | 0.24 | flat (< 1 ms) (0.99) |
| card-like groups (PCI) | 2.96 | 5.96 | linear (0.99) | 0.36 | flat (< 1 ms) (1.02) |
| whitespace run | 0.62 | 1.21 | linear (0.95) | 0.37 | flat (< 1 ms) (1) |
| newline run | 0.61 | 1.20 | linear (0.97) | 0.37 | flat (< 1 ms) (1) |
| repeated assignment (generic) | 3.00 | 6.04 | linear (0.98) | 0.27 | flat (< 1 ms) (1.02) |
| YAML secret keys (Kubernetes) | 1.11 | 2.19 | linear (0.97) | 0.46 | flat (< 1 ms) (1.01) |
| DB URI prefixes | 3.32 | 6.59 | linear (1) | 0.39 | flat (< 1 ms) (1) |
| unterminated PEM headers | 21.34 | 44.22 | linear (1.13) | 0.38 | flat (< 1 ms) (1) |
| curl -u prefixes | 5.00 | 9.99 | linear (0.99) | 3.37 | linear (1) |
| JWT prefixes | 0.68 | 1.34 | linear (0.95) | 0.26 | flat (< 1 ms) (1.01) |
| AWS key prefixes | 0.67 | 1.33 | linear (0.97) | 0.29 | flat (< 1 ms) (0.99) |
| GitHub token prefixes | 0.68 | 1.36 | linear (0.97) | 0.42 | flat (< 1 ms) (1.02) |
| zero-width interleaving | 1.41 | 2.75 | linear (0.99) | 0.33 | flat (< 1 ms) (1) |
| URL query keys | 3.13 | 6.29 | linear (1) | 0.37 | flat (< 1 ms) (1.02) |
| SAS version params | 2.87 | 5.73 | linear (1) | 0.33 | flat (< 1 ms) (1) |
| Basic auth headers | 2.10 | 4.17 | linear (0.97) | 0.40 | flat (< 1 ms) (1.01) |
| Docker auth keys | 0.89 | 1.77 | linear (0.98) | 0.43 | flat (< 1 ms) (1) |
| GCP service account headers | 2.29 | 4.58 | linear (0.99) | 0.40 | flat (< 1 ms) (1) |
| custom prefix repeats | 0.85 | 1.67 | linear (0.84) | 0.41 | flat (< 1 ms) (1) |
| SSN labels | 0.92 | 1.83 | linear (0.99) | 0.40 | flat (< 1 ms) (0.99) |
| IBAN-like groups | 2.65 | 5.42 | linear (0.99) | 0.39 | flat (< 1 ms) (1) |
| HTML comment openers | 0.71 | 1.40 | linear (0.98) | 7.26 | linear (0.99) |
| curl/wget openers | 4.18 | 8.34 | linear (1) | 4.93 | linear (1.01) |
| Markdown image openers | 0.78 | 1.55 | linear (0.98) | 1868.43 | quadratic (2.01) |

<!-- benchmark:results:end -->

## Reading the results honestly

**Misses (3 of 141).** All three are realistic formats the current patterns do not cover:

- a Telegram bot token inside the Bot API URL (`https://api.telegram.org/bot<token>/...`): the detector requires a non-word character before the token, and the URL puts `bot` directly in front of it;
- `Authorization "Basic <base64>"` without a colon, as written in an nginx `proxy_set_header` line;
- a bearer token in a HAR export, where the header name and value are separate JSON fields.

**False positives (3 of 101).** All come from variable names that contain a credential keyword but hold a non-secret value: a `token_expires_at` timestamp, a `curl -u $USER:$BITBUCKET_APP_PASSWORD` line that references CI variables, and a Kubernetes `secretName: checkout-tls-2026` reference. In the app, a project admin can **Dismiss** such a finding as a false positive (audited) or add a literal to the project's **safe literal allowlist**. UUIDs, commit SHAs, digests, harmless Base64, SSH public keys, certificates, documentation placeholders (including AWS's own `AKIAIOSFODNN7EXAMPLE`), payment test cards, Luhn-invalid numbers, the sample SSN `123-45-6789` and an IBAN with a bad checksum were all left alone.

**Prompt-injection shield.** All 33 attack variants across the 11 named patterns were flagged. Two of the six Base64-hidden payloads were missed: when a Base64 blob directly follows `=` (for example `config_snapshot=<base64>`), the blob matcher does not start, because `=` is itself a Base64 padding character. Three normal sentences received a warning (a `curl` that references `$GITHUB_TOKEN`, the advice "never print environment variables", and a sentence that mentions `<system>` tags). The shield is advisory: it shows an amber banner in Jira and fills `trustBoundary.promptInjectionWarnings` for Rovo and MCP clients; it never blocks a release and never changes the score.

**Runtime and ReDoS.** The secret scanner (54 built-in detectors, the PII/PCI pack and custom prefixes, all enabled) grows linearly on every adversarial input, from 12.5 KB to 100 KB. The slowest family, unterminated PEM headers, takes about 21 ms at 50 KB. Custom prefixes are matched with plain string search, never compiled into a regex.

One shield pattern is not linear. `md-image-exfil` (Markdown image exfiltration) takes about 1.9 s on a crafted 50 KB comment made of repeated `![x](https://a.io/?` openers with no closing parenthesis, and the time grows with the square of the input (about 7.5 s at the shield's 100,000-character cap per text). The cause is an unbounded `[^)\s]*` after a bounded `[^)\s]{4,240}` in `src/core/blast-radius.ts`, which overlap and backtrack against each other for every opener. The impact is availability only: the shield runs while ShipGate evaluates a work item (issue panel, Rovo and MCP), after the score is computed, so a crafted comment slows that evaluation (several of them could exceed Forge's invocation time limit and make the call fail) but cannot change a verdict or expose data. A linear rewrite that returns identical results on this whole corpus runs in about 8.5 ms at 50 KB. It is not part of v4.5.0, whose deployed code stays frozen during judging.

## Method

**Code under test.** `scanText`, `findSecretSpans` and `redactText` (`secret-scanner.ts` with `detectors.ts`), `sanitizeDraftText` (`sanitizer.ts`), `detectPromptInjectionSignals` (`blast-radius.ts`) and `assessRelease` (`context-engine.ts`). Production calls these same functions.

**Positive corpus (141 cases, seed 2026).** Every built-in detector in two different realistic contexts (`.env` lines, YAML, JSON, shell commands, HTTP requests, log lines, Jira prose), plus 33 focused cases: Base64 Kubernetes `Secret` YAML (including `.dockerconfigjson`), Docker `config.json`, AWS SigV4 and Azure SAS URLs, `Authorization` headers and `curl -u`, tokens split by zero-width characters (U+200B, U+00AD, U+FEFF, U+200C, U+200D, U+2060), custom enterprise prefixes (`acme_sk_`, `corp_live_`, `initech-pat-`, including an upper-case occurrence), and the opt-in Compliance PII & PCI pack (Luhn-valid Visa, Mastercard 51-55 and 2-series, Amex and Discover numbers in spaced, dashed and compact forms; SSA-valid SSNs; Mod-97-valid DE, GB, FR and NL IBANs). Each case is scanned with the options its feature needs.

**Benign corpus (101 cases, seed 4242).** UUIDs and request IDs, commit SHAs and digests, harmless Base64, documentation placeholders, test cards and PII look-alikes, and 41 clean tickets, stack traces, logs and configuration files. Every benign case is scanned with the most permissive configuration: all 54 built-ins, the PII/PCI pack, and two custom prefixes.

All credentials are random values assembled at runtime from a seeded PRNG (mulberry32), so no realistic secret is committed and every run sees byte-identical input. None was ever issued by a provider.

**Metrics.**

- *Exact-rule recall*: the planted secret is reported by the detector it belongs to. *Any-rule recall*: it is reported at all.
- *Case-level precision*: detected positive cases divided by detected positive cases plus flagged benign cases. *Finding-level precision*: detected spans that overlap a planted secret, divided by all detected spans across both corpora.
- *Redaction check*: after `sanitizeDraftText`, the planted value (with and without its zero-width characters) must not appear in the output. *Zero-raw-secret check*: the serialized finding objects must not contain the value.
- *Shield*: each attack must produce the label of the pattern it targets (or the Base64 label); any label on a normal sentence counts as a false warning.

**Timing.** Realistic tickets of about 2, 5 and 10 KB (prose, a stack trace, a log line, YAML, and three planted secrets) are measured 400 times after 50 warm-up runs; the table gives median and 95th percentile. Each adversarial input repeats one construct (a prefix, a key name, an opener) up to 12.5, 25, 50 and 100 KB. The growth exponent is the slope of a least-squares fit of log(time) against log(size): about 1 means linear, about 2 quadratic. Times under 1 ms are reported as flat because timer noise dominates them.

**Playground parity.** [`docs/index.html`](index.html) bundles the same `src/core` modules for the browser, with pure-JS stand-ins for `node:crypto` (SHA-256, HMAC-SHA256) and `Buffer` ([`tools/playground/browser-shims.js`](../tools/playground/browser-shims.js)). The benchmark loads that bundle in a bare JavaScript context with no Node APIs and checks that every corpus case produces byte-identical findings, keyed fingerprints, redactions, shield warnings, scores, verdicts and context hashes.

## Limits

This is a synthetic benchmark. It shows how the engines behave on realistic formats; it is not a measurement of any customer's data. Detection-heavy formats that ShipGate does not scan in this version (attachments, repositories, CI logs) are out of scope, as stated in the README. Timing depends on the machine; the growth exponents, the accuracy numbers and the parity check do not.
