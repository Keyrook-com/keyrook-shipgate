# Keyrook ShipGate

**Zero-secret firewall, native Jira workflow gate, and MCP release control for Jira, Confluence, Rovo, and AI coding agents.**

[![Runs on Atlassian](https://img.shields.io/badge/Runs%20on%20Atlassian-Eligible-0052CC?style=flat-square)](PRIVACY.md)
[![Atlassian Marketplace](https://img.shields.io/badge/Atlassian%20Marketplace-Submitted%20(4.x)-0052CC?style=flat-square)](https://ecosystem.atlassian.net/browse/ECOHELP-195276)
[![MCP & Rovo Tools](https://img.shields.io/badge/Atlassian%20MCP%20%26%20Rovo-10%20Tools-6554C0?style=flat-square)](#connect-a-coding-agent-over-mcp)
[![Tests](https://img.shields.io/badge/Vitest-312%20Passing-00875A?style=flat-square)](#develop-and-test)
[![Benchmark](https://img.shields.io/badge/Benchmark-97.9%25%20recall%20%C2%B7%203.0%25%20FP-00875A?style=flat-square)](docs/BENCHMARK.md)
[![Zero Raw Secrets](https://img.shields.io/badge/Storage-Zero%20Raw%20Secrets-DE350B?style=flat-square)](#security-model)
[![License: MIT](https://img.shields.io/badge/License-MIT-172B4D?style=flat-square)](LICENSE)

ShipGate is a 100% Atlassian Forge app (**Runs on Atlassian**, zero external egress). It stops credentials from entering Jira and Confluence context that humans and AI agents read, computes a deterministic **Ship Confidence** score indexed directly into Jira JQL, enforces release readiness inside native Jira workflow transitions, and makes agent deploys and merges depend on a time-boxed, HMAC-signed release gate that only a human project admin can approve.

Built for **Codegeist 2026**, category **Apps for Software Teams** (Bonus prize: **Best Marketplace published app**: the paid-via-Atlassian 4.x listing `com.keyrook.shipgate` with Forge licensing enabled, Marketplace review ticket [`ECOHELP-195276`](https://ecosystem.atlassian.net/browse/ECOHELP-195276)). It also ships 10 tools over Atlassian MCP (`rovo:mcp`) with an [open-source `shipgate-preflight` agent skill](skills/shipgate-preflight), the ShipGate Guardian Rovo agent and skill, and Teamwork Graph context.

[![Watch the 3:09 demo video](https://img.shields.io/badge/Demo%20video-3%3A09-FF0000?style=for-the-badge&logo=youtube&logoColor=white)](https://youtu.be/_-1OyZO6SCg)
[![Try the 0-login Playground](https://img.shields.io/badge/Playground-0%20login%2C%20runs%20in%20your%20browser-3465CE?style=for-the-badge)](https://keyrook-com.github.io/keyrook-shipgate/)

**[Watch the 3:09 demo video](https://youtu.be/_-1OyZO6SCg)** · **[Try the scanner in your browser](https://keyrook-com.github.io/keyrook-shipgate/)** (no login, no install, no network calls: the page runs ShipGate's real `src/core` engines client-side)

**Measured on the real engines** ([`docs/BENCHMARK.md`](docs/BENCHMARK.md), reproducible with `npm run benchmark`, synthetic data):

- **97.9% recall** (138/141 planted secrets: all 54 detectors in two contexts each, Base64 Kubernetes/Docker payloads, zero-width obfuscation, custom prefixes, PII/PCI) at a **3.0% false-positive rate** (3/101 realistic benign tickets, logs and configs). No detected secret survives redaction, and findings never hold a raw value.
- **Prompt-injection shield:** 33/33 attacks across its 11 named patterns, plus 4/6 Base64-hidden payloads; 3/40 normal Jira sentences get an advisory warning.
- **0.7 ms** median for scan + redaction + shield + score on a 10 KB ticket (Apple M2, Node 22). The secret scanner grows linearly on all 27 adversarial inputs up to 100 KB (worst: 21 ms at 50 KB); one shield pattern grows quadratically on a crafted 50 KB comment (1.9 s), as documented in the benchmark.

![Keyrook ShipGate project command center in Jira](docs/images/project-dashboard.png)

> **Judge it in 3 minutes:** [Install Keyrook ShipGate Eval (Unlicensed Production Build)](https://developer.atlassian.com/console/install/e52c9a1c-6cf8-4e16-acc0-39763fa91a6b?signature=AYABePKJjMveMjF6xn3%2FJ1FgBBkAAAADAAdhd3Mta21zAEthcm46YXdzOmttczp1cy13ZXN0LTI6NzA5NTg3ODM1MjQzOmtleS83MDVlZDY3MC1mNTdjLTQxYjUtOWY5Yi1lM2YyZGNjMTQ2ZTcAuAECAQB4CxqLTo9l4lqXuFjNim1xJM%2Bp%2F3TVP9xHS2BrU5DRRucB3HadLqxYiIMfCGp6%2F%2Fed2QAAAH4wfAYJKoZIhvcNAQcGoG8wbQIBADBoBgkqhkiG9w0BBwEwHgYJYIZIAWUDBAEuMBEEDKKx6FhSqxOnb9%2FvyAIBEIA7TmEcMs1DoK%2BOZHgr7d7FI4TEU7jODZA6Pr7kDhS34fZ381CYOqTXRC99%2FdFfEtDx6uwjv6uJl7rOvMYAB2F3cy1rbXMAS2Fybjphd3M6a21zOmV1LXdlc3QtMTo3MDk1ODc4MzUyNDM6a2V5LzQ2MzBjZTZiLTAwYzMtNGRlMi04NzdiLTYyN2UyMDYwZTVjYwC4AQICAHi9bVMAkme4qVQX1fQHo6ePw3H40A7cGfz7yrmSfBWMXgHXU7HytocmvZHYSAM3iovyAAAAfjB8BgkqhkiG9w0BBwagbzBtAgEAMGgGCSqGSIb3DQEHATAeBglghkgBZQMEAS4wEQQMTy9yY1o%2BKZaDPAfkAgEQgDvXGICy3OVFrwK0rO0HKWz3oUa6N9UUvJXGX%2F3cPRJghRDfU2caMaGTErVizJ1%2F68s%2FnsmLvQMdOUmEOAAHYXdzLWttcwBLYXJuOmF3czprbXM6dXMtZWFzdC0xOjcwOTU4NzgzNTI0MzprZXkvNmMxMjBiYTAtNGNkNS00OTg1LWI4MmUtNDBhMDQ5NTJjYzU3ALgBAgIAeDYASx0XCjkny4iLV6vz%2BKtEGSGT6kdt0QRpkn6D%2FlVEASvhLn2%2Bnl5DuYpevUThhGYAAAB%2BMHwGCSqGSIb3DQEHBqBvMG0CAQAwaAYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBLjARBAylHfSADY8ytSxwzHICARCAO1oaluZmS9l2p1X1o9qli5%2FLdMLJIW3PowOeUreqlOslYK8UkB8hNtH79i73LonJeztVXoF%2BYXihE3HRAgAAAAAMAAAQAAAAAAAAAAAAAAAAAApvIiH1atvAgvTTmk0MiYT%2F%2F%2F%2F%2FAAAAAQAAAAAAAAAAAAAAAQAAADIzwJkBfUBm4JF2wkUKS%2BGYG1jQKg6VG5ezBBlwXhkPRPb7s0C9j%2FTul8GQNvOcWlLfVyvUXi3VEHBkIuBL2DN9XjM%3D&product=jira&product=confluence) (shared with anyone; Jira required, Confluence optional; identical code to Marketplace `4.x` with Forge licensing disabled per Atlassian's sharing policy while [`ECOHELP-195276`](https://ecosystem.atlassian.net/browse/ECOHELP-195276) is under Marketplace review)
>
> 1. Open **ShipGate** in any Jira project -> click **Create demo work item** (3 synthetic, never-issued credentials).
> 2. Open the work item, assign it to yourself -> **View app actions -> ShipGate**: see **5/100, Blocked: leaked secrets**, masked previews, and provider rotation steps. (Left unassigned, it scores 0, 65 and 75 instead of 5, 75 and 85: ShipGate takes 10 points off a work item with no accountable owner. The verdicts are the same.)
> 3. Click **Mark rotated** on each finding -> **75/100, Needs sign-off** -> approve a **Staging deploy** gate -> **85/100, Ship ready** + one-time signed `sg1.` receipt.
> 4. Paste `SMOKE_TEST_TOKEN=Rk7mQ2vX9pL4tW8z` in a comment -> click **Check** on the gate -> watch step 6 fail closed with **`DRIFT_DETECTED`**.
> 5. Try **Pre-paste sanitizer**, **Export attestation**, **Quick JQL filters** (`shipgateVerdict = "BLOCKED_SECRETS"`), **ShipGate Guardian** in Rovo, or pin the **ShipGate: Secret & Release Hygiene** gadget to any Jira Dashboard.

- [The problem](#the-problem)
- [What ShipGate does](#what-shipgate-does)
- [Where it shows up](#where-it-shows-up)
- [Try it as a judge](#try-it-as-a-judge)
- [Connect a coding agent over MCP](#connect-a-coding-agent-over-mcp)
- [How it works](#how-it-works)
- [Security model](#security-model)
- [Develop and test](#develop-and-test)
- [Scope and compatibility](#scope-and-compatibility)
- [License](#license)

## The problem

Teams paste credentials into Jira and Confluence all the time, for example "the pipeline kept failing, here is the deploy key". Once Rovo and coding agents read that same context, a leaked token becomes something an AI can find, quote and act on. Meanwhile, agents can now open, merge and deploy code on their own, and the usual question "is this safe to ship?" is answered from memory, not from the context around the work.

ShipGate puts a gate where that context lives:

1. It prevents leaks before paste and detects secrets in work items, comments and Confluence pages as soon as they are written, storing only masked previews and keyed fingerprints.
2. It turns each work item's live context into a **Ship Confidence** score with a verdict, a visible reason for every point lost, and JQL-indexed entity properties for release managers.
3. It enforces readiness inside **native Jira workflow transitions** and via **signed, time-boxed release gates**. Agents can ask for a gate over Rovo or Atlassian MCP, but can never approve one. The gate fails closed automatically if a new secret or blocker appears after approval.
4. It records every decision in a **tamper-evident SHA-256 audit chain** with one-click Markdown + JSON release attestations.

## What ShipGate does

### Secret firewall and in-place redaction

- **54 built-in credential detectors:** covers cloud, AI, CI, and SaaS tokens (AWS keys and SigV4 URLs, GitHub, GitLab, OpenAI, Anthropic, xAI, Groq, Perplexity, Stripe, Slack, Discord, Cloudflare, Atlassian, Bitbucket, Google/GCP service accounts, npm, PyPI, SendGrid, Twilio, Hugging Face, Azure Storage and SAS URLs, DigitalOcean, Shopify, Linear, Supabase, Vault, Grafana, Postman, Datadog, Vercel, Sentry, Resend, Telegram), base64 Kubernetes `Secret` YAML and Docker `config.json` payloads, URL query secrets, `Authorization: Basic` / `Bearer` headers, `curl -u` credentials, private keys, JWTs, and database URIs.
- **Custom prefixes and opt-in PII/PCI pack (zero ReDoS):** project admins can add up to 10 literal enterprise token prefixes (`acme_sk_`, `corp_live_`, scanned in linear `O(n)` time) and toggle on the **Compliance PII & PCI Pack** (Luhn payment cards, US SSNs, and ISO 13616 Mod-97 IBANs). Invisible zero-width characters (`\u200B`, `\u00AD`, `\uFEFF`) are stripped before matching.
- **Custom fields, 90-day JQL backfill, and alert labels:** scans Jira summaries, descriptions, comments, and `customfield_*` text/ADF fields on create/edit/comment, Confluence pages on create/edit, and up to 50 historical issues per pass via **Historical backfill**. Work items with open high or critical leaks get `shipgate-secret-alert`, removed automatically once resolved.
- **Zero raw secrets and HMAC blast radius:** stores only masked previews (`ghp_****2O4o`) and keyed HMAC-SHA256 fingerprints. Matching fingerprints across sibling Jira issues and Confluence pages surface the permission-filtered **blast radius** with one-click **Rotate all (N)** and provider-specific rotation steps (`howToFix`).
- **1-click `Redact in Jira` and Pre-paste sanitizer:** scrub logs in memory before posting (`Sanitize & comment`, Confluence `Sanitize draft`, `sanitize-before-post`), or click **Redact in Jira** on an exposed issue field or comment to replace the raw token inside Jira ADF with `[REDACTED:<RULE>]` while keeping the finding open (`Removed, not rotated`) until rotated at its issuer.
- **Prompt-injection shield and optional auto-comment:** flags 11 prompt-injection & exfiltration patterns plus Base64 payload inspection across ticket and runbook text with an amber warning in Jira and `trustBoundary` metadata over Rovo/MCP. Project admins can also enable redacted warning comments on new leaks.

![Pre-paste sanitizer scrubbing synthetic credentials in memory](docs/images/prepaste-sanitizer.png)

![1-click Redact in Jira marking a leaked GitHub token Removed, not rotated while keeping Ship Confidence blocked until rotation](docs/images/redact-in-jira.png)

### Ship Confidence, JQL indexing, and Jira Dashboard Gadget

A deterministic 0-100 score with a factor breakdown and one of four verdicts: `SHIP_READY`, `NEEDS_SIGNOFF`, `BLOCKED_SECRETS`, `BLOCKED_DEPENDENCY`.

| Factor | Points |
|---|---|
| Open leaked secrets (critical -40, high -25, medium -10) | up to -70 |
| Unresolved blocking work items (-20 each) | up to -40 |
| No linked runbook or ADR | -15 |
| Stale linked docs (older than 90 days, -5 each) | up to -10 |
| Linked docs without an owner (-5 each) | up to -10 |
| No accountable assignee | -10 |
| No human sign-off (no active gate) | -10 |

The verdict follows fixed rules, in order: any open critical or high secret gives `BLOCKED_SECRETS`; an unresolved blocker gives `BLOCKED_DEPENDENCY`; no active gate, or a score below the project's minimum (70 by default), gives `NEEDS_SIGNOFF`; otherwise `SHIP_READY`.

- **Native Jira JQL search (`jira:entityProperty`):** every scan, rotation, gate approval, consumption, and revocation updates a zero-secret issue property (`shipgate-readiness`) indexed into JQL:
  - `shipgateVerdict = "BLOCKED_SECRETS"`
  - `shipgateScore < 70 AND shipgateActiveGates = 0`
  - `shipgateOpenSecrets > 0`
  - `shipgateVerdict = "SHIP_READY" AND shipgateActiveGates > 0`

![Native Jira JQL filtering by shipgateOpenSecrets](docs/images/jql-search.png)
- **Jira Dashboard Gadget (`jira:dashboardGadget`):** add **ShipGate: Secret & Release Hygiene** to any Jira Dashboard and choose a project to track live hygiene score, open secrets by severity, active/pending gates, top 3 riskiest work items, SHA-256 audit chain integrity, and one-click JQL filters.

![ShipGate: Secret and Release Hygiene Jira Dashboard Gadget](docs/images/dashboard-gadget.png)
- **Per-project enterprise policy & dry-run simulator:** in the project page's **Policy** tab, project admins configure the minimum Ship Confidence (60, 70, 80 or 90), whether a linked runbook is required, whether ShipGate auto-comments a redacted alert on new leaks, default gate lifetime and uses, **Require separate approver (four-eyes)** to prevent self-approval, **Dual-approver quorum (2-of-2) for Production gates**, **Scope-Drift Guard** (invalidate active gates when description or Fix Versions change after approval), **Block shipping on Medium secrets** for strict teams, **Compliance PII & PCI detectors** (Luhn cards, US SSN, ISO Mod-97 IBAN), **Custom enterprise token prefixes**, and a **Safe literal allowlist** (non-regex internal mock hosts or fixture prefixes, zero ReDoS risk). Admins can test unsaved policy changes against real snippets in the in-memory **Policy dry-run simulator** before clicking Save. Every saved change is audited.

![Policy dry-run simulator decoding a Kubernetes Secret YAML while applying the safe literal allowlist](docs/images/policy-simulator.png)

- **Teamwork Graph enrichment & Context provenance:** ShipGate queries Teamwork Graph for Confluence page owners (`confluencePageOwners`, with `confluencePageCreator` fallback), linked external pull requests (`jiraWorkItemLinkedExternalPullRequests`), and assignee workload (`atlassianUserAssignedJiraWorkItems`), surfacing live provenance badges (`Jira REST`, `Confluence`, `TWG Pull requests`, `TWG Owner load`, and the HMAC-bound context digest) in the **Why this score** tab. When the graph is unavailable on a fresh or restricted site, ShipGate degrades transparently to Jira and Confluence REST data.

![Live Teamwork Graph Context provenance card showing Confluence owner resolution and assignee workload](docs/images/twg-issue-context.png)

![Live ShipGate: Release Readiness Confluence macro and dynamic ShipGate: Clean byline](docs/images/confluence-macro.png)

### Human-approved release gates and native workflow enforcement

- **Scoped, time-boxed, use-limited:** a gate covers one work item, one scope (`staging-deploy`, `prod-release` or `agent-pr-merge`), a lifetime of 5-1440 minutes, and 1-10 atomic uses.
- **Agents ask, humans approve:** Rovo agents and external MCP clients can call `request-release-gate`, which creates a pending request that grants nothing until a Jira **project admin** approves it in the ShipGate panel. Approval is intentionally not an MCP or Rovo tool. Admins can also **deny** requests with an audited reason.
- **Release Train Gate (Jira Fix Version) with Signed Immutable Decision Records:** in the project page's **Release trains** tab, via the tri-mode Confluence macro (`PLAT@v2.4.0`), or through `evaluate-release-version` in Rovo, MCP, and Jira Automation, ShipGate rolls up every work item in a Jira Fix Version into one fail-closed Go / No-Go verdict (`GO`, `NEEDS_SIGNOFF`, `NO_GO_DEPENDENCY`, `NO_GO_SECRETS`, `EMPTY`), lets project admins inspect and approve gates inline without leaving the release view, lock numbered HMAC-SHA256 **Release Decision Records** (`#1`, `#2`, `APPROVED_GO` or `CONDITIONAL_GO` with mandatory risk acknowledgement, fail-closed on open secrets), and export a Markdown + JSON release packet mapped to **SOC 2 (`CC6.1`, `CC6.7`, `CC8.1`)** and **ISO 27001 (`A.8.24`, `A.8.32`)** controls.

![Release Train Gate evaluating a Jira Fix Version with inline Inspect and approve modal](docs/images/release-train-gate.png)

- **Native Jira workflow validators (`jira:workflowValidator`):** admins can attach **ShipGate: Block Exposed Secrets** or **ShipGate: Require Ship Ready & Approved Gate** directly to any Jira workflow transition (such as *Ready for Release* or *Done*). Jira itself blocks the transition fail-closed until secrets are rotated and an approved, non-drifted gate is active.

![Native Jira workflow validator blocking transition with leaked secrets](docs/images/workflow-blocked.png)

- **Native Jira Automation (`automation:actionProvider`):** five `ShipGate:` actions with an interactive UI Kit 2 configuration form and typed Smart Values (`{{fetchedShipgateReadiness.verdict}}`, `{{fetchedShipgateReadiness.shipConfidence}}`, `{{fetchedShipgateReadiness.openSecrets}}`, `{{fetchedShipgateRelease.verdict}}`, `{{fetchedShipgateSanitized.sanitizedText}}`) so release teams can branch, notify, or block downstream automation rules natively.

![Native Jira Automation ShipGate action exposing typed fetchedShipgateReadiness Smart Values](docs/images/jira-automation.png)

- **Scope-locked, Scope-Drift & Dual-Approver Quorum gates with explainable Drift Diff:** approval signs the gate's claims with HMAC-SHA256, bound to both the requested scope (`staging-deploy`, `prod-release`, or `agent-pr-merge`) and a hash + zero-secret snapshot of the live risk context. When **Dual-approver quorum** is enabled, `prod-release` gates require two distinct project admins to co-sign before the `sg1.` receipt is minted (binding `coApproverAccountId` inside the signed claims, resetting automatically if context drifts between signatures). When **Scope-Drift Guard** is enabled, editing the Jira description or changing Fix Versions after approval also triggers `DRIFT_DETECTED` with an explicit **What changed since approval** diff. Calling `verify-release-gate` or `consume-release-gate` with `scope` enforces strict scope locking (`SCOPE_MISMATCH`), so a staging gate can never unlock a production release. Click **Check** on any gate, or paste a receipt (`sg1....`), to watch all six verification steps run in order (signature, revocation, binding, expiry, uses, risk context).

![Live 6-step gate verification failing closed with DRIFT_DETECTED](docs/images/drift-detected.png)

- **Offline CI receipt verifier:** pipelines not connected to Atlassian can validate the one-time signed receipt (`sg1....`) with the zero-dependency [`tools/inspect-receipt.mjs`](tools/inspect-receipt.mjs) CLI and ready-to-adapt workflows in [`examples/github-actions-shipgate.yml`](examples/github-actions-shipgate.yml) and [`examples/bitbucket-pipelines.yml`](examples/bitbucket-pipelines.yml).
- **Emergency kill switch:** the approver or a project admin can revoke any gate with a reason, and every later check fails immediately.

### Tamper-evident audit trail and portable release attestations

Every detection, rotation, false-positive dismissal, sanitized comment post, gate request, approval, denial, verification, use, rejection, revocation, and policy change is chained by SHA-256 hash to the event before it. The project page re-verifies up to 100 linked events with category filters (`All`, `Secrets & sanitizer`, `Release gates`, `Policy & privacy`) and surfaces "Audit chain verified", or flags the exact tampered sequence number.

Click **Export attestation** on a work item, **Export compliance report** in the project **Audit trail** tab, or invoke `export-release-attestation` from Rovo or an MCP coding agent to generate copy-ready **Markdown** (for PR descriptions and Confluence release notes), **JSON** (for CI and SOC 2 `CC6.1` / `CC6.7` / `CC8.1` and ISO 27001 `A.8.24` / `A.8.32` change evidence), and **Audit log (CSV)** (RFC-4180 spreadsheet export of the hash-chained audit events) with masked findings, valid gate status, context hash, and the verified SHA-256 audit chain head.

![Tamper-evident SHA-256 audit chain verified in Jira Project Page](docs/images/audit-chain.png)

## Where it shows up

| Surface | Forge module | What you get |
|---|---|---|
| Jira work item (panel) | `jira:issuePanel` | Ship Confidence score and verdict, live **Prompt-Injection Shield** warning banner, **Export attestation** (Markdown + JSON with SOC 2 / ISO 27001 control mappings), masked findings (including Jira custom text fields) with **Mark rotated**, **Mark all rotated**, **Rotate all**, 1-click **Redact in Jira**, **Dismiss** (false positive) and rotation steps, release gates (request, single or 2-of-2 dual-approver quorum, CI handoff command, deny, check with Scope-Drift Diff, verify receipt, revoke), inline **Sanitize & comment**, and "Why this score". |
| Jira work item (sidebar) | `jira:issueContext` | Always-visible right-sidebar glance beneath Details showing live Ship Confidence, verdict, open secrets, active/pending gates, primary blocker, and quick Rescan. |
| Jira project | `jira:projectPage` | Hygiene score, rotation **MTTR & overdue exposure SLA**, release posture `BarChart`, open secrets `PieChart`, **30-day hygiene & secret burn-down `LineChart`**, Quick JQL filters, riskiest work items, recent findings, pending approval queue with **Inspect & approve** (including 2-of-2 quorum progress) and **Deny**, drift indicators on active gates, **Release trains** (Fix Version fail-closed Go / No-Go gate with inline **Inspect & approve / request**, HMAC-signed immutable **Release Decision Records**, JQL link, and exportable release packet), **Pre-paste sanitizer**, filterable 100-event **Audit trail** + **Export compliance report** (Markdown, JSON, CSV), **Policy** with in-memory **dry-run simulator** (four-eyes, dual-approver prod quorum, Scope-Drift Guard, strict medium, opt-in PII/PCI pack, custom prefixes, safe literal allowlist), **MCP & agents** setup, **Create demo work item**, **Historical backfill** (90-day or custom JQL), and **Scan recent work items**. |
| Jira Dashboards | `jira:dashboardGadget` | **ShipGate: Secret & Release Hygiene** gadget with project selector, live hygiene score, open secrets by severity, active/pending gates, top 3 riskiest items, audit chain verification badge, and JQL links. |
| Jira JQL search | `jira:entityProperty` | Zero-secret issue property (`shipgate-readiness`) indexed into JQL: `shipgateVerdict`, `shipgateScore`, `shipgateOpenSecrets`, `shipgateActiveGates`. |
| Jira workflow transitions | `jira:workflowValidator` | Two native transition validators (**ShipGate: Block Exposed Secrets** across Jira + linked Confluence pages, and **ShipGate: Require Ship Ready & Approved Gate**) enforcing policy inside Jira workflows, fail-closed. |
| Jira Automation | `automation:actionProvider` | Five native Jira Automation actions (`ShipGate: Evaluate release readiness`, `ShipGate: Evaluate release version`, `ShipGate: Scan for leaked secrets`, `ShipGate: Sanitize text before posting`, `ShipGate: Export release attestation`) with an interactive UI Kit 2 config form and typed Smart Values (`{{fetchedShipgateReadiness.*}}`, `{{fetchedShipgateRelease.*}}`, `{{fetchedShipgateSanitized.*}}`). |
| Confluence page (byline) | `confluence:contentBylineItem` + `dynamicProperties` | Dynamic page header badge (`ShipGate: N secrets` or `ShipGate: Clean`) plus popup with **Mark rotated**, **Dismiss**, rotation steps, and an inline **Sanitize draft** tab. |
| Confluence page (macro) | `macro` (`render: native`, `config: true`) | Tri-mode **ShipGate: Release Readiness** macro embedded inside Confluence runbooks, release notes, or space homepages: pass a work item key (`PLAT-33510`), a Fix Version release train (`PLAT@v2.4.0`), or a project key (`PLAT`). |
| Rovo | `rovo:agent` **ShipGate Guardian** + `rovo:skill` **shipgate-preflight** + 10 `action`s | "Is this work item or Fix Version release safe to ship right now?" The agent evaluates live context, scrubs drafts, exports attestations, requests gates, and never approves one. |
| Any MCP client | `rovo:mcp` | All 10 tools over Atlassian MCP for Claude Code, Cursor, VS Code/Copilot, Kiro, and other coding agents (ready-to-use configs in [`examples/mcp/`](examples/mcp/)). |
| Coding agents & CI | [`skills/shipgate-preflight/SKILL.md`](skills/shipgate-preflight/SKILL.md) + [`examples/mcp/`](examples/mcp/) + [`tools/inspect-receipt.mjs`](tools/inspect-receipt.mjs) | Open-source MIT agent skill for release preflight, copy-paste MCP client configs, zero-dependency CI receipt inspector, and GitHub Actions / Bitbucket Pipelines templates. |

The ten Rovo and MCP tools are: `evaluate-release-readiness`, `evaluate-release-version`, `scan-issue-and-docs`, `request-release-gate`, `verify-release-gate`, `consume-release-gate`, `revoke-release-gate`, `review-project-release-hygiene`, `sanitize-before-post`, and `export-release-attestation`.

![MCP setup tab alongside live Rovo ShipGate Guardian agent](docs/images/rovo-mcp.png)

## Try it as a judge

> **Installation link (Unlicensed Codegeist Eval Build):** [Install Keyrook ShipGate Eval](https://developer.atlassian.com/console/install/e52c9a1c-6cf8-4e16-acc0-39763fa91a6b?signature=AYABePKJjMveMjF6xn3%2FJ1FgBBkAAAADAAdhd3Mta21zAEthcm46YXdzOmttczp1cy13ZXN0LTI6NzA5NTg3ODM1MjQzOmtleS83MDVlZDY3MC1mNTdjLTQxYjUtOWY5Yi1lM2YyZGNjMTQ2ZTcAuAECAQB4CxqLTo9l4lqXuFjNim1xJM%2Bp%2F3TVP9xHS2BrU5DRRucB3HadLqxYiIMfCGp6%2F%2Fed2QAAAH4wfAYJKoZIhvcNAQcGoG8wbQIBADBoBgkqhkiG9w0BBwEwHgYJYIZIAWUDBAEuMBEEDKKx6FhSqxOnb9%2FvyAIBEIA7TmEcMs1DoK%2BOZHgr7d7FI4TEU7jODZA6Pr7kDhS34fZ381CYOqTXRC99%2FdFfEtDx6uwjv6uJl7rOvMYAB2F3cy1rbXMAS2Fybjphd3M6a21zOmV1LXdlc3QtMTo3MDk1ODc4MzUyNDM6a2V5LzQ2MzBjZTZiLTAwYzMtNGRlMi04NzdiLTYyN2UyMDYwZTVjYwC4AQICAHi9bVMAkme4qVQX1fQHo6ePw3H40A7cGfz7yrmSfBWMXgHXU7HytocmvZHYSAM3iovyAAAAfjB8BgkqhkiG9w0BBwagbzBtAgEAMGgGCSqGSIb3DQEHATAeBglghkgBZQMEAS4wEQQMTy9yY1o%2BKZaDPAfkAgEQgDvXGICy3OVFrwK0rO0HKWz3oUa6N9UUvJXGX%2F3cPRJghRDfU2caMaGTErVizJ1%2F68s%2FnsmLvQMdOUmEOAAHYXdzLWttcwBLYXJuOmF3czprbXM6dXMtZWFzdC0xOjcwOTU4NzgzNTI0MzprZXkvNmMxMjBiYTAtNGNkNS00OTg1LWI4MmUtNDBhMDQ5NTJjYzU3ALgBAgIAeDYASx0XCjkny4iLV6vz%2BKtEGSGT6kdt0QRpkn6D%2FlVEASvhLn2%2Bnl5DuYpevUThhGYAAAB%2BMHwGCSqGSIb3DQEHBqBvMG0CAQAwaAYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBLjARBAylHfSADY8ytSxwzHICARCAO1oaluZmS9l2p1X1o9qli5%2FLdMLJIW3PowOeUreqlOslYK8UkB8hNtH79i73LonJeztVXoF%2BYXihE3HRAgAAAAAMAAAQAAAAAAAAAAAAAAAAAApvIiH1atvAgvTTmk0MiYT%2F%2F%2F%2F%2FAAAAAQAAAAAAAAAAAAAAAQAAADIzwJkBfUBm4JF2wkUKS%2BGYG1jQKg6VG5ezBBlwXhkPRPb7s0C9j%2FTul8GQNvOcWlLfVyvUXi3VEHBkIuBL2DN9XjM%3D&product=jira&product=confluence) (production, shared with anyone; Jira required, Confluence optional)
>
> **Atlassian Marketplace Listing (`4.x`, Paid via Atlassian, Free up to 10 users):** [`com.keyrook.shipgate`](https://marketplace.atlassian.com/apps/1801021924) (App ID `ari:cloud:ecosystem::app/117ce2f5-4439-43e0-a658-e4bd1fbd51d0`, Marketplace Review Ticket [`ECOHELP-195276`](https://ecosystem.atlassian.net/browse/ECOHELP-195276)). Because Atlassian disables direct install links once a Forge app is submitted to Marketplace, the unlicensed Eval clone above (`ari:cloud:ecosystem::app/e52c9a1c-6cf8-4e16-acc0-39763fa91a6b`) runs the exact same production codebase without licensing enforcement so judges can install and evaluate immediately.

ShipGate needs Jira and works with Confluence. It is one installation that covers both (`app.compatibility`: Jira required, Confluence optional).

1. Open the installation link and install ShipGate on your site. Jira is required. Adding Confluence is optional, and it enables the page byline.
2. In any Jira software project, open the **ShipGate** tab in the project's navigation. Allow access when Forge asks; this happens once per user.
3. Click **Create demo work item**. ShipGate creates a work item that contains **synthetic** credentials (random values never issued by any provider) and scans it right away.
4. Open the new work item and assign it to yourself, then **View app actions -> ShipGate**. You should see **5/100, Blocked: leaked secrets**, three masked findings, and the label `shipgate-secret-alert`. The demo item can be created unassigned (for example in a new team-managed project). Unassigned, ShipGate takes 10 points off for a work item with no accountable owner, so steps 4 to 6 read **0**, **65** and **75** instead of 5, 75 and 85, with the same verdicts. Assigning it later and clicking **Rescan** adds the 10 points back.
5. Click **Mark rotated** on each finding. The score goes to **75/100, Needs sign-off**.
6. Open **Release gates**, keep *Staging deploy*, and click **Approve gate**. The receipt modal appears once and the score goes to **85/100, Ship ready**.
7. Click **Check** on the gate. All six verification steps pass, and the gate keeps all its uses.
8. Ask Rovo: open **Ask Rovo**, switch the agent to **ShipGate Guardian**, and ask *"Is this work item safe to ship right now?"* or *"Export a release attestation for this work item"*.
9. Add a comment with the made-up value `SMOKE_TEST_TOKEN=Rk7mQ2vX9pL4tW8z`, then click **Check** on the gate again. It now fails closed with **DRIFT_DETECTED**: the signature is still genuine, but a new secret appeared after approval.
10. Click **Export attestation** in the issue panel to copy a Markdown or JSON release attestation, then click **Revoke** on the gate with a reason. Open the project's **ShipGate -> Audit trail** tab to verify the hash chain and try **Export compliance report**, or open **Pre-paste sanitizer** and click **Load synthetic sample -> Sanitize text**.
11. Try **Quick JQL filters** in the **Overview** tab (such as `shipgateVerdict = "BLOCKED_SECRETS"` or `shipgateOpenSecrets > 0`), pin **ShipGate: Secret & Release Hygiene** onto a Jira Dashboard, or attach **ShipGate: Require Ship Ready & Approved Gate** to a workflow transition in **Project settings -> Workflows**.
12. In Confluence, open any page to see the dynamic **ShipGate** byline (`Clean` or secret count) and try **Sanitize draft**, or type `/shipgate` to insert the tri-mode **ShipGate: Release Readiness** macro bound to a Jira work item (`PLAT-33510`), a Fix Version release train (`PLAT@v2.4.0`), or an entire Jira project (`PLAT`). When you are done, delete the demo work item.

## Connect a coding agent over MCP

1. **Site admin, once:** in Atlassian Administration, open your site's **Connected apps -> keyrook-shipgate -> Details -> Tools**, and click **Enable tools**. If the app is listed under both Jira and Confluence, enable it on each. External MCP access is off by default.
2. **Claude Code** (tested):

   ```bash
   # Marketplace production app (117ce2f5-...):
   claude mcp add --transport http shipgate https://mcp.atlassian.com/forge/117ce2f5-4439-43e0-a658-e4bd1fbd51d0

   # Unlicensed Codegeist Eval clone (e52c9a1c-...):
   claude mcp add --transport http shipgate-eval https://mcp.atlassian.com/forge/e52c9a1c-6cf8-4e16-acc0-39763fa91a6b
   ```

   (You can also copy the exact URL for your installed app directly from the in-app **MCP & agents** tab in Jira.)

   Run `/mcp` in Claude Code, choose `shipgate`, then **Authenticate**. Pick your site on the consent screen and accept.
   Any remote Streamable HTTP MCP client connects with the same URL and Atlassian OAuth 2.1 (verified end to end with Claude Code). Ready-to-copy client configs for Claude Code, Cursor, VS Code / GitHub Copilot, and Kiro live in [`examples/mcp/`](examples/mcp/).
3. **Install the skill:** copy [`skills/shipgate-preflight/`](skills/shipgate-preflight) into your agent's skills folder, for example `~/.claude/skills/`. The agent then runs preflight checks, scrubs logs via `sanitize-before-post`, exports PR attestations via `export-release-attestation`, and consumes a lead-approved gate right before deploying or merging.

Tool names can carry an environment suffix, for example `evaluate-release-readiness_development` in a development install. The skill refers to tools by their base names.

The project page's **MCP & agents** tab shows the same setup with copy-ready commands and all ten tools with what each one is allowed to do. Approval is deliberately not among them.

## How it works

![Keyrook ShipGate zero-egress Forge architecture](docs/images/architecture.png)

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the cryptographic key-derivation model, `asUser()` permission matrix, prompt-injection trust boundary, and GDPR erasure design.

| Path | Responsibility |
|---|---|
| `src/core/` | Pure, fully tested engines: secret scanner and 54 detectors (including base64 K8s/Docker payload inspection) with remediation & literal allowlist, pre-paste sanitizer, Ship Confidence, Release Train (Fix Version) aggregator, rotation MTTR/SLA summary, project policy, gate engine (HMAC claims, receipts, verdicts, check steps), release attestation & CSV audit builder, audit hash chain, personal data erasure, text extraction (ADF and storage format). |
| `src/services/` | Forge adapters: Jira (including JQL entity properties and project search), Confluence, Teamwork Graph calls, KVS storage, and the orchestration use cases that combine them. |
| `src/actions/`, `src/resolvers/`, `src/triggers/`, `src/validators/` | Entry points for the 10 Rovo/MCP tools, 5 Jira Automation actions, UI Kit resolvers, product events, dynamic Confluence byline properties, and Jira workflow validators. |
| `src/frontend/` | UI Kit 2 (`render: native`) surfaces: Jira issue panel, Jira right-sidebar issue context (with live cross-module sync), Jira project page, Jira dashboard gadget, Jira Automation action config form, Confluence page byline, and tri-mode Confluence Release Readiness macro. |
| `skills/shipgate-preflight/` | The Forge `rovo:skill` and the open-source agent skill. One folder serves both. |
| `tools/`, `examples/` | Zero-dependency `sg1` receipt inspector CLI, the reproducible scanner benchmark and the Playground builder, ready-to-copy MCP client configs (`examples/mcp/`), and GitHub Actions / Bitbucket Pipelines workflow templates. |
| `docs/index.html` | The 0-login Playground (GitHub Pages): `src/core` bundled for the browser with pure-JS SHA-256/HMAC and `Buffer` stand-ins, verified identical to Node by `npm run benchmark`. |

## Security model

- **No raw secrets at rest or in transit out of the scanner.** Findings hold a keyed fingerprint (HMAC with a derived key), the rule, the location, and a masked preview. Audit details pass through the same redactor before they are hashed. JQL entity properties store only verdict, numeric score, counts, and timestamp.
- **Per-installation keys.** A random master key is created in Forge secret storage on first use. Separate keys for fingerprints and gate signing are derived from it. Nothing is hard-coded.
- **Identity, permissions & prompt-injection defense:** Every action reads `accountId` from the invocation context and ignores identity fields in LLM-filled inputs. Jira, Confluence, project-overview, and blast-radius reads all enforce live `asUser` permissions (`BROWSE_PROJECTS`, issue read, page read, and verified remote-link ownership). Rovo and MCP responses include `trustBoundary` metadata and flag indirect prompt-injection patterns embedded in untrusted Jira/Confluence text.
- **Humans approve, agents request.** No action can approve a gate. Approval requires the project admin permission (`ADMINISTER_PROJECTS` or `ADMINISTER`), checked live.
- **Fail closed.** A gate or workflow validator that cannot verify context for any reason blocks shipping.
- **Personal data reporting.** The only personal data stored is Atlassian account IDs. A daily scheduled trigger reports them to Atlassian's personal data reporting API once per 7-day cycle (scope `report:personal-data`). It erases closed accounts everywhere: audit events keep their hash links, and any live gate approved by the closed account is revoked. See [PRIVACY.md](PRIVACY.md).
- **No egress and no paid LLM calls.** ShipGate calls only Atlassian APIs, uses Rovo for its agent, and qualifies for the *Runs on Atlassian* program.

## Develop and test

Requirements: Node 22.23.4 or newer (Forge CLI 16 needs it), Forge CLI 16, and an Atlassian developer site.

```bash
npm ci
npm run check
```

`npm run check` runs the typecheck and the tests (312 tests across 27 test suites).

```bash
npm run benchmark          # recall, false positives, shield, latency and ReDoS growth (docs/BENCHMARK.md)
npm run playground:build   # rebuild docs/index.html from src/core (npm run playground:check verifies it is current)
```

```bash
forge lint
forge deploy -e development
forge install -s <your-site>.atlassian.net -p Jira -e development
forge install -s <your-site>.atlassian.net -p Confluence -e development
```

[`docs/PLATFORM_NOTES.md`](docs/PLATFORM_NOTES.md) records every platform fact this app depends on: manifest limits enforced by `forge lint`, UI Kit details, the multi-product migration, MCP setup, and the live end-to-end results.

## Scope and compatibility

- **Teamwork Graph, with graceful degradation.** Where the site's graph answers, Confluence page owners, linked external pull requests, and assignee workload come from the Teamwork Graph and appear in the Context provenance card. On fresh or restricted sites, where graph queries may not be permitted yet, ShipGate switches to Jira and Confluence REST data and shows the source next to the score. Scores, gates and the audit trail work the same either way.
- **MCP clients.** Tested end to end with Claude Code. See [Connect a coding agent over MCP](#connect-a-coding-agent-over-mcp).
- **What is scanned.** Work item summaries, descriptions, comments, and `customfield_*` text/ADF fields, plus the Confluence pages linked to a work item or opened in the byline. Attachments, code repositories and CI logs are outside this version's scope.

## License

[MIT](LICENSE) © 2026 Keyrook (BRICK IT ALL LLC). The license covers the whole repository, including the agent skill in [`skills/shipgate-preflight/`](skills/shipgate-preflight).

Using the hosted app is subject to the [terms of service](TERMS.md) and the [privacy policy](PRIVACY.md).
