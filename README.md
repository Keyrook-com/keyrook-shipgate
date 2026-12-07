# Keyrook ShipGate

**Context-aware secret firewall and release confidence gate for Jira, Confluence, Rovo, and AI coding agents.**

ShipGate is an Atlassian Forge app. It keeps credentials out of the context that people and AI agents read, scores every Jira work item for release readiness, and makes shipping depend on a time-boxed release gate that a human lead approved. Pipelines and coding agents verify the gate in Rovo or over Atlassian MCP right before they deploy or merge.

Built for **Codegeist 2026**, category **Apps for Software Teams**.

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

1. It finds secrets in work items, comments and pages as soon as they are written, and shows only masked previews.
2. It turns the work item's context into a **Ship Confidence** score with a verdict and a visible reason for every point lost.
3. It lets a lead approve a **signed, time-boxed release gate**. Agents can ask for one but can never approve one. The gate breaks by itself if a new secret or blocker appears after approval.
4. It records every decision in a **tamper-evident audit trail**.

## What ShipGate does

### Secret firewall

- 32 detectors: AWS, GitHub (classic, fine-grained, OAuth, App), GitLab, OpenAI, Anthropic, Stripe, Slack, Discord, Cloudflare, Atlassian, Bitbucket, Google, npm, PyPI, SendGrid, Twilio, Hugging Face, Azure Storage, DigitalOcean, Shopify and Linear tokens, private keys, JWTs, database connection strings with passwords, and secret-looking values assigned to credential variables.
- Scans automatically when a work item is created, updated or commented on, and when a Confluence page is created or updated. A work item with an open high-severity finding gets the label `shipgate-secret-alert`.
- Stores **keyed fingerprints and masked previews only** (`ghp_****2O4o`). A raw secret is never stored, logged or returned, not even to admins.
- Removing a value from the text does not un-leak it. A finding closes only when someone marks it **rotated**, and that action is audited.
- Every finding comes with the provider-specific way to rotate it, for example AWS IAM → Users → Security credentials (`aws iam delete-access-key`) or GitHub → Settings → Developer settings → Personal access tokens. People see it in the panel and the Confluence byline; agents get it as `howToFix`.
- **Pre-paste sanitizer:** paste logs, stack traces, or `.env` blocks into the project page's **Pre-paste sanitizer** tab before posting to Jira or Confluence. ShipGate replaces every detected credential with `[REDACTED:<RULE>]` in memory only (nothing is stored or written to Jira) and guarantees the output will not re-trigger secret alerts.
- **Optional auto-comment alert:** project admins can turn on **Auto-comment alert on new leaks** in the **Policy** tab (off by default) so ShipGate posts one masked Jira warning comment with provider-specific rotation steps whenever a new high or critical secret appears, without ever echoing the raw credential.

### Ship Confidence

A deterministic 0–100 score with a factor breakdown and one of four verdicts: `SHIP_READY`, `NEEDS_SIGNOFF`, `BLOCKED_SECRETS`, `BLOCKED_DEPENDENCY`.

| Factor | Points |
|---|---|
| Open leaked secrets (critical −40, high −25, medium −10) | up to −70 |
| Unresolved blocking work items (−20 each) | up to −40 |
| No linked runbook or ADR | −15 |
| Stale linked docs (older than 90 days, −5 each) | up to −10 |
| Linked docs without an owner (−5 each) | up to −10 |
| No accountable assignee | −10 |
| No human sign-off (no active gate) | −10 |

The verdict follows fixed rules, in order: any open critical or high secret gives `BLOCKED_SECRETS`; an unresolved blocker gives `BLOCKED_DEPENDENCY`; no active gate, or a score below the project's minimum (70 by default), gives `NEEDS_SIGNOFF`; otherwise `SHIP_READY`.

**Per-project policy.** In the project page's **Policy** tab, project admins choose the minimum Ship Confidence (60, 70, 80 or 90), whether a linked runbook is required, whether ShipGate auto-comments a redacted alert on new leaks, and the default lifetime and uses of requested gates. The weights stay the same everywhere, so verdicts remain comparable across projects. An untouched project uses the defaults above, and every change is recorded in the audit trail.

Linked docs come from Jira remote links and issue links. ShipGate enriches them through the **Teamwork Graph**: Confluence page owners (`confluencePageOwners`) and pull requests linked to the work item (`jiraWorkItemLinkedExternalPullRequests`). When the graph is not available, for example on a fresh or restricted site, ShipGate degrades gracefully to Jira and Confluence REST data and labels the source next to the score. The score never depends on a single data path.

### Human-approved release gates

- A gate covers one work item, one scope (`staging-deploy`, `prod-release` or `agent-pr-merge`), a lifetime of 5–1440 minutes and 1–10 uses.
- Only a **project admin** can approve a gate, in the ShipGate panel. Rovo agents and MCP clients can **request** one, and the request grants nothing until a human approves it. Admins can also **deny** a request with a reason; it is removed and can never be approved.
- The project page lists every request waiting for approval across the project, with a banner when any are open.
- Approval signs the gate's claims with HMAC-SHA256. The claims include a hash of the risk context the lead saw. Verification fails closed on a bad signature, revocation, expiry, exhausted uses, or **context drift** (a new secret or blocker after approval).
- Pipelines that are not connected to Atlassian can use the signed receipt (`sg1.…`) shown once at approval, and validate it in CI with the zero-dependency [`tools/inspect-receipt.mjs`](tools/inspect-receipt.mjs) CLI (ready-to-adapt workflows live in [`examples/github-actions-shipgate.yml`](examples/github-actions-shipgate.yml) and [`examples/bitbucket-pipelines.yml`](examples/bitbucket-pipelines.yml)).
- **Native Jira workflow enforcement (`jira:workflowValidator`):** admins can attach **ShipGate: Block Exposed Secrets** or **ShipGate: Require Ship Ready & Approved Gate** directly to any Jira workflow transition (such as *Ready for Release* or *Done*). Jira itself blocks the transition fail-closed whenever a secret is unrotated, a blocker is open, approval is missing, or context drifted after approval.
- **Live verification in Jira:** click **Check** on any gate, or paste a receipt, and ShipGate verifies it against the live work item without using it. The result lists each step in the order it runs (signature, revocation, binding, expiry, uses, risk context), so you can watch a gate fail closed with `DRIFT_DETECTED` the moment a secret is pasted after approval, or an edited receipt fail with `INVALID_SIGNATURE`.
- **Kill switch:** the approver or a project admin can revoke a gate with a reason, and every later check fails immediately.

### Tamper-evident audit trail and release attestations

Every detection, rotation, gate request, approval, denial, verification, use, rejection, revocation and policy change is chained by SHA-256 hash to the event before it. The project page re-verifies the chain and shows "Audit chain verified", or flags the break.

Both the Jira issue panel (**Export attestation**) and the project **Audit trail** tab (**Export compliance report**) generate copy-ready **Markdown** (for PR descriptions and Confluence release notes) and **JSON** (for CI and SOC2 / ISO 27001 change records) containing masked findings, active gate metadata, context hash, and the verified audit chain head hash.

## Where it shows up

| Surface | Forge module | What you get |
|---|---|---|
| Jira work item | `jira:issuePanel` | Score and verdict, **Export attestation** (Markdown + JSON), masked findings with **Mark rotated** and how to rotate each one, release gates (request, approve, deny, check, verify a receipt, revoke), and "Why this score". |
| Jira project | `jira:projectPage` | Hygiene score, release posture bar chart, open secrets by severity donut chart, riskiest work items, recent findings, the queue of requests waiting for approval, gates, **Pre-paste sanitizer**, **Audit trail** with **Export compliance report**, **Policy** (including auto-comment toggle), **MCP & agents** setup, **Create demo work item** and **Scan recent work items**. |
| Jira workflow transitions | `jira:workflowValidator` | Two native transition validators (**ShipGate: Block Exposed Secrets** and **ShipGate: Require Ship Ready & Approved Gate**) that enforce policy directly inside Jira workflows, fail-closed. |
| Confluence page | `confluence:contentBylineItem` | One-click scan of the page in a byline popup, with **Mark rotated** and how to rotate each finding. |
| Rovo | `rovo:agent` **ShipGate Guardian** + `rovo:skill` **shipgate-preflight** + 7 `action`s | "Is this work item safe to ship right now?" The agent always calls the evaluation; it never guesses and never approves. |
| Any MCP client | `rovo:mcp` | The same 7 tools for Claude Code, Cursor, Kiro and other agents. |
| Your coding agent & CI | [`skills/shipgate-preflight/SKILL.md`](skills/shipgate-preflight/SKILL.md) + [`tools/inspect-receipt.mjs`](tools/inspect-receipt.mjs) | An open-source MIT agent skill for release preflight plus a zero-dependency CI receipt verifier and GitHub Actions / Bitbucket Pipelines templates. |

The seven tools are `evaluate-release-readiness`, `scan-issue-and-docs`, `request-release-gate`, `verify-release-gate`, `consume-release-gate`, `revoke-release-gate` and `review-project-release-hygiene`.

## Try it as a judge

> **Installation link:** [Install Keyrook ShipGate](https://developer.atlassian.com/console/install/117ce2f5-4439-43e0-a658-e4bd1fbd51d0?signature=AYABeLZyel%2Bz1ygBb6XUTBV8YEoAAAADAAdhd3Mta21zAEthcm46YXdzOmttczp1cy13ZXN0LTI6NzA5NTg3ODM1MjQzOmtleS83MDVlZDY3MC1mNTdjLTQxYjUtOWY5Yi1lM2YyZGNjMTQ2ZTcAuAECAQB4CxqLTo9l4lqXuFjNim1xJM%2Bp%2F3TVP9xHS2BrU5DRRucBe9wouKVW72ouVI0MC5x0yAAAAH4wfAYJKoZIhvcNAQcGoG8wbQIBADBoBgkqhkiG9w0BBwEwHgYJYIZIAWUDBAEuMBEEDJ882TdJlEmsE6MeTgIBEIA7IKUJxWrPgDfO6U5A%2FwTm3b84%2FEm2DDGXRhMkGvups5JU%2FKjyF1G3iNxn70bj7SPYsvP6JvtdBG4qd7MAB2F3cy1rbXMAS2Fybjphd3M6a21zOmV1LXdlc3QtMTo3MDk1ODc4MzUyNDM6a2V5LzQ2MzBjZTZiLTAwYzMtNGRlMi04NzdiLTYyN2UyMDYwZTVjYwC4AQICAHi9bVMAkme4qVQX1fQHo6ePw3H40A7cGfz7yrmSfBWMXgGD1grqZLjT7%2FijZA4QFoyWAAAAfjB8BgkqhkiG9w0BBwagbzBtAgEAMGgGCSqGSIb3DQEHATAeBglghkgBZQMEAS4wEQQMwb%2F8uG%2Fm4b3PEyILAgEQgDve3T7bkbDjFccFhiuqjmhDCE0E%2BM%2FUd%2FEaU5kQ7dkzeP7EpRgGChugyAWsDWdELuA%2F4I9V7JQ7D6T9YQAHYXdzLWttcwBLYXJuOmF3czprbXM6dXMtZWFzdC0xOjcwOTU4NzgzNTI0MzprZXkvNmMxMjBiYTAtNGNkNS00OTg1LWI4MmUtNDBhMDQ5NTJjYzU3ALgBAgIAeDYASx0XCjkny4iLV6vz%2BKtEGSGT6kdt0QRpkn6D%2FlVEAY99boTziUBkhujL8Ee7eRAAAAB%2BMHwGCSqGSIb3DQEHBqBvMG0CAQAwaAYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBLjARBAyOCoy6fpqxAtx672ECARCAO0n1FELKeBg4F7nqJnA2pwJVcQ%2FCLYeL1UFDJcT6SJhrtD86%2F4P5BS6TSE7r6%2B3QgFOAOGp4PMwjUaNvAgAAAAAMAAAQAAAAAAAAAAAAAAAAAB6oxfql28gRs3AXjv7TVpD%2F%2F%2F%2F%2FAAAAAQAAAAAAAAAAAAAAAQAAADI%2BFjmSWS7FkzTRkkgDYD0Huj%2FGqtUnl1jVjCWo6hAke6eZG1PeKkWIkPcJvjJAyCrvG00XdNxg3I1rQ%2FFf2HmKksM%3D&product=jira&product=confluence) (production, shared with anyone; Jira required, Confluence optional)

ShipGate needs Jira and works with Confluence. It is one installation that covers both (`app.compatibility`: Jira required, Confluence optional).

1. Open the installation link and install ShipGate on your site. Jira is required. Adding Confluence is optional, and it enables the page byline.
2. In any Jira software project, open the **ShipGate** tab in the project's navigation. Allow access when Forge asks; this happens once per user.
3. Click **Create demo work item**. ShipGate creates a work item that contains **synthetic** credentials, random values that were never issued by any provider, and scans it right away.
4. Open the new work item, then **View app actions → ShipGate**. You should see **5/100, Blocked: leaked secrets**, three masked findings, and the label `shipgate-secret-alert`.
5. Click **Mark rotated** on each finding. The score goes to **75/100, Needs sign-off**.
6. Open **Release gates**, keep *Staging deploy*, and click **Approve gate**. The receipt modal appears once and the score goes to **85/100, Ship ready**.
7. Click **Check** on the gate. All six verification steps pass, and the gate keeps all its uses.
8. Ask Rovo: open **Ask Rovo**, switch the agent to **ShipGate Guardian**, and ask *"Is this work item safe to ship right now?"*
9. Add a comment with the made-up value `SMOKE_TEST_TOKEN=Rk7mQ2vX9pL4tW8z`, then click **Check** on the gate again. It now fails closed with **DRIFT_DETECTED**: the signature is still genuine, but a new secret appeared after approval.
10. Click **Export attestation** in the issue panel to copy a Markdown or JSON release attestation, then click **Revoke** on the gate with a reason. Open the project's **ShipGate → Audit trail** tab to verify the hash chain and try **Export compliance report**, or open **Pre-paste sanitizer** and click **Load synthetic sample → Sanitize text**.
11. Optional: in **Project settings → Workflows**, add **ShipGate: Require Ship Ready & Approved Gate** or **ShipGate: Block Exposed Secrets** as a validator on a transition to watch Jira block unsafe transitions natively.
12. In Confluence, open any page and click **ShipGate** in the byline to scan it. When you are done, delete the demo work item.

## Connect a coding agent over MCP

1. **Site admin, once:** in Atlassian Administration, open your site's **Connected apps → keyrook-shipgate → Details → Tools**, and click **Enable tools**. If the app is listed under both Jira and Confluence, enable it on each. External MCP access is off by default.
2. **Claude Code** (tested):

   ```bash
   claude mcp add --transport http shipgate https://mcp.atlassian.com/forge/117ce2f5-4439-43e0-a658-e4bd1fbd51d0
   ```

   Run `/mcp` in Claude Code, choose `shipgate`, then **Authenticate**. Pick your site on the consent screen and accept.
   Any remote Streamable HTTP MCP client (Cursor, Kiro, and others) connects with the same URL and Atlassian OAuth 2.1 (verified end to end with Claude Code).
3. **Install the skill:** copy [`skills/shipgate-preflight/`](skills/shipgate-preflight) into your agent's skills folder, for example `~/.claude/skills/`. The agent then runs the preflight before deploys and merges.

Tool names can carry an environment suffix, for example `evaluate-release-readiness_development` in a development install. The skill refers to tools by their base names.

The project page's **MCP & agents** tab shows the same setup with copy-ready commands, and the seven tools with what each one is allowed to do. Approval is deliberately not among them.

## How it works

```mermaid
flowchart LR
  subgraph Atlassian["Atlassian Cloud site"]
    J[Jira work items<br/>and comments] -- avi events --> T[Triggers]
    C[Confluence pages] -- avi events --> T
    UI[Issue panel · Project page<br/>· Confluence byline] -- resolver --> S
    R[Rovo agent<br/>ShipGate Guardian] -- actions --> S
    M[Atlassian MCP endpoint] -- rovo:mcp tools --> S
    T --> S[ShipGate service]
    S -- REST asUser --> J
    S -- REST asUser --> C
    S -- curated queries asUser --> G[(Teamwork Graph)]
    S --> K[(Forge KVS<br/>findings · gates · audit)]
    S --> X[(Forge secret store<br/>master key)]
  end
  A[Claude Code / Cursor / Kiro<br/>+ shipgate-preflight skill] -- OAuth 2.1 --> M
```

| Path | Responsibility |
|---|---|
| `src/core/` | Pure, fully tested engines: secret scanner and 32 detectors with remediation, pre-paste sanitizer, Ship Confidence, project policy, gate engine (HMAC claims, receipts, verdicts, check steps), release attestation builder, audit hash chain, personal data erasure, text extraction (ADF and storage format). |
| `src/services/` | Forge adapters: Jira, Confluence and Teamwork Graph calls, KVS storage, and the use cases that combine them. |
| `src/actions/`, `src/resolvers/`, `src/triggers/`, `src/validators/` | Entry points for Rovo and MCP actions, UI Kit resolvers, product events, and Jira workflow validators. |
| `src/frontend/` | UI Kit (`render: native`) surfaces. |
| `skills/shipgate-preflight/` | The Forge `rovo:skill` and the open-source agent skill. One folder serves both. |
| `tools/`, `examples/` | Zero-dependency `sg1` receipt inspector CLI and GitHub Actions / Bitbucket Pipelines workflow templates. |

## Security model

- **No raw secrets at rest or in transit out of the scanner.** Findings hold a keyed fingerprint (HMAC with a derived key), the rule, the location and a masked preview. Audit details pass through the same redactor before they are hashed.
- **Per-installation keys.** A random master key is created in Forge secret storage on first use. Separate keys for fingerprints and gate signing are derived from it. Nothing is hard-coded.
- **Identity comes from Forge, not from the model.** Every action reads `accountId` from the invocation context and ignores identity fields in the LLM-filled inputs. Jira and Confluence calls run `asUser`, so users only see what they could already see.
- **Humans approve, agents request.** No action can approve a gate. Approval requires the project admin permission (`ADMINISTER_PROJECTS` or `ADMINISTER`), checked live.
- **Fail closed.** A gate that cannot be verified for any reason does not allow shipping.
- **Personal data reporting.** The only personal data stored is Atlassian account IDs. A daily scheduled trigger reports them to Atlassian's personal data reporting API once per 7-day cycle (scope `report:personal-data`). It erases closed accounts everywhere: audit events keep their hash links, and any live gate approved by the closed account is revoked. See [PRIVACY.md](PRIVACY.md).
- **No egress and no paid LLM calls.** ShipGate calls only Atlassian APIs, uses Rovo for its agent, and qualifies for the *Runs on Atlassian* program.

## Develop and test

Requirements: Node 22.23.4 or newer (Forge CLI 16 needs it), Forge CLI 16, and an Atlassian developer site.

```bash
npm ci
npm run check
```

`npm run check` runs the typecheck and the tests (200 tests across 15 test suites).

```bash
forge lint
forge deploy -e development
forge install -s <your-site>.atlassian.net -p Jira -e development
forge install -s <your-site>.atlassian.net -p Confluence -e development
```

[`docs/PLATFORM_NOTES.md`](docs/PLATFORM_NOTES.md) records every platform fact this app depends on: manifest limits enforced by `forge lint`, UI Kit details, the multi-product migration, MCP setup, and the live end-to-end results.

## Scope and compatibility

- **Teamwork Graph, with graceful degradation.** Where the site's graph answers, page owners and linked pull requests come from the Teamwork Graph. On fresh or restricted sites, where graph queries may not be permitted yet, ShipGate switches to Jira and Confluence REST data and shows the source next to the score. Scores, gates and the audit trail work the same either way.
- **MCP clients.** Tested end to end with Claude Code. See [Connect a coding agent over MCP](#connect-a-coding-agent-over-mcp).
- **What is scanned.** Work item summaries, descriptions and comments, and the Confluence pages linked to a work item or opened in the byline. Attachments, code repositories and CI logs are outside this version's scope.

## License

[MIT](LICENSE) © 2026 Keyrook (BRICK IT ALL LLC). The license covers the whole repository, including the agent skill in [`skills/shipgate-preflight/`](skills/shipgate-preflight).

Using the hosted app is subject to the [terms of service](TERMS.md) and the [privacy policy](PRIVACY.md).
