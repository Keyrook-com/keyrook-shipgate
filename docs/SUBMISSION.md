# Codegeist 2026 submission guide

Everything needed to submit Keyrook ShipGate to Devpost (`codegeist2026`). Requirements below were read from the official rules at
https://codegeist2026.devpost.com/rules on 2026-12-04.

**Deadline: Tuesday, December 22, 2026, 12:00 pm Pacific Time** (Wednesday, December 23, 03:00 in GMT+7).
Judging runs from January 5 to February 3, 2027. Winners are announced around February 15, 2027.

## 1. What the rules require

| Requirement (from the rules) | ShipGate status |
|---|---|
| A Forge app that integrates with at least one Atlassian product or capability | Done: Jira, Confluence, Rovo, Teamwork Graph, Atlassian MCP |
| Pick one category | **Apps for Software Teams** |
| Installable in a judge's environment **via an installation link** | Production 3.10.0 live and verified via the public Judge Installation Link with zero new scopes (10 scopes unchanged since 3.0.0) and Runs on Atlassian eligibility. Link is in the README |
| Works as shown in the video and text | Verified live on `one-atlas-hmrg.atlassian.net` (Jira + Confluence + Teamwork Graph + Workflow Validator + Dashboard Gadget + JQL + Rovo + Confluence Macro + Dynamic Byline) |
| Demo video, under 5 minutes, **public on YouTube**, no third-party trademarks or copyrighted music without permission | To do |
| Text description of features and functionality | Draft in section 4 |
| Explain how the project meets the main technology requirement | Draft in section 4 |
| Detailed setup instructions for every configuration step | README "Try it as a judge" and "Connect a coding agent over MCP" |
| Select the bonus prizes and provide a write-up for each | Drafts in section 5 |
| All materials in English | README, this guide and the drafts are in English |
| Original work, newly created in the submission period | Repository started 2026-12-04 |

A public code repository is **not** required by the rules. ShipGate's is public anyway: https://github.com/Keyrook-com/keyrook-shipgate (MIT). One submission can win at most **one Grand Prize and one Bonus Prize**.

## 2. Stage-two judging criteria, equally weighted

| Criterion | Where ShipGate earns it |
|---|---|
| Technological implementation: genuine, non-trivial, not a single hard-coded path | 48 detectors (including HTTP Basic/Bearer, `curl -u`, Sentry, Resend, Telegram) with provider-specific remediation and non-regex safe literal allowlist, in-memory pre-paste sanitizer + inline Sanitize & comment (Jira UI, Confluence byline, MCP/Rovo/Automation), bulk Mark all rotated + audited false-positive dismiss + bidirectional alert-label sync, deterministic scoring with enterprise policy (four-eyes + strict medium mode), always-visible `jira:issueContext`, JQL-indexed `jira:entityProperty`, `jira:dashboardGadget`, native cross-product `jira:workflowValidator` transition enforcement, native Jira Automation `automation:actionProvider` with UI Kit 2 config form and typed `fetchedShipgateReadiness` Smart Values, dual-mode Confluence native `macro` (work item or project hygiene) + `dynamicProperties` byline, HMAC-signed gates with drift detection and step-by-step live verification, Markdown + JSON + CSV compliance exports, 100-event filterable hash-chained audit, 252 tests across 20 suites, live triggers on any work item or page |
| Design: complete, coherent product | Same verdict and language across the Jira issue panel, always-visible right-sidebar issue context, project page, Jira dashboard gadget, JQL search, Jira workflow transitions, Jira Automation, Confluence dynamic byline + live Release Readiness macro, Rovo agent, and 9 MCP tools. The project page is a full release command center: posture bar chart + severity pie chart, Quick JQL filters, 1-click demo work item banner, approval queue with deny, Pre-paste sanitizer, filterable 100-event Audit trail + compliance export, enterprise Policy tab, and an in-app MCP & agents setup tab |
| Potential impact: real problem for a real audience | Secrets in Jira and Confluence become AI-readable context, and AI agents can now merge and deploy. ShipGate prevents leaks before paste, blocks unsafe Jira transitions natively, and puts a human-approved gate in the agent deploy path. |
| Innovation | A release gate bound to live organisational context, enforced natively in Jira workflows and verified by coding agents over MCP or CI pipelines via signed `sg1` receipts, plus an open-source skill that makes any coding agent ask before it ships. Anyone can watch a signed gate fail closed in Jira: paste a secret after approval and **Check** (or a workflow transition) fails with `DRIFT_DETECTED` |
| Presentation | Video script in section 6 shows the full loop in under 5 minutes |

## 3. Checklist (in order)

Steps marked **🔒 approval** are irreversible or public. They need an explicit go-ahead from the project owner before anyone runs them.

1. **🔒 approval: Register on Devpost.** The hackathon page still shows **Join hackathon** for this account, so registration seems to be missing. Join on the website, or through the Devpost MCP `register_for_hackathon` tool once approved.
2. **Production readiness (local): done on 2026-12-04.** Node 22.23.5 and CLI 16 are installed under `~/.local/node-v22.23.5` (see PLATFORM_NOTES), `app.rovo` is restored, lint is clean, and the app is deployed to development. The original sub-steps are kept for reference:
   1. `brew upgrade node@22`, so the version is at least 22.23.4, then `npm install -g @forge/cli@latest` (CLI 16). The upgrade needs disk space, so check free space first.
   2. Restore the commented `app.rovo` block in `manifest.yml`. The CLI 14.2 currently installed rejects it. `app.rovo` becomes mandatory for `rovo:mcp` and `rovo:skill` apps on **January 5, 2027**, the first day of judging.
   3. Run `forge lint` and `npm run check`.
3. **🔒 approval: Deploy to production and turn on sharing.**
   1. `forge deploy -e production`. **Done on 2026-12-04**: first 2.0.0, then **3.0.0** with personal data reporting (`report:personal-data`, `--approve MAJOR_VERSION_RULE`). Lint is clean, 156 tests pass, and `forge eligibility` says 3.0.0 qualifies for Runs on Atlassian. **Development 3.3.0 (2026-12-05)** adds gate denial, live gate checks, the per-project policy, the MCP & agents tab and remediation guidance, with no new scopes (a minor version, still eligible for Runs on Atlassian; 184 tests). With the owner's approval, production was redeployed the same day as **3.1.0** (minor, eligible for Runs on Atlassian). There was no production installation yet, so nobody had to approve an upgrade. Add any further scopes **before** sharing the link: a scope added after judges install makes every site approve an upgrade.
   2. **Done on 2026-12-05.** In the developer console, under the app's **Distribution**, select **Edit** and choose **Sharing with anyone** (judges use their own sites). Copy the **installation link**.
      The form shows the app owner and asks for: Company/Department, Customer support contact (an email or URL), Privacy policy, Terms of service, and the required **"Does your app store personal data?"**. The console's rule for that question: select "Yes" if you store personal data associated with user references, such as an accountId, or cache data for longer than 24 hours. ShipGate keeps approver, revoker and audit-actor account IDs in Forge storage with no time limit, so the honest answer is **Yes**. It reports them through Atlassian's personal data reporting API and erases closed accounts (see PRIVACY.md). The owner makes this declaration.
      The install page shows these details to whoever installs the app. Values to enter:
      - Distribution status: **Sharing with anyone**
      - Company/Department: `Keyrook (BRICK IT ALL LLC)`
      - Customer support contact: `hello@keyrook.com`
      - Privacy policy: `https://github.com/Keyrook-com/keyrook-shipgate/blob/main/PRIVACY.md`
      - Terms of service: `https://github.com/Keyrook-com/keyrook-shipgate/blob/main/TERMS.md`
      - Does your app store personal data?: **Yes**
      - Atlassian apps for the link: Jira (required), with Confluence as the optional connected app
   3. Put the link in the README ("Try it as a judge") and in the Devpost form.
4. **Test the installation link on a clean site**, not the development site. Follow the README judge steps 1–12 exactly. Check that the Confluence byline works after adding Confluence. Check whether MCP tool names carry a suffix in production, and update the README if they do. Run the video's agent flow once over MCP: request → approve in Jira → `consume-release-gate` returns `allowed: true`. So far only evaluation and verification have been tested over MCP.
5. **Teamwork Graph:** check whether graph queries succeed on the clean site. If they do, the "Why this score" tab shows `twg` as the source. Record the result in `PLATFORM_NOTES.md` and in the TWG write-up.
6. **Record the video** (section 6). Upload it to YouTube as **Public**. Use no copyrighted music.
7. **Marketplace bonus: skipped** (decided 2026-12-05, option (b) in section 7). Production stays shareable by installation link.
8. **Public GitHub repository: done on 2026-12-04.** https://github.com/Keyrook-com/keyrook-shipgate, MIT license since 2026-12-05.
9. **🔒 approval: Create and submit the Devpost project** with the texts in sections 4 and 5, the video link, the installation link and screenshots.
10. After submitting, delete the demo work items on the development site.

## 4. Devpost text fields (drafts)

### Project name

Keyrook ShipGate

### Elevator pitch (at most 200 characters)

> A secret firewall and release gate for Jira, Confluence, Rovo and AI coding agents: masked leak detection, a Ship Confidence score, and human-approved gates that agents verify over MCP.

### About the project

**Inspiration**

Teams paste credentials into Jira and Confluence to "unblock the pipeline". That used to be a hygiene problem. Now Rovo and coding agents read the same context, so the leaked token becomes something an AI can find and use. At the same time, agents can open, merge and deploy code without a person in the loop. We wanted the question "is this safe to ship?" to be answered from the work's real context, and we wanted a human to stay in charge of the answer.

**What it does**

ShipGate scans Jira work items, comments and Confluence pages as they change, using 48 detectors (including HTTP `Authorization: Basic` / `Bearer` and `curl -u`), and includes an in-memory **Pre-paste sanitizer** (in the Jira project page, inline **Sanitize & comment** on Jira work items, the Confluence byline, Jira Automation, and as the `sanitize-before-post` MCP/Rovo tool) so humans and coding agents can scrub logs before posting them. It stores only masked previews and keyed fingerprints. It turns each work item's context into a deterministic Ship Confidence score from 0 to 100 with a visible reason for every point lost: leaked secrets, unresolved blockers, missing or stale runbooks, docs without owners, no assignee, and no sign-off. Every evaluation syncs a zero-secret JQL-indexed issue property (`shipgate-readiness`) so release managers can filter across projects (`shipgateVerdict = "BLOCKED_SECRETS"`, `shipgateScore < 70`, `shipgateOpenSecrets > 0`), track live project hygiene via the **ShipGate: Secret & Release Hygiene** Jira Dashboard Gadget, and embed live release readiness cards directly inside Confluence runbooks and release notes via the native **ShipGate: Release Readiness** Confluence macro.

A project admin approves a time-boxed release gate for one scope: staging deploy, production release, or merge of an agent-written PR. The gate is HMAC-signed and bound to the context the lead saw. It stops working on its own if a new secret or blocker appears, and the lead can revoke it with a reason. Admins can deny a request an agent filed, attach two native **Jira workflow validators** (`ShipGate: Block Exposed Secrets` and `ShipGate: Require Ship Ready & Approved Gate`) so Jira itself blocks unsafe transitions fail-closed, and export copy-ready **Markdown + JSON release attestations** (from Jira UI or the `export-release-attestation` MCP/Rovo tool) for pull requests, Confluence release notes, and SOC2 / ISO 27001 change records. Anyone can **Check** a gate or paste a receipt in Jira, or validate receipts in CI with our zero-dependency `tools/inspect-receipt.mjs` CLI and GitHub Actions / Bitbucket Pipelines templates. The Rovo agent **ShipGate Guardian** and any MCP client (tested with Claude Code) get all 9 tools to evaluate work items, scrub draft logs, export attestations, request gates, and verify or use a gate right before shipping. They can never approve one. Every decision goes into a hash-chained audit trail.

Each project can tune its policy: the minimum score for "Ship ready", whether a runbook is required, whether ShipGate posts a redacted auto-comment alert with rotation steps on new high/critical leaks, and the default lifetime and uses of requested gates. Every finding comes with the provider-specific way to rotate it, for people in the UI and for agents as `howToFix`.

**How we built it**

- 100% Forge (`Runs on Atlassian`, zero external egress). Seven UI Kit 2 (`render: native`) surfaces: Jira issue panel (with inline **Sanitize & comment**, **Dismiss**, and signal provenance), always-visible Jira right-sidebar `jira:issueContext`, Jira project page (with live release posture `BarChart`, severity `PieChart`, Quick JQL filters, and 100-event filterable Audit trail), Jira dashboard gadget (`jira:dashboardGadget`), Jira Automation action config form (`automation:actionProvider`), dynamic Confluence page byline (`confluence:contentBylineItem` + `dynamicProperties` + **Sanitize draft**), and dual-mode Confluence native **ShipGate: Release Readiness** `macro` (`config: true`, supporting either a Jira work item key or a Jira project key).
- Native `jira:entityProperty` indexing (`shipgateVerdict`, `shipgateScore`, `shipgateOpenSecrets`, `shipgateActiveGates`) for zero-secret JQL search across projects.
- Two native `jira:workflowValidator` modules enforcing cross-product secret hygiene (Jira + linked Confluence pages) and approved release gates directly on Jira transitions, plus `automation:actionProvider` exposing 4 `ShipGate:` actions with UI Kit 2 configuration and Smart Value outputs inside Jira Automation rules.
- Jira and Confluence triggers for automatic scanning (plus automatic removal of `shipgate-secret-alert` once resolved), plus a scheduled `report:personal-data` erasure trigger covering rotated, dismissed, gate, and audit actors.
- A `rovo:agent`, a `rovo:skill`, and nine `action`s, exposed to external agents through `rovo:mcp`.
- Forge KVS for state, and Forge secret storage for a per-installation master key. Fingerprint and signing keys are derived from it.
- Teamwork Graph curated queries (`confluencePageOwners`, `confluencePageCreator` fallback, and `jiraWorkItemLinkedExternalPullRequests`), verified live on Production (`Teamwork Graph: connected`), with graceful degradation to Jira and Confluence REST.
- The core engines (48-rule scanner with safe literal allowlist, sanitizer, scoring, enterprise policy with four-eyes and strict-medium toggles, gates, attestations + CSV audit export, audit, personal data erasure) are pure TypeScript with 252 tests across 20 suites. The same `skills/shipgate-preflight` folder is both the Forge skill and an open-source skill for Claude Code, Cursor, VS Code/Copilot, and Kiro, complemented by copy-paste MCP client configs (`examples/mcp/`), `tools/inspect-receipt.mjs`, and CI workflow templates.

**Challenges we ran into**

- Testing over MCP showed that the Jira and Confluence installations had **separate storage**. A gate approved in Jira was invisible to external agents. We made the app multi-product (`app.compatibility`, Jira required), so one installation serves both. Now a gate revoked in Jira verifies as `REVOKED` over MCP.
- Making the score resilient to where it runs. Teamwork Graph availability varies by site, and fresh or restricted sites may not permit graph queries yet. ShipGate uses the graph when it answers and degrades gracefully to Jira and Confluence REST when it does not. The UI labels the source of every signal, so the verdict is always explainable.
- We had to keep secrets out of every path, including audit details and logs, while still telling users exactly where a leak is.

**Accomplishments that we're proud of**

- A complete loop that works live: leak → blocked → rotate → request → human approval → agent verifies → revoke → verified audit chain.
- Agents can ask for permission to ship but structurally cannot grant it, and admins can turn a request down in one click.
- Gate verification is visible: the panel shows each check in the order it runs, so a judge can watch a gate fail closed the moment a secret is pasted.
- No raw secret is ever stored, and the app makes no external calls.

**What we learned**

- Forge storage is scoped per installation, and multi-product apps need `app.compatibility` to share it.
- `rovo:mcp` tools are switched on per installation by an admin. Tool names carry the environment.
- A deterministic score with a visible reason for every point is easier to trust than an opaque AI verdict.

**What's next**

- Direct Bitbucket Pipelines and GitHub Actions Forge app integrations for live one-click `consume-release-gate` checks without passing receipts.
- Custom regex/entropy detector rules and per-severity penalty weights in the project policy.
- Scanning Jira and Confluence binary attachments.
- Writing ShipGate's verdicts into the Teamwork Graph so other agents can query release readiness directly.

### How it meets the main technology requirement

ShipGate is a Forge app (`manifest.yml`, runtime `nodejs24.x`, eligible for *Runs on Atlassian*). It uses these modules:

- `jira:issuePanel`, `jira:issueContext`, `jira:projectPage`, `jira:dashboardGadget`, `confluence:contentBylineItem` (with `dynamicProperties`), and `macro` (all UI Kit 2 `render: native`).
- `jira:entityProperty` (zero-secret JQL indexing for `shipgateVerdict`, `shipgateScore`, `shipgateOpenSecrets`, `shipgateActiveGates`).
- `jira:workflowValidator` (two transition validators enforcing cross-product secret hygiene and Ship Ready + approved gates) and `automation:actionProvider` (4 Jira Automation actions with Smart Value outputs).
- `trigger` on Jira issue and Confluence page events, plus `scheduledTrigger` for Atlassian personal data reporting.
- `rovo:agent`, `rovo:skill` and nine `action`s.
- `rovo:mcp`.

It reads Jira and Confluence through Forge's product APIs and queries the Teamwork Graph through `requestTeamworkGraph`. All of it runs on Atlassian's infrastructure.

### Built with

`atlassian-forge`, `forge-ui-kit`, `rovo`, `atlassian-mcp`, `teamwork-graph`, `jira`, `confluence`, `typescript`, `react`, `vitest`

### Testing instructions for judges

Link the README section "Try it as a judge" and paste its twelve steps. Add the installation link at the top.

### Links ("Try it out")

- Installation link (from step 3.2)
- Source code (MIT): https://github.com/Keyrook-com/keyrook-shipgate
- Open-source agent skill: https://github.com/Keyrook-com/keyrook-shipgate/tree/main/skills/shipgate-preflight

## 5. Bonus prize write-ups

**Focus (decided 2026-12-05): Best app with Atlassian MCP**, alongside the main category **Apps for Software Teams**. The Marketplace bonus is not entered (section 7). One submission can win only one bonus prize; the Rovo and Teamwork Graph write-ups below are optional extra selections.

**Best app with Atlassian MCP.** ShipGate exposes all nine of its tools through `rovo:mcp` (including `sanitize-before-post` so coding agents scrub build logs before posting to Jira/Confluence and `export-release-attestation` so agents embed signed release evidence in PR descriptions). The public repository ships an open-source `SKILL.md` (MIT, https://github.com/Keyrook-com/keyrook-shipgate/tree/main/skills/shipgate-preflight) plus copy-paste client configs in `examples/mcp/` for Claude Code, Cursor, VS Code / GitHub Copilot, and Kiro that turn those tools into a release preflight for third-party agents. Before a deploy or merge, the agent evaluates the work item, stops on leaked secrets or blockers, requests a gate when sign-off is missing, and uses the gate only at the last moment, proceeding only when `allowed` is true. We tested this end to end from Claude Code: OAuth consent, tool discovery, evaluation, and verification of a gate approved in the Jira panel. Inside Jira, the project page's **MCP & agents** tab gives copy-ready setup for Claude Code, Cursor and Kiro and lists all nine tools with what each may do; approval is deliberately not a tool. Agent requests follow the project's policy defaults, admins can deny them with a reason, and every leaked credential comes back with a provider-specific `howToFix` the agent can relay.

**Best Agents (Rovo).** ShipGate Guardian is a `rovo:agent` with conversation starters, a `rovo:skill` (`shipgate-preflight`) and nine reusable `action`s that other agents can invoke as tools. Its prompt requires it to call the evaluation before answering any "safe to ship?" question and forbids it from approving gates. Identity always comes from the Forge context, never from LLM-filled inputs.

**Best apps with Teamwork Graph integration.** ShipGate consumes the Teamwork Graph through curated queries (`confluencePageOwners`, `jiraWorkItemLinkedExternalPullRequests`) to find doc owners and linked pull requests. These feed the "Documentation without owner" factor and the release context. The integration degrades gracefully: on fresh or restricted sites where the graph is not available yet, ShipGate uses Jira and Confluence REST and labels the source, so the score never depends on a single data path.
_Internal: select this bonus only if checklist step 5 shows graph queries succeeding on the clean site._

## 6. Video script (target 4:25)

| Time | Scene | Say |
|---|---|---|
| 0:00–0:20 | Jira work item with a pasted deploy key | "Teams paste credentials into Jira to unblock a pipeline. Rovo and coding agents now read that context, and agents can merge and deploy. ShipGate puts a human-approved gate in that path." |
| 0:20–0:55 | Project page (Posture `BarChart` + Severity `PieChart` + Quick JQL filters) → **Create demo work item** → open it → ShipGate panel | Point out **5/100, Blocked: leaked secrets**, masked values only, provider-specific rotation steps, and the `shipgate-secret-alert` label. Show **Pre-paste sanitizer** scrubbing a synthetic log in memory. |
| 0:55–1:25 | **Why this score** tab → **Mark rotated** ×3 → **Workflow validator** blocks premature transition | Show factor breakdown, mark rotated ×3 → **75/100, Needs sign-off**. Try moving status to *Done*: Jira's native ShipGate workflow validator blocks the transition until a gate is approved. |
| 1:25–2:05 | Claude Code / MCP terminal with `shipgate-preflight` skill over Atlassian MCP | Show all 9 MCP tools (`sanitize-before-post`, `export-release-attestation`, gate flow). The agent evaluates, calls `request-release-gate`, and stops: "approval is intentionally not an MCP tool, so a project admin must approve it." |
| 2:05–2:35 | Back in Jira: Project page Pending queue → Approve gate in work item → Workflow transition succeeds | Receipt modal (`sg1.…`) shown once, **85/100, Ship ready**: now the Jira workflow transition succeeds, and **Export attestation** generates copy-ready Markdown + JSON. |
| 2:35–3:05 | CI receipt check (`tools/inspect-receipt.mjs`) + **Jira JQL search** (`shipgateOpenSecrets > 0`) + **Jira Dashboard Gadget** | Briefly verify the receipt in CI, show JQL filtering by `shipgateVerdict` / `shipgateOpenSecrets`, and show the live **ShipGate: Secret & Release Hygiene** gadget pinned on a Jira Dashboard. |
| 3:05–3:40 | Live **Context Drift** check in Jira | Paste a synthetic token (`SMOKE_TEST_TOKEN=Rk7mQ2vX9pL4tW8z`) in a comment → click **Check** on the gate → 6-step verification modal fails closed with **`DRIFT_DETECTED`**. "Signature is still valid, but the context changed after approval." |
| 3:40–4:05 | Rovo → **ShipGate Guardian** → Revoke kill-switch → Project **Audit trail** | Ask Rovo *"Is this work item safe to ship right now?"*, hit **Revoke** with a reason, show **Audit chain verified** across every event. |
| 4:05–4:25 | Confluence byline scan → Closing title | "Keyrook ShipGate: context-aware secret firewall and release gate for Jira, Confluence, Rovo and AI coding agents, built 100% on Forge." |

Recording notes:

- Use a clean site with the production install, so the "DEV" badge does not appear.
- Never show a real token on screen. The demo work item's values are synthetic.
- Keep it under 5 minutes; judges may stop watching after 5.

## 7. Marketplace bonus: skipped (option b, decided 2026-12-05)

- The rules accept "published to the Marketplace or submitted for listing", proven with the listing link or the review ticket link.
- ShipGate is now multi-product (Jira required, Confluence optional), because that is what makes Jira, Rovo and MCP share one storage. The Forge docs say multi-product apps "can only be listed on Marketplace as paid apps; free listings are not supported."
- The Distribution page also warns: "once your app has a license in the app manifest, or has been submitted for listing on Marketplace, it can't be shared via installation link." A Marketplace submission would therefore need a **separate copy** of the app for the judges' installation link.
- Options:
  - **(a)** Submit a paid listing. This needs a Marketplace partner profile, pricing and the review process.
  - **(b)** Skip this bonus and put the effort into MCP and Agents.
  - **(c)** Publish a Jira-only variant. Confluence features would move to REST calls from Jira, if that is supported; this is unverified and would need a new design.
- **Decision: (b).** Skip this bonus, keep the production installation link for judges, and focus on Apps for Software Teams and Best app with Atlassian MCP. One submission can win only one bonus prize.

## 8. Decisions for the project owner

1. **License: MIT** for the whole repository (decided 2026-12-05). `LICENSE`, `package.json` and `SKILL.md` agree.
2. **Public repository: done** (2026-12-04).
3. **Marketplace: skipped** (section 7).
4. **Teamwork Graph bonus claim:** open, depends on checklist step 5.
5. **Governing law: Montana** (TERMS.md section 11, decided 2026-12-05).
