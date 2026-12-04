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
| Installable in a judge's environment **via an installation link** | To do: production deploy, then turn on sharing (step 3 below) |
| Works as shown in the video and text | Verified on the development site (see `docs/PLATFORM_NOTES.md`, "Phase 4 live results") |
| Demo video, under 5 minutes, **public on YouTube**, no third-party trademarks or copyrighted music without permission | To do |
| Text description of features and functionality | Draft in section 4 |
| Explain how the project meets the main technology requirement | Draft in section 4 |
| Detailed setup instructions for every configuration step | README "Try it as a judge" and "Connect a coding agent over MCP" |
| Select the bonus prizes and provide a write-up for each | Drafts in section 5 |
| All materials in English | README, this guide and the drafts are in English |
| Original work, newly created in the submission period | Repository started 2026-12-04 |

A public code repository is **not** required by the rules. One submission can win at most **one Grand Prize and one Bonus Prize**.

## 2. Stage-two judging criteria, equally weighted

| Criterion | Where ShipGate earns it |
|---|---|
| Technological implementation: genuine, non-trivial, not a single hard-coded path | 32 detectors, deterministic scoring, HMAC-signed gates with drift detection, hash-chained audit, 142 tests, live triggers on any work item or page |
| Design: complete, coherent product | Same verdict and language across the issue panel, project page, Confluence byline, Rovo agent and MCP tools |
| Potential impact: real problem for a real audience | Secrets in Jira and Confluence become AI-readable context, and AI agents can now merge and deploy. ShipGate puts a human-approved gate in that path. |
| Innovation | A release gate that is bound to the organisational context and verified by agents over MCP, plus an open-source skill that makes any coding agent ask before it ships |
| Presentation | Video script in section 6 shows the full loop in under 5 minutes |

## 3. Checklist (in order)

Steps marked **🔒 approval** are irreversible or public. They need an explicit go-ahead from the project owner before anyone runs them.

1. **🔒 approval: Register on Devpost.** The hackathon page still shows **Join hackathon** for this account, so registration seems to be missing. Join on the website, or through the Devpost MCP `register_for_hackathon` tool once approved.
2. **Production readiness (local): done on 2026-12-04.** Node 22.23.5 and CLI 16 are installed under `~/.local/node-v22.23.5` (see PLATFORM_NOTES), `app.rovo` is restored, lint is clean, and version 2.4.0 is deployed to development. The original sub-steps are kept for reference:
   1. `brew upgrade node@22`, so the version is at least 22.23.4, then `npm install -g @forge/cli@latest` (CLI 16). The upgrade needs disk space, so check free space first.
   2. Restore the commented `app.rovo` block in `manifest.yml`. The CLI 14.2 currently installed rejects it. `app.rovo` becomes mandatory for `rovo:mcp` and `rovo:skill` apps on **January 5, 2027**, the first day of judging.
   3. Run `forge lint` and `npm run check`.
3. **🔒 approval: Deploy to production and turn on sharing.**
   1. `forge deploy -e production`. **Done on 2026-12-04**: first 2.0.0, then **3.0.0** with personal data reporting (`report:personal-data`, `--approve MAJOR_VERSION_RULE`). Lint is clean, 156 tests pass, and `forge eligibility` says 3.0.0 qualifies for Runs on Atlassian. There is no production installation yet, so nobody had to approve an upgrade. Add any further scopes **before** sharing the link: a scope added after judges install makes every site approve an upgrade.
   2. In the developer console, under the app's **Distribution**, select **Edit** and choose **Sharing with anyone** (judges use their own sites). Copy the **installation link**.
      The form shows the app owner and asks for: Company/Department, Customer support contact (an email or URL), Privacy policy, Terms of service, and the required **"Does your app store personal data?"**. The console's rule for that question: select "Yes" if you store personal data associated with user references, such as an accountId, or cache data for longer than 24 hours. ShipGate keeps approver, revoker and audit-actor account IDs in Forge storage with no time limit, so the honest answer is **Yes**. It reports them through Atlassian's personal data reporting API and erases closed accounts (see PRIVACY.md). The owner makes this declaration.
      The install page shows these details to whoever installs the app.
   3. Put the link in the README ("Try it as a judge") and in the Devpost form.
4. **Test the installation link on a clean site**, not the development site. Follow the README judge steps 1–10 exactly. Check that the Confluence byline works after adding Confluence. Check whether MCP tool names carry a suffix in production, and update the README if they do. Run the video's agent flow once over MCP: request → approve in Jira → `consume-release-gate` returns `allowed: true`. So far only evaluation and verification have been tested over MCP.
5. **Teamwork Graph:** check whether graph queries succeed on the clean site. If they do, the "Why this score" tab shows `twg` as the source. Record the result in `PLATFORM_NOTES.md` and in the TWG write-up.
6. **Record the video** (section 6). Upload it to YouTube as **Public**. Use no copyrighted music.
7. **🔒 approval: Marketplace bonus (optional).** Read section 7 first: multi-product apps can only be listed as paid apps.
8. **🔒 approval: Public GitHub repository (optional).** Not required. If you publish one, pick a license first (section 8).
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

ShipGate scans Jira work items, comments and Confluence pages as they change, using 32 detectors. It stores only masked previews and keyed fingerprints. It turns each work item's context into a deterministic Ship Confidence score from 0 to 100 with a visible reason for every point lost: leaked secrets, unresolved blockers, missing or stale runbooks, docs without owners, no assignee, and no sign-off.

A project admin approves a time-boxed release gate for one scope: staging deploy, production release, or merge of an agent-written PR. The gate is HMAC-signed and bound to the context the lead saw. It stops working on its own if a new secret or blocker appears, and the lead can revoke it with a reason. The Rovo agent **ShipGate Guardian** and any MCP client (tested with Claude Code) can evaluate work items, request gates, and verify or use a gate right before shipping. They can never approve one. Every decision goes into a hash-chained audit trail.

**How we built it**

- 100% Forge. UI Kit surfaces: a Jira issue panel, a Jira project page and a Confluence byline item.
- Jira and Confluence triggers for automatic scanning.
- A `rovo:agent`, a `rovo:skill` and seven `action`s, exposed to external agents through `rovo:mcp`.
- Forge KVS for state, and Forge secret storage for a per-installation master key. Fingerprint and signing keys are derived from it.
- Teamwork Graph curated queries for page owners and linked pull requests, with a REST fallback.
- The core engines (scanner, scoring, gates, audit) are pure TypeScript with 142 tests. The same `skills/shipgate-preflight` folder is both the Forge skill and an open-source skill for Claude Code, Cursor and Kiro.

**Challenges we ran into**

- Testing over MCP showed that the Jira and Confluence installations had **separate storage**. A gate approved in Jira was invisible to external agents. We made the app multi-product (`app.compatibility`, Jira required), so one installation serves both. Now a gate revoked in Jira verifies as `REVOKED` over MCP.
- Teamwork Graph denied every query on our Forge demo site, even with all graph scopes granted. We built the fallback so the score never depends on the graph being available, and the UI says which source each signal came from.
- We had to keep secrets out of every path, including audit details and logs, while still telling users exactly where a leak is.

**Accomplishments that we're proud of**

- A complete loop that works live: leak → blocked → rotate → request → human approval → agent verifies → revoke → verified audit chain.
- Agents can ask for permission to ship but structurally cannot grant it.
- No raw secret is ever stored, and the app makes no external calls.

**What we learned**

- Forge storage is scoped per installation, and multi-product apps need `app.compatibility` to share it.
- `rovo:mcp` tools are switched on per installation by an admin. Tool names carry the environment.
- A deterministic score with a visible reason for every point is easier to trust than an opaque AI verdict.

**What's next**

- Gates for Bitbucket and GitHub pipelines that call `consume-release-gate` from CI.
- Per-project policy (thresholds and penalties) in the project page.
- Scanning attachments.
- Writing ShipGate's verdicts into the Teamwork Graph so other agents can use them.

### How it meets the main technology requirement

ShipGate is a Forge app (`manifest.yml`, runtime `nodejs24.x`). It uses these modules:

- `jira:issuePanel`, `jira:projectPage` and `confluence:contentBylineItem` (UI Kit).
- `trigger` on Jira issue and Confluence page events.
- `rovo:agent`, `rovo:skill` and seven `action`s.
- `rovo:mcp`.

It reads Jira and Confluence through Forge's product APIs and queries the Teamwork Graph through `requestTeamworkGraph`. All of it runs on Atlassian's infrastructure.

### Built with

`atlassian-forge`, `forge-ui-kit`, `rovo`, `atlassian-mcp`, `teamwork-graph`, `jira`, `confluence`, `typescript`, `react`, `vitest`

### Testing instructions for judges

Link the README section "Try it as a judge" and paste its ten steps. Add the installation link at the top.

## 5. Bonus prize write-ups

Enter every bonus that fits; at most one can be won. In order of strength:

**Best app with Atlassian MCP.** ShipGate exposes all seven of its tools through `rovo:mcp`. The repository ships an open-source `SKILL.md` (MIT) that turns those tools into a release preflight for third-party agents. Before a deploy or merge, the agent evaluates the work item, stops on leaked secrets or blockers, requests a gate when sign-off is missing, and uses the gate only at the last moment, proceeding only when `allowed` is true. We tested this end to end from Claude Code: OAuth consent, tool discovery, evaluation, and verification of a gate approved in the Jira panel.

**Best Agents (Rovo).** ShipGate Guardian is a `rovo:agent` with conversation starters, a `rovo:skill` (`shipgate-preflight`) and seven reusable `action`s that other agents can invoke as tools. Its prompt requires it to call the evaluation before answering any "safe to ship?" question and forbids it from approving gates. Identity always comes from the Forge context, never from LLM-filled inputs.

**Best apps with Teamwork Graph integration.** ShipGate consumes the Teamwork Graph through curated queries (`confluencePageOwners`, `jiraWorkItemLinkedExternalPullRequests`) to find doc owners and linked pull requests. These feed the "Documentation without owner" factor and the release context. _Only claim this if step 5 of the checklist shows that graph queries succeed. On our demo site they were denied, and ShipGate fell back to REST._

**Best Marketplace published app.** Only if step 7 is done. Paste the listing link or the Marketplace review ticket link.

## 6. Video script (target 4:30)

| Time | Scene | Say |
|---|---|---|
| 0:00–0:25 | Jira work item with a pasted deploy key | "Teams paste credentials into Jira to unblock a pipeline. Rovo and coding agents now read that context, and agents can merge and deploy. ShipGate puts a human-approved gate in that path." |
| 0:25–1:05 | Project page → **Create demo work item** → open it → ShipGate panel | Point out 5/100, *Blocked: leaked secrets*, masked values only, the `shipgate-secret-alert` label. "The demo values are synthetic." |
| 1:05–1:30 | **Why this score** tab | Every factor and its points. Teamwork Graph source or fallback. |
| 1:30–1:55 | **Mark rotated** ×3 | 75/100, *Needs sign-off*. "Deleting text doesn't un-leak a secret, so rotation is an explicit, audited step." |
| 1:55–2:40 | Claude Code terminal with the skill | "Deploy PLAT-… to staging." The agent runs the preflight, requests a gate and stops: "a project admin must approve it." |
| 2:40–3:05 | Back in Jira: approve the pending request | Receipt modal shown once, 85/100, *Ship ready*. |
| 3:05–3:30 | Claude Code again | The agent verifies and uses the gate (`allowed: true`), then reports the gate id and the uses left. |
| 3:30–3:55 | Rovo → ShipGate Guardian | "Is this work item safe to ship right now?" It answers from the evaluation. |
| 3:55–4:15 | Revoke with a reason → Audit trail tab | "Kill switch." *Audit chain verified*. |
| 4:15–4:30 | Confluence byline scan, then the closing title | "ShipGate: context-aware secret firewall and release gate for Jira, Confluence, Rovo and AI coding agents." |

Recording notes:

- Use a clean site with the production install, so the "DEV" badge does not appear.
- Never show a real token on screen. The demo work item's values are synthetic.
- Keep it under 5 minutes; judges may stop watching after 5.

## 7. Marketplace bonus: decision needed

- The rules accept "published to the Marketplace or submitted for listing", proven with the listing link or the review ticket link.
- ShipGate is now multi-product (Jira required, Confluence optional), because that is what makes Jira, Rovo and MCP share one storage. The Forge docs say multi-product apps "can only be listed on Marketplace as paid apps; free listings are not supported."
- The Distribution page also warns: "once your app has a license in the app manifest, or has been submitted for listing on Marketplace, it can't be shared via installation link." A Marketplace submission would therefore need a **separate copy** of the app for the judges' installation link.
- Options:
  - **(a)** Submit a paid listing. This needs a Marketplace partner profile, pricing and the review process.
  - **(b)** Skip this bonus and put the effort into MCP and Agents.
  - **(c)** Publish a Jira-only variant. Confluence features would move to REST calls from Jira, if that is supported; this is unverified and would need a new design.
- Recommendation: **(b)** unless there is time left after the video. The other bonuses are stronger and one submission can win only one bonus prize.

## 8. Open decisions for the project owner

1. **License.** `package.json` says `UNLICENSED`, and `SKILL.md` says MIT. If the repository goes public, pick a license for the app code. MIT matches the skill; "all rights reserved" keeps the code private while the skill stays MIT.
2. **Public repository.** Optional. It helps judges read the code and makes the MCP bonus's "open-source skill.md" easy to find. 🔒 needs approval.
3. **Marketplace** (section 7).
4. **Teamwork Graph bonus claim** (checklist step 5).
