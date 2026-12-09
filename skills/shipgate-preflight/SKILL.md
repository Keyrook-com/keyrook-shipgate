---
name: shipgate-preflight
description: Release preflight for Jira work items. Before deploying, releasing, or merging an AI-authored pull request, check the work item with Keyrook ShipGate for leaked secrets, unresolved blockers, missing runbooks and human sign-off, and only proceed when a lead-approved release gate is valid. Use whenever you are about to ship code tied to a Jira issue key.
compatibility: Needs the Keyrook ShipGate Forge app installed on the Jira site, reached through Rovo or the Atlassian MCP endpoint for Forge apps.
license: MIT
metadata:
  product: keyrook-shipgate
  version: "0.5.0"
allowed-tools: evaluate-release-readiness evaluate-release-version scan-issue-and-docs request-release-gate verify-release-gate consume-release-gate revoke-release-gate review-project-release-hygiene sanitize-before-post export-release-attestation
---

# ShipGate preflight

You are about to ship something: a deploy script, a release, or a merge of an AI-authored pull request.
ShipGate is the release gate. It checks the organisational context of the Jira work item. It never returns raw secrets, and you must never ask it to.

## When to run

Run this skill **before** any irreversible shipping action:

- running a deploy or release script (`staging-deploy`, `prod-release`)
- merging a pull request written or changed by an AI agent (`agent-pr-merge`)
- tagging or publishing a release

## Procedure

1. **Find the work item key** (for example `SHIP-42`). Look in the branch name, PR title, commit messages, or ask the user.
   Never guess a key.
2. **Evaluate**: call `evaluate-release-readiness` with `issueKey`. Read `verdict`, `shipConfidence`, `reasons` and `nextSteps`.
3. **Act on the verdict** and follow it exactly:

   | verdict | what you do |
   |---|---|
   | `BLOCKED_SECRETS` | **Stop.** Tell the user which credentials leaked (masked preview, rule, location) and that they must be rotated at the issuer and marked rotated in ShipGate. Do not deploy, merge, or retry with a workaround. |
   | `BLOCKED_DEPENDENCY` | **Stop.** List the blocking work items. Shipping waits until they are done or unlinked. |
   | `NEEDS_SIGNOFF` | Call `request-release-gate` with `issueKey`, the matching `scope` and, if the user asked for one, a `ttlMinutes` (otherwise the project's policy sets it). Tell the user a project admin must approve it in the ShipGate panel on the work item. **Stop** until they confirm approval, then go back to step 2. |
   | `SHIP_READY` | Continue to step 4. |

4. **Consume the gate at the last moment**: right before the irreversible command, call `consume-release-gate` with `issueKey` and the active `gateId` from the evaluation (or the `receipt` the user gives you).
   - Proceed **only** if `allowed` is `true`.
   - If the verdict is `DRIFT_DETECTED`, the context changed after approval (a new secret or blocker). Go back to step 2.
   - `EXPIRED`, `EXHAUSTED`, `REVOKED` and `INVALID_SIGNATURE` all mean **stop** and ask for a new approval.
5. **Report & attest**: tell the user the gate id, the scope and the uses left, so the run stays auditable. When opening a pull request or writing release notes, call `export-release-attestation` with `issueKey` and embed the returned Markdown attestation (contains only masked previews and SHA-256 chain hashes, never raw secrets).

Use `verify-release-gate` when you only want to check a gate without spending a use, for example when planning.

Use `scan-issue-and-docs` to rescan a work item (pass `issueKey`) or a single Confluence page (pass `pageId`) for leaked secrets after someone says a value was removed or rotated, without computing a full release verdict.

Use `review-project-release-hygiene` (pass `projectKey`) to inspect a project's overall secret hygiene score, riskiest work items, active and pending release gates, and recent tamper-evident audit events before a batch release.

Use `evaluate-release-version` (pass `projectKey` and optional `versionName`, e.g. `v2.4.0`) to evaluate an entire Jira Fix Version release train and obtain a fail-closed `GO` / `NO_GO_SECRETS` / `NO_GO_DEPENDENCY` / `NEEDS_SIGNOFF` verdict plus a Release Notes compliance packet.

Use `sanitize-before-post` before posting any build log, stack trace, terminal snippet, or `.env` excerpt into a Jira comment, Jira description, or Confluence page. It scrubs all 54 credential patterns (including base64 Kubernetes Secret YAML and Docker auth config) to `[REDACTED:<RULE>]` in memory without storing anything.

## Kill switch

If anything looks wrong during or after shipping (an incident, a leaked value, an unexpected diff), call `revoke-release-gate` with the `gateId` and a short `reason`. Revocation is immediate, and every later check fails.

## Secret hygiene rules for agents

- Never paste credentials, `.env` contents, private keys or connection strings into Jira, Confluence, Rovo chat, PR descriptions or commit messages.
- If you find a credential in the code you are about to ship, stop and tell the user to move it into a secret manager.
- ShipGate's previews are masked (`ghp_****9a2f`). Do not try to recover the full value.

## Scopes

- `staging-deploy`: deploy to a non-production environment.
- `prod-release`: production deploy or release.
- `agent-pr-merge`: merge a pull request authored or modified by an AI agent.

See `references/connect.md` for how to connect Claude Code, Cursor or Kiro to ShipGate over Atlassian MCP.
