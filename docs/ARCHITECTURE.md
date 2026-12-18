# Architecture and Security Design

![Keyrook ShipGate zero-egress Forge architecture](images/architecture.png)

Keyrook ShipGate runs 100% on Atlassian Forge (`nodejs24.x`, eligible for **Runs on Atlassian**) with zero external servers, zero outbound network egress, and zero third-party LLM calls.

## 1. Unified multi-product installation (`app.compatibility`)

Jira and Confluence normally create separate Forge installations with isolated KVS stores and secret keys. When an external coding agent calls an app over `rovo:mcp`, separate installations would split the audit trail and hide Jira-approved release gates from MCP verification.

ShipGate declares a single multi-product installation in [`manifest.yml`](../manifest.yml):

- **Jira Cloud (`required: true`)** — issue panel, right-sidebar issue context, project command center, dashboard gadget, JQL-indexed entity properties, two native workflow transition validators, five Jira Automation actions, and issue/comment triggers.
- **Confluence Cloud (`required: false`)** — dynamic page header byline (`dynamicProperties`), tri-mode native `/shipgate` macro (work item, Fix Version release train, or project), and page create/update triggers.

All surfaces, Rovo (`ShipGate Guardian` + `shipgate-preflight`), and external MCP clients (`https://mcp.atlassian.com/forge/<appId>`) read and write one shared Forge KVS namespace and derive cryptographic keys from one per-installation master secret.

## 2. Cryptographic primitives and zero-secret storage

Raw credentials are never written to Forge KVS, Jira entity properties, comments, logs, or audit records.

1. **Per-installation master secret (`kvs.getSecret` / `kvs.setSecret`):** Generated once using `crypto.randomBytes(32)` on first use and stored exclusively in Forge secret storage.
2. **Domain-separated key derivation:** Distinct subkeys are derived via HMAC-SHA256 for secret fingerprinting, `sg1.` release gate signing, and Release Decision Record signing so a signature from one domain is never valid in another.
3. **Zero-knowledge secret blast radius:** Each detected credential is stored only as a masked preview (`ghp_****2O4o`), line/location metadata, and a keyed HMAC-SHA256 fingerprint (`hmac(fingerprintKey, normalizedSecret)`). Identical secrets leaked across multiple Jira issues or Confluence pages share the same keyed fingerprint without storing raw text, enabling permission-filtered blast-radius discovery and one-click **Rotate all**.
4. **Scope-locked, drift-bound `sg1.` gate receipts:** Approving a release gate signs `GateClaims` (`gateId`, `issueKey`, `scope`, `contextHash`, `approverAccountId`, optional `coApproverAccountId` for 2-of-2 production quorum, `issuedAt`, `expiresAt`, `maxUses`) with HMAC-SHA256 using constant-time comparison (`crypto.timingSafeEqual`).
   - **Context hash binding:** `contextHash` commits to open secret findings, unresolved blockers, and — when **Scope-Drift Guard** is enabled — normalized digests of the Jira description and `fixVersions`. Any post-approval leak, new blocker, or unapproved scope edit causes step 6 of verification to fail closed with `DRIFT_DETECTED` and an explainable diff.
   - **Offline CI verification:** Pipelines verify `sg1.` receipts without calling outside infrastructure via [`tools/inspect-receipt.mjs`](../tools/inspect-receipt.mjs).
5. **Tamper-evident SHA-256 audit chain:** Every event in `audit:<PROJECT>:<SEQ>` hashes `{ seq, prevHash, timestamp, type, actor, issueKey, gateId, detail }` after running `detail` through the full secret, custom-prefix, and PII/PCI redactor.

## 3. Zero-trust authorization and AI trust boundary

Because ShipGate exposes tools to Rovo and external MCP coding agents, KVS records are never returned solely because a caller knows an issue key or project key:

- **Context-bound identity:** `accountId` is always read from the verified Forge invocation context, never from tool arguments filled by an LLM.
- **Live `asUser()` permission checks:** Every KVS-backed read or mutation verifies live Atlassian permissions as the calling user (`BROWSE_PROJECTS`, `ADMINISTER_PROJECTS`, Jira issue read/edit, Confluence page read, and verified Jira `remoteLinks` ownership before applying project-admin actions to linked Confluence pages).
- **Structural separation (`Agents ask. Humans approve.`):** Gate approval and Release Decision signing exist only as human UI resolvers guarded by `ADMINISTER_PROJECTS`. No Rovo action or MCP tool can approve a gate or sign a release decision.
- **Indirect prompt-injection shield (11 prompt-injection & exfiltration patterns plus Base64 payload inspection):** Untrusted Jira summaries, descriptions, comments, custom fields, and linked Confluence pages are scanned for prompt overrides, Markdown image exfiltration URLs, `curl`/`wget` secret exfiltration, `<IMPORTANT>` / `<tool_call>` tool-poisoning tags, hidden HTML comment directives, and Base64-encoded payloads, surfacing warnings in both the Jira UI and `trustBoundary.promptInjectionWarnings`.

## 4. Compliance mappings and GDPR personal data erasure

- **Control mappings:** Exported Markdown and JSON attestations and signed Release Decision Records map directly to **SOC 2** (`CC6.1`, `CC6.7`, `CC8.1`) and **ISO 27001** (`A.8.24`, `A.8.32`) change-management and credential-hygiene controls.
- **GDPR erasure without breaking audit chains (`report:personal-data`):** ShipGate stores only Atlassian `accountId` references. A daily scheduled trigger reports stored account IDs to Atlassian's Personal Data Reporting API. When an account closes, ShipGate replaces the ID with `erased-account`, revokes any active single-approver gate or pending 1-of-2 quorum signature from that user, and marks affected audit links `erasedAt` so `verifyAuditChain` preserves cryptographic linkage across historical events.
