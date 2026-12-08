# Connect a coding agent to ShipGate over Atlassian MCP

Keyrook ShipGate exposes all 9 release-safety and secret-firewall tools over Atlassian's hosted MCP endpoint for Forge apps (Streamable HTTP + Atlassian OAuth 2.1):

```
https://mcp.atlassian.com/forge/117ce2f5-4439-43e0-a658-e4bd1fbd51d0
```

Approval is intentionally **not** an MCP tool. Coding agents can evaluate readiness, scrub draft logs, export release attestations, request gates, and verify or consume human-approved gates, while only a Jira project admin can approve a gate inside Jira.

## 1. Enable external MCP tools (site admin, once)

External MCP access is off by default on every site. In **Atlassian Administration → (your site) → Connected apps → keyrook-shipgate → Details → Tools**, click **Enable tools**. If the app is listed under both Jira and Confluence, enable it on each.

## 2. Connect your coding agent

Ready-to-copy client configs also live in [`examples/mcp/`](../../../examples/mcp).

### Claude Code (verified end to end)

```bash
claude mcp add --transport http shipgate https://mcp.atlassian.com/forge/117ce2f5-4439-43e0-a658-e4bd1fbd51d0
```

Then run `/mcp` inside Claude Code, pick `shipgate`, click **Authenticate**, and accept the Atlassian OAuth 2.1 consent screen for your site.

### Cursor (`~/.cursor/mcp.json` or `.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "shipgate": {
      "url": "https://mcp.atlassian.com/forge/117ce2f5-4439-43e0-a658-e4bd1fbd51d0"
    }
  }
}
```

### VS Code / GitHub Copilot (`.vscode/mcp.json`)

```json
{
  "servers": {
    "shipgate": {
      "type": "http",
      "url": "https://mcp.atlassian.com/forge/117ce2f5-4439-43e0-a658-e4bd1fbd51d0"
    }
  }
}
```

### Kiro (`.kiro/settings/mcp.json`)

```json
{
  "mcpServers": {
    "shipgate": {
      "url": "https://mcp.atlassian.com/forge/117ce2f5-4439-43e0-a658-e4bd1fbd51d0"
    }
  }
}
```

> **Note on environments:** Development installs append an environment suffix such as `_development` to tool names (for example `evaluate-release-readiness_development`). Match tools by their base name.

## 3. Install the preflight skill

Copy the `skills/shipgate-preflight/` folder into your agent's skills directory (for example `~/.claude/skills/shipgate-preflight/`). The agent will automatically run ShipGate preflight checks before deploys, releases, and AI-authored PR merges.

## 4. Available MCP tools (9 total)

| Tool | Access | Purpose |
|---|---|---|
| `evaluate-release-readiness` | Read only | Live Ship Confidence (0 to 100), verdict, masked findings, blockers, and next steps |
| `scan-issue-and-docs` | Read only | Rescan a Jira work item + linked Confluence pages, or a single Confluence page |
| `sanitize-before-post` | Read only | Scrub credentials across all 42 detectors in memory before posting to Jira or Confluence |
| `export-release-attestation` | Read only | Generate copy-ready Markdown + JSON release or project compliance evidence |
| `review-project-release-hygiene` | Read only | Project hygiene score, riskiest items, active/pending gates, and audit trail |
| `request-release-gate` | Asks a human | File a pending gate request (`staging-deploy`, `prod-release`, `agent-pr-merge`) |
| `verify-release-gate` | Read only | Run all 6 gate checks (HMAC signature, revocation, binding, expiry, uses, drift) without consuming |
| `consume-release-gate` | Uses a valid gate | Verify and atomically spend one allowed deploy/merge use right before shipping |
| `revoke-release-gate` | Kill switch | Immediately revoke a gate with an audited reason (approver or project admin only) |

## 5. First call

Open the **ShipGate** panel on any Jira work item once and allow access. Then ask your coding agent:

> Run the ShipGate preflight for PLAT-33510 before deploying to staging.
