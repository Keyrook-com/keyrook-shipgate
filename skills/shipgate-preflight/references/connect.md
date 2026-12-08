# Connect a coding agent to ShipGate over Atlassian MCP

ShipGate's Rovo actions are exposed as MCP tools through Atlassian's MCP endpoint for Forge apps:

```
https://mcp.atlassian.com/forge/<APP_ID>
```

`<APP_ID>` is the UUID at the end of the app's `app.id` (`ari:cloud:ecosystem::app/<APP_ID>`). The ShipGate README lists it.

## 1. Allow external access (site admin, once)

External MCP access is off by default. In **Atlassian Administration → (your site) → Connected apps → keyrook-shipgate → Details → Tools**, click **Enable tools**. If the app is listed under both Jira and Confluence, enable it on each.

## 2. Add the server to your agent

**Claude Code**

```bash
claude mcp add --transport http shipgate https://mcp.atlassian.com/forge/<APP_ID>
```

Then run `/mcp` inside Claude Code and finish the OAuth consent. You pick the site and approve the scopes there.

**Cursor / Kiro / other MCP clients:** add a remote Streamable HTTP MCP server with the same URL, then complete the Atlassian OAuth 2.1 flow (verified end to end with Claude Code).

Tool names can carry an environment suffix, for example `evaluate-release-readiness_development` for a development install. Match tools by their base name.

## 3. Install this skill

Copy the `shipgate-preflight/` folder into your agent's skills directory, for example `~/.claude/skills/shipgate-preflight/` for Claude Code.
The agent then runs the preflight on its own before deploys and merges.

## 4. First call

Open the ShipGate panel on any Jira work item once and allow access. After that, ask your agent:

> Run the ShipGate preflight for SHIP-42 before deploying to staging.
