# MCP Client Configurations for Keyrook ShipGate

Copy-ready configurations to connect coding agents to Keyrook ShipGate's hosted Atlassian MCP endpoint (`rovo:mcp`, OAuth 2.1, 10 tools):

```
https://mcp.atlassian.com/forge/117ce2f5-4439-43e0-a658-e4bd1fbd51d0
```

| Client | File | Where to put it |
|---|---|---|
| Claude Code | [`claude-code.sh`](claude-code.sh) | Run once in your terminal, then `/mcp` -> `shipgate` -> Authenticate |
| Cursor | [`cursor-mcp.json`](cursor-mcp.json) | `~/.cursor/mcp.json` or `.cursor/mcp.json` |
| VS Code / GitHub Copilot | [`vscode-mcp.json`](vscode-mcp.json) | `.vscode/mcp.json` |
| Kiro | [`kiro-mcp.json`](kiro-mcp.json) | `.kiro/settings/mcp.json` |

Pair with the open-source MIT release preflight skill in [`skills/shipgate-preflight/`](../../skills/shipgate-preflight).
