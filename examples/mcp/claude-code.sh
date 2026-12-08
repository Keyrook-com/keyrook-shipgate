#!/usr/bin/env bash
set -euo pipefail

# Register Keyrook ShipGate's Atlassian MCP server in Claude Code, then run `/mcp` -> shipgate -> Authenticate.
claude mcp add --transport http shipgate https://mcp.atlassian.com/forge/117ce2f5-4439-43e0-a658-e4bd1fbd51d0
