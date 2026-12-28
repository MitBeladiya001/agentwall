# AgentWall

**A security firewall for AI agents.** AgentWall sits between an AI agent (Claude Code, Cursor, any MCP client) and the MCP servers it uses. It sees every tool call and every result, and it keeps an audit log of both.

```
Agent ──JSON-RPC──▶ AgentWall ──▶ MCP server (filesystem, github, db…)
                       │
                       ▼
                 audit log (SQLite)
```

> Status: **phase 1 of 7.** Transparent stdio proxy + audit log. Next: a policy engine, tool-poisoning detection, prompt-injection scanning and redaction. See [Roadmap](#roadmap).

## Quick start

Put `agentwall run --` in front of any stdio MCP server command.

**Claude Code** (`.mcp.json`):

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "agentwall-mcp", "run", "--name", "filesystem", "--",
               "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/project"]
    }
  }
}
```

Then look at what your agent did:

```
$ agentwall logs
TIME          SESSION   SERVER      DIR  CALL                       STATUS  MS
09:38:44.247  c59239fd  filesystem  →    tools/list                 ok      9.0
09:38:44.283  c59239fd  filesystem  →    tools/call read_text_file  ok      7.1
09:38:44.292  c59239fd  filesystem  →    tools/call read_text_file  error   1.0
```

`agentwall logs --json` prints full arguments and results, one JSON object per line.

## Commands

| Command | What it does |
| --- | --- |
| `agentwall run [--name N] [--db PATH] [--no-audit] -- <cmd> [args…]` | Runs `<cmd>` as the upstream MCP server and proxies stdin/stdout to it |
| `agentwall logs [--session ID] [--server N] [--limit 20] [--json]` | Shows recent calls from the audit log |

The audit log lives at `~/.agentwall/audit.db`, or wherever `$AGENTWALL_DB` points.

## Design notes

- **Byte-for-byte transparent.** AgentWall frames newline-delimited JSON itself, without the SDK's transport, which drops messages that fail its schema check. Every line is forwarded unchanged. Parsed copies go to the log. An integration test checks that answers through the proxy equal answers straight from the server.
- **Logging never breaks the session.** Audit failures are reported on stderr and the message is still forwarded. stdout carries only protocol traffic.
- **Correct status for tool failures.** MCP reports a failed tool as a successful JSON-RPC result with `isError: true`. AgentWall logs those as `error`.
- **Full environment passthrough.** The upstream server gets the same environment it would without AgentWall, so API tokens keep working.
- **Clean shutdown.** When the agent disconnects, the upstream's stdin is closed. It is sent SIGTERM after 5 s and SIGKILL after 7 s. AgentWall exits with the upstream's exit code once stdout has drained.

## Roadmap

1. ✅ Transparent stdio proxy + SQLite audit log
2. Policy engine: YAML allow/deny rules, argument rules (path globs, regex, JSON-schema), rate limits, human approval
3. Tool-poisoning defense: scan tool descriptions and pin definition hashes so a "rug-pull" update gets caught
4. Output scanning: prompt-injection detection (heuristics + a local classifier) and redaction of secrets and personal data
5. Server mode: Streamable HTTP, several upstream servers, Postgres, dashboard
6. Benchmark: a public attack corpus with precision, recall and latency overhead
7. Release on npm and as a Docker image

## Development

```
npm install
npm test        # builds, then runs unit and end-to-end tests
```

## License

MIT
