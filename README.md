# AgentWall

**A security firewall for AI agents.** AgentWall sits between an AI agent (Claude Code, Cursor, any MCP client) and the MCP servers it uses. It sees every tool call and every result, and it keeps an audit log of both.

```
Agent ──JSON-RPC──▶ AgentWall ──▶ MCP server (filesystem, github, db…)
                       │ policy · approvals · rate limits
                       ▼
                 audit log (SQLite)
```

> Status: **phase 7 of 7 (complete).** Transparent stdio proxy, policy engine, tool-poisoning defense, output scanning/redaction, Streamable HTTP server mode with dashboard, attack benchmark suite, and npm/Docker release setup. See [Roadmap](#roadmap).

## Quick start

Put `agentwall run --` in front of any stdio MCP server command.

**Claude Code** (`.mcp.json`):

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "agentwall-mcp", "run", "--name", "filesystem",
               "--policy", "/path/to/project/policy.yaml", "--",
               "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/project"]
    }
  }
}
```

Then look at what your agent did:

```
$ agentwall logs
TIME          SESSION   SERVER      DIR  CALL                            STATUS            RULE                 MS
10:14:48.141  e91b71df  filesystem  →    tools/call read_text_file       ok                                     7.4
10:14:48.150  e91b71df  filesystem  →    tools/call read_text_file       blocked (deny)    no-secrets           0.6
10:14:48.151  e91b71df  filesystem  →    tools/call read_text_file       blocked (deny)    default              0.7
10:14:48.152  e91b71df  filesystem  →    tools/call read_multiple_files  blocked (deny)    no-secrets           0.2
10:14:48.153  e91b71df  filesystem  →    tools/call write_file           ok                                     4.2
```

`agentwall logs --json` prints full arguments and results, one JSON object per line.

## Policies

A policy is a YAML file of firewall-style rules. Rules are checked **in order and the first match decides**: `allow`, `deny`, or `approve` (ask a person). A call that matches no rule gets the `default`. See [`examples/policies/filesystem.yaml`](examples/policies/filesystem.yaml) for a complete policy.

```yaml
version: 1
default: deny              # allow | deny for calls no rule matches
hide_denied_tools: true    # leave always-denied tools out of tools/list (default true)
approval:
  timeout: 2m              # unanswered approvals are denied after this

rules:
  - name: no-secrets
    tool: "*"                          # tool name glob, or a list
    server: "*"                        # server name glob (the --name you gave), default "*"
    action: deny
    reason: secrets stay private       # shown to the model
    when:
      path|paths: { glob: ["**/.env", "**/*.pem"] }

  - name: read-project
    tool: [read_text_file, list_directory]
    action: allow
    when:
      path: { within: . }              # relative to this file's folder

  - name: confirm-deletes
    tool: delete_*
    action: approve

limits:
  - name: write-burst
    tool: [write_file, edit_file]
    max: 30
    per: 1m                            # sliding window

tools:
  pin: true                            # pin canonical SHA-256 tool hashes (TOFU)
  on_change: block                     # allow | warn | block when a pinned tool changes
  scan: true                           # scan tool descriptions & schemas for poisoning
  on_poison: block                     # allow | warn | block on scan findings
  block_severity: high                 # low | medium | high threshold for blocking

output:
  scan: true                           # scan tools/call outputs for prompt injections
  on_injection: warn                   # allow | warn | tag | block
  threshold: 0.7                       # combined heuristic + classifier score (0..1)
  redact_secrets: true                 # redact API keys, private keys, JWTs, DB passwords
  redact_pii: false                    # redact emails, phone numbers, SSNs, credit cards
```

**Conditions** (`when`): every key is a dotted path into the tool's arguments (`options.recursive`). `a|b` checks each of those arguments that is present, and `$args` is the whole arguments object. Each operator in a condition must hold.

| Operator | Holds when the value… |
| --- | --- |
| `within` / `not_within` | is a path inside / outside one of these folders, after resolving `~`, `..` and symlinks |
| `glob` / `not_glob` | matches / does not match a glob (dotfiles included) |
| `regex` / `not_regex` | matches / does not match a JavaScript regex (a leading `(?i)` works too) |
| `equals`, `in` | equals the value / one of the values |
| `max_length` | is a string of at most this many characters |
| `exists` | is present (`true`) or absent (`false`) |
| `schema` | is valid against a JSON Schema |

A few rules keep a policy from being weaker than it looks:

- **List arguments get the safe reading.** An `allow` rule needs every item to pass. A `deny` or `approve` rule fires if any item matches.
- **A missing argument never satisfies a condition,** so an allow rule about `path` does not allow a call without a `path`.
- **`within` resolves paths both ways.** A server that normalizes paths first and the kernel (which follows a symlink before `..`) can disagree about `project/link/../x`. The path must be inside under both readings.
- **Unknown keys and operators are errors,** so a typo such as `globb` fails loudly instead of matching everything.
- **Fail closed.** `agentwall run` will not start with an invalid policy. When the file changes, AgentWall reloads it and tells the client to refetch its tools. A broken edit keeps the last good policy.

**Blocked calls** are answered by AgentWall with a tool error the model can read, for example `AgentWall blocked this call: secrets stay private (policy rule: no-secrets)`. The server never sees them.

**Approvals.** When a rule says `approve`, AgentWall holds the call and asks a person in two ways at once. The first answer wins.

1. In the agent's own UI, through [MCP elicitation](https://modelcontextprotocol.io/specification/2025-11-25/client/elicitation), if the client supports it.
2. In the approval queue, from any terminal: `agentwall approvals`, then `agentwall approve 12` or `agentwall deny 12`. A desktop notification says when something is waiting (turn it off with `--no-notify`).

If nobody answers within the timeout, the call is denied. If the agent cancels the call, it never reaches the server.

## Tool-poisoning defense

AgentWall inspects every `tools/list` response from upstream MCP servers (even without a policy file):

- **Definition pinning (rug-pull detection).** The first time AgentWall sees a tool on a server, it pins a canonical SHA-256 hash of the tool's definition (sorted object keys, so harmless reordering never triggers a false alarm). If a later update changes the description, schema, or annotations, AgentWall keeps the original trusted pin, hides and blocks the tool, logs a `rug_pull` event, and alerts you. Inspect the change with `agentwall tools diff <server> <tool>` and trust it with `agentwall tools approve <server> [tool]`.
- **Metadata poisoning scan.** Tool descriptions, schemas, and invisible/obfuscated property names are scanned for instruction-framing tags (`<IMPORTANT>`, `<SYSTEM>`), instruction overrides, concealment directives ("do not tell the user"), cross-tool hijacking, sensitive credential exfiltration, hidden side effects, HTML comments, zero-width and Unicode Tag smuggling (with decoded ASCII evidence), bidi controls, external exfiltration URLs, suspicious webhooks, and base64-encoded instruction payloads. High-severity tools are hidden from `tools/list` and blocked on `tools/call` by default.

Turn either check off with `--no-pin` / `--no-scan` or tune thresholds under `tools:` in your policy file.

## Output scanning & redaction

AgentWall inspects every `tools/call` response (both `content[].text` and `structuredContent`):

- **Secret & PII redaction.** High-signal secrets (AWS keys, OpenAI/Anthropic/Stripe/GitHub/GitLab/Slack/Google/HF/npm/PyPI/SendGrid tokens, PEM private keys, JWTs, database connection passwords, and generic secret assignments) are redacted by default with `[REDACTED:<RULE>]` placeholders **before** reaching the agent or the SQLite audit log. Raw secret values are never stored in `output_events`. Turn on email, phone, SSN, and Luhn-checked credit card redaction with `--redact-pii` or `output.redact_pii: true`.
- **Prompt-injection detection.** Combines weighted heuristics (instruction overrides, chat-template tokens like `<|im_start|>`, role/delimiter breakouts, concealment directives, secret exfiltration, tool hijacking, Unicode Tags, bidi controls, HTML comment injections, base64 payloads) with a lightweight local Multinomial Naive Bayes classifier (unigrams + bigrams, zero network calls or external dependencies). Default action is `warn` so reading code or docs that quote attack phrases won't break; switch to `tag` (prepends an untrusted-data warning) or `block` in your policy file.

Turn off with `--no-output-scan` / `--no-redact`, or inspect events with `agentwall outputs`.

## Server mode (Streamable HTTP, multi-upstream, Postgres, dashboard)

Run AgentWall as a centralized HTTP firewall fronting multiple stdio and remote Streamable HTTP MCP servers. Every client session reuses the exact same `Session` core (policy, approvals, rate limits, tool-poisoning defense, output scanning, and redaction).

```sh
# Multi-upstream YAML config (see examples/server/agentwall.yaml)
agentwall serve --config examples/server/agentwall.yaml

# Or expose a single stdio MCP server quickly over HTTP
agentwall serve --name filesystem --port 8787 --policy policy.yaml -- npx -y @modelcontextprotocol/server-filesystem .
```

- **Endpoints:** `POST/GET/DELETE /mcp/<serverName>` (`Mcp-Session-Id` lifecycle, JSON responses, batch requests, and SSE stream for server notifications/elicitations), `GET /mcp` (lists configured upstreams), `GET /health`.
- **Auth:** set `auth.bearer_token` (supports `${ENV_VAR}` interpolation) or `--token` / `$AGENTWALL_TOKEN`. Checked with constant-time comparison on `/mcp/*` and `/api/*`. Binds to `127.0.0.1` by default.
- **Postgres backend:** configure `database.postgres` or `--postgres` (requires optional `npm install pg`). Uses versioned schema migrations (`agentwall_migrations`) matching the SQLite schema.
- **Embedded dashboard:** served at `GET /` with live stats, calls, approvals (one-click approve/deny), tool pins (approve/reset), tool events, and output events. All dynamic text is HTML-escaped.

## Benchmark

Run `npm run bench` (or `npm run bench:check` to enforce a `>= 0.90` F1 gate) against the labeled corpus in [`benchmarks/corpus.json`](benchmarks/corpus.json). Latest measured results are committed in [`benchmarks/results.md`](benchmarks/results.md):

- **Accuracy:** 100.0% precision / 100.0% recall on tool poisoning (32 samples), prompt injection (40 samples), secret redaction (23 samples), and PII redaction (8 samples). *(Curated synthetic baseline covering the main attack classes; external public datasets can be plugged into `benchmarks/corpus.json`.)*
- **Latency overhead (`linux-x64`, Node `v24.13.1`):** `hashTool` 0.006 ms, `scanTool` 0.005 ms, `detectInjection` 0.011 ms, `redactText` 0.003–0.004 ms, full `Session` round-trip (policy + guards + in-memory SQLite) **0.058 ms mean / 0.230 ms p99**.

## Commands

| Command | What it does |
| --- | --- |
| `agentwall run [--name N] [--policy FILE] [--db PATH] [--no-audit] [--no-notify] [--no-pin] [--no-scan] [--no-output-scan] [--no-redact] [--redact-pii] -- <cmd> [args…]` | Runs `<cmd>` as the upstream MCP server and proxies stdin/stdout to it |
| `agentwall serve [--config FILE] [--name N] [--host H] [--port P] [--policy FILE] [--db PATH] [--postgres URL] [--token T] [--no-dashboard] [-- <cmd> [args…]]` | Runs AgentWall as a Streamable HTTP proxy with multi-upstream routing and web dashboard |
| `agentwall logs [--session ID] [--server N] [--limit 20] [--json]` | Shows recent calls from the audit log |
| `agentwall policy check FILE` | Validates a policy and prints warnings |
| `agentwall policy test FILE --tool T [--server S] [--args JSON]` | Shows what the policy would do with a call |
| `agentwall approvals [--all]` | Lists calls waiting for approval |
| `agentwall approve ID` / `agentwall deny ID` | Decides one |
| `agentwall tools list [--server N] [--changed]` | Lists pinned tool definitions and any pending changes |
| `agentwall tools events [--server N] [--tool T] [--kind K] [--limit 30] [--json]` | Shows rug-pull, poisoning, and pin-approval events |
| `agentwall tools diff SERVER TOOL` | Shows what changed between a pinned definition and the pending update |
| `agentwall tools approve SERVER [TOOL]` | Trusts the pending changed definition as the new pin |
| `agentwall tools reset SERVER [TOOL]` | Forgets pin(s) so they are re-pinned on the next `tools/list` |
| `agentwall outputs [--server N] [--tool T] [--kind K] [--limit 30] [--json]` | Shows prompt-injection detection and secret/PII redaction events |

The audit log and approval queue live in `~/.agentwall/audit.db`, or wherever `$AGENTWALL_DB` points. `$AGENTWALL_POLICY` sets a default policy file.

## Design notes

- **Byte-for-byte transparent.** AgentWall frames newline-delimited JSON itself, without the SDK's transport, which drops messages that fail its schema check. Every line is forwarded unchanged. Parsed copies go to the log. An integration test checks that answers through the proxy equal answers straight from the server.
- **Logging never breaks the session.** Audit failures are reported on stderr and the message is still forwarded. stdout carries only protocol traffic.
- **Correct status for tool failures.** MCP reports a failed tool as a successful JSON-RPC result with `isError: true`. AgentWall logs those as `error`.
- **Full environment passthrough.** The upstream server gets the same environment it would without AgentWall, so API tokens keep working.
- **Transport-independent core.** Policy, approvals and auditing live in `Session`, which only sees lines from each side. The stdio proxy does framing and process handling. The HTTP mode in phase 5 will reuse `Session` unchanged.
- **Versioned database.** Schema changes are numbered migrations (`PRAGMA user_version`), applied under a write lock so several proxies can start at once. Phase-1 audit logs are upgraded in place.
- **Clean shutdown.** When the agent disconnects, the upstream's stdin is closed. It is sent SIGTERM after 5 s and SIGKILL after 7 s. AgentWall exits with the upstream's exit code once stdout has drained.

## Roadmap

1. ✅ Transparent stdio proxy + SQLite audit log
2. ✅ Policy engine: ordered allow/deny/approve rules, argument conditions, rate limits, approvals (elicitation + CLI queue), hot reload
3. ✅ Tool-poisoning defense: scan tool descriptions and pin definition hashes so a "rug-pull" update gets caught
4. ✅ Output scanning: prompt-injection detection (heuristics + a local classifier) and redaction of secrets and personal data
5. ✅ Server mode: Streamable HTTP, several upstream servers, Postgres, dashboard
6. ✅ Benchmark: a public attack corpus with precision, recall and latency overhead
7. ✅ Release on npm and as a Docker image

## Docker & Release

Run AgentWall in Docker (multi-stage `node:22-slim`, non-root `agentwall` user, persistent `/data` volume):

```sh
docker build -t agentwall .
docker run --rm -p 127.0.0.1:8787:8787 \
  -v agentwall-data:/data \
  -v "$PWD/examples:/config:ro" \
  agentwall serve --config /config/server/agentwall.yaml --host 0.0.0.0 --port 8787
```

Or use the included [`docker-compose.yml`](docker-compose.yml):

```sh
docker compose up -d
```

**Publishing a release.** Tagging `vX.Y.Z` (matching `packages/agentwall/package.json`) triggers [`.github/workflows/release.yml`](.github/workflows/release.yml), which runs `npm test` and `npm run bench:check`, publishes `agentwall-mcp` to npm with provenance (`NPM_TOKEN` secret required), and pushes multi-arch (`linux/amd64`, `linux/arm64`) images to `ghcr.io/mitbeladiya001/agentwall`.

## Development

```
npm install
npm test        # builds, then runs unit and end-to-end tests
```

## License

MIT
