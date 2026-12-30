#!/usr/bin/env node
import { Command, Option } from 'commander';
import { mkdirSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { AuditStore, type ApprovalRow, type CallRow, type OutputEventKind, type OutputEventRow, type ToolEventKind, type ToolEventRow, type ToolPinRow } from '../audit/store.js';
import { StdioProxy } from '../proxy/stdio-proxy.js';
import { deriveServerName } from '../name.js';
import { loadPolicyFile } from '../policy/load.js';
import { PolicyEngine } from '../policy/engine.js';
import { watchPolicy } from '../policy/watch.js';
import { desktopNotify } from '../notify.js';
import { diffTools } from '../tools/hash.js';
import { loadServerConfigFile, type UpstreamConfig } from '../server/config.js';
import { AgentWallServer } from '../server/http-server.js';
import { PostgresStore } from '../audit/postgres.js';

const defaultDb = () => process.env.AGENTWALL_DB ?? join(homedir(), '.agentwall', 'audit.db');
const err = (m: string) => process.stderr.write(`[agentwall] ${m}\n`);

function openStore(path: string): AuditStore {
  if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true });
  return new AuditStore(path);
}

const program = new Command()
  .name('agentwall')
  .description('A security firewall for AI agents: a transparent proxy in front of MCP servers.')
  .version('0.1.0')
  .enablePositionalOptions();

program
  .command('run')
  .description('Run an MCP server behind AgentWall. Put AgentWall in front of the server command in your MCP client config.')
  .usage('[options] -- <command> [args...]')
  .argument('<command>', 'upstream MCP server command')
  .argument('[args...]', 'arguments for the upstream command')
  .option('-n, --name <name>', 'server name in the audit log (default: derived from the command)')
  .option('--db <path>', 'audit database (default: $AGENTWALL_DB or ~/.agentwall/audit.db)')
  .option('-p, --policy <file>', 'policy file (default: $AGENTWALL_POLICY); reloaded when it changes')
  .option('--no-audit', 'do not write an audit log (approvals then need a client with MCP elicitation)')
  .option('--no-notify', 'no desktop notification when a call waits for approval')
  .option('--no-pin', 'do not pin tool definition hashes (disables rug-pull detection)')
  .option('--no-scan', 'do not scan tool descriptions for poisoning')
  .option('--no-output-scan', 'do not scan tool outputs for prompt injections')
  .option('--no-redact', 'do not redact secrets from tool outputs')
  .option('--redact-pii', 'also redact PII (emails, phone numbers, SSNs, credit cards) from tool outputs')
  .passThroughOptions()
  .action(async (command: string, args: string[], o: {
    name?: string; db?: string; policy?: string; audit: boolean; notify: boolean;
    pin: boolean; scan: boolean; outputScan: boolean; redact: boolean; redactPii?: boolean;
  }) => {
    // Fail closed: a policy that does not load stops AgentWall before the agent can use the server.
    const policyFile = o.policy ?? process.env.AGENTWALL_POLICY;
    let engine = policyFile ? new PolicyEngine(loadPolicyFile(policyFile)) : undefined;
    for (const w of engine?.policy.warnings ?? []) err(`warning: ${w}`);

    let audit: AuditStore | undefined;
    if (o.audit) {
      try {
        audit = openStore(o.db ?? defaultDb());
      } catch (e) {
        err(`audit log disabled: ${(e as Error).message}`);
      }
    }
    const toolsOverride = {
      ...(o.pin ? {} : { pin: false }),
      ...(o.scan ? {} : { scan: false }),
    };
    const outputOverride = {
      ...(o.outputScan ? {} : { scan: false }),
      ...(o.redact ? {} : { redactSecrets: false }),
      ...(o.redactPii ? { redactPii: true } : {}),
    };
    const proxy = new StdioProxy({
      command, args, serverName: o.name ?? deriveServerName(command, args), audit,
      policy: () => engine,
      notify: o.notify ? desktopNotify : undefined,
      tools: toolsOverride,
      outputGuard: outputOverride,
    });
    if (policyFile) {
      watchPolicy(policyFile, (p) => {
        engine = engine!.withPolicy(p);
        proxy.session.policyChanged();
      }, err);
    }
    for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP'] as const) process.on(sig, () => proxy.stop(sig));

    const code = await proxy.run();
    audit?.close();
    // Exit only after stdout has drained, or the agent may lose the last messages.
    process.stdout.write('', () => process.exit(code));
  });

program
  .command('logs')
  .description('Show recent calls from the audit log')
  .option('--db <path>', 'audit database')
  .option('-s, --session <id>', 'only this session')
  .option('--server <name>', 'only this server')
  .addOption(new Option('-l, --limit <n>', 'how many rows').default(20).argParser((v) => parseInt(v, 10)))
  .option('--json', 'print JSON lines with full payloads')
  .action((o: { db?: string; session?: string; server?: string; limit: number; json?: boolean }) => {
    const store = openStore(o.db ?? defaultDb());
    const rows = store.listCalls({ limit: o.limit, sessionId: o.session, server: o.server }).reverse();
    store.close();
    if (o.json) {
      for (const r of rows) process.stdout.write(JSON.stringify(r) + '\n');
      return;
    }
    if (!rows.length) return void process.stdout.write('No calls logged yet.\n');
    process.stdout.write(formatTable(rows) + '\n');
  });

const policy = program.command('policy').description('Check a policy file or try it on a call');

policy
  .command('check')
  .description('Validate a policy file')
  .argument('<file>')
  .action((file: string) => {
    const p = loadPolicyFile(file);
    const n = (k: number, w: string) => `${k} ${w}${k === 1 ? '' : 's'}`;
    process.stdout.write(`OK: ${n(p.rules.length, 'rule')}, ${n(p.limits.length, 'limit')}, default ${p.default}\n`);
    for (const w of p.warnings) process.stdout.write(`warning: ${w}\n`);
  });

policy
  .command('test')
  .description('Show what the policy would do with a tool call')
  .argument('<file>')
  .requiredOption('-t, --tool <name>', 'tool name')
  .option('-s, --server <name>', 'server name', 'server')
  .option('-a, --args <json>', 'tool arguments as JSON', '{}')
  .action((file: string, o: { tool: string; server: string; args: string }) => {
    let args: unknown;
    try {
      args = JSON.parse(o.args);
    } catch (e) {
      throw new Error(`--args is not valid JSON: ${(e as Error).message}`);
    }
    const engine = new PolicyEngine(loadPolicyFile(file));
    const d = engine.evaluate({ server: o.server, tool: o.tool, args });
    const pad = ' '.repeat(8);
    let out = `${d.action.padEnd(8)}rule: ${d.rule}\n`;
    if (d.reason) out += `${pad}reason: ${d.reason}\n`;
    if (engine.isHidden(o.server, o.tool)) out += `${pad}(the tool is hidden from tools/list)\n`;
    process.stdout.write(out);
  });

program
  .command('approvals')
  .description('List calls waiting for approval')
  .option('--db <path>', 'audit database')
  .option('-a, --all', 'include decided ones')
  .action((o: { db?: string; all?: boolean }) => {
    const store = openStore(o.db ?? defaultDb());
    const rows = store.listApprovals({ status: o.all ? undefined : 'pending', limit: 50 });
    store.close();
    if (!rows.length) return void process.stdout.write(o.all ? 'No approvals yet.\n' : 'Nothing is waiting for approval.\n');
    process.stdout.write(rows.map(formatApproval).join('\n') + '\n');
  });

for (const [name, status] of [['approve', 'approved'], ['deny', 'denied']] as const) {
  program
    .command(name)
    .description(`${name === 'approve' ? 'Allow' : 'Refuse'} a call that is waiting for approval`)
    .argument('<id>', 'approval number from `agentwall approvals`')
    .option('--db <path>', 'audit database')
    .action((id: string, o: { db?: string }) => {
      const store = openStore(o.db ?? defaultDb());
      try {
        const n = Number(id.replace(/^#/, ''));
        if (store.decideApproval(n, status, 'cli')) return void process.stdout.write(`#${n} ${status}\n`);
        const row = store.getApproval(n);
        throw new Error(row ? `#${n} is already ${row.status}` : `no approval #${n}`);
      } finally {
        store.close();
      }
    });
}

const toolsCmd = program.command('tools').description('Inspect pinned tool definitions, diffs, and poisoning events');

toolsCmd
  .command('list')
  .description('List pinned tool definitions')
  .option('--db <path>', 'audit database')
  .option('--server <name>', 'only this server')
  .option('--changed', 'only tools whose definition changed since pinned')
  .action((o: { db?: string; server?: string; changed?: boolean }) => {
    const store = openStore(o.db ?? defaultDb());
    const rows = store.listToolPins({ server: o.server, status: o.changed ? 'changed' : undefined });
    store.close();
    if (!rows.length) return void process.stdout.write(o.changed ? 'No changed tools.\n' : 'No pinned tools yet.\n');
    process.stdout.write(formatPins(rows) + '\n');
  });

toolsCmd
  .command('events')
  .description('Show tool-poisoning and rug-pull events')
  .option('--db <path>', 'audit database')
  .option('--server <name>', 'only this server')
  .option('--tool <name>', 'only this tool')
  .option('--kind <kind>', 'only this kind (new, rug_pull, poisoned, approved, restored, reset)')
  .addOption(new Option('-l, --limit <n>', 'how many rows').default(30).argParser((v) => parseInt(v, 10)))
  .option('--json', 'print JSON lines with full findings')
  .action((o: { db?: string; server?: string; tool?: string; kind?: string; limit: number; json?: boolean }) => {
    const store = openStore(o.db ?? defaultDb());
    const rows = store.listToolEvents({ server: o.server, tool: o.tool, kind: o.kind as ToolEventKind | undefined, limit: o.limit }).reverse();
    store.close();
    if (o.json) {
      for (const r of rows) process.stdout.write(JSON.stringify(r) + '\n');
      return;
    }
    if (!rows.length) return void process.stdout.write('No tool events logged yet.\n');
    process.stdout.write(formatToolEvents(rows) + '\n');
  });

toolsCmd
  .command('diff')
  .description('Show what changed between a pinned tool definition and the new version')
  .argument('<server>')
  .argument('<tool>')
  .option('--db <path>', 'audit database')
  .action((server: string, tool: string, o: { db?: string }) => {
    const store = openStore(o.db ?? defaultDb());
    const pin = store.getToolPin(server, tool);
    store.close();
    if (!pin) throw new Error(`no pin found for ${server} → ${tool}`);
    if (pin.status !== 'changed' || !pin.pending_definition) {
      return void process.stdout.write(`${server} → ${tool} matches its pinned definition (${pin.hash.slice(0, 12)}).\n`);
    }
    const diffs = diffTools(JSON.parse(pin.definition), JSON.parse(pin.pending_definition));
    let out = `${server} → ${tool}: ${pin.hash.slice(0, 12)} → ${(pin.pending_hash ?? '').slice(0, 12)}\n`;
    for (const d of diffs) {
      out += `  ${d.field} (${d.change})\n`;
      if (d.before !== undefined) out += `    - ${d.before}\n`;
      if (d.after !== undefined) out += `    + ${d.after}\n`;
    }
    process.stdout.write(out);
  });

toolsCmd
  .command('approve')
  .description('Trust the pending changed definition for a tool (or all changed tools on a server)')
  .argument('<server>')
  .argument('[tool]')
  .option('--db <path>', 'audit database')
  .action((server: string, tool: string | undefined, o: { db?: string }) => {
    const store = openStore(o.db ?? defaultDb());
    try {
      const targets = store.listToolPins({ server, status: 'changed' }).filter((p) => !tool || p.tool === tool);
      const count = store.approveToolPin(server, tool);
      if (!count) throw new Error(tool ? `no pending change for ${server} → ${tool}` : `no pending changes for ${server}`);
      const at = Date.now();
      for (const p of targets) {
        store.recordToolEvent({ server, tool: p.tool, kind: 'approved', hash: p.pending_hash ?? undefined, prevHash: p.hash, action: 'approve', at });
      }
      process.stdout.write(`Approved ${count} tool${count === 1 ? '' : 's'} on ${server}.\n`);
    } finally {
      store.close();
    }
  });

toolsCmd
  .command('reset')
  .description('Forget pinned hash(es) so they are re-pinned on the next tools/list')
  .argument('<server>')
  .argument('[tool]')
  .option('--db <path>', 'audit database')
  .action((server: string, tool: string | undefined, o: { db?: string }) => {
    const store = openStore(o.db ?? defaultDb());
    try {
      const targets = store.listToolPins({ server }).filter((p) => !tool || p.tool === tool);
      const count = store.resetToolPin(server, tool);
      if (!count) throw new Error(tool ? `no pin found for ${server} → ${tool}` : `no pins found for ${server}`);
      const at = Date.now();
      for (const p of targets) {
        store.recordToolEvent({ server, tool: p.tool, kind: 'reset', prevHash: p.hash, action: 'allow', at });
      }
      process.stdout.write(`Reset ${count} pin${count === 1 ? '' : 's'} on ${server}.\n`);
    } finally {
      store.close();
    }
  });

function formatPins(rows: ToolPinRow[]): string {
  const head = ['SERVER', 'TOOL', 'STATUS', 'HASH', 'PENDING', 'LAST SEEN'];
  const body = rows.map((r) => [
    r.server,
    r.tool,
    r.status,
    r.hash.slice(0, 12),
    r.pending_hash ? r.pending_hash.slice(0, 12) : '',
    new Date(r.last_seen).toISOString().replace('T', ' ').slice(0, 19),
  ]);
  const widths = head.map((h, i) => Math.max(h.length, ...body.map((b) => b[i]!.length)));
  return [head, ...body].map((cols) => cols.map((c, i) => c.padEnd(widths[i]!)).join('  ').trimEnd()).join('\n');
}

function formatToolEvents(rows: ToolEventRow[]): string {
  const head = ['TIME', 'SERVER', 'TOOL', 'EVENT', 'SEVERITY', 'ACTION', 'DETAIL'];
  const body = rows.map((r) => [
    new Date(r.created_at).toISOString().slice(11, 23),
    r.server,
    r.tool,
    r.kind,
    r.severity ?? '',
    r.action,
    r.kind === 'rug_pull' || r.kind === 'approved'
      ? `${(r.prev_hash ?? '').slice(0, 8)} → ${(r.hash ?? '').slice(0, 8)}`
      : r.kind === 'poisoned' && r.findings
        ? (() => { try { return (JSON.parse(r.findings) as { rule: string }[]).map((f) => f.rule).join(', '); } catch { return ''; } })()
        : r.hash ? r.hash.slice(0, 12) : '',
  ]);
  const widths = head.map((h, i) => Math.max(h.length, ...body.map((b) => b[i]!.length)));
  return [head, ...body].map((cols) => cols.map((c, i) => c.padEnd(widths[i]!)).join('  ').trimEnd()).join('\n');
}

program
  .command('outputs')
  .description('Show prompt-injection detection and secret/PII redaction events')
  .option('--db <path>', 'audit database')
  .option('--server <name>', 'only this server')
  .option('--tool <name>', 'only this tool')
  .option('--kind <kind>', 'only this kind (injection, redaction)')
  .addOption(new Option('-l, --limit <n>', 'how many rows').default(30).argParser((v) => parseInt(v, 10)))
  .option('--json', 'print JSON lines with full findings')
  .action((o: { db?: string; server?: string; tool?: string; kind?: string; limit: number; json?: boolean }) => {
    const store = openStore(o.db ?? defaultDb());
    const rows = store.listOutputEvents({ server: o.server, tool: o.tool, kind: o.kind as OutputEventKind | undefined, limit: o.limit }).reverse();
    store.close();
    if (o.json) {
      for (const r of rows) process.stdout.write(JSON.stringify(r) + '\n');
      return;
    }
    if (!rows.length) return void process.stdout.write('No output events logged yet.\n');
    process.stdout.write(formatOutputEvents(rows) + '\n');
  });

function formatOutputEvents(rows: OutputEventRow[]): string {
  const head = ['TIME', 'SERVER', 'TOOL', 'EVENT', 'SEVERITY', 'SCORE', 'ACTION', 'DETAIL'];
  const body = rows.map((r) => [
    new Date(r.created_at).toISOString().slice(11, 23),
    r.server,
    r.tool ?? '',
    r.kind,
    r.severity ?? '',
    r.score !== null ? r.score.toFixed(2) : '',
    r.action,
    r.findings
      ? (() => {
          try {
            const arr = JSON.parse(r.findings) as { rule: string; count?: number }[];
            return arr.map((f) => (f.count ? `${f.rule}×${f.count}` : f.rule)).join(', ');
          } catch {
            return '';
          }
        })()
      : '',
  ]);
  const widths = head.map((h, i) => Math.max(h.length, ...body.map((b) => b[i]!.length)));
  return [head, ...body].map((cols) => cols.map((c, i) => c.padEnd(widths[i]!)).join('  ').trimEnd()).join('\n');
}

function formatApproval(a: ApprovalRow): string {
  const left = Math.round((a.expires_at - Date.now()) / 1000);
  const when = new Date(a.created_at).toISOString().replace('T', ' ').slice(0, 19);
  const expiry = a.status === 'pending' ? (left > 0 ? `  expires in ${left}s` : '  expiring') : '';
  return `#${a.id}  ${a.status.padEnd(8)}  ${when}  ${a.server} → ${a.tool}  rule: ${a.rule ?? '-'}${expiry}\n` +
    `    args: ${a.args ?? '{}'}`;
}

function formatTable(rows: CallRow[]): string {
  const head = ['TIME', 'SESSION', 'SERVER', 'DIR', 'CALL', 'STATUS', 'RULE', 'MS'];
  const body = rows.map((r) => [
    new Date(r.started_at).toISOString().slice(11, 23),
    r.session_id.slice(0, 8),
    r.server,
    r.direction === 'client_to_server' ? '→' : '←',
    r.tool ? `${r.method} ${r.tool}` : r.method,
    r.status === 'blocked' ? `blocked (${r.decision})` : r.decision === 'approved' ? `${r.status} (approved)` : r.status,
    r.decision && r.decision !== 'allow' ? (r.rule ?? '') : '',
    r.latency_ms === null ? '' : r.latency_ms.toFixed(1),
  ]);
  const widths = head.map((h, i) => Math.max(h.length, ...body.map((b) => b[i]!.length)));
  return [head, ...body].map((cols) => cols.map((c, i) => c.padEnd(widths[i]!)).join('  ').trimEnd()).join('\n');
}

program
  .command('serve')
  .description('Run AgentWall as a Streamable HTTP MCP firewall server with an optional dashboard')
  .usage('[options] [-- <command> [args...]]')
  .argument('[command]', 'single upstream stdio command (when not using --config)')
  .argument('[args...]', 'arguments for the upstream command')
  .option('-c, --config <file>', 'YAML server config file (supports multiple stdio/http upstreams and Postgres)')
  .option('-n, --name <name>', 'upstream server name when using -- <command>')
  .option('--host <host>', 'bind address (default: 127.0.0.1)')
  .option('--port <port>', 'listen port (default: 8787)', (v) => parseInt(v, 10))
  .option('-p, --policy <file>', 'policy file (reloaded on change)')
  .option('--db <path>', 'SQLite audit database (default: $AGENTWALL_DB or ~/.agentwall/audit.db)')
  .option('--postgres <url>', 'Postgres connection string (requires optional "pg" package)')
  .option('--token <token>', 'require Authorization: Bearer <token> on /mcp and /api')
  .option('--no-dashboard', 'disable the embedded web dashboard')
  .option('--no-audit', 'disable the local SQLite audit log')
  .option('--no-notify', 'disable desktop notifications')
  .option('--no-pin', 'disable tool definition hash pinning')
  .option('--no-scan', 'disable tool description poisoning scans')
  .option('--no-output-scan', 'disable prompt-injection scanning on tool outputs')
  .option('--no-redact', 'disable secret redaction on tool outputs')
  .option('--redact-pii', 'also redact PII from tool outputs')
  .passThroughOptions()
  .action(async (command: string | undefined, args: string[], o: {
    config?: string; name?: string; host?: string; port?: number; policy?: string; db?: string; postgres?: string;
    token?: string; dashboard: boolean; audit: boolean; notify: boolean; pin: boolean; scan: boolean;
    outputScan: boolean; redact: boolean; redactPii?: boolean;
  }) => {
    const cfg = o.config ? loadServerConfigFile(o.config) : undefined;
    let upstreams: Record<string, UpstreamConfig>;
    if (cfg) {
      upstreams = cfg.upstreams;
    } else if (command) {
      const name = o.name ?? deriveServerName(command, args);
      upstreams = { [name]: { type: 'stdio', command, args, env: {} } };
    } else {
      throw new Error('provide either --config <file> or -- <command> [args...]');
    }

    const policyFile = o.policy ?? cfg?.policyFile ?? process.env.AGENTWALL_POLICY;
    let engine = policyFile ? new PolicyEngine(loadPolicyFile(policyFile)) : undefined;
    for (const w of engine?.policy.warnings ?? []) err(`warning: ${w}`);

    let audit: AuditStore | undefined;
    if (o.audit) {
      try {
        audit = openStore(o.db ?? cfg?.sqlitePath ?? defaultDb());
      } catch (e) {
        err(`audit log disabled: ${(e as Error).message}`);
      }
    }

    const pgUrl = o.postgres ?? cfg?.postgresUrl;
    const postgres = pgUrl ? await PostgresStore.connect(pgUrl) : undefined;

    const server = new AgentWallServer({
      host: o.host ?? cfg?.host ?? '127.0.0.1',
      port: o.port ?? cfg?.port ?? 8787,
      bearerToken: o.token ?? cfg?.bearerToken ?? process.env.AGENTWALL_TOKEN,
      upstreams,
      audit,
      postgres,
      policy: () => engine,
      dashboardEnabled: o.dashboard && (cfg?.dashboardEnabled ?? true),
      notify: o.notify ? desktopNotify : undefined,
      tools: { ...(o.pin ? {} : { pin: false }), ...(o.scan ? {} : { scan: false }) },
      outputGuard: {
        ...(o.outputScan ? {} : { scan: false }),
        ...(o.redact ? {} : { redactSecrets: false }),
        ...(o.redactPii ? { redactPii: true } : {}),
      },
    });

    const unwatch = policyFile
      ? watchPolicy(policyFile, (p) => {
          engine = engine!.withPolicy(p);
          server.policyChanged();
        }, err)
      : undefined;

    const url = await server.start();
    process.stdout.write(`AgentWall listening on ${url}\n`);
    for (const name of Object.keys(upstreams)) process.stdout.write(`  MCP:       ${url}/mcp/${name}\n`);
    if (o.dashboard && (cfg?.dashboardEnabled ?? true)) process.stdout.write(`  Dashboard: ${url}/\n`);

    const shutdown = async () => {
      unwatch?.();
      await server.close();
      await postgres?.close();
      audit?.close();
      process.exit(0);
    };
    for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP'] as const) process.on(sig, () => void shutdown());
  });

program.parseAsync().catch((e) => {
  process.stderr.write(`agentwall: ${(e as Error).message}\n`);
  process.exit(1);
});
