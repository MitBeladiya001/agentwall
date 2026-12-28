#!/usr/bin/env node
import { Command, Option } from 'commander';
import { mkdirSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { AuditStore, type CallRow } from '../audit/store.js';
import { StdioProxy } from '../proxy/stdio-proxy.js';
import { deriveServerName } from '../name.js';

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
  .option('--no-audit', 'do not write an audit log')
  .passThroughOptions()
  .action(async (command: string, args: string[], o: { name?: string; db?: string; audit: boolean }) => {
    let audit: AuditStore | undefined;
    if (o.audit) {
      try {
        audit = openStore(o.db ?? defaultDb());
      } catch (e) {
        err(`audit log disabled: ${(e as Error).message}`);
      }
    }
    const proxy = new StdioProxy({ command, args, serverName: o.name ?? deriveServerName(command, args), audit });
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

function formatTable(rows: CallRow[]): string {
  const head = ['TIME', 'SESSION', 'SERVER', 'DIR', 'CALL', 'STATUS', 'MS'];
  const body = rows.map((r) => [
    new Date(r.started_at).toISOString().slice(11, 23),
    r.session_id.slice(0, 8),
    r.server,
    r.direction === 'client_to_server' ? '→' : '←',
    r.tool ? `${r.method} ${r.tool}` : r.method,
    r.status,
    r.latency_ms === null ? '' : r.latency_ms.toFixed(1),
  ]);
  const widths = head.map((h, i) => Math.max(h.length, ...body.map((b) => b[i]!.length)));
  return [head, ...body].map((cols) => cols.map((c, i) => c.padEnd(widths[i]!)).join('  ').trimEnd()).join('\n');
}

program.parseAsync().catch((e) => {
  err((e as Error).message);
  process.exit(1);
});
