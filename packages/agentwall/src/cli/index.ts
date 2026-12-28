#!/usr/bin/env node
import { Command, Option } from 'commander';
import { mkdirSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { AuditStore, type ApprovalRow, type CallRow } from '../audit/store.js';
import { StdioProxy } from '../proxy/stdio-proxy.js';
import { deriveServerName } from '../name.js';
import { loadPolicyFile } from '../policy/load.js';
import { PolicyEngine } from '../policy/engine.js';
import { watchPolicy } from '../policy/watch.js';
import { desktopNotify } from '../notify.js';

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
  .passThroughOptions()
  .action(async (command: string, args: string[], o: { name?: string; db?: string; policy?: string; audit: boolean; notify: boolean }) => {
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
    const proxy = new StdioProxy({
      command, args, serverName: o.name ?? deriveServerName(command, args), audit,
      policy: () => engine,
      notify: o.notify ? desktopNotify : undefined,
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

program.parseAsync().catch((e) => {
  process.stderr.write(`agentwall: ${(e as Error).message}\n`);
  process.exit(1);
});
