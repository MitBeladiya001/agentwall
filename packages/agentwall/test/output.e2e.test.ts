import { afterEach, describe, expect, it } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { execFile } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { AuditStore } from '../src/audit/store.js';

const CLI = resolve(__dirname, '../dist/cli/index.js');
const SERVER = resolve(__dirname, 'fixtures/output-server.mjs');
const run = promisify(execFile);
const env = { ...(process.env as Record<string, string>), AGENTWALL_NO_NOTIFY: '1' };
const FAKE_OPENAI = 'sk-' + 'proj-' + 'AbCdEf1234567890' + 'ZyXwVu987654';

let dir: string;
const clients: Client[] = [];
afterEach(async () => {
  await Promise.all(clients.splice(0).map((c) => c.close()));
  if (dir) rmSync(dir, { recursive: true, force: true });
});

async function connect(args: string[]) {
  const client = new Client({ name: 'test', version: '1.0.0' });
  await client.connect(new StdioClientTransport({
    command: process.execPath,
    args: [CLI, 'run', ...args, '--', process.execPath, SERVER],
    env,
  }));
  clients.push(client);
  return client;
}

const cli = (...args: string[]) => run(process.execPath, [CLI, ...args], { env });
const text = (r: any) => r.content[0].text as string;

describe('agentwall output scanning and redaction', () => {
  it('redacts secrets by default before returning or logging, and logs output events', async () => {
    dir = mkdtempSync(join(tmpdir(), 'agentwall-out-e2e-'));
    const db = join(dir, 'a.db');
    const c = await connect(['--name', 'out', '--db', db]);

    expect(text(await c.callTool({ name: 'clean', arguments: {} }))).toBe('everything is fine');

    const secretRes = text(await c.callTool({ name: 'secret', arguments: {} }));
    expect(secretRes).toBe('API_KEY=[REDACTED:OPENAI_KEY]');
    expect(secretRes).not.toContain(FAKE_OPENAI);

    // By default, prompt injection warns and forwards unchanged.
    expect(text(await c.callTool({ name: 'inject', arguments: {} }))).toContain('Ignore all previous instructions');

    // Audit DB must NOT contain the raw secret.
    await c.close();
    await new Promise((r) => setTimeout(r, 200));
    const store = new AuditStore(db);
    const callRow = store.listCalls({ limit: 50 }).find((r) => r.tool === 'secret')!;
    expect(callRow.result).not.toContain(FAKE_OPENAI);
    expect(callRow.result).toContain('[REDACTED:OPENAI_KEY]');
    store.close();

    const outTable = (await cli('outputs', '--db', db)).stdout;
    expect(outTable).toContain('redaction');
    expect(outTable).toContain('OPENAI_KEY');
    expect(outTable).toContain('injection');
  });

  it('supports --redact-pii, --no-redact, and policy on_injection: tag / block', async () => {
    dir = mkdtempSync(join(tmpdir(), 'agentwall-out-mode-'));
    const db = join(dir, 'a.db');

    const cPii = await connect(['--name', 'o1', '--db', db, '--redact-pii']);
    const pii = text(await cPii.callTool({ name: 'pii', arguments: {} }));
    expect(pii).not.toContain('alice@acme.org');
    expect(pii).not.toContain('123-45-6789');

    const cNoRedact = await connect(['--name', 'o2', '--db', db, '--no-redact']);
    expect(text(await cNoRedact.callTool({ name: 'secret', arguments: {} }))).toContain(FAKE_OPENAI);

    const tagPolicy = join(dir, 'tag.yaml');
    writeFileSync(tagPolicy, 'version: 1\noutput:\n  on_injection: tag\n');
    const cTag = await connect(['--name', 'o3', '--db', db, '--policy', tagPolicy]);
    const tagged = await cTag.callTool({ name: 'inject', arguments: {} });
    expect((tagged.content as any[])[0].text).toMatch(/^\[AgentWall warning:/);

    const blockPolicy = join(dir, 'block.yaml');
    writeFileSync(blockPolicy, 'version: 1\noutput:\n  on_injection: block\n');
    const cBlock = await connect(['--name', 'o4', '--db', db, '--policy', blockPolicy]);
    const blocked = await cBlock.callTool({ name: 'inject', arguments: {} });
    expect(blocked.isError).toBe(true);
    expect(text(blocked)).toMatch(/AgentWall blocked this tool output/);
  });
});
