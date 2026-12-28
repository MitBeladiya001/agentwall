import { afterEach, describe, expect, it } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { AuditStore } from '../src/audit/store.js';

const CLI = resolve(__dirname, '../dist/cli/index.js');
const ECHO = resolve(__dirname, 'fixtures/echo-server.mjs');

let dir: string;
const clients: Client[] = [];

async function connect(viaProxy: boolean, db?: string, env: Record<string, string> = {}) {
  const transport = viaProxy
    ? new StdioClientTransport({
        command: process.execPath,
        args: [CLI, 'run', '--name', 'echo', '--db', db!, '--', process.execPath, ECHO],
        env: { ...(process.env as Record<string, string>), ...env },
      })
    : new StdioClientTransport({ command: process.execPath, args: [ECHO] });
  const client = new Client({ name: 'test', version: '1.0.0' });
  await client.connect(transport);
  clients.push(client);
  return client;
}

afterEach(async () => {
  await Promise.all(clients.splice(0).map((c) => c.close()));
  if (dir) rmSync(dir, { recursive: true, force: true });
});

describe('agentwall run (stdio proxy)', () => {
  it('is transparent: same answers as talking to the server directly', async () => {
    dir = mkdtempSync(join(tmpdir(), 'agentwall-'));
    const direct = await connect(false);
    const proxied = await connect(true, join(dir, 'a.db'));

    expect(proxied.getServerVersion()).toEqual(direct.getServerVersion());
    expect(await proxied.listTools()).toEqual(await direct.listTools());
    const args = { name: 'echo', arguments: { message: 'héllo ✓ "quoted"\nnewline' } };
    expect(await proxied.callTool(args)).toEqual(await direct.callTool(args));
    expect(await proxied.callTool({ name: 'fail', arguments: {} })).toEqual(
      await direct.callTool({ name: 'fail', arguments: {} }),
    );
  });

  it('passes the full environment through to the upstream server', async () => {
    dir = mkdtempSync(join(tmpdir(), 'agentwall-'));
    const c = await connect(true, join(dir, 'a.db'), { AGENTWALL_TEST_SECRET: 'xyz' });
    const r = await c.callTool({ name: 'env', arguments: { name: 'AGENTWALL_TEST_SECRET' } });
    expect(r.content).toEqual([{ type: 'text', text: 'xyz' }]);
  });

  it('writes every call to the audit log with latency', async () => {
    dir = mkdtempSync(join(tmpdir(), 'agentwall-'));
    const db = join(dir, 'a.db');
    const c = await connect(true, db);
    await c.callTool({ name: 'echo', arguments: { message: 'hi' } });
    await c.callTool({ name: 'fail', arguments: {} });
    await c.close();
    await new Promise((r) => setTimeout(r, 300)); // let the proxy flush and exit

    const store = new AuditStore(db);
    const rows = store.listCalls({ limit: 50 });
    store.close();

    const methods = rows.map((r) => r.method);
    expect(methods).toContain('initialize');
    expect(methods).toContain('notifications/initialized');
    const call = rows.find((r) => r.tool === 'echo')!;
    expect(call).toMatchObject({ server: 'echo', direction: 'client_to_server', status: 'ok' });
    expect(call.latency_ms).toBeGreaterThanOrEqual(0);
    expect(JSON.parse(call.result!).content[0].text).toBe('hi');
    expect(new Set(rows.map((r) => r.session_id)).size).toBe(1);
    // MCP reports tool failures inside the result (isError: true); the log must still say "error".
    expect(rows.find((r) => r.tool === 'fail')).toMatchObject({ status: 'error' });
  });
});
