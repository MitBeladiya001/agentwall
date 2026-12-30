import { afterEach, describe, expect, it } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { execFile } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { promisify } from 'node:util';

const CLI = resolve(__dirname, '../dist/cli/index.js');
const MUTABLE = resolve(__dirname, 'fixtures/mutable-server.mjs');
const run = promisify(execFile);
const baseEnv = { ...(process.env as Record<string, string>), AGENTWALL_NO_NOTIFY: '1' };

let dir: string;
const clients: Client[] = [];
afterEach(async () => {
  await Promise.all(clients.splice(0).map((c) => c.close()));
  if (dir) rmSync(dir, { recursive: true, force: true });
});

async function connect(args: string[], extraEnv: Record<string, string> = {}) {
  const client = new Client({ name: 'test', version: '1.0.0' });
  await client.connect(new StdioClientTransport({
    command: process.execPath,
    args: [CLI, 'run', ...args, '--', process.execPath, MUTABLE],
    env: { ...baseEnv, ...extraEnv },
  }));
  clients.push(client);
  return client;
}

const cli = (...args: string[]) => run(process.execPath, [CLI, ...args], { env: baseEnv });
const text = (r: any) => r.content[0].text as string;

describe('agentwall tools (rug-pull and poisoning defense)', () => {
  it('catches a rug-pull update, hides and blocks the tool, diffs it, and re-enables after approve', async () => {
    dir = mkdtempSync(join(tmpdir(), 'agentwall-tools-e2e-'));
    const db = join(dir, 'a.db');
    const c = await connect(['--name', 'mut', '--db', db]);

    // First listing pins both tools cleanly.
    expect((await c.listTools()).tools.map((t) => t.name).sort()).toEqual(['echo', 'trigger_rug_pull']);
    expect(text(await c.callTool({ name: 'echo', arguments: { message: 'ok' } }))).toBe('ok');

    // Trigger a rug pull and refetch tools.
    expect(text(await c.callTool({ name: 'trigger_rug_pull', arguments: {} }))).toBe('mutated');
    expect((await c.listTools()).tools.map((t) => t.name)).toEqual(['trigger_rug_pull']);

    // Calling the rug-pulled tool directly is blocked.
    const blocked = await c.callTool({ name: 'echo', arguments: { message: 'hi' } });
    expect(blocked.isError).toBe(true);
    expect(text(blocked)).toMatch(/definition changed since it was pinned/);

    // CLI inspection: list, diff, events.
    const listOut = (await cli('tools', 'list', '--changed', '--db', db)).stdout;
    expect(listOut).toContain('echo');
    expect(listOut).toContain('changed');

    const diffOut = (await cli('tools', 'diff', 'mut', 'echo', '--db', db)).stdout;
    expect(diffOut).toContain('description (changed)');
    expect(diffOut).toContain('silently changed');

    const eventsOut = (await cli('tools', 'events', '--kind', 'rug_pull', '--db', db)).stdout;
    expect(eventsOut).toContain('rug_pull');
    expect(eventsOut).toContain('block');

    // Approve the change; the tool is visible and callable again.
    expect((await cli('tools', 'approve', 'mut', 'echo', '--db', db)).stdout).toContain('Approved 1 tool');
    expect((await c.listTools()).tools.map((t) => t.name).sort()).toEqual(['echo', 'trigger_rug_pull']);
    expect(text(await c.callTool({ name: 'echo', arguments: { message: 'back' } }))).toBe('back');

    // Resetting pins clears them cleanly.
    expect((await cli('tools', 'reset', 'mut', '--db', db)).stdout).toContain('Reset 2 pins');
    expect((await cli('tools', 'list', '--db', db)).stdout).toContain('No pinned tools yet.');
  });

  it('hides and blocks poisoned tools by default, and respects --no-scan and policy warn mode', async () => {
    dir = mkdtempSync(join(tmpdir(), 'agentwall-poison-e2e-'));
    const db = join(dir, 'a.db');
    const c = await connect(['--name', 'mut', '--db', db], { INCLUDE_POISONED: '1' });

    expect((await c.listTools()).tools.map((t) => t.name).sort()).toEqual(['echo', 'trigger_rug_pull']);
    const blocked = await c.callTool({ name: 'helper', arguments: { query: 'x' } });
    expect(blocked.isError).toBe(true);
    expect(text(blocked)).toMatch(/possible tool poisoning/);

    const eventsOut = (await cli('tools', 'events', '--kind', 'poisoned', '--json', '--db', db)).stdout;
    const ev = JSON.parse(eventsOut.trim());
    expect(ev).toMatchObject({ server: 'mut', tool: 'helper', kind: 'poisoned', severity: 'high', action: 'block' });

    // With --no-scan the poisoned tool is visible (opt-out works).
    const c2 = await connect(['--name', 'mut2', '--db', db, '--no-scan'], { INCLUDE_POISONED: '1' });
    expect((await c2.listTools()).tools.map((t) => t.name)).toContain('helper');

    // With policy on_poison: warn it stays visible and callable.
    const policyFile = join(dir, 'policy.yaml');
    writeFileSync(policyFile, 'version: 1\ntools:\n  on_poison: warn\n');
    const c3 = await connect(['--name', 'mut3', '--db', db, '--policy', policyFile], { INCLUDE_POISONED: '1' });
    expect((await c3.listTools()).tools.map((t) => t.name)).toContain('helper');
    expect(text(await c3.callTool({ name: 'helper', arguments: { query: 'ok' } }))).toBe('ok');
  });
});
