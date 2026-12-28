import { afterEach, describe, expect, it, vi } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { ElicitRequestSchema, ToolListChangedNotificationSchema } from '@modelcontextprotocol/sdk/types.js';
import { execFile } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { promisify } from 'node:util';

const CLI = resolve(__dirname, '../dist/cli/index.js');
const ECHO = resolve(__dirname, 'fixtures/echo-server.mjs');
const run = promisify(execFile);
const env = { ...(process.env as Record<string, string>), AGENTWALL_NO_NOTIFY: '1', AGENTWALL_TEST_SECRET: 'xyz' };

const POLICY = `
version: 1
approval: { timeout: 10s }
rules:
  - tool: fail
    action: deny
  - name: no-secrets
    tool: env
    action: deny
    reason: secrets stay secret
    when: { name: { regex: SECRET } }
  - name: ask-me
    tool: echo
    action: approve
    when: { message: { equals: needs approval } }
`;

let dir: string;
const clients: Client[] = [];
afterEach(async () => {
  await Promise.all(clients.splice(0).map((c) => c.close()));
  rmSync(dir, { recursive: true, force: true });
});

function files(policy = POLICY) {
  dir = mkdtempSync(join(tmpdir(), 'agentwall-e2e-'));
  const policyFile = join(dir, 'policy.yaml');
  writeFileSync(policyFile, policy);
  return { policyFile, db: join(dir, 'a.db') };
}

async function connect(policyFile: string, db: string, capabilities: Record<string, unknown> = {}) {
  const client = new Client({ name: 'test', version: '1.0.0' }, { capabilities });
  await client.connect(new StdioClientTransport({
    command: process.execPath,
    args: [CLI, 'run', '--name', 'echo', '--db', db, '--policy', policyFile, '--', process.execPath, ECHO],
    env,
  }));
  clients.push(client);
  return client;
}

const cli = (...args: string[]) => run(process.execPath, [CLI, ...args], { env });
const text = (r: any) => r.content[0].text as string;

describe('agentwall run --policy', () => {
  it('hides denied tools, blocks denied calls and lets the rest through', async () => {
    const { policyFile, db } = files();
    const c = await connect(policyFile, db);
    expect((await c.listTools()).tools.map((t) => t.name).sort()).toEqual(['echo', 'env']);

    const blocked = await c.callTool({ name: 'env', arguments: { name: 'AGENTWALL_TEST_SECRET' } });
    expect(blocked.isError).toBe(true);
    expect(text(blocked)).toBe('AgentWall blocked this call: secrets stay secret (policy rule: no-secrets)');
    expect(text(await c.callTool({ name: 'env', arguments: { name: 'AGENTWALL_NO_NOTIFY' } }))).toBe('1');
    expect(text(await c.callTool({ name: 'fail', arguments: {} }))).toMatch(/not allowed \(policy rule: rule #1\)/);
  });

  it('waits for `agentwall approve` from another terminal', async () => {
    const { policyFile, db } = files();
    const c = await connect(policyFile, db);
    const pending = c.callTool({ name: 'echo', arguments: { message: 'needs approval' } });

    let id = '';
    await vi.waitFor(async () => {
      const { stdout } = await cli('approvals', '--db', db);
      id = /^#(\d+)/m.exec(stdout)?.[1] ?? '';
      expect(stdout).toContain('echo');
      expect(stdout).toContain('ask-me');
      expect(id).not.toBe('');
    }, { timeout: 5000, interval: 100 });

    const { stdout } = await cli('approve', id, '--db', db);
    expect(stdout).toMatch(/approved/);
    expect(text(await pending)).toBe('needs approval');
    await expect(cli('deny', id, '--db', db)).rejects.toMatchObject({ stderr: expect.stringMatching(/already approved/) });
  });

  it('asks through MCP elicitation when the client supports it', async () => {
    const { policyFile, db } = files();
    const c = await connect(policyFile, db, { elicitation: {} });
    const asked: string[] = [];
    c.setRequestHandler(ElicitRequestSchema, async (req) => {
      asked.push(req.params.message);
      return { action: 'accept', content: { approve: true } };
    });
    expect(text(await c.callTool({ name: 'echo', arguments: { message: 'needs approval' } }))).toBe('needs approval');
    expect(asked[0]).toContain('"echo"');
  });

  it('reloads the policy when the file changes and tells the client', async () => {
    const { policyFile, db } = files();
    const c = await connect(policyFile, db);
    let changed = 0;
    c.setNotificationHandler(ToolListChangedNotificationSchema, async () => { changed++; });
    expect(text(await c.callTool({ name: 'echo', arguments: { message: 'hi' } }))).toBe('hi');

    writeFileSync(policyFile, 'version: 1\nrules: [{ tool: echo, action: deny }]\n');
    await vi.waitFor(() => expect(changed).toBe(1), { timeout: 5000 });
    expect((await c.callTool({ name: 'echo', arguments: { message: 'hi' } })).isError).toBe(true);
    expect((await c.listTools()).tools.map((t) => t.name)).not.toContain('echo');

    // A broken edit keeps the last good policy instead of opening the gates.
    writeFileSync(policyFile, 'version: 1\nrules: [{ tool: echo, action: nope }]\n');
    await new Promise((r) => setTimeout(r, 1500));
    expect((await c.callTool({ name: 'echo', arguments: { message: 'hi' } })).isError).toBe(true);
  });

  it('refuses to start with an invalid policy', async () => {
    const { policyFile, db } = files('version: 1\ndefault: maybe\n');
    await expect(run(process.execPath, [CLI, 'run', '--db', db, '--policy', policyFile, '--', process.execPath, ECHO], { env }))
      .rejects.toMatchObject({ code: 1, stderr: expect.stringContaining('default') });
  });
});

describe('agentwall policy', () => {
  it('check: validates a file and prints a summary', async () => {
    const { policyFile } = files();
    const { stdout } = await cli('policy', 'check', policyFile);
    expect(stdout).toMatch(/OK: 3 rules, 0 limits, default allow/);

    writeFileSync(policyFile, 'version: 1\nrules: [{ tool: x, action: deny, when: { p: { glob: "/home/**" } } }]\n');
    expect((await cli('policy', 'check', policyFile)).stdout).toMatch(/warning: .*looks like a path/);

    writeFileSync(policyFile, 'version: 1\nrules: [{ tool: x, action: nope }]\n');
    await expect(cli('policy', 'check', policyFile)).rejects.toMatchObject({ code: 1, stderr: expect.stringContaining('rules.0.action') });
  });

  it('test: shows what would happen to a call', async () => {
    const { policyFile } = files();
    const t = async (...a: string[]) => (await cli('policy', 'test', policyFile, ...a)).stdout;
    expect(await t('--tool', 'env', '--args', '{"name":"MY_SECRET"}')).toMatch(/^deny\s+rule: no-secrets\s+reason: secrets stay secret/m);
    expect(await t('--tool', 'echo', '--args', '{"message":"needs approval"}')).toMatch(/^approve\s+rule: ask-me/m);
    expect(await t('--tool', 'echo')).toMatch(/^allow\s+rule: default/m);
    expect(await t('--tool', 'fail')).toMatch(/hidden from tools\/list/);
    await expect(cli('policy', 'test', policyFile, '--tool', 'x', '--args', '{oops')).rejects.toMatchObject({ code: 1 });
  });
});
