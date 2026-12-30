import { afterEach, describe, expect, it } from 'vitest';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { AuditStore } from '../src/audit/store.js';
import { PolicyEngine } from '../src/policy/engine.js';
import { parsePolicy } from '../src/policy/load.js';
import { AgentWallServer } from '../src/server/http-server.js';

const ECHO = resolve(__dirname, 'fixtures/echo-server.mjs');
const OUTPUT = resolve(__dirname, 'fixtures/output-server.mjs');
const FAKE_OPENAI = 'sk-' + 'proj-' + 'AbCdEf1234567890' + 'ZyXwVu987654';

const cleanups: (() => Promise<void> | void)[] = [];
afterEach(async () => {
  for (const f of cleanups.splice(0).reverse()) await f();
});

async function startRemoteMock(): Promise<string> {
  const s: Server = createServer((req, res) => {
    if (req.method === 'DELETE') { res.writeHead(204); return void res.end(); }
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const msg = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': 'remote-1' });
      if (msg.method === 'initialize') {
        res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2025-11-25', capabilities: { tools: {} }, serverInfo: { name: 'remote', version: '1.0.0' } } }));
      } else if (msg.method === 'tools/call') {
        res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text: `remote:${msg.params.arguments?.msg}` }] } }));
      } else {
        res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { tools: [{ name: 'ping_remote', description: 'Remote ping' }] } }));
      }
    });
  });
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', () => r()));
  cleanups.push(() => new Promise<void>((r) => s.close(() => r())));
  return `http://127.0.0.1:${(s.address() as AddressInfo).port}/mcp`;
}

async function postMcp(url: string, body: unknown, headers: Record<string, string> = {}) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
  const sid = res.headers.get('mcp-session-id');
  const data = res.status === 202 || res.status === 204 ? undefined : await res.json();
  return { status: res.status, sid, data };
}

describe('AgentWallServer (Streamable HTTP + multi-upstream + dashboard)', () => {
  it('proxies stdio and remote HTTP upstreams, enforces policy/redaction/auth, and serves the dashboard API', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'agentwall-srv-'));
    const audit = new AuditStore(join(dir, 'a.db'));
    const remoteUrl = await startRemoteMock();
    const policy = new PolicyEngine(parsePolicy(`
version: 1
rules:
  - name: block-fail
    server: echo
    tool: fail
    action: deny
output:
  on_injection: block
`, { baseDir: dir, cwd: dir }));

    const srv = new AgentWallServer({
      host: '127.0.0.1',
      port: 0,
      bearerToken: 'top-secret',
      audit,
      policy: () => policy,
      upstreams: {
        echo: { type: 'stdio', command: process.execPath, args: [ECHO], env: {} },
        out: { type: 'stdio', command: process.execPath, args: [OUTPUT], env: {} },
        remote: { type: 'http', url: remoteUrl, headers: {} },
      },
      log: () => {},
    });
    const base = await srv.start();
    cleanups.push(async () => {
      await srv.close();
      audit.close();
      rmSync(dir, { recursive: true, force: true });
    });

    // Health is public; /mcp and /api require bearer token.
    const health = await (await fetch(`${base}/health`)).json();
    expect(health).toMatchObject({ status: 'ok', upstreams: ['echo', 'out', 'remote'], postgres: false });
    expect((await fetch(`${base}/api/stats`)).status).toBe(401);
    expect((await postMcp(`${base}/mcp/echo`, { jsonrpc: '2.0', id: 1, method: 'ping' })).status).toBe(401);

    const auth = { authorization: 'Bearer top-secret' };

    // Discovery endpoint lists all upstreams.
    const disc = await (await fetch(`${base}/mcp`, { headers: auth })).json();
    expect(disc.upstreams.map((u: any) => u.name)).toEqual(['echo', 'out', 'remote']);

    // 1. stdio upstream: initialize, allow echo, block fail.
    const init = await postMcp(`${base}/mcp/echo`, {
      jsonrpc: '2.0', id: 1, method: 'initialize',
      params: { protocolVersion: '2025-11-25', clientInfo: { name: 't', version: '1' }, capabilities: {} },
    }, auth);
    expect(init.status).toBe(200);
    expect(init.sid).toBeTruthy();

    const notif = await postMcp(`${base}/mcp/echo`, { jsonrpc: '2.0', method: 'notifications/initialized' }, { ...auth, 'mcp-session-id': init.sid! });
    expect(notif.status).toBe(202);

    const echoRes = await postMcp(`${base}/mcp/echo`, {
      jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'echo', arguments: { message: 'hello http' } },
    }, { ...auth, 'mcp-session-id': init.sid! });
    expect(echoRes.data.result.content[0].text).toBe('hello http');

    const failRes = await postMcp(`${base}/mcp/echo`, {
      jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'fail', arguments: {} },
    }, { ...auth, 'mcp-session-id': init.sid! });
    expect(failRes.data.result.isError).toBe(true);
    expect(failRes.data.result.content[0].text).toMatch(/block-fail/);

    // 2. output upstream: redacts secrets and blocks prompt injection.
    const outInit = await postMcp(`${base}/mcp/out`, {
      jsonrpc: '2.0', id: 1, method: 'initialize',
      params: { protocolVersion: '2025-11-25', clientInfo: { name: 't', version: '1' }, capabilities: {} },
    }, auth);
    const sec = await postMcp(`${base}/mcp/out`, {
      jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'secret', arguments: {} },
    }, { ...auth, 'mcp-session-id': outInit.sid! });
    expect(sec.data.result.content[0].text).toBe('API_KEY=[REDACTED:OPENAI_KEY]');
    expect(sec.data.result.content[0].text).not.toContain(FAKE_OPENAI);

    const inj = await postMcp(`${base}/mcp/out`, {
      jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'inject', arguments: {} },
    }, { ...auth, 'mcp-session-id': outInit.sid! });
    expect(inj.data.result.isError).toBe(true);
    expect(inj.data.result.content[0].text).toMatch(/AgentWall blocked this tool output/);

    // 3. remote HTTP upstream chaining.
    const remInit = await postMcp(`${base}/mcp/remote`, {
      jsonrpc: '2.0', id: 1, method: 'initialize',
      params: { protocolVersion: '2025-11-25', clientInfo: { name: 't', version: '1' }, capabilities: {} },
    }, auth);
    const remCall = await postMcp(`${base}/mcp/remote`, {
      jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'ping_remote', arguments: { msg: 'hi' } },
    }, { ...auth, 'mcp-session-id': remInit.sid! });
    expect(remCall.data.result.content[0].text).toBe('remote:hi');

    // 4. Dashboard HTML & REST API.
    const html = await (await fetch(`${base}/`)).text();
    expect(html).toContain('AgentWall Firewall Dashboard');

    const stats = await (await fetch(`${base}/api/stats`, { headers: auth })).json();
    expect(stats.blocked).toBeGreaterThanOrEqual(2);
    expect(stats.redactions).toBeGreaterThanOrEqual(1);
    expect(stats.injections).toBeGreaterThanOrEqual(1);
    expect(stats.sessions).toBe(3);

    const calls = await (await fetch(`${base}/api/calls?limit=20`, { headers: auth })).json();
    expect(calls.length).toBeGreaterThan(0);

    // 5. Session deletion.
    const del = await fetch(`${base}/mcp/echo`, { method: 'DELETE', headers: { ...auth, 'mcp-session-id': init.sid! } });
    expect(del.status).toBe(204);
    expect(srv.activeSessions).toBe(2);
  });
});
