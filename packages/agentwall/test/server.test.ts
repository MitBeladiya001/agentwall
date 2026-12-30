import { describe, expect, it } from 'vitest';
import { ServerConfigError, parseServerConfig } from '../src/server/config.js';
import { POSTGRES_MIGRATIONS, PostgresStore, type PgPoolLike } from '../src/audit/postgres.js';

function fakePool() {
  const queries: { text: string; values?: unknown[] }[] = [];
  let nextId = 1;
  const pool: PgPoolLike = {
    async query<R = Record<string, unknown>>(text: string, values?: unknown[]) {
      queries.push({ text, values });
      if (text.includes('SELECT version FROM agentwall_migrations')) return { rows: [] as R[] };
      if (text.includes('RETURNING id')) return { rows: [{ id: nextId++ }] as R[] };
      if (text.startsWith('UPDATE') || text.startsWith('DELETE')) return { rows: [] as R[], rowCount: 1 };
      return { rows: [] as R[] };
    },
    async end() {},
  };
  return { pool, queries };
}

describe('parseServerConfig', () => {
  it('parses stdio and http upstreams and expands ${ENV_VAR}', () => {
    const cfg = parseServerConfig(`
version: 1
listen: { host: 127.0.0.1, port: 9000 }
auth: { bearer_token: "\${API_TOK}" }
policy: ./policy.yaml
database:
  sqlite: ./audit.db
  postgres: "\${PG_URL}"
upstreams:
  local:
    command: node
    args: [server.mjs]
    cwd: ./sub
  remote:
    type: http
    url: http://127.0.0.1:9001/mcp
    headers:
      Authorization: "Bearer \${REMOTE_TOK}"
`, {
      baseDir: '/app',
      env: { API_TOK: 'secret-1', PG_URL: 'postgres://u:p@h/db', REMOTE_TOK: 'rem-2' },
    });

    expect(cfg).toMatchObject({
      host: '127.0.0.1',
      port: 9000,
      bearerToken: 'secret-1',
      policyFile: '/app/policy.yaml',
      sqlitePath: '/app/audit.db',
      postgresUrl: 'postgres://u:p@h/db',
      dashboardEnabled: true,
    });
    expect(cfg.upstreams.local).toEqual({ type: 'stdio', command: 'node', args: ['server.mjs'], env: {}, cwd: '/app/sub' });
    expect(cfg.upstreams.remote).toEqual({ type: 'http', url: 'http://127.0.0.1:9001/mcp', headers: { Authorization: 'Bearer rem-2' } });
  });

  it('fails closed on missing env vars, empty upstreams, or unknown keys', () => {
    expect(() => parseServerConfig('version: 1\nauth: { bearer_token: "${MISSING}" }\nupstreams: { a: { command: node } }', { baseDir: '/', env: {} }))
      .toThrow(ServerConfigError);
    expect(() => parseServerConfig('version: 1\nupstreams: {}', { baseDir: '/' }))
      .toThrow(/at least one upstream/);
    expect(() => parseServerConfig('version: 1\nunknown_key: true\nupstreams: { a: { command: node } }', { baseDir: '/' }))
      .toThrow(ServerConfigError);
  });
});

describe('PostgresStore', () => {
  it('applies all schema migrations and runs parameterized queries', async () => {
    const { pool, queries } = fakePool();
    const pg = new PostgresStore(pool);

    await pg.migrate();
    const migrationCalls = queries.filter((q) => q.text.includes('INSERT INTO agentwall_migrations'));
    expect(migrationCalls).toHaveLength(POSTGRES_MIGRATIONS.length);

    const callId = await pg.recordRequest({
      sessionId: 's1', server: 'fs', direction: 'client_to_server', rpcId: 1,
      method: 'tools/call', params: { name: 'read_file', arguments: { path: 'a' } }, startedAt: 10,
    });
    expect(callId).toBe(1);
    await pg.recordDecision(callId, { decision: 'allow', rule: 'default' });
    await pg.recordResponse(callId, { result: { content: [] }, isError: false, endedAt: 20 });

    const aId = await pg.createApproval({
      callId, sessionId: 's1', server: 'fs', tool: 'delete', args: {}, rule: 'r', reason: undefined, createdAt: 10, expiresAt: 100,
    });
    expect(await pg.decideApproval(aId, 'approved', 'dashboard', 20)).toBe(true);

    await pg.upsertToolPin({ server: 'fs', tool: 'read_file', hash: 'h1', definition: '{}', at: 10 });
    await pg.markToolChanged({ server: 'fs', tool: 'read_file', pendingHash: 'h2', pendingDefinition: '{}', at: 20 });
    expect(await pg.approveToolPin('fs', 'read_file', 30)).toBe(1);
    expect(await pg.resetToolPin('fs', 'read_file')).toBe(1);

    await pg.recordToolEvent({ server: 'fs', tool: 'read_file', kind: 'rug_pull', severity: 'high', action: 'block', at: 20 });
    await pg.recordOutputEvent({ callId, server: 'fs', tool: 'read_file', kind: 'redaction', severity: 'high', findings: [{ rule: 'OPENAI_KEY', count: 1 }], action: 'redact', at: 20 });
    await pg.listCalls({ limit: 10, server: 'fs', sessionId: 's1' });
    await pg.listApprovals({ status: 'pending' });
    await pg.listToolPins({ server: 'fs', status: 'pinned' });
    await pg.listToolEvents({ server: 'fs', kind: 'rug_pull' });
    await pg.listOutputEvents({ server: 'fs', kind: 'redaction' });
    await pg.close();

    // Ensure parameterized SQL placeholders ($1, ...) are used rather than interpolated values.
    const insertCall = queries.find((q) => q.text.includes('INSERT INTO calls'))!;
    expect(insertCall.text).toContain('$1');
    expect(insertCall.values).toContain('read_file');
  });

  it('throws a clear install hint when the optional pg package is missing', async () => {
    await expect(PostgresStore.connect('postgres://localhost/test')).rejects.toThrow(/npm install pg/);
  });
});
