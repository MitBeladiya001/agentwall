import { afterEach, describe, expect, it } from 'vitest';
import { AuditStore } from '../src/audit/store.js';

let store: AuditStore;
afterEach(() => store?.close());

describe('AuditStore', () => {
  it('records a request and completes it with a response and latency', () => {
    store = new AuditStore(':memory:');
    const id = store.recordRequest({
      sessionId: 's1', server: 'fs', direction: 'client_to_server', rpcId: 7,
      method: 'tools/call', params: { name: 'read_file', arguments: { path: '/tmp/a' } }, startedAt: 1000,
    });
    store.recordResponse(id, { result: { content: [] }, isError: false, endedAt: 1012.5 });

    const [row] = store.listCalls({ limit: 10 });
    expect(row).toMatchObject({
      session_id: 's1', server: 'fs', direction: 'client_to_server', rpc_id: '7',
      method: 'tools/call', tool: 'read_file', status: 'ok', latency_ms: 12.5,
    });
    expect(JSON.parse(row!.params!)).toEqual({ name: 'read_file', arguments: { path: '/tmp/a' } });
  });

  it('marks error responses and leaves unanswered requests pending', () => {
    store = new AuditStore(':memory:');
    const a = store.recordRequest({ sessionId: 's', server: 'x', direction: 'client_to_server', rpcId: 1, method: 'tools/call', params: {}, startedAt: 0 });
    store.recordRequest({ sessionId: 's', server: 'x', direction: 'client_to_server', rpcId: 2, method: 'ping', params: undefined, startedAt: 0 });
    store.recordResponse(a, { error: { code: -32602, message: 'bad' }, isError: true, endedAt: 3 });

    const rows = store.listCalls({ limit: 10 });
    expect(rows.map((r) => r.status).sort()).toEqual(['error', 'pending']);
  });

  it('records notifications as completed events', () => {
    store = new AuditStore(':memory:');
    store.recordNotification({ sessionId: 's', server: 'x', direction: 'server_to_client', method: 'notifications/tools/list_changed', params: {}, at: 5 });
    const [row] = store.listCalls({ limit: 1 });
    expect(row).toMatchObject({ kind: 'notification', status: 'ok', latency_ms: null });
  });

  it('truncates oversized payloads', () => {
    store = new AuditStore(':memory:', { maxPayloadBytes: 50 });
    const id = store.recordRequest({ sessionId: 's', server: 'x', direction: 'client_to_server', rpcId: 1, method: 'm', params: { big: 'y'.repeat(500) }, startedAt: 0 });
    store.recordResponse(id, { result: 'z'.repeat(500), isError: false, endedAt: 1 });
    const [row] = store.listCalls({ limit: 1 });
    expect(row!.params!.length).toBeLessThan(120);
    expect(row!.params).toContain('[truncated');
    expect(row!.truncated).toBe(1);
  });

  it('filters by session and server, newest first', () => {
    store = new AuditStore(':memory:');
    for (const [s, srv, t] of [['a', 'fs', 1], ['b', 'fs', 2], ['a', 'gh', 3]] as const) {
      store.recordRequest({ sessionId: s, server: srv, direction: 'client_to_server', rpcId: t, method: 'm', params: {}, startedAt: t });
    }
    expect(store.listCalls({ limit: 10, sessionId: 'a' }).map((r) => r.server)).toEqual(['gh', 'fs']);
    expect(store.listCalls({ limit: 10, server: 'fs' }).map((r) => r.session_id)).toEqual(['b', 'a']);
  });
});

describe('AuditStore migrations', () => {
  it('upgrades a phase-1 database in place and keeps its rows', async () => {
    const { mkdtempSync, rmSync } = await import('node:fs');
    const { tmpdir } = await import('node:os');
    const { join } = await import('node:path');
    const Database = (await import('better-sqlite3')).default;
    const dir = mkdtempSync(join(tmpdir(), 'agentwall-mig-'));
    const file = join(dir, 'old.db');
    const old = new Database(file);
    old.exec(`CREATE TABLE calls (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, server TEXT NOT NULL,
      direction TEXT NOT NULL, kind TEXT NOT NULL, rpc_id TEXT, method TEXT NOT NULL, tool TEXT, params TEXT, result TEXT,
      error TEXT, status TEXT NOT NULL, started_at REAL NOT NULL, ended_at REAL, latency_ms REAL, truncated INTEGER NOT NULL DEFAULT 0);
      INSERT INTO calls (session_id, server, direction, kind, method, status, started_at) VALUES ('old', 'fs', 'client_to_server', 'request', 'ping', 'ok', 1);`);
    old.close();

    store = new AuditStore(file);
    const [row] = store.listCalls({ limit: 5 });
    expect(row).toMatchObject({ session_id: 'old', decision: null, rule: null });
    expect(store.listApprovals({})).toEqual([]);
    expect(store.listToolPins({})).toEqual([]);
    expect(store.listToolEvents({})).toEqual([]);
    store.close();
    rmSync(dir, { recursive: true, force: true });
  });

  it('upgrades a phase-2 database in place and keeps its rows', async () => {
    const { mkdtempSync, rmSync } = await import('node:fs');
    const { tmpdir } = await import('node:os');
    const { join } = await import('node:path');
    const Database = (await import('better-sqlite3')).default;
    const dir = mkdtempSync(join(tmpdir(), 'agentwall-mig2-'));
    const file = join(dir, 'v2.db');
    const old = new Database(file);
    old.exec(`CREATE TABLE calls (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, server TEXT NOT NULL,
      direction TEXT NOT NULL, kind TEXT NOT NULL, rpc_id TEXT, method TEXT NOT NULL, tool TEXT, params TEXT, result TEXT,
      error TEXT, status TEXT NOT NULL, started_at REAL NOT NULL, ended_at REAL, latency_ms REAL, truncated INTEGER NOT NULL DEFAULT 0,
      decision TEXT, rule TEXT, reason TEXT);
      CREATE TABLE approvals (id INTEGER PRIMARY KEY AUTOINCREMENT, call_id INTEGER, session_id TEXT NOT NULL, server TEXT NOT NULL,
      tool TEXT NOT NULL, args TEXT, rule TEXT, reason TEXT, status TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL,
      decided_at REAL, decided_by TEXT);
      PRAGMA user_version = 2;
      INSERT INTO calls (session_id, server, direction, kind, method, status, started_at, decision) VALUES ('v2', 'fs', 'client_to_server', 'request', 'ping', 'ok', 1, 'allow');`);
    old.close();

    store = new AuditStore(file);
    expect(store.listCalls({ limit: 5 })[0]).toMatchObject({ session_id: 'v2', decision: 'allow' });
    store.upsertToolPin({ server: 'fs', tool: 'read', hash: 'abc', definition: '{}', at: 10 });
    expect(store.getToolPin('fs', 'read')).toMatchObject({ hash: 'abc', status: 'pinned' });
    store.close();
    rmSync(dir, { recursive: true, force: true });
  });
});

describe('AuditStore tool pins and events', () => {
  it('tracks pins, pending changes, approvals, resets, and events', () => {
    store = new AuditStore(':memory:');
    store.upsertToolPin({ server: 's', tool: 't1', hash: 'h1', definition: '{"name":"t1"}', at: 10 });
    store.markToolChanged({ server: 's', tool: 't1', pendingHash: 'h2', pendingDefinition: '{"name":"t1","description":"x"}', at: 20 });
    expect(store.listToolPins({ status: 'changed' })).toHaveLength(1);
    expect(store.approveToolPin('s', 't1', 30)).toBe(1);
    expect(store.getToolPin('s', 't1')).toMatchObject({ hash: 'h2', status: 'pinned', pending_hash: null });

    store.recordToolEvent({ server: 's', tool: 't1', kind: 'rug_pull', severity: 'high', hash: 'h2', prevHash: 'h1', findings: [{ field: 'description' }], action: 'block', at: 20 });
    expect(store.listToolEvents({ server: 's', kind: 'rug_pull' })).toHaveLength(1);
    expect(store.resetToolPin('s', 't1')).toBe(1);
    expect(store.getToolPin('s', 't1')).toBeUndefined();
  });
});

describe('AuditStore output events', () => {
  it('upgrades a phase-3 database in place and records output events', async () => {
    const { mkdtempSync, rmSync } = await import('node:fs');
    const { tmpdir } = await import('node:os');
    const { join } = await import('node:path');
    const Database = (await import('better-sqlite3')).default;
    const dir = mkdtempSync(join(tmpdir(), 'agentwall-mig3-'));
    const file = join(dir, 'v3.db');
    const old = new Database(file);
    old.exec(`CREATE TABLE calls (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, server TEXT NOT NULL,
      direction TEXT NOT NULL, kind TEXT NOT NULL, rpc_id TEXT, method TEXT NOT NULL, tool TEXT, params TEXT, result TEXT,
      error TEXT, status TEXT NOT NULL, started_at REAL NOT NULL, ended_at REAL, latency_ms REAL, truncated INTEGER NOT NULL DEFAULT 0,
      decision TEXT, rule TEXT, reason TEXT);
      CREATE TABLE approvals (id INTEGER PRIMARY KEY AUTOINCREMENT, call_id INTEGER, session_id TEXT NOT NULL, server TEXT NOT NULL,
      tool TEXT NOT NULL, args TEXT, rule TEXT, reason TEXT, status TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL,
      decided_at REAL, decided_by TEXT);
      CREATE TABLE tool_pins (server TEXT NOT NULL, tool TEXT NOT NULL, hash TEXT NOT NULL, definition TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pinned', first_seen REAL NOT NULL, last_seen REAL NOT NULL, changed_at REAL,
      pending_hash TEXT, pending_definition TEXT, PRIMARY KEY (server, tool));
      CREATE TABLE tool_events (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, server TEXT NOT NULL, tool TEXT NOT NULL,
      kind TEXT NOT NULL, severity TEXT, hash TEXT, prev_hash TEXT, findings TEXT, action TEXT NOT NULL, created_at REAL NOT NULL);
      PRAGMA user_version = 3;
      INSERT INTO tool_pins (server, tool, hash, definition, first_seen, last_seen) VALUES ('fs', 'read', 'h1', '{}', 1, 1);`);
    old.close();

    store = new AuditStore(file);
    expect(store.getToolPin('fs', 'read')).toMatchObject({ hash: 'h1', status: 'pinned' });
    store.recordOutputEvent({ callId: 1, sessionId: 's', server: 'fs', tool: 'read', kind: 'injection', severity: 'high', score: 0.91, findings: [{ rule: 'instruction_override' }], action: 'block', at: 10 });
    expect(store.listOutputEvents({ server: 'fs', kind: 'injection' })).toHaveLength(1);
    store.close();
    rmSync(dir, { recursive: true, force: true });
  });
});

describe('AuditStore decisions and approvals', () => {
  it('records the policy decision and blocked calls', () => {
    store = new AuditStore(':memory:');
    const id = store.recordRequest({ sessionId: 's', server: 'fs', direction: 'client_to_server', rpcId: 1, method: 'tools/call', params: { name: 'rm' }, startedAt: 0 });
    store.recordDecision(id, { decision: 'deny', rule: 'no-rm', reason: 'nope' });
    store.recordResponse(id, { result: { isError: true }, isError: true, blocked: true, endedAt: 1 });
    expect(store.listCalls({ limit: 1 })[0]).toMatchObject({ status: 'blocked', decision: 'deny', rule: 'no-rm', reason: 'nope' });
  });

  it('decides an approval exactly once', () => {
    store = new AuditStore(':memory:');
    const a = store.createApproval({ callId: 1, sessionId: 's', server: 'fs', tool: 'write_file', args: { path: '/x' }, rule: 'r', reason: undefined, createdAt: 10, expiresAt: 100 });
    expect(store.listApprovals({ status: 'pending' }).map((r) => r.id)).toEqual([a]);
    expect(store.decideApproval(a, 'approved', 'cli', 20)).toBe(true);
    expect(store.decideApproval(a, 'denied', 'cli', 21)).toBe(false);
    expect(store.getApproval(a)).toMatchObject({ status: 'approved', decided_by: 'cli', decided_at: 20, tool: 'write_file' });
    expect(store.listApprovals({ status: 'pending' })).toEqual([]);
  });
});
