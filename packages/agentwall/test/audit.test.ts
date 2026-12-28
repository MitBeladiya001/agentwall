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
