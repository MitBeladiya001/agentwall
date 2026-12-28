import Database from 'better-sqlite3';
import type { RpcId } from '../jsonrpc.js';

export type Direction = 'client_to_server' | 'server_to_client';

export interface CallRow {
  id: number;
  session_id: string;
  server: string;
  direction: Direction;
  kind: 'request' | 'notification';
  rpc_id: string | null;
  method: string;
  tool: string | null;
  params: string | null;
  result: string | null;
  error: string | null;
  status: 'pending' | 'ok' | 'error';
  started_at: number;
  ended_at: number | null;
  latency_ms: number | null;
  truncated: number;
}

export interface AuditOptions {
  /** Payloads (params, result, error) larger than this are cut. Default 64 KiB. */
  maxPayloadBytes?: number;
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS calls (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id  TEXT    NOT NULL,
  server      TEXT    NOT NULL,
  direction   TEXT    NOT NULL,
  kind        TEXT    NOT NULL,
  rpc_id      TEXT,
  method      TEXT    NOT NULL,
  tool        TEXT,
  params      TEXT,
  result      TEXT,
  error       TEXT,
  status      TEXT    NOT NULL,
  started_at  REAL    NOT NULL,
  ended_at    REAL,
  latency_ms  REAL,
  truncated   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS calls_session ON calls(session_id, started_at);
CREATE INDEX IF NOT EXISTS calls_server  ON calls(server, started_at);
`;

/** Append-only audit log of every MCP message that passes through the proxy. */
export class AuditStore {
  private db: Database.Database;
  private readonly max: number;
  private insert: Database.Statement;
  private complete: Database.Statement;

  constructor(path: string, opts: AuditOptions = {}) {
    this.max = opts.maxPayloadBytes ?? 64 * 1024;
    this.db = new Database(path);
    this.db.pragma('journal_mode = WAL');
    this.db.pragma('synchronous = NORMAL');
    this.db.exec(SCHEMA);
    this.insert = this.db.prepare(`
      INSERT INTO calls (session_id, server, direction, kind, rpc_id, method, tool, params, status, started_at, ended_at, truncated)
      VALUES (@session_id, @server, @direction, @kind, @rpc_id, @method, @tool, @params, @status, @started_at, @ended_at, @truncated)`);
    this.complete = this.db.prepare(`
      UPDATE calls SET result = @result, error = @error, status = @status, ended_at = @ended_at,
             latency_ms = @ended_at - started_at, truncated = truncated | @truncated
      WHERE id = @id`);
  }

  recordRequest(r: {
    sessionId: string; server: string; direction: Direction; rpcId: RpcId;
    method: string; params: unknown; startedAt: number;
  }): number {
    const p = this.serialize(r.params);
    const info = this.insert.run({
      session_id: r.sessionId, server: r.server, direction: r.direction, kind: 'request',
      rpc_id: String(r.rpcId), method: r.method, tool: toolName(r.method, r.params),
      params: p.text, status: 'pending', started_at: r.startedAt, ended_at: null, truncated: p.truncated,
    });
    return Number(info.lastInsertRowid);
  }

  recordResponse(callId: number, r: { result?: unknown; error?: unknown; isError: boolean; endedAt: number }): void {
    const res = this.serialize(r.result);
    const err = this.serialize(r.error);
    this.complete.run({
      id: callId, result: res.text, error: err.text, status: r.isError ? 'error' : 'ok',
      ended_at: r.endedAt, truncated: res.truncated | err.truncated,
    });
  }

  recordNotification(n: { sessionId: string; server: string; direction: Direction; method: string; params: unknown; at: number }): void {
    const p = this.serialize(n.params);
    this.insert.run({
      session_id: n.sessionId, server: n.server, direction: n.direction, kind: 'notification',
      rpc_id: null, method: n.method, tool: null, params: p.text, status: 'ok',
      started_at: n.at, ended_at: n.at, truncated: p.truncated,
    });
  }

  listCalls(q: { limit: number; sessionId?: string; server?: string }): CallRow[] {
    const where: string[] = [];
    if (q.sessionId) where.push('session_id = @sessionId');
    if (q.server) where.push('server = @server');
    const sql = `SELECT * FROM calls ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
                 ORDER BY started_at DESC, id DESC LIMIT @limit`;
    return this.db.prepare(sql).all({ ...q }) as CallRow[];
  }

  close(): void {
    if (this.db.open) this.db.close();
  }

  private serialize(v: unknown): { text: string | null; truncated: 0 | 1 } {
    if (v === undefined) return { text: null, truncated: 0 };
    const text = JSON.stringify(v);
    if (Buffer.byteLength(text) <= this.max) return { text, truncated: 0 };
    const cut = Buffer.from(text).subarray(0, this.max).toString('utf8').replace(/\uFFFD$/, '');
    return { text: `${cut}…[truncated ${Buffer.byteLength(text)} bytes]`, truncated: 1 };
  }
}

function toolName(method: string, params: unknown): string | null {
  if (method !== 'tools/call' || typeof params !== 'object' || params === null) return null;
  const name = (params as { name?: unknown }).name;
  return typeof name === 'string' ? name : null;
}
